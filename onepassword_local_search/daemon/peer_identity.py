"""Which program is on the other end of the socket, by its code signature.

Socket permissions restrict the daemon to this user, never to an application; the
enrolment token says which *client* is speaking, but any process able to read the
token can present it. Pinning a client to a code signing requirement closes that: the
token then only works from the program it was issued to.

Measured with `spikes/spike_peer_identity.py` on 2026-09-23. The Raycast extension
does not connect from `Raycast.app`: every extension runs inside "Raycast Backend", a
stock Node.js that Raycast downloads into Application Support, signed by the Node.js
Foundation (HX7739G8FX). Its signature alone proves "an official Node.js" -- which
anyone can download, identically signed, and run from a terminal. What that terminal
copy lacks is the parent: the real backend is a child of `Raycast.app` (SY64MV22J9).
So Raycast is pinned by a pair of requirements, one on the connecting process and one
on its parent, and neither is sufficient alone.

What this does not prove, and cannot: *which* extension is speaking. All of them share
that one backend process. That is what the per-extension token is for -- the two
controls are complementary, not redundant.

Identity comes from the peer's audit token (`LOCAL_PEERTOKEN`), never from a bare pid:
the token carries a pid version, bumped on every `exec`, which closes the race of a pid
recycled between the connect and the check. The parent can only be reached by pid; that
race is closed by its start time -- a genuine parent starts before its child, a process
that inherited a recycled pid starts after.
"""

from __future__ import annotations

import ctypes
import struct
import threading
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

SOL_LOCAL = 0
LOCAL_PEERTOKEN = 0x006  # sys/un.h
AUDIT_TOKEN_BYTES = 32  # audit_token_t: eight 32-bit words
PROC_PIDTBSDINFO = 3  # sys/proc_info.h

#: The Node.js runtime Raycast ran its extensions in until autumn 2026, as `codesign -d -r-` reports it.
OFFICIAL_NODE_REQUIREMENT = (
    'identifier "node" and anchor apple generic and certificate leaf[subject.OU] = "HX7739G8FX"'
)
#: The runtime it ships since (seen on 2026-11-18 with node-v26.13.1): Node.js re-signed
#: by Raycast itself. The pin refused it and the extension fell back to `op`, silently.
RAYCAST_NODE_REQUIREMENT = (
    'identifier "com.raycast.node" and anchor apple generic and certificate leaf[subject.OU] = "SY64MV22J9"'
)
#: Either runtime: Raycast keeps older ones beside the current one and may switch back.
#: The parent requirement, Raycast.app, is what keeps a terminal copy of either out.
RAYCAST_BACKEND_REQUIREMENT = f"({OFFICIAL_NODE_REQUIREMENT}) or ({RAYCAST_NODE_REQUIREMENT})"
RAYCAST_APP = Path("/Applications/Raycast.app")

#: A verdict is cached per process. The backend is long-lived, so after its first
#: connection -- about 11 ms of checking, 4 ms on later ones -- every request costs a
#: lookup instead. Bounded so a stream of short-lived impostors cannot grow it.
CACHE_SIZE = 64


class _BsdInfo(ctypes.Structure):
    """`struct proc_bsdinfo`, field for field, 136 bytes."""

    _fields_ = (
        [(name, ctypes.c_uint32) for name in (
            "flags", "status", "xstatus", "pid", "ppid", "uid", "gid",
            "ruid", "rgid", "svuid", "svgid", "rfu_1",
        )]
        + [("comm", ctypes.c_char * 16), ("name", ctypes.c_char * 32)]
        + [(name, ctypes.c_uint32) for name in ("nfiles", "pgid", "pjobc", "e_tdev", "e_tpgid")]
        + [("nice", ctypes.c_int32), ("start_tvsec", ctypes.c_uint64), ("start_tvusec", ctypes.c_uint64)]
    )


assert ctypes.sizeof(_BsdInfo) == 136


@dataclass(frozen=True)
class Pin:
    """What a client's token is bound to: the connecting program, and optionally its parent."""

    requirement: str
    parent_requirement: str | None = None


@dataclass(frozen=True)
class PeerVerdict:
    ok: bool
    detail: str = ""


def raycast_pin() -> Pin:
    """Raycast's backend: a Node.js (official, or re-signed by Raycast) whose parent is Raycast.app.

    The parent's requirement is read from the installed app rather than written down,
    so it is Raycast's own designated requirement, whatever it says.
    """
    return Pin(RAYCAST_BACKEND_REQUIREMENT, designated_requirement(RAYCAST_APP))


def designated_requirement(path: Path) -> str:
    Security, _NSData, NSURL = _frameworks()
    _, static = Security.SecStaticCodeCreateWithPath(NSURL.fileURLWithPath_(str(path)), 0, None)
    if static is None:
        raise ValueError(f"no signed code at {path}")
    _, designated = Security.SecCodeCopyDesignatedRequirement(static, 0, None)
    _, text = Security.SecRequirementCopyString(designated, 0, None)
    return str(text)


#: Every Security symbol this module touches, resolved together. See `_frameworks`.
_SECURITY_SYMBOLS = (
    "SecCodeCheckValidity",
    "SecCodeCopyDesignatedRequirement",
    "SecCodeCopyGuestWithAttributes",
    "SecCodeCopyPath",
    "SecCodeCopyStaticCode",
    "SecRequirementCopyString",
    "SecRequirementCreateWithString",
    "SecStaticCodeCreateWithPath",
    "kSecGuestAttributeAudit",
    "kSecGuestAttributePid",
)
_resolved = None
_resolve_lock = threading.Lock()


def _frameworks():
    """Security's symbols, resolved once, under a lock, before anyone may use them.

    PyObjC resolves a symbol on its first touch through a `funcmap.pop(name)` that two
    threads can race on -- measured: one fresh process in two loses it when sixteen
    threads touch `SecCodeCopyGuestWithAttributes` together. The live daemon lost it a
    minute after Raycast was pinned: Raycast mounts with several requests at once, so
    the very first checks run on several threads. Handing out a plain namespace of
    already-resolved symbols takes the lazy module out of every thread but the first.

    PyObjC is an optional extra, imported late, so an unpinned daemon runs without it.
    """
    global _resolved
    with _resolve_lock:
        if _resolved is None:
            import Security
            from Foundation import NSURL, NSData

            symbols = SimpleNamespace(**{name: getattr(Security, name) for name in _SECURITY_SYMBOLS})
            _resolved = (symbols, NSData, NSURL)
        return _resolved


def _process_start(pid: int) -> tuple[int, int] | None:
    info = _BsdInfo()
    libproc = ctypes.CDLL("/usr/lib/libproc.dylib")
    written = libproc.proc_pidinfo(pid, PROC_PIDTBSDINFO, ctypes.c_uint64(0), ctypes.byref(info), ctypes.sizeof(info))
    if written != ctypes.sizeof(info):
        return None
    return info.ppid, (info.start_tvsec, info.start_tvusec)


def parent_is_genuine(child_start: tuple[int, int], parent_start: tuple[int, int]) -> bool:
    """A parent starts before its child. One that started after holds a recycled pid."""
    return parent_start <= child_start


class PeerVerifier:
    def __init__(self) -> None:
        self._verdicts: OrderedDict[tuple, PeerVerdict] = OrderedDict()
        self._lock = threading.Lock()

    def verify(self, connection, pin: Pin) -> PeerVerdict:
        """Check the process behind `connection` against `pin`. Never raises."""
        try:
            token = connection.getsockopt(SOL_LOCAL, LOCAL_PEERTOKEN, AUDIT_TOKEN_BYTES)
        except OSError as exc:
            return PeerVerdict(False, f"cannot read the peer's audit token: {exc}")
        words = struct.unpack("8I", token)
        key = (words[5], words[7], pin)  # pid, pid version, what it must be
        with self._lock:
            if key in self._verdicts:
                self._verdicts.move_to_end(key)
                return self._verdicts[key]
        try:
            verdict = self._check(token, words[5], pin)
        except Exception as exc:  # noqa: BLE001 - a check that breaks must refuse, not crash the connection
            # Refused, and deliberately not remembered: an internal failure is transient,
            # and caching it would lock the client out until its process restarts.
            return PeerVerdict(False, f"cannot check the peer's signature: {exc!r}")
        with self._lock:
            self._verdicts[key] = verdict
            while len(self._verdicts) > CACHE_SIZE:
                self._verdicts.popitem(last=False)
        return verdict

    def _check(self, token: bytes, pid: int, pin: Pin) -> PeerVerdict:
        try:
            Security, NSData, _NSURL = _frameworks()
        except ImportError:
            # Fail closed: a pin that cannot be checked must not be waved through.
            return PeerVerdict(False, "this client is pinned, but PyObjC is missing to check its signature")

        audit = {Security.kSecGuestAttributeAudit: NSData.dataWithBytes_length_(token, len(token))}
        code = self._guest(Security, audit)
        if not self._satisfies(Security, code, pin.requirement):
            return PeerVerdict(False, f"the connecting process ({self._describe(Security, code)}) is not the program this client is pinned to")

        if pin.parent_requirement is None:
            return PeerVerdict(True)
        child = _process_start(pid)
        parent = _process_start(child[0]) if child else None
        if child is None or parent is None:
            return PeerVerdict(False, "cannot read the connecting process's parent")
        if not parent_is_genuine(child[1], parent[1]):
            return PeerVerdict(False, "the parent's pid was recycled after the connecting process started")
        parent_code = self._guest(Security, {Security.kSecGuestAttributePid: child[0]})
        if not self._satisfies(Security, parent_code, pin.parent_requirement):
            return PeerVerdict(False, f"the connecting process was not launched by the program this client is pinned to (its parent is {self._describe(Security, parent_code)})")
        return PeerVerdict(True)

    @staticmethod
    def _guest(Security, attributes: dict):
        status, code = Security.SecCodeCopyGuestWithAttributes(None, attributes, 0, None)
        return code if status == 0 else None

    @staticmethod
    def _satisfies(Security, code, requirement_text: str) -> bool:
        if code is None:
            return False
        status, compiled = Security.SecRequirementCreateWithString(requirement_text, 0, None)
        return status == 0 and Security.SecCodeCheckValidity(code, 0, compiled) == 0

    @staticmethod
    def _describe(Security, code) -> str:
        if code is None:
            return "unidentifiable"
        _, static = Security.SecCodeCopyStaticCode(code, 0, None)
        _, url = Security.SecCodeCopyPath(static, 0, None)
        return str(url.path()) if url else "unidentifiable"
