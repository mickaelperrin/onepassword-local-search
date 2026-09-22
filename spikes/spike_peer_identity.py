#!/usr/bin/env python3
"""Spike: who, in code-signing terms, is on the other end of the daemon's socket?

Socket permissions restrict the daemon to this user, never to an application. The
plan (T13b) asked whether a code signing requirement can narrow that to Raycast,
and warned of the answer that would make it pointless: if the extension worker is
a generic `node`, pinning it pins every Node on the machine.

Measured on 2026-09-23, Raycast 1.x on Darwin 25.6.0:

    peer of the Raycast extension     official node, HX7739G8FX    parent Raycast.app  SY64MV22J9
    same node, run from a terminal    official node, HX7739G8FX    parent the shell
    a Python script                   ad hoc                       parent the shell
    Homebrew's node                   ad hoc                       parent the shell

Eleven connections from the extension, all from one process: "Raycast Backend",
pid 3630, a stock Node.js Raycast downloads into Application Support. Its signature
alone proves "an official Node.js" -- which anyone can download identically signed.
Its parent is what sets it apart. A check costs about 11 ms the first time and 4 ms
after, hence a verdict cached per (pid, pid version). All extensions share that
backend, so the signature proves "Raycast", and only the token proves "this
extension". Implemented in `onepassword_local_search/daemon/peer_identity.py`.

The peer is identified the only race-free way: its *audit token*, read with
`LOCAL_PEERTOKEN`, handed to `SecCodeCopyGuestWithAttributes`. Never by pid alone,
which can be recycled between the connect and the check -- the audit token carries a
pid version that closes that race.

Usage:

    spikes/spike_peer_identity.py            # self-test: three local clients
    spikes/spike_peer_identity.py --listen   # wait for the Raycast extension

In `--listen` mode, point the extension's *Daemon Socket Path* at the socket this
prints, trigger a copy, then set the preference back. Every connection gets an
error reply, so the extension falls back to `op` (Automatic) or shows a toast
(Required) instead of hanging.
"""

from __future__ import annotations

import json
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

import Security
from Foundation import NSData, NSURL

SOL_LOCAL = 0
LOCAL_PEERTOKEN = 0x006  # sys/un.h
AUDIT_TOKEN_BYTES = 32  # audit_token_t: eight 32-bit words

#: Beside the daemon's own socket, in a directory only this user can write. Not under
#: /tmp: the extension's client refuses a socket whose directory others can write to --
#: one there could have been swapped -- and a first run of this spike under /tmp saw no
#: connection at all for exactly that reason. Short: sun_path is capped at 104 bytes.
SOCKET = Path.home() / ".op-local" / "peer-spike.sock"
RAYCAST_APP = Path("/Applications/Raycast.app")
RAYCAST_NODE_ROOT = Path.home() / "Library/Application Support/com.raycast.macos/node/runtime"

#: What the extension worker is signed as, measured with `codesign -d -r-` on it.
OFFICIAL_NODE = (
    'identifier "node" and anchor apple generic '
    'and certificate leaf[subject.OU] = "HX7739G8FX"'
)


def peer_audit_token(connection: socket.socket) -> bytes:
    return connection.getsockopt(SOL_LOCAL, LOCAL_PEERTOKEN, AUDIT_TOKEN_BYTES)


def audit_pid(token: bytes) -> int:
    return struct.unpack("8I", token)[5]


def guest(attributes: dict):
    status, code = Security.SecCodeCopyGuestWithAttributes(None, attributes, 0, None)
    return code if status == 0 else None


def describe(code) -> dict:
    if code is None:
        return {"error": "no code object"}
    _, static = Security.SecCodeCopyStaticCode(code, 0, None)
    _, info = Security.SecCodeCopySigningInformation(static, Security.kSecCSSigningInformation, None)
    _, url = Security.SecCodeCopyPath(static, 0, None)
    return {
        "path": str(url.path()) if url else None,
        "identifier": info.get(Security.kSecCodeInfoIdentifier),
        "team": info.get(Security.kSecCodeInfoTeamIdentifier),
    }


def requirement(text: str):
    status, compiled = Security.SecRequirementCreateWithString(text, 0, None)
    if status != 0:
        raise SystemExit(f"cannot compile requirement ({status}): {text}")
    return compiled


def designated_requirement_of(path: Path) -> str:
    url = NSURL.fileURLWithPath_(str(path))
    _, static = Security.SecStaticCodeCreateWithPath(url, 0, None)
    _, designated = Security.SecCodeCopyDesignatedRequirement(static, 0, None)
    _, text = Security.SecRequirementCopyString(designated, 0, None)
    return str(text)


def satisfies(code, compiled) -> bool:
    return code is not None and Security.SecCodeCheckValidity(code, 0, compiled) == 0


def parent_pid(pid: int) -> int | None:
    out = subprocess.run(["ps", "-o", "ppid=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
    return int(out) if out else None


def inspect(connection: socket.socket, raycast_requirement) -> dict:
    token = peer_audit_token(connection)
    code = guest({Security.kSecGuestAttributeAudit: NSData.dataWithBytes_length_(token, len(token))})
    pid = audit_pid(token)
    report = {"pid": pid, **describe(code), "official_node": satisfies(code, requirement(OFFICIAL_NODE))}
    ppid = parent_pid(pid)
    if ppid:
        parent = guest({Security.kSecGuestAttributePid: ppid})
        report["parent"] = {"pid": ppid, **describe(parent), "is_raycast": satisfies(parent, raycast_requirement)}
    return report


def serve(stop: threading.Event, reports: list, raycast_requirement) -> None:
    SOCKET.unlink(missing_ok=True)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(SOCKET))
    server.listen(8)
    server.settimeout(0.2)
    while not stop.is_set():
        try:
            connection, _ = server.accept()
        except socket.timeout:
            continue
        with connection:
            reports.append(inspect(connection, raycast_requirement))
            try:
                line = connection.recv(65536).split(b"\n", 1)[0]
                request_id = json.loads(line).get("id") if line else None
            except (OSError, ValueError):
                request_id = None
            reply = {"id": request_id, "ok": False, "error": {"code": "internal", "message": "peer-identity spike"}}
            try:
                connection.sendall(json.dumps(reply).encode() + b"\n")
            except OSError:
                pass
    server.close()


def show(label: str, report: dict) -> None:
    parent = report.get("parent", {})
    print(f"--- {label}")
    print(f"    peer    pid {report['pid']}  {report.get('path')}")
    print(f"            identifier={report.get('identifier')}  team={report.get('team')}")
    print(f"            satisfies official-node requirement : {report['official_node']}")
    if parent:
        print(f"    parent  pid {parent['pid']}  {parent.get('path')}")
        print(f"            identifier={parent.get('identifier')}  team={parent.get('team')}")
        print(f"            is Raycast.app (its designated requirement) : {parent['is_raycast']}")


NODE_CLIENT = (
    "const s = require('net').createConnection(process.argv[1], () => s.write('{\"id\":1}\\n'));"
    "s.on('data', () => s.destroy()); s.on('error', () => process.exit(1));"
)


def self_test(raycast_requirement) -> None:
    raycast_node = next(RAYCAST_NODE_ROOT.glob("node-*/bin/node"), None)
    clients = [
        ("this python (a script under your account)", [sys.executable, "-c",
         f"import socket; s=socket.socket(socket.AF_UNIX); s.connect({str(SOCKET)!r}); "
         "s.sendall(b'{\"id\":1}\\n'); s.recv(4096)"]),
        ("homebrew node (ad-hoc signed)", ["/opt/homebrew/bin/node", "-e", NODE_CLIENT, str(SOCKET)]),
    ]
    if raycast_node:
        clients.append(("Raycast's own official node, launched from a terminal",
                        [str(raycast_node), "-e", NODE_CLIENT, str(SOCKET)]))

    stop, reports = threading.Event(), []
    listener = threading.Thread(target=serve, args=(stop, reports, raycast_requirement))
    listener.start()
    time.sleep(0.2)
    for label, argv in clients:
        before = len(reports)
        subprocess.run(argv, capture_output=True, timeout=10)
        time.sleep(0.2)
        for report in reports[before:]:
            show(label, report)
    stop.set()
    listener.join()


def listen(raycast_requirement, seconds: int = 300) -> None:
    print(f"listening on {SOCKET} for {seconds}s — point the extension's Daemon Socket Path here and copy something")
    stop, reports = threading.Event(), []
    listener = threading.Thread(target=serve, args=(stop, reports, raycast_requirement))
    listener.start()
    seen = 0
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        time.sleep(0.2)
        for report in reports[seen:]:
            show(f"connection #{seen + 1}", report)
            seen += 1
    stop.set()
    listener.join()


def main() -> None:
    raycast_dr = designated_requirement_of(RAYCAST_APP)
    print(f"Raycast.app designated requirement:\n    {raycast_dr}\n")
    compiled = requirement(raycast_dr)
    if "--listen" in sys.argv:
        # A human has to walk through Raycast's preferences meanwhile; five minutes
        # turned out to be too short to count on.
        seconds = next((int(arg) for arg in sys.argv[1:] if arg.isdigit()), 900)
        listen(compiled, seconds)
    else:
        self_test(compiled)


if __name__ == "__main__":
    main()
