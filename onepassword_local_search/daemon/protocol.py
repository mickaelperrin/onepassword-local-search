"""The wire contract, shared with the Raycast extension.

NDJSON: one JSON object per line, in each direction. Chosen over a length prefix
because it keeps `nc -U` a working diagnostic tool, and because `json.dumps`
escapes every newline, so a raw `\n` can never appear inside a payload and the
framing needs no escaping of its own.

This module is the single place both projects read. Changing an error code or a
field name here is a breaking change on the TypeScript side too.

**A client keeps its write side open until it has read its answer.** An EOF while a
request is pending is taken to mean the client has left, and whatever that request
was waiting on -- a Touch ID prompt, a place in the queue behind one -- is abandoned.
Neither client half-closes today; a new one that did would have every prompt it
raised cancelled the moment it finished sending.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

PROTOCOL_VERSION = 1

#: A request line above this is refused outright rather than buffered.
MAX_REQUEST_BYTES = 1 * 1024 * 1024
#: A response above this means something has gone wrong upstream; 7822 items
#: serialise to a few megabytes.
MAX_RESPONSE_BYTES = 32 * 1024 * 1024


class ErrorCode:
    """Stable codes. The extension branches on these, so they are API."""

    LOCKED = "locked"                      # no keys in memory; a master password is needed
    UNAUTHORIZED = "unauthorized"          # keys held, but this client must re-authenticate
    UNTRUSTED_PEER = "untrusted_peer"      # the connecting process is not enrolled
    QUOTA_EXCEEDED = "quota_exceeded"      # too many secrets read in one authorisation
    NOT_FOUND = "not_found"
    AMBIGUOUS = "ambiguous"                # the uuid matches more than one account
    UNSUPPORTED_SCHEMA = "unsupported_schema"
    BAD_REQUEST = "bad_request"
    BIOMETRY_FAILED = "biometry_failed"
    BIOMETRY_UNAVAILABLE = "biometry_unavailable"
    INTERNAL = "internal"


class Command:
    PING = "ping"
    STATUS = "status"
    UNLOCK = "unlock"
    LOCK = "lock"
    ACCOUNTS = "accounts"
    VAULTS = "vaults"
    ITEMS = "items"
    GET = "get"
    TOTP = "totp"


#: Commands that never extend an authorisation window.
#:
#: This is load-bearing rather than tidy: the Raycast extension polls `status` to
#: decide what to display, and if polling refreshed the idle timer the ten-minute
#: expiry would simply never fire.
NON_REFRESHING = frozenset({Command.PING, Command.STATUS})

#: Commands that hand back an actual secret, and therefore consume quota and get
#: written to the audit log.
SECRET_BEARING = frozenset({Command.GET, Command.TOTP})

#: Commands answerable without keys.
NO_KEYS_REQUIRED = frozenset({Command.PING, Command.STATUS, Command.UNLOCK, Command.LOCK})


class ProtocolError(Exception):
    """Malformed input. Carries the code to send back."""

    def __init__(self, message: str, code: str = ErrorCode.BAD_REQUEST) -> None:
        super().__init__(message)
        self.code = code


@dataclass
class Request:
    id: Any
    cmd: str
    params: dict = field(default_factory=dict)
    token: str | None = None

    @classmethod
    def decode(cls, line: bytes) -> "Request":
        if len(line) > MAX_REQUEST_BYTES:
            raise ProtocolError("request too large")
        try:
            payload = json.loads(line)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ProtocolError(f"malformed JSON: {exc}") from exc
        if not isinstance(payload, dict):
            raise ProtocolError("a request must be a JSON object")

        version = payload.get("v", PROTOCOL_VERSION)
        if version != PROTOCOL_VERSION:
            raise ProtocolError(
                f"protocol version {version!r} is not supported; this daemon speaks "
                f"{PROTOCOL_VERSION}"
            )
        cmd = payload.get("cmd")
        if not isinstance(cmd, str) or not cmd:
            raise ProtocolError("missing command")
        params = payload.get("params", {})
        if not isinstance(params, dict):
            raise ProtocolError("params must be an object")
        token = payload.get("token")
        if token is not None and not isinstance(token, str):
            raise ProtocolError("token must be a string")
        return cls(id=payload.get("id"), cmd=cmd, params=params, token=token)


def encode_ok(request_id: Any, result: Any) -> bytes:
    body = json.dumps({"id": request_id, "ok": True, "result": result}, separators=(",", ":"))
    encoded = body.encode("utf-8")
    if len(encoded) > MAX_RESPONSE_BYTES:
        return encode_error(request_id, ErrorCode.INTERNAL, "response too large to send")
    return encoded + b"\n"


def encode_error(request_id: Any, code: str, message: str) -> bytes:
    body = json.dumps(
        {"id": request_id, "ok": False, "error": {"code": code, "message": message}},
        separators=(",", ":"),
    )
    return body.encode("utf-8") + b"\n"
