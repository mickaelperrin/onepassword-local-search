"""The unix socket in front of the service.

Transport only: framing, connection lifecycle, the watchdog that applies the lock
policy, and deciding which enrolled client is speaking. Everything about what an
answer contains lives in `service.py`.

The socket is `0600` inside a `0700` directory, which is what actually keeps other
users out. Peer verification narrows it further -- a bearer token says which
enrolled client is calling, so an authorisation granted to Raycast does not extend
to a terminal -- and once the peer-identity spike settles what Raycast's Node
worker is signed as, a code signing requirement will say it is Raycast at all.
"""

from __future__ import annotations

import asyncio
import fcntl
import logging
import os
import resource
import signal
import socket
import sys
import threading
from pathlib import Path

from onepassword_local_search.daemon import paths
from onepassword_local_search.daemon.peer_identity import PeerVerifier, Pin
from onepassword_local_search.daemon.peers import PeerRegistry
from onepassword_local_search.daemon.protocol import (
    ErrorCode,
    MAX_REQUEST_BYTES,
    ProtocolError,
    Request,
    encode_error,
    encode_ok,
)
from onepassword_local_search.daemon.service import DaemonError, DaemonService
from onepassword_local_search.lib.private_files import open_private, read_private, write_private

log = logging.getLogger("op-local.daemon")

WATCHDOG_INTERVAL_S = 5

#: How often a pending request checks that its client is still connected.
DEPARTURE_POLL_S = 0.1

#: Minted at startup so the bundled CLI can talk to the daemon without the user
#: enrolling anything by hand. Kept 0600 beside the socket; anyone who can read it
#: could already connect to the socket, so it adds no exposure.
CLI_CLIENT_NAME = "cli"


def _harden_process() -> None:
    """A core dump of this process would contain the keys."""
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ValueError, OSError):
        log.warning("could not disable core dumps")


def _acquire_single_instance_lock() -> "int | None":
    paths.ensure_dirs()
    handle = open_private(paths.lock_path(), os.O_CREAT | os.O_RDWR)
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(handle)
        return None
    os.write(handle, str(os.getpid()).encode())
    return handle


def _clear_stale_socket(path: Path) -> None:
    """Remove a socket left behind by a daemon that died.

    Distinguished from a live one by trying to connect: `ECONNREFUSED` means
    nobody is listening, so the file is debris. Anything else and we leave it
    alone rather than stealing a working daemon's address.
    """
    if not path.exists():
        return
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        probe.settimeout(0.2)
        probe.connect(str(path))
    except (ConnectionRefusedError, FileNotFoundError):
        path.unlink(missing_ok=True)
    except OSError:
        pass
    finally:
        probe.close()


def ensure_cli_token() -> str:
    """Enrol the CLI if needed and return its token."""
    registry = PeerRegistry(paths.clients_path())
    token_file = paths.runtime_dir() / "cli.token"
    if registry.identify(_read_token(token_file)) == CLI_CLIENT_NAME:
        return _read_token(token_file)
    # Replacing is right here and only here: the token file is gone, so the old token
    # is unrecoverable anyway, and the CLI is the only holder of it.
    token = registry.enroll(CLI_CLIENT_NAME, replace=True)
    paths.ensure_dirs()
    write_private(token_file, token)
    return token


def _read_token(path: Path) -> str:
    try:
        return read_private(path).strip()
    except OSError:
        return ""


class Server:
    def __init__(self, service: DaemonService | None = None, socket_path: Path | None = None):
        self.service = service or DaemonService()
        self.socket_path = socket_path or paths.socket_path()
        self.registry = self.service.peers
        self.verifier = PeerVerifier()
        self._server: asyncio.AbstractServer | None = None
        self._stopping = asyncio.Event()

    @staticmethod
    async def _reply(writer: asyncio.StreamWriter, payload: bytes, peer: str) -> bool:
        """Write one answer. False if the client is no longer there to read it.

        A client that hangs up before its answer is a normal event -- Raycast closes a
        view, a CLI times out on an unanswered prompt -- not a fault, so it is logged
        as such rather than as the traceback it used to surface as.
        """
        try:
            writer.write(payload)
            await writer.drain()
            return True
        except (ConnectionResetError, BrokenPipeError):
            log.info("client %s left before its answer was written", peer)
            return False

    async def _serve_one(self, request, client_name: str, reader: asyncio.StreamReader) -> tuple:
        """Run the service off the loop, and tell it if its client leaves meanwhile.

        Neither client -- the extension's nor the CLI's -- half-closes before reading its
        answer, so an EOF while a request is pending means the client has gone. The
        reader is only looked at, never read from: nothing that client might still
        have sent is consumed.
        """
        abandoned = threading.Event()
        work = asyncio.ensure_future(asyncio.to_thread(self.service.handle, request, client_name, abandoned))
        while not work.done():
            await asyncio.wait({work}, timeout=DEPARTURE_POLL_S)
            if not work.done() and reader.at_eof() and not abandoned.is_set():
                log.info("client %s left while %s was pending; abandoning it", client_name, request.cmd)
                abandoned.set()
        return work, abandoned

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = "unknown"
        try:
            while not self._stopping.is_set():
                try:
                    line = await reader.readline()
                except (ConnectionResetError, asyncio.IncompleteReadError):
                    return
                if not line:
                    return
                if len(line) > MAX_REQUEST_BYTES:
                    await self._reply(writer, encode_error(None, ErrorCode.BAD_REQUEST, "request too large"), peer)
                    return

                try:
                    request = Request.decode(line)
                except ProtocolError as exc:
                    if not await self._reply(writer, encode_error(None, exc.code, str(exc)), peer):
                        return
                    continue

                client = self.registry.find(request.token)
                if client is None:
                    refusal = encode_error(
                        request.id,
                        ErrorCode.UNTRUSTED_PEER,
                        "this client is not enrolled; run `op-local client enroll --name <name>`",
                    )
                    if not await self._reply(writer, refusal, peer):
                        return
                    continue
                if client.requirement:
                    # A pinned token only works from the program it was issued to. Off
                    # the loop: an uncached check costs up to 11 ms of Security.framework.
                    verdict = await asyncio.to_thread(
                        self.verifier.verify,
                        writer.get_extra_info("socket"),
                        Pin(client.requirement, client.parent_requirement),
                    )
                    if not verdict.ok:
                        log.warning("refused a request for %s: %s", client.name, verdict.detail)
                        refusal = encode_error(request.id, ErrorCode.UNTRUSTED_PEER, f"refused: {verdict.detail}")
                        if not await self._reply(writer, refusal, peer):
                            return
                        continue
                client_name = client.name
                peer = client_name

                # The service is synchronous and can block on a Touch ID prompt or on
                # RSA work, so it runs off the event loop -- one slow client must not
                # stall every other connection.
                work, abandoned = await self._serve_one(request, client_name, reader)
                if abandoned.is_set():
                    # Nobody is left to read an answer, whatever it is. The outcome is
                    # still collected, or asyncio reports it as an exception nobody
                    # retrieved -- the very kind of false alarm this path exists to end.
                    work.exception()
                    return
                try:
                    answer = encode_ok(request.id, work.result())
                except DaemonError as exc:
                    answer = encode_error(request.id, exc.code, exc.message)
                except Exception as exc:  # noqa: BLE001 - never leak a traceback to a client
                    log.error("unhandled error serving %s", request.cmd, exc_info=exc)
                    answer = encode_error(request.id, ErrorCode.INTERNAL, str(exc))
                if not await self._reply(writer, answer, peer):
                    return
        finally:
            log.debug("client %s disconnected", peer)
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionResetError, BrokenPipeError):
                pass

    async def _watchdog(self) -> None:
        while not self._stopping.is_set():
            try:
                for event in self.service.session.tick():
                    log.info("%s", event)
            except Exception:  # noqa: BLE001
                log.exception("watchdog tick failed")
            try:
                await asyncio.wait_for(self._stopping.wait(), timeout=WATCHDOG_INTERVAL_S)
            except asyncio.TimeoutError:
                continue

    async def serve(self) -> None:
        paths.ensure_dirs()
        _clear_stale_socket(self.socket_path)

        previous_umask = os.umask(0o077)
        try:
            self._server = await asyncio.start_unix_server(
                self._handle_client, path=str(self.socket_path)
            )
        finally:
            os.umask(previous_umask)
        # The socket itself, never a link someone put at its name.
        os.chmod(self.socket_path, 0o600, follow_symlinks=False)

        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                loop.add_signal_handler(sig, self.stop)
            except (NotImplementedError, RuntimeError, ValueError):
                # Only the main thread may install signal handlers. Running the
                # server elsewhere -- embedded, or under a test harness -- is a
                # legitimate use, and it simply means shutdown comes from stop()
                # rather than from a signal.
                log.debug("no signal handler for %s on this thread", sig)

        log.info("listening on %s", self.socket_path)
        watchdog = asyncio.create_task(self._watchdog())
        try:
            await self._stopping.wait()
        finally:
            watchdog.cancel()
            self._server.close()
            await self._server.wait_closed()
            self.service.session.lock()
            self.socket_path.unlink(missing_ok=True)
            log.info("stopped, keys discarded")

    def stop(self) -> None:
        self._stopping.set()


def run() -> int:
    logging.basicConfig(
        level=os.environ.get("OP_LOCAL_LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(message)s",
    )
    _harden_process()

    lock = _acquire_single_instance_lock()
    if lock is None:
        print("another op-local daemon is already running", file=sys.stderr)
        return 1

    ensure_cli_token()
    try:
        asyncio.run(Server().serve())
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(run())
