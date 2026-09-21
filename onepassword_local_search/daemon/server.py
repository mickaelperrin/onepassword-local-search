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
from pathlib import Path

from onepassword_local_search.daemon import paths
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

log = logging.getLogger("op-local.daemon")

WATCHDOG_INTERVAL_S = 5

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
    handle = os.open(paths.lock_path(), os.O_CREAT | os.O_RDWR, 0o600)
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
    token = registry.enroll(CLI_CLIENT_NAME)
    paths.ensure_dirs()
    token_file.write_text(token)
    token_file.chmod(0o600)
    return token


def _read_token(path: Path) -> str:
    try:
        return path.read_text().strip()
    except OSError:
        return ""


class Server:
    def __init__(self, service: DaemonService | None = None, socket_path: Path | None = None):
        self.service = service or DaemonService()
        self.socket_path = socket_path or paths.socket_path()
        self.registry = self.service.peers
        self._server: asyncio.AbstractServer | None = None
        self._stopping = asyncio.Event()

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
                    writer.write(encode_error(None, ErrorCode.BAD_REQUEST, "request too large"))
                    await writer.drain()
                    return

                try:
                    request = Request.decode(line)
                except ProtocolError as exc:
                    writer.write(encode_error(None, exc.code, str(exc)))
                    await writer.drain()
                    continue

                client_name = self.registry.identify(request.token)
                if client_name is None:
                    writer.write(
                        encode_error(
                            request.id,
                            ErrorCode.UNTRUSTED_PEER,
                            "this client is not enrolled; run `op-local client enroll --name <name>`",
                        )
                    )
                    await writer.drain()
                    continue
                peer = client_name

                try:
                    # The service is synchronous and can block on a Touch ID
                    # prompt or on RSA work, so it runs off the event loop -- one
                    # slow client must not stall every other connection.
                    result = await asyncio.to_thread(self.service.handle, request, client_name)
                    writer.write(encode_ok(request.id, result))
                except DaemonError as exc:
                    writer.write(encode_error(request.id, exc.code, exc.message))
                except Exception as exc:  # noqa: BLE001 - never leak a traceback to a client
                    log.exception("unhandled error serving %s", request.cmd)
                    writer.write(encode_error(request.id, ErrorCode.INTERNAL, str(exc)))
                await writer.drain()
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
        self.socket_path.chmod(0o600)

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
