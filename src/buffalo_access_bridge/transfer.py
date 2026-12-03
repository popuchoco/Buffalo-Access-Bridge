"""One-file host HTTP transfer used by ACP profiles that need a /tmp payload.

This mirrors ACP Commander's `-xfer` approach: the NAS fetches one object from a
short-lived HTTP server. It requires a NAS-side downloader (normally wget), but
does not require BusyBox, dpkg, tar, an editor, or a writable SquashFS root.
"""

from __future__ import annotations

from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import secrets
import shlex
import socket
import threading

from .client import AcpClient, AcpTransportError


class TransferError(RuntimeError):
    pass


def _route_local_address(target_ip: str) -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.connect((target_ip, 1))
            return probe.getsockname()[0]
        except OSError as exc:
            raise TransferError(f"Could not select a local route to {target_ip}: {exc}") from exc


class OneFileHttpServer:
    """Serve exactly one in-memory file on the interface routed to a NAS."""

    def __init__(self, target_ip: str, payload: bytes, filename: str = "busybox", port: int = 0) -> None:
        if not payload or len(payload) > 32 * 1024 * 1024:
            raise TransferError("Payload must be between 1 byte and 32 MiB")
        if not filename.isascii() or not filename.replace("-", "").replace("_", "").isalnum():
            raise TransferError("Invalid download filename")
        if not 0 <= port <= 65535:
            raise TransferError("HTTP listen port must be 0 (automatic) or 1-65535")
        self.payload = payload
        self.host = _route_local_address(target_ip)
        self.path = f"/{secrets.token_urlsafe(18)}/{filename}"
        self.requested = threading.Event()
        self.request_count = 0

        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path != owner.path or owner.request_count >= 3:
                    self.send_error(404)
                    return
                owner.request_count += 1
                owner.requested.set()
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(owner.payload)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                try:
                    self.wfile.write(owner.payload)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def log_message(self, format, *args):
                return

        self.server = ThreadingHTTPServer((self.host, port), Handler)
        self.server.daemon_threads = True
        self.server.timeout = 0.5
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://{self.host}:{self.server.server_port}{self.path}"

    def wait_for_request(self, timeout: float = 10.0) -> bool:
        return self.requested.wait(timeout)

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2.0)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.close()


@dataclass(frozen=True)
class TransferResult:
    target_path: str
    sha256: str
    size: int
    host_ip: str
    host_port: int


def stage_busybox_in_tmp(client: AcpClient, payload: bytes, http_port: int = 0) -> TransferResult:
    """Upload a validated static BusyBox to a fixed tmpfs path via remote wget."""
    target_path = "/tmp/babb-busybox"
    digest = hashlib.sha256(payload).hexdigest()
    free = client.command(
        "test ! -e /tmp/babb-busybox && printf 'BABB_STAGE_PATH_FREE=yes\\n'"
    )
    if "BABB_STAGE_PATH_FREE=yes" not in free.output:
        raise TransferError(f"Refusing to overwrite existing {target_path}")

    def cleanup_partial() -> None:
        try:
            client.command(shlex.join(["rm", "-f", target_path]), timeout=10.0)
        except (AcpTransportError, OSError, ValueError):
            pass

    with OneFileHttpServer(client.target_ip, payload, "babb-busybox", http_port) as server:
        # Bound the NAS-side fetch so a blocked host firewall does not leave the
        # ACP command handler waiting indefinitely on wget retries.
        command = shlex.join(["wget", "-T", "15", "-t", "1", "-O", target_path, server.url])
        try:
            reply = client.command(command, timeout=30.0)
        except (AcpTransportError, OSError, ValueError):
            cleanup_partial()
            raise
        if not server.wait_for_request(timeout=3.0):
            cleanup_partial()
            raise TransferError(
                "NAS did not fetch the payload. Check that its wget exists and the host firewall allows this local HTTP connection."
            )
        if not reply.ok:
            cleanup_partial()
            raise AcpTransportError(f"NAS wget returned ACP status {reply.status_name}: {reply.output}".strip())

    try:
        chmod_reply = client.command(shlex.join(["chmod", "+x", target_path]))
    except (AcpTransportError, OSError, ValueError):
        cleanup_partial()
        raise
    if not chmod_reply.ok:
        cleanup_partial()
        raise AcpTransportError(f"Could not make staged BusyBox executable: {chmod_reply.status_name} {chmod_reply.output}".strip())
    try:
        smoke_reply = client.command(shlex.join([target_path, "true"]))
    except (AcpTransportError, OSError, ValueError):
        cleanup_partial()
        raise
    if not smoke_reply.ok:
        cleanup_partial()
        raise AcpTransportError(f"Staged BusyBox did not execute: {smoke_reply.status_name} {smoke_reply.output}".strip())
    return TransferResult(target_path, digest, len(payload), server.host, server.server.server_port)
