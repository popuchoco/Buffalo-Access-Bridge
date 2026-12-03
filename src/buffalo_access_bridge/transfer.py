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
from .protocol import MAX_ACP_COMMAND_BYTES


BUSYBOX_MIRROR_URL = (
    "http://ftp.kh.edu.tw/Linux/Debian/debian-security/pool/main/b/busybox/"
    "busybox-static_1.22.0-9+deb8u4_armhf.deb"
)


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
    host_ip: str | None = None
    host_port: int | None = None
    source: str = "host-http"


def stage_busybox_in_tmp(client: AcpClient, payload: bytes, http_port: int = 0) -> TransferResult:
    """Upload a validated static BusyBox to a fixed tmpfs path via remote wget."""
    target_path = "/tmp/busybox"
    digest = hashlib.sha256(payload).hexdigest()
    free = client.command(
        "if test -f /tmp/busybox && test ! -s /tmp/busybox; then "
        "rm -f /tmp/busybox; fi; "
        "test ! -e /tmp/busybox && printf 'BABB_STAGE_PATH_FREE=yes\\n'"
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


def stage_busybox_from_nas_mirror(
    client: AcpClient,
    *,
    expected_deb_sha256: str,
    expected_binary_sha256: str,
    binary_size: int,
) -> TransferResult:
    """Fetch the pinned Debian archive from the NAS and extract only BusyBox to /tmp.

    This avoids requiring an inbound host firewall rule. The .deb is verified
    before `dpkg-deb -x` extracts it; no package installation or rootfs write is
    performed.
    """
    expected_deb_sha256 = expected_deb_sha256.strip().casefold()
    expected_binary_sha256 = expected_binary_sha256.strip().casefold()
    for label, normalized in (("archive", expected_deb_sha256), ("binary", expected_binary_sha256)):
        if len(normalized) != 64 or any(ch not in "0123456789abcdef" for ch in normalized):
            raise TransferError(f"Expected {label} SHA-256 must be 64 hexadecimal characters")
    target = "/tmp/busybox"
    archive = "/tmp/.babb-busybox.deb"
    extract_dir = "/tmp/.babb-busybox-extract"

    def command(text: str, timeout: float = 30.0):
        if len(text.encode("ascii")) > MAX_ACP_COMMAND_BYTES:
            raise TransferError("NAS download command exceeds ACP's 210-byte limit")
        return client.command(text, timeout=timeout)

    def cleanup(remove_target: bool = False) -> None:
        paths = f"{archive} {extract_dir}"
        if remove_target:
            paths += f" {target}"
        try:
            command(f"rm -f {archive}; rm -rf {extract_dir}" + (f"; rm -f {target}" if remove_target else ""))
        except (AcpTransportError, OSError, ValueError, TransferError):
            pass

    # Recover only a stale zero-byte file from a failed prior download; never
    # overwrite non-empty files or scratch paths we did not create.
    command(f"if test -f {target} && test ! -s {target}; then rm -f {target}; fi")
    free = command(
        f"test ! -e {target} && test ! -e {archive} && test ! -e {extract_dir} "
        "&& echo BABB_DIRECT_PATHS_FREE=OK"
    )
    if "BABB_DIRECT_PATHS_FREE=OK" not in free.output:
        raise TransferError("NAS staging path is occupied; refusing to overwrite existing files")
    tools = command(
        "command -v wget >/dev/null && command -v dpkg-deb >/dev/null && "
        "command -v sha256sum >/dev/null && command -v chmod >/dev/null && "
        "test -w /tmp && echo BABB_DIRECT_TOOLS=OK"
    )
    if "BABB_DIRECT_TOOLS=OK" not in tools.output:
        raise TransferError("NAS lacks wget, dpkg-deb, sha256sum, chmod, or writable /tmp")

    try:
        fetched = command(
            f"wget -T 15 -t 1 -O {archive} {BUSYBOX_MIRROR_URL} && echo BABB_DEB_DOWNLOADED=OK",
            timeout=30.0,
        )
        if "BABB_DEB_DOWNLOADED=OK" not in fetched.output:
            raise TransferError("NAS could not fetch the pinned BusyBox archive")
        hashed = command(
            f"set -- $(sha256sum {archive}); [ \"$1\" = {expected_deb_sha256.casefold()} ] "
            "&& echo BABB_DEB_HASH_OK"
        )
        if "BABB_DEB_HASH_OK" not in hashed.output:
            raise TransferError("Downloaded BusyBox .deb SHA-256 does not match the locally verified archive")
        extracted = command(
            f"dpkg-deb -x {archive} {extract_dir} && "
            f"test -x {extract_dir}/bin/busybox && echo BABB_DEB_EXTRACTED=OK"
        )
        if "BABB_DEB_EXTRACTED=OK" not in extracted.output:
            raise TransferError("NAS could not extract bin/busybox from the verified .deb")
        copied = command(
            f"cp {extract_dir}/bin/busybox {target} && chmod +x {target} "
            "&& echo BABB_BUSYBOX_COPIED=OK"
        )
        if "BABB_BUSYBOX_COPIED=OK" not in copied.output:
            raise TransferError("Could not copy extracted BusyBox into /tmp")
        binary_hash = command(
            f"set -- $(sha256sum {target}); [ \"$1\" = {expected_binary_sha256.casefold()} ] "
            "&& echo BABB_BUSYBOX_HASH_OK"
        )
        if "BABB_BUSYBOX_HASH_OK" not in binary_hash.output:
            raise TransferError("Extracted BusyBox SHA-256 does not match the locally verified binary")
        smoke = command(f"{target} echo BABB_BUSYBOX_EXEC=OK 2>&1; echo BABB_BUSYBOX_RC=$?")
        if "BABB_BUSYBOX_EXEC=OK" not in smoke.output or "BABB_BUSYBOX_RC=0" not in smoke.output:
            raise TransferError(
                "Staged BusyBox did not execute its echo applet successfully "
                f"(ACP output: {smoke.output.strip() or 'no shell status'})"
            )
        applets = command(
            f"l=$({target} --list); case \"$l\" in *telnetd*) echo BABB_TELNETD_APPLET=YES;; esac"
        )
        if "BABB_TELNETD_APPLET=YES" not in applets.output:
            raise TransferError("Staged BusyBox does not include the telnetd applet")
        cleaned = command(f"rm -f {archive} && rm -rf {extract_dir} && echo BABB_STAGE_SCRATCH_CLEAN=OK")
        if "BABB_STAGE_SCRATCH_CLEAN=OK" not in cleaned.output:
            raise TransferError("BusyBox is staged, but temporary .deb/extraction cleanup did not confirm")
    except (AcpTransportError, OSError, ValueError, TransferError):
        cleanup(remove_target=True)
        raise

    return TransferResult(target, expected_binary_sha256.casefold(), binary_size, source="nas-mirror")
