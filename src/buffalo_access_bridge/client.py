"""Minimal UDP client for ACP discovery and authenticated commands."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import os
import socket
import time
from typing import Iterable

from .protocol import (
    ACP_COMMAND_REPLY,
    ACP_PORT,
    ACP_SPECIAL_REPLY,
    DEFAULT_TARGET_MAC,
    AcpProtocolError,
    AcpReply,
    DeviceInfo,
    encrypt_acp_password,
    make_command_packet,
    make_discovery_packets,
    make_special_auth_packet,
    parse_discovery_reply,
    parse_reply,
)


class AcpTransportError(RuntimeError):
    pass


@dataclass
class AcpClient:
    target: str
    port: int = ACP_PORT
    timeout: float = 3.0
    bind_address: str | None = None
    target_mac: bytes = DEFAULT_TARGET_MAC

    def __post_init__(self) -> None:
        if not 1 <= self.port <= 65535:
            raise ValueError("ACP port must be between 1 and 65535")
        if self.timeout <= 0:
            raise ValueError("timeout must be positive")
        self.target_ip = socket.gethostbyname(self.target)
        self.connection_id = os.urandom(6)
        self._device: DeviceInfo | None = None
        self._authenticated = False
        self._password: str | None = None

    def _socket(self, timeout: float) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        if self.bind_address:
            sock.bind((self.bind_address, 0))
        return sock

    def discover(self, window: float | None = None) -> list[DeviceInfo]:
        """Send both ACP discovery variants to exactly the configured target."""
        window = self.timeout if window is None else window
        old_packet, new_packet = make_discovery_packets(self.connection_id, self.target_mac)
        found: dict[str, DeviceInfo] = {}
        deadline = time.monotonic() + window
        with self._socket(min(window, 1.0)) as sock:
            sock.sendto(old_packet, (self.target_ip, self.port))
            sock.sendto(new_packet, (self.target_ip, self.port))
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                sock.settimeout(remaining)
                try:
                    data, peer = sock.recvfrom(4096)
                except socket.timeout:
                    break
                if peer[0] != self.target_ip:
                    continue
                try:
                    device = parse_discovery_reply(data, peer[0])
                except AcpProtocolError:
                    continue
                found[device.mac] = device
        devices = list(found.values())
        if devices:
            self._device = devices[0]
            self._authenticated = False
            # ACP replies include the actual target MAC; use it in subsequent packets.
            self.target_mac = bytes.fromhex(self._device.mac.replace(":", ""))
        return devices

    def _exchange(self, packet: bytes, expected_commands: Iterable[int], timeout: float | None = None) -> AcpReply:
        wait = self.timeout if timeout is None else timeout
        expected = set(expected_commands)
        with self._socket(wait) as sock:
            sock.sendto(packet, (self.target_ip, self.port))
            deadline = time.monotonic() + wait
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise AcpTransportError(f"Timed out waiting for ACP reply from {self.target_ip}:{self.port}")
                sock.settimeout(remaining)
                try:
                    data, peer = sock.recvfrom(4096)
                except socket.timeout as exc:
                    raise AcpTransportError(f"Timed out waiting for ACP reply from {self.target_ip}:{self.port}") from exc
                if peer[0] != self.target_ip or len(data) < 10:
                    continue
                reply_command = int.from_bytes(data[8:10], "little")
                if reply_command not in expected:
                    continue
                return parse_reply(data)

    def authenticate(self, password: str) -> AcpReply:
        """Cache credentials in memory and perform one ACP command authorization.

        ACP Commander performs EN_ONECMD + admin authentication for each command;
        the one-command gate must not be assumed to remain valid for a session.
        """
        self._password = password
        try:
            return self._authenticate_once()
        except Exception:
            self._password = None
            self._authenticated = False
            raise

    def _authenticate_once(self) -> AcpReply:
        self._authenticated = False
        if self._device is None:
            devices = self.discover()
            if not devices:
                raise AcpTransportError("No ACP discovery reply; cannot authenticate")
        assert self._device is not None

        # ACP's documented sequence: key discovery, EN_ONECMD gate, admin auth.
        gate_password = encrypt_acp_password("ap_servd", self._device.key)
        gate_packet = make_special_auth_packet(
            self.connection_id, self.target_mac, gate_password, authenticate=False
        )
        self._exchange(gate_packet, {ACP_SPECIAL_REPLY})

        if self._password is None:
            raise AcpTransportError("No administrator credential is available in memory")
        encrypted = encrypt_acp_password(self._password, self._device.key)
        auth_packet = make_special_auth_packet(
            self.connection_id, self.target_mac, encrypted, authenticate=True
        )
        reply = self._exchange(auth_packet, {ACP_SPECIAL_REPLY})
        if not reply.ok:
            self._authenticated = False
            self._password = None
            raise AcpTransportError(f"ACP authentication failed: {reply.status_name}")
        self._authenticated = True
        return reply

    def command(self, command: str, timeout: float = 60.0) -> AcpReply:
        """Send a command through ACP after explicit administrator authentication.

        Kept as a low-level API for profile-owned, reviewed operations. The CLI
        does not expose arbitrary command text.
        """
        if self._device is None or self._password is None:
            raise AcpTransportError("Authenticate to the NAS before sending an ACP command")
        packet = make_command_packet(self.connection_id, self.target_mac, command)
        if not self._authenticated:
            self._authenticate_once()
        try:
            return self._exchange(packet, {ACP_COMMAND_REPLY}, timeout=timeout)
        finally:
            # ACP's EN_ONECMD authorization is consumed by one ACP_CMD operation.
            self._authenticated = False

    @staticmethod
    def tcp_port_open(host: str, port: int, timeout: float = 1.0) -> bool:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except OSError:
            return False


ROOT_PASSWORD_STATE_COMMAND = (
    "while IFS=: read user hash rest; do [ \"$user\" = root ] && "
    "case \"$hash\" in '') echo BABB_ROOT_PASSWORD=EMPTY;; "
    "!*|\\**) echo BABB_ROOT_PASSWORD=LOCKED;; "
    "*) echo BABB_ROOT_PASSWORD=SET;; esac; done </etc/shadow"
)

# Backwards-compatible alias for existing integrations. The richer state
# command above should be used for new checks because EMPTY and LOCKED differ.
ROOT_AUTH_STATUS_COMMAND = ROOT_PASSWORD_STATE_COMMAND


READ_ONLY_DIAGNOSTIC_COMMANDS = (
    "uname -r",
    "uname -m",
    "while IFS= read -r line; do printf '%s\\n' \"$line\"; done < /proc/mounts",
    "command -v sh; command -v bash; command -v busybox; command -v sshd; command -v dropbear; command -v telnetd; command -v wget; command -v chmod",
    "test -x /etc/init.d/ssh.bak && printf 'BABB_SSH_BAK=present\\n' || printf 'BABB_SSH_BAK=absent\\n'",
    ROOT_AUTH_STATUS_COMMAND,
)


def diagnose(client: AcpClient, password: str) -> list[tuple[str, AcpReply]]:
    client.authenticate(password)
    results = []
    for command in READ_ONLY_DIAGNOSTIC_COMMANDS:
        results.append((command, client.command(command)))
    return results


def validate_target_ip(value: str) -> str:
    """Validate an IP literal for target selection (no implicit subnet scan)."""
    parsed = ipaddress.ip_address(value)
    if parsed.version != 4:
        raise ValueError("Buffalo ACP target must be an IPv4 address")
    return str(parsed)
