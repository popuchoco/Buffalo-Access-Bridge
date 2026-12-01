"""ACP packet building, parsing, and legacy password transformation.

Packet fields are ported from the public ACP Commander implementation. Keep
protocol code isolated so captured, sanitized hardware fixtures can validate it.
"""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import re
from typing import Optional


ACP_PORT = 22936
ACP_DISCOVER = 0x8020
ACP_NEW_DISCOVER = 0x8E00
ACP_SPECIAL = 0x80A0
ACP_COMMAND = 0x8A10
ACP_DISCOVER_REPLY_TYPES = {0xC020, 0xCE00}
ACP_SPECIAL_REPLY = 0xC0A0
ACP_COMMAND_REPLY = 0xCA10
DEFAULT_TARGET_MAC = bytes.fromhex("ffffffffffff")
MAX_ACP_COMMAND_BYTES = 210


class AcpProtocolError(ValueError):
    """Malformed or unsupported ACP packet."""


@dataclass(frozen=True)
class DeviceInfo:
    ip: str
    hostname: str
    product_id_string: str
    product_id: str
    product_id_raw: str
    firmware_version: str
    firmware_raw: str
    mac: str
    key: bytes


@dataclass(frozen=True)
class AcpReply:
    command: int
    status: int
    status_name: str
    output: str = ""

    @property
    def ok(self) -> bool:
        return self.status == 0


_STATUS_NAMES = {
    0x00000000: "ACP_STATE_OK",
    0x80000000: "ACP_STATE_MALLOC_ERROR",
    0x80000001: "ACP_STATE_PASSWORD_ERROR",
    0x80000002: "ACP_STATE_NO_CHANGE",
    0x80000003: "ACP_STATE_MODE_ERROR",
    0x80000004: "ACP_STATE_CRC_ERROR",
    0x80000005: "ACP_STATE_NOKEY",
    0x80000006: "ACP_STATE_DIFFMODEL",
    0x80000008: "ACP_STATE_COMMAND_ERROR",
    0x8000000A: "ACP_STATE_PERMIT_ERROR",
    0xFFFFFFFF: "ACP_STATE_FAILURE",
}


def normalize_mac(value: str | bytes) -> bytes:
    if isinstance(value, bytes):
        if len(value) != 6:
            raise AcpProtocolError("MAC must be exactly 6 bytes")
        return value
    compact = re.sub(r"[:-]", "", value.strip())
    if not re.fullmatch(r"(?i)[0-9a-f]{12}", compact):
        raise AcpProtocolError("Invalid MAC address")
    return bytes.fromhex(compact)


def _header(command: int, connection_id: bytes, target_mac: bytes, payload_size: int) -> bytearray:
    if len(connection_id) != 6:
        raise AcpProtocolError("Connection ID must be exactly 6 bytes")
    if len(target_mac) != 6:
        raise AcpProtocolError("Target MAC must be exactly 6 bytes")
    if not 0 <= payload_size <= 255:
        raise AcpProtocolError("ACP payload length must fit in one byte")
    packet = bytearray(32)
    packet[0] = 0x20
    packet[4] = 0x08
    packet[6] = 0x01
    packet[8] = command & 0xFF
    packet[9] = (command >> 8) & 0xFF
    packet[10] = payload_size
    packet[16:22] = connection_id
    packet[22:28] = target_mac
    return packet


def make_discovery_packets(
    connection_id: bytes, target_mac: bytes = DEFAULT_TARGET_MAC
) -> tuple[bytes, bytes]:
    old = _header(ACP_DISCOVER, connection_id, target_mac, 0x28)
    old.extend(bytes(40))
    new = _header(ACP_NEW_DISCOVER, connection_id, target_mac, 0)
    return bytes(old), bytes(new)


def encrypt_acp_password(password: str, key: bytes) -> bytes:
    """Encode an ACP password using the legacy 4-byte-key transform.

    ACP Commander documents a 24-character limit. This implementation enforces
    24 encoded bytes so multibyte input cannot overrun the legacy packet fields.
    """
    if len(key) != 4:
        raise AcpProtocolError("ACP discovery key must be exactly 4 bytes")
    raw = password.encode("utf-8")
    if len(raw) > 24:
        raise AcpProtocolError("ACP passwords are limited to 24 UTF-8 bytes")
    if not raw:
        return bytes(8)

    blocks = [raw[pos : pos + 8] for pos in range(0, len(raw), 8)]
    result = bytearray()
    for block in blocks:
        plain = block + bytes(8 - len(block))
        new_key = bytearray(8)
        encrypted = bytearray(8)
        for i in range(4):
            new_key[3 - i] = key[i]
            new_key[4 + i] = ((key[i] ^ key[3 - i]) * key[3 - i]) & 0xFF

        for i in range(4):
            new_key[0] ^= plain[i * 2]
            for k in range(1, i + 1):
                new_key[k * 2] ^= new_key[(k * 2) - 2]
            encrypted[i] = new_key[i * 2]

            new_key[1] ^= plain[(i * 2) + 1]
            for k in range(1, i + 1):
                new_key[(k * 2) + 1] ^= new_key[(k * 2) - 1]
            encrypted[7 - i] = new_key[(i * 2) + 1]
        result.extend(encrypted)
    return bytes(result)


def make_special_auth_packet(
    connection_id: bytes, target_mac: bytes, encrypted_password: bytes, *, authenticate: bool
) -> bytes:
    if len(encrypted_password) > 32:
        raise AcpProtocolError("Encoded ACP credential is too large")
    packet = _header(ACP_SPECIAL, connection_id, target_mac, 0x28)
    packet.extend(bytes(40))
    packet[32] = 0x0C if authenticate else 0x0D
    packet[40 : 40 + len(encrypted_password)] = encrypted_password
    return bytes(packet)


def make_command_packet(connection_id: bytes, target_mac: bytes, command: str) -> bytes:
    try:
        encoded = command.encode("ascii")
    except UnicodeEncodeError as exc:
        raise AcpProtocolError("ACP command must be ASCII") from exc
    if not encoded or len(encoded) > MAX_ACP_COMMAND_BYTES:
        raise AcpProtocolError(f"ACP command must be 1-{MAX_ACP_COMMAND_BYTES} bytes")
    packet = _header(ACP_COMMAND, connection_id, target_mac, len(encoded) + 12)
    packet.extend(bytes(len(encoded) + 12))
    packet[32] = len(encoded)
    packet[36] = 0x03
    packet[40 : 40 + len(encoded)] = encoded
    return bytes(packet)


def _decode_c_string(data: bytes) -> str:
    return data.split(b"\0", 1)[0].decode("utf-8", errors="replace").strip()


def _signed_byte(value: int) -> int:
    return value if value < 0x80 else value - 0x100


def parse_discovery_reply(data: bytes, source_ip: Optional[str] = None) -> DeviceInfo:
    if len(data) < 317:
        raise AcpProtocolError(f"Discovery reply is too short ({len(data)} bytes; need 317)")
    command = int.from_bytes(data[8:10], "little")
    if command not in ACP_DISCOVER_REPLY_TYPES:
        raise AcpProtocolError(f"Not an ACP discovery reply (0x{command:04X})")

    embedded_ip = str(ipaddress.IPv4Address(data[32:36][::-1]))
    ip = source_ip or embedded_ip
    try:
        ipaddress.ip_address(ip)
    except ValueError as exc:
        raise AcpProtocolError(f"Invalid discovery source IP: {ip}") from exc
    key = bytes(data[pos] for pos in (47, 46, 45, 44))
    mac = ":".join(f"{octet:02X}" for octet in data[311:317])
    firmware_raw = data[187:191]
    # Preserve ACP Commander's legacy presentation and keep the raw bytes too.
    firmware = (
        f"{_signed_byte(firmware_raw[0]) + _signed_byte(firmware_raw[1])}."
        f"{_signed_byte(firmware_raw[2])}{_signed_byte(firmware_raw[3])}"
    )
    product_id_raw = data[192:196]
    product_id = "".join(str(_signed_byte(data[pos])) for pos in (195, 194, 193, 192))
    return DeviceInfo(
        ip=ip,
        hostname=_decode_c_string(data[48:80]),
        product_id_string=_decode_c_string(data[80:192]),
        product_id=product_id,
        product_id_raw=product_id_raw.hex().upper(),
        firmware_version=firmware,
        firmware_raw=firmware_raw.hex().upper(),
        mac=mac,
        key=key,
    )


def parse_reply(data: bytes) -> AcpReply:
    if len(data) < 32:
        raise AcpProtocolError(f"ACP reply is too short ({len(data)} bytes)")
    command = int.from_bytes(data[8:10], "little")
    status = int.from_bytes(data[28:32], "little")
    output = ""
    if command == ACP_COMMAND_REPLY and len(data) > 40:
        output = _decode_c_string(data[40:])
    return AcpReply(
        command=command,
        status=status,
        status_name=_STATUS_NAMES.get(status, f"ACP_STATE_UNKNOWN_ERROR (0x{status:08X})"),
        output=output,
    )
