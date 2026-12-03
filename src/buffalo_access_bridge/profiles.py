"""Strict, local device profiles for service lifecycle operations.

No generic service command is inferred from Linux version or product family.
Each profile must match the exact ACP product string and a tested firmware regex.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
import json
from pathlib import Path
import re
import shlex
import time
from typing import Any

from .client import AcpClient, AcpTransportError
from .protocol import DeviceInfo


class ProfileError(ValueError):
    pass


@dataclass(frozen=True)
class ChannelSpec:
    start_argv: tuple[str, ...]
    stop_argv: tuple[str, ...]
    port: int
    prepare_argvs: tuple[tuple[str, ...], ...] = ()
    cleanup_argvs: tuple[tuple[str, ...], ...] = ()

    def start_command(self) -> str:
        # ACP_CMD accepts a command string; the only shell syntax we add is POSIX
        # backgrounding and redirection. Every profile token is shell-quoted.
        return shlex.join(self.start_argv) + " >/dev/null 2>&1 &"

    def stop_command(self) -> str:
        return shlex.join(self.stop_argv)


@dataclass(frozen=True)
class DeviceProfile:
    profile_id: str
    product_id_string: str
    firmware_regex: str
    channels: dict[str, ChannelSpec]

    def matches(self, device: DeviceInfo) -> bool:
        return (
            self.product_id_string.casefold() == device.product_id_string.casefold()
            and re.fullmatch(self.firmware_regex, device.firmware_version) is not None
        )


def _argv(value: Any, field: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value or not all(isinstance(item, str) and item for item in value):
        raise ProfileError(f"{field} must be a non-empty array of strings")
    if not value[0].startswith("/"):
        raise ProfileError(f"{field}[0] must be an absolute executable path")
    if any("\0" in item or "\n" in item or "\r" in item for item in value):
        raise ProfileError(f"{field} cannot contain NUL or newline characters")
    return tuple(value)


def _argvs(value: Any, field: str) -> tuple[tuple[str, ...], ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise ProfileError(f"{field} must be an array of argv arrays")
    return tuple(_argv(command, f"{field}[{index}]") for index, command in enumerate(value))


def load_profile(path: str | Path) -> DeviceProfile:
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ProfileError(f"Could not read profile {path}: {exc}") from exc
    if not isinstance(raw, dict) or raw.get("schema_version") != 1:
        raise ProfileError("Profile schema_version must be 1")
    match = raw.get("match")
    if not isinstance(match, dict):
        raise ProfileError("Profile requires a match object")
    profile_id = raw.get("id")
    product = match.get("product_id_string")
    firmware = match.get("firmware_regex")
    if not isinstance(profile_id, str) or not profile_id.strip():
        raise ProfileError("Profile id must be a non-empty string")
    if not isinstance(product, str) or not product.strip():
        raise ProfileError("match.product_id_string must be a non-empty exact string")
    if not isinstance(firmware, str) or len(firmware) > 256:
        raise ProfileError("match.firmware_regex must be a regex of at most 256 characters")
    try:
        firmware_pattern = re.compile(firmware)
    except re.error as exc:
        raise ProfileError(f"Invalid firmware regex: {exc}") from exc
    if raw.get("verified") is not True:
        raise ProfileError("Profile must set verified=true only after testing on the exact hardware/firmware")
    verification = raw.get("verification")
    if not isinstance(verification, dict):
        raise ProfileError("Verified profile requires a verification object")
    for field in ("hardware_model", "firmware", "rootfs", "test_date"):
        if not isinstance(verification.get(field), str) or not verification[field].strip():
            raise ProfileError(f"verification.{field} must be documented")
    try:
        date.fromisoformat(verification["test_date"])
    except ValueError as exc:
        raise ProfileError("verification.test_date must use YYYY-MM-DD") from exc
    if firmware_pattern.fullmatch(verification["firmware"]) is None:
        raise ProfileError("verification.firmware does not match the profile firmware regex")

    raw_channels = raw.get("channels")
    if not isinstance(raw_channels, dict) or not raw_channels:
        raise ProfileError("Profile requires at least one channel")
    channels: dict[str, ChannelSpec] = {}
    for channel, spec in raw_channels.items():
        if channel not in {"ssh", "telnet"} or not isinstance(spec, dict):
            raise ProfileError("channels may contain only ssh/telnet objects")
        port = spec.get("port")
        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise ProfileError(f"channels.{channel}.port must be 1-65535")
        expected_port = 22 if channel == "ssh" else 23
        if port != expected_port:
            raise ProfileError(f"{channel} profile must verify its standard TCP port {expected_port}")
        channels[channel] = ChannelSpec(
            start_argv=_argv(spec.get("start_argv"), f"channels.{channel}.start_argv"),
            stop_argv=_argv(spec.get("stop_argv"), f"channels.{channel}.stop_argv"),
            port=port,
            prepare_argvs=_argvs(spec.get("prepare_argvs"), f"channels.{channel}.prepare_argvs"),
            cleanup_argvs=_argvs(spec.get("cleanup_argvs"), f"channels.{channel}.cleanup_argvs"),
        )
    return DeviceProfile(profile_id, product, firmware, channels)


def find_matching_profile(device: DeviceInfo, paths: list[Path]) -> DeviceProfile | None:
    matches = []
    for path in paths:
        profile = load_profile(path)
        if profile.matches(device):
            matches.append(profile)
    if len(matches) > 1:
        raise ProfileError("More than one profile matches this model/firmware; resolve the overlap")
    return matches[0] if matches else None


_DEVPTS_STATUS_COMMAND = (
    "mounted=no; while IFS=' ' read -r source mountpoint fstype options rest; do "
    "if [ \"$mountpoint\" = /dev/pts ] && [ \"$fstype\" = devpts ]; then mounted=yes; fi; "
    "done < /proc/mounts; printf 'BABB_DEVPTS=%s\\n' \"$mounted\""
)

_SECURETTY_PTS_COMMAND = (
    "allowed=no; if [ -r /etc/securetty ]; then "
    "while IFS= read -r line; do case \"$line\" in pts|pts/*) allowed=yes;; esac; "
    "done < /etc/securetty; fi; printf 'BABB_SECURETTY_PTS=%s\\n' \"$allowed\""
)


def _devpts_mounted(client: AcpClient) -> bool:
    reply = client.command(_DEVPTS_STATUS_COMMAND)
    return "BABB_DEVPTS=yes" in reply.output


def _securetty_allows_pty(client: AcpClient) -> bool:
    reply = client.command(_SECURETTY_PTS_COMMAND)
    return "BABB_SECURETTY_PTS=yes" in reply.output


def _run_argvs(client: AcpClient, commands: tuple[tuple[str, ...], ...]) -> None:
    for argv in commands:
        reply = client.command(shlex.join(argv))
        if not reply.ok:
            raise AcpTransportError(f"Profile preparation failed: {reply.status_name} {reply.output}".strip())


def _cleanup_prepared_devpts(client: AcpClient, profile: DeviceProfile, channel: str) -> None:
    prepared = getattr(client, "_babb_prepared_devpts", None)
    if prepared != (profile.profile_id, channel):
        return
    spec = profile.channels[channel]
    _run_argvs(client, spec.cleanup_argvs)
    client._babb_prepared_devpts = None


def enable_channel(client: AcpClient, profile: DeviceProfile, channel: str) -> None:
    spec = profile.channels.get(channel)
    if spec is None:
        raise ProfileError(f"Profile {profile.profile_id!r} has no {channel} channel action")
    if client.tcp_port_open(client.target_ip, spec.port):
        raise ProfileError(f"TCP {spec.port} is already open; refusing to start another service")
    if channel == "telnet":
        # Never copy ACP Commander's legacy `passwd -d root` behavior. Telnet
        # must have an existing non-empty, unlocked root password first.
        root_state = client.command(
            "while IFS=: read -r user hash rest; do if [ \"$user\" = root ]; then case \"$hash\" in ''|'!'|'!!'|'!*'|'*') printf 'BABB_ROOT_AUTH=NO\\n';; *) printf 'BABB_ROOT_AUTH=YES\\n';; esac; fi; done < /etc/shadow"
        )
        if "BABB_ROOT_AUTH=YES" not in root_state.output:
            raise ProfileError(
                "Telnet is blocked because a readable, non-empty, unlocked root password was not confirmed; set one through a supported local/admin method first."
            )
        if not _securetty_allows_pty(client):
            raise ProfileError(
                "Telnet is blocked because /etc/securetty does not explicitly allow pseudo-terminals; refusing to edit it or bypass root login policy."
            )
        if not _devpts_mounted(client):
            if not spec.prepare_argvs:
                raise ProfileError(
                    "devpts is not mounted at /dev/pts and this profile has no verified prepare_argvs; refusing to start Telnet."
                )
            try:
                _run_argvs(client, spec.prepare_argvs)
            except Exception:
                try:
                    _run_argvs(client, spec.cleanup_argvs)
                except Exception:
                    pass
                raise
            if not _devpts_mounted(client):
                try:
                    _run_argvs(client, spec.cleanup_argvs)
                finally:
                    raise ProfileError("Profile did not establish /dev/pts as a devpts mount; Telnet was not started.")
            client._babb_prepared_devpts = (profile.profile_id, channel)
    reply = client.command(spec.start_command())
    if not reply.ok:
        try:
            client.command(spec.stop_command())
        except Exception as rollback_error:
            try:
                _cleanup_prepared_devpts(client, profile, channel)
            except Exception:
                pass
            raise AcpTransportError(
                f"Profile start failed ({reply.status_name}); rollback also failed: {rollback_error}"
            ) from rollback_error
        _cleanup_prepared_devpts(client, profile, channel)
        raise AcpTransportError(f"Profile start command failed: {reply.status_name} {reply.output}".strip())
    deadline = time.monotonic() + 12.0
    while time.monotonic() < deadline:
        if client.tcp_port_open(client.target_ip, spec.port):
            return
        time.sleep(0.5)
    # Fail closed and attempt to undo a partial start.
    try:
        client.command(spec.stop_command())
    except Exception as rollback_error:
        try:
            _cleanup_prepared_devpts(client, profile, channel)
        except Exception:
            pass
        raise AcpTransportError(
            f"TCP {spec.port} did not open; rollback also failed: {rollback_error}"
        ) from rollback_error
    _cleanup_prepared_devpts(client, profile, channel)
    raise AcpTransportError(f"TCP {spec.port} did not open; rollback was sent")


def disable_channel(client: AcpClient, profile: DeviceProfile, channel: str) -> None:
    spec = profile.channels.get(channel)
    if spec is None:
        raise ProfileError(f"Profile {profile.profile_id!r} has no {channel} channel action")
    reply = client.command(spec.stop_command())
    if not reply.ok:
        raise AcpTransportError(f"Profile stop command failed: {reply.status_name} {reply.output}".strip())
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if not client.tcp_port_open(client.target_ip, spec.port):
            _cleanup_prepared_devpts(client, profile, channel)
            return
        time.sleep(0.5)
    raise AcpTransportError(f"TCP {spec.port} remains open after the profile stop action")
