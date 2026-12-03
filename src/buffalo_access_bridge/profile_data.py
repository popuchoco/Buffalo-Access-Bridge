"""Validated device compatibility profile schema and matching."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
import shlex
from typing import Any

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
    experimental: bool = False
    supports_empty_root_password: bool = False
    supports_pts_root_login: bool = False

    def start_command(self) -> str:
        # ACP_CMD accepts a command string; the only shell syntax we add is POSIX
        # backgrounding and redirection. Every profile token is shell-quoted.
        return shlex.join(self.start_argv) + " >/dev/null 2>&1 &"

    def stop_command(self) -> str:
        return shlex.join(self.stop_argv)


@dataclass(frozen=True)
class SshPamEmptyPasswordSpec:
    service_path: str
    auth_stack_path: str
    backup_path: str
    override_path: str
    include_line: str = "@include common-auth"


@dataclass(frozen=True)
class SshRootLoginSpec:
    config_path: str
    backup_path: str
    validate_argv: tuple[str, ...]
    effective_argv: tuple[str, ...]
    reload_argv: tuple[str, ...]
    experimental: bool = True
    pam_empty_password: SshPamEmptyPasswordSpec | None = None


@dataclass(frozen=True)
class DeviceProfile:
    profile_id: str
    product_id_string: str
    firmware_regex: str
    channels: dict[str, ChannelSpec]
    ssh_root_login: SshRootLoginSpec | None = None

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
    if not isinstance(raw, dict) or raw.get("schema_version") != 2:
        raise ProfileError("Profile schema_version must be 2; migrate older profiles before use")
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
    for field in ("hardware_model", "firmware"):
        if not isinstance(verification.get(field), str) or not verification[field].strip():
            raise ProfileError(f"verification.{field} must be documented")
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
        experimental = spec.get("experimental", False)
        empty_root = spec.get("supports_empty_root_password", False)
        allow_pts = spec.get("supports_pts_root_login", False)
        if not all(isinstance(value, bool) for value in (experimental, empty_root, allow_pts)):
            raise ProfileError(f"channels.{channel} experimental/security flags must be booleans")
        if channel != "telnet" and allow_pts:
            raise ProfileError("pseudo-terminal securetty changes are Telnet-only")
        if empty_root and not experimental:
            raise ProfileError("empty-root password capability requires experimental=true")
        channels[channel] = ChannelSpec(
            start_argv=_argv(spec.get("start_argv"), f"channels.{channel}.start_argv"),
            stop_argv=_argv(spec.get("stop_argv"), f"channels.{channel}.stop_argv"),
            port=port,
            prepare_argvs=_argvs(spec.get("prepare_argvs"), f"channels.{channel}.prepare_argvs"),
            cleanup_argvs=_argvs(spec.get("cleanup_argvs"), f"channels.{channel}.cleanup_argvs"),
            experimental=experimental,
            supports_empty_root_password=empty_root,
            supports_pts_root_login=allow_pts,
        )
    raw_ssh_root = raw.get("ssh_root_login")
    ssh_root_login = None
    if raw_ssh_root is not None:
        if not isinstance(raw_ssh_root, dict) or "ssh" not in channels:
            raise ProfileError("ssh_root_login requires an object and an ssh channel")
        config_path = raw_ssh_root.get("config_path")
        backup_path = raw_ssh_root.get("backup_path")
        experimental = raw_ssh_root.get("experimental", True)
        for field, value in (("config_path", config_path), ("backup_path", backup_path)):
            if not isinstance(value, str) or re.fullmatch(r"/[A-Za-z0-9._/-]+", value) is None:
                raise ProfileError(f"ssh_root_login.{field} must be a simple absolute path")
            if ".." in value.split("/"):
                raise ProfileError(f"ssh_root_login.{field} cannot traverse parent directories")
        if not isinstance(experimental, bool):
            raise ProfileError("ssh_root_login.experimental must be a boolean")
        raw_pam = raw_ssh_root.get("pam_empty_password")
        pam_empty_password = None
        if raw_pam is not None:
            if not isinstance(raw_pam, dict):
                raise ProfileError("ssh_root_login.pam_empty_password must be an object")
            pam_paths = {}
            for field in ("service_path", "auth_stack_path", "backup_path", "override_path"):
                value = raw_pam.get(field)
                if not isinstance(value, str) or re.fullmatch(r"/[A-Za-z0-9._/-]+", value) is None:
                    raise ProfileError(f"ssh_root_login.pam_empty_password.{field} must be a simple absolute path")
                if ".." in value.split("/"):
                    raise ProfileError(f"ssh_root_login.pam_empty_password.{field} cannot traverse parent directories")
                pam_paths[field] = value
            include_line = raw_pam.get("include_line", "@include common-auth")
            if not isinstance(include_line, str) or re.fullmatch(r"@include [A-Za-z0-9._-]+", include_line) is None:
                raise ProfileError("ssh_root_login.pam_empty_password.include_line must be a simple @include directive")
            if not pam_paths["service_path"].startswith("/etc/pam.d/") or not pam_paths["auth_stack_path"].startswith("/etc/pam.d/"):
                raise ProfileError("PAM service and auth stack paths must be inside /etc/pam.d")
            if not pam_paths["override_path"].startswith("/etc/pam.d/") or not pam_paths["backup_path"].startswith("/etc/.babb-"):
                raise ProfileError("PAM override must be under /etc/pam.d and backup must use the /etc/.babb- namespace")
            if len(pam_paths.values()) != len(set(pam_paths.values())):
                raise ProfileError("PAM service, auth, backup, and override paths must be distinct")
            auth_stack_name = pam_paths["auth_stack_path"].rsplit("/", 1)[-1]
            if include_line != f"@include {auth_stack_name}":
                raise ProfileError("PAM include_line must refer to the profile-declared auth_stack_path")
            pam_empty_password = SshPamEmptyPasswordSpec(**pam_paths, include_line=include_line)
        ssh_root_login = SshRootLoginSpec(
            config_path=config_path,
            backup_path=backup_path,
            validate_argv=_argv(raw_ssh_root.get("validate_argv"), "ssh_root_login.validate_argv"),
            effective_argv=_argv(raw_ssh_root.get("effective_argv"), "ssh_root_login.effective_argv"),
            reload_argv=_argv(raw_ssh_root.get("reload_argv"), "ssh_root_login.reload_argv"),
            experimental=experimental,
            pam_empty_password=pam_empty_password,
        )
    return DeviceProfile(profile_id, product, firmware, channels, ssh_root_login)


def find_matching_profile(device: DeviceInfo, paths: list[Path]) -> DeviceProfile | None:
    matches = []
    for path in paths:
        profile = load_profile(path)
        if profile.matches(device):
            matches.append(profile)
    if len(matches) > 1:
        raise ProfileError("More than one profile matches this model/firmware; resolve the overlap")
    return matches[0] if matches else None
