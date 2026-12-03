"""Strict, local device profiles for service lifecycle operations.

No generic service command is inferred from Linux version or product family.
Each profile must match the exact ACP product string and a tested firmware regex.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
import shlex
import time
from typing import Any

from .client import AcpClient, AcpTransportError, ROOT_PASSWORD_STATE_COMMAND
from .protocol import DeviceInfo, MAX_ACP_COMMAND_BYTES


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


_DEVPTS_STATUS_COMMAND = (
    "while read -r a b c d; do [ \"$b\" = /dev/pts ] && [ \"$c\" = devpts ] && "
    "echo BABB_DEVPTS=yes && exit; done </proc/mounts; echo BABB_DEVPTS=no"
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


def _root_password_state(client: AcpClient) -> str:
    reply = client.command(ROOT_PASSWORD_STATE_COMMAND)
    for state in ("EMPTY", "LOCKED", "SET"):
        if f"BABB_ROOT_PASSWORD={state}" in reply.output:
            return state
    return "UNKNOWN"


_ROOT_SHADOW_BACKUP = "/etc/.babb-shadow"
_SECURETTY_BACKUP = "/etc/.babb-tty"
_KEEP_ROOT_EMPTY_MARKER = "/etc/.babb-keep-root-empty"
_TELNETD_PIDFILE = "/tmp/babb-telnetd.pid"
_SSH_ROOT_SHADOW_BACKUP = "/etc/.babb-ssh-shadow"
_SSH_ROOT_KEEP_MARKER = "/etc/.babb-ssh-keep-root-empty"
_SSH_ROOT_SHADOW_RESTORE_SCRIPT = "/tmp/.babb-ssh-restore"
_SSH_ROOT_SHADOW_RESTORE_STAGING = "/tmp/.babb-ssh-restore.new"
_SSH_ROOT_SHADOW_RESTORE_TEMP = "/etc/.babb-ssh-shadow.new"
_SSH_ROOT_SHADOW_RESTORE_LINES = (
    "#!/bin/sh",
    f"grep -v '^root:' /etc/shadow >{_SSH_ROOT_SHADOW_RESTORE_TEMP} || exit 1",
    f"cat {_SSH_ROOT_SHADOW_BACKUP} >>{_SSH_ROOT_SHADOW_RESTORE_TEMP} || exit 1",
    f"chmod 600 {_SSH_ROOT_SHADOW_RESTORE_TEMP} && mv {_SSH_ROOT_SHADOW_RESTORE_TEMP} /etc/shadow || exit 1",
    f"rm -f {_SSH_ROOT_SHADOW_BACKUP} {_SSH_ROOT_KEEP_MARKER} {_SSH_ROOT_SHADOW_RESTORE_SCRIPT}",
)


def _ssh_root_command(client: AcpClient, command: str, *, timeout: float = 60.0):
    if len(command.encode("ascii")) > MAX_ACP_COMMAND_BYTES:
        raise ProfileError(f"SSH root-login command exceeds ACP's {MAX_ACP_COMMAND_BYTES}-byte limit")
    return client.command(command, timeout=timeout)


def _ssh_effective_settings(client: AcpClient, spec: SshRootLoginSpec) -> dict[str, str]:
    command = (
        f"{shlex.join(spec.effective_argv)} 2>/dev/null | "
        "grep -E '^(permitrootlogin|passwordauthentication|permitemptypasswords|usepam) '")
    output = _ssh_root_command(client, command).output
    return dict(
        line.split(None, 1)
        for line in output.splitlines()
        if len(line.split(None, 1)) == 2
    )


def _stage_ssh_shadow_restore_script(client: AcpClient) -> None:
    for index, line in enumerate(_SSH_ROOT_SHADOW_RESTORE_LINES):
        redirect = ">" if index == 0 else ">>"
        command = (
            f"printf '%s\\n' {shlex.quote(line)} {redirect} "
            f"{_SSH_ROOT_SHADOW_RESTORE_STAGING} && echo BABB_SSH_HELPER_LINE={index + 1}"
        )
        reply = _ssh_root_command(client, command)
        if not reply.ok or f"BABB_SSH_HELPER_LINE={index + 1}" not in reply.output:
            raise ProfileError("Could not stage the SSH root-entry restore helper")
    ready = _ssh_root_command(
        client,
        f"chmod 600 {_SSH_ROOT_SHADOW_RESTORE_STAGING} && "
        f"mv {_SSH_ROOT_SHADOW_RESTORE_STAGING} {_SSH_ROOT_SHADOW_RESTORE_SCRIPT} && "
        f"test -r {_SSH_ROOT_SHADOW_RESTORE_SCRIPT} && echo BABB_SSH_HELPER_READY=OK",
    )
    if not ready.ok or "BABB_SSH_HELPER_READY=OK" not in ready.output:
        raise ProfileError("Could not prepare the SSH root-entry restore helper")


def _prepare_ssh_pam_empty_passwords(
    client: AcpClient, spec: SshPamEmptyPasswordSpec
) -> None:
    service = shlex.quote(spec.service_path)
    auth_stack = shlex.quote(spec.auth_stack_path)
    backup = shlex.quote(spec.backup_path)
    override = shlex.quote(spec.override_path)
    include = shlex.quote(spec.include_line)
    paths = _ssh_root_command(
        client,
        f"for x in {backup} {override}; do test ! -e \"$x\" || exit; done; "
        "echo BABB_SSH_PAM_PATHS_FREE=OK",
    ).output
    if "BABB_SSH_PAM_PATHS_FREE=OK" not in paths:
        raise ProfileError("SSH PAM recovery path is occupied; inspect existing PAM backups before retrying")

    include_count = _ssh_root_command(
        client, f"grep -Fxc {include} {service}"
    ).output.strip()
    if include_count != "1":
        raise ProfileError("Expected exactly one profile-declared PAM auth include in the sshd service file")
    secure_nullok_count = _ssh_root_command(
        client, f"grep -c 'pam_unix.so nullok_secure' {auth_stack}"
    ).output.strip()
    if secure_nullok_count != "1":
        raise ProfileError("Expected exactly one pam_unix nullok_secure rule; refusing to rewrite an unknown PAM stack")

    tools = _ssh_root_command(
        client,
        f'for x in cp sed; do command -v "$x" >/dev/null || exit; done; '
        f"test -r {service} && test -w {service} && test -r {auth_stack} "
        "&& test -w /etc/pam.d && echo BABB_SSH_PAM_TOOLS=OK",
    ).output
    if "BABB_SSH_PAM_TOOLS=OK" not in tools:
        raise ProfileError("Required PAM files, cp/sed, or writable /etc/pam.d checks failed")

    backed = _ssh_root_command(
        client,
        f"cp -p {service} {backup} && echo BABB_SSH_PAM_BACKUP=OK",
    )
    if not backed.ok or "BABB_SSH_PAM_BACKUP=OK" not in backed.output:
        raise ProfileError("Could not create the sshd PAM service rollback copy")

    copied = _ssh_root_command(
        client, f"cp -p {auth_stack} {override} && echo BABB_SSH_PAM_COPY=OK"
    )
    if not copied.ok or "BABB_SSH_PAM_COPY=OK" not in copied.output:
        raise ProfileError("Could not create the sshd-specific PAM auth copy")

    changed = _ssh_root_command(
        client,
        f"sed -i 's/nullok_secure/nullok/' {override} && "
        f"grep -q 'pam_unix.so nullok' {override} && "
        f"! grep -q nullok_secure {override} && echo BABB_SSH_PAM_NULL_OK=OK",
    )
    if not changed.ok or "BABB_SSH_PAM_NULL_OK=OK" not in changed.output:
        raise ProfileError("Could not prepare the sshd-specific PAM nullok override")


def _activate_ssh_pam_empty_passwords(
    client: AcpClient, spec: SshPamEmptyPasswordSpec
) -> None:
    service = shlex.quote(spec.service_path)
    include = shlex.quote(spec.include_line)
    override_include = shlex.quote(f"@include {Path(spec.override_path).name}")
    # Use a delimiter not present in the validated @include tokens.
    expression = shlex.quote(f"s|^{spec.include_line}$|@include {Path(spec.override_path).name}|")
    changed = _ssh_root_command(
        client,
        f"sed -i {expression} {service} && grep -Fq {override_include} {service} "
        f"&& echo BABB_SSH_PAM_OVERRIDE_ACTIVE=OK",
    )
    if not changed.ok or "BABB_SSH_PAM_OVERRIDE_ACTIVE=OK" not in changed.output:
        raise ProfileError("Could not activate the temporary sshd-specific PAM auth stack")


def _restore_ssh_pam_empty_passwords(
    client: AcpClient, spec: SshPamEmptyPasswordSpec
) -> bool:
    service = shlex.quote(spec.service_path)
    backup = shlex.quote(spec.backup_path)
    override = shlex.quote(spec.override_path)
    state = _ssh_root_command(
        client,
        f"test -f {backup} && echo BABB_SSH_PAM_BACKUP=YES; "
        f"test -e {override} && echo BABB_SSH_PAM_OVERRIDE=YES",
    ).output
    has_backup = "BABB_SSH_PAM_BACKUP=YES" in state
    has_override = "BABB_SSH_PAM_OVERRIDE=YES" in state
    if not has_backup and not has_override:
        return False
    if not has_backup:
        raise ProfileError("SSH PAM override exists without its service rollback copy; inspect manually")

    restored = _ssh_root_command(
        client,
        f"cp -p {backup} {service} && grep -Fq {shlex.quote(spec.include_line)} {service} "
        f"&& rm -f {override} {backup} && echo BABB_SSH_PAM_RESTORED=OK",
    )
    if not restored.ok or "BABB_SSH_PAM_RESTORED=OK" not in restored.output:
        raise ProfileError(f"Could not restore sshd PAM policy; backup remains at {spec.backup_path}")
    return True


def _schedule_ssh_root_watchdog(
    client: AcpClient,
    spec: SshRootLoginSpec,
    ttl_seconds: int,
    pam_spec: SshPamEmptyPasswordSpec | None = None,
) -> None:
    delay = ttl_seconds + 15
    config = shlex.quote(spec.config_path)
    config_backup = shlex.quote(spec.backup_path)
    reload_command = shlex.join(spec.reload_argv)
    commands = [
        f"(sleep {delay}; if test -f {config_backup}; then cp -p {config_backup} {config} "
        f"&& {reload_command} && rm -f {config_backup}; fi) >/dev/null 2>&1 & echo WD1",
        f"(sleep {delay + 5}; if test ! -f {_SSH_ROOT_KEEP_MARKER} && "
        f"test -f {_SSH_ROOT_SHADOW_BACKUP} && test -r {_SSH_ROOT_SHADOW_RESTORE_SCRIPT}; then "
        f"/bin/sh {_SSH_ROOT_SHADOW_RESTORE_SCRIPT}; fi) >/dev/null 2>&1 & echo WD2",
    ]
    markers = ["WD1", "WD2"]
    if pam_spec is not None:
        service = shlex.quote(pam_spec.service_path)
        backup = shlex.quote(pam_spec.backup_path)
        override = shlex.quote(pam_spec.override_path)
        commands.append(
            f"(sleep {ttl_seconds + 10}; cp -p {backup} {service} "
            f"&& rm -f {override} {backup}) >/dev/null 2>&1 & echo WD3"
        )
        markers.append("WD3")
    for marker, command in zip(markers, commands):
        reply = _ssh_root_command(client, command)
        if not reply.ok or marker not in reply.output:
            raise ProfileError(f"Could not confirm that the SSH root-login {marker} watchdog was scheduled")


def reset_ssh_root_password(
    client: AcpClient,
    profile: DeviceProfile,
    *,
    ttl_seconds: int = 900,
    keep_root_password_empty: bool = False,
    allow_experimental: bool = False,
    allow_pam_empty_passwords: bool = False,
) -> None:
    """Temporarily make root's empty password usable for SSH on a reviewed profile."""
    spec = profile.ssh_root_login
    if spec is None:
        raise ProfileError(f"Profile {profile.profile_id!r} has no SSH empty-password procedure")
    if spec.experimental and not allow_experimental:
        raise ProfileError("SSH empty-password access is experimental; pass --allow-experimental to opt in")
    if ttl_seconds < 0 or ttl_seconds > 14400:
        raise ProfileError("TTL must be 0 (explicit no-auto-restore) or at most 240 minutes")
    if ttl_seconds == 0 and not keep_root_password_empty:
        raise ProfileError("No-auto-restore requires the explicit keep-root-password-empty choice")
    if not client.tcp_port_open(client.target_ip, 22):
        raise ProfileError("SSH TCP 22 is not open; start the reviewed SSH channel before resetting root login")

    root_state = _root_password_state(client)
    if root_state not in {"SET", "EMPTY"}:
        raise ProfileError(f"Root password state is {root_state}; refusing to change it")

    settings = _ssh_effective_settings(client, spec)
    if settings.get("permitrootlogin") != "yes" or settings.get("passwordauthentication") != "yes":
        raise ProfileError("Effective SSH settings do not permit root password authentication; refusing to change unrelated policy")
    if settings.get("permitemptypasswords") != "no":
        raise ProfileError("Effective PermitEmptyPasswords is not no; refusing to overwrite an unknown SSH policy")
    usepam = settings.get("usepam")
    if usepam not in {"0", "1", "yes", "no"}:
        raise ProfileError("Could not determine effective UsePAM; refusing to assume empty-password SSH will work")
    pam_spec = None
    if usepam in {"1", "yes"}:
        pam_spec = spec.pam_empty_password
        if pam_spec is None:
            raise ProfileError("Effective UsePAM is enabled, but this profile has no reviewed sshd-specific PAM override")
        if not allow_pam_empty_passwords:
            raise ProfileError("Effective UsePAM requires explicit --allow-sshd-pam-nullok consent for the temporary PAM override")
    other_empty = _ssh_root_command(
        client,
        'while IFS=: read u h r; do [ "$u" = root ] || [ -n "$h" ] || '
        '{ echo BABB_OTHER_EMPTY=YES; exit; }; done </etc/shadow; echo BABB_OTHER_EMPTY=NO',
    ).output
    if "BABB_OTHER_EMPTY=NO" not in other_empty:
        raise ProfileError("Another account has an empty password; PermitEmptyPasswords would expose it too")

    config = shlex.quote(spec.config_path)
    config_backup = shlex.quote(spec.backup_path)
    directive_count = _ssh_root_command(
        client, f"grep -c '^PermitEmptyPasswords no$' {config}"
    ).output.strip()
    if directive_count != "1":
        raise ProfileError("Expected exactly one 'PermitEmptyPasswords no' directive; refusing to edit sshd_config")

    tools = _ssh_root_command(
        client,
        f'for x in cp chmod passwd grep sed sleep cat mv; do command -v "$x" >/dev/null || exit; done; '
        f"test -r {config} && test -w {config} && test -w /etc && echo BABB_SSH_ROOT_TOOLS=OK",
    ).output
    if "BABB_SSH_ROOT_TOOLS=OK" not in tools:
        raise ProfileError("Required sshd_config, sed, or writable /etc checks failed")

    free = _ssh_root_command(
        client,
        f"for x in {_SSH_ROOT_SHADOW_BACKUP} {config_backup} {_SSH_ROOT_KEEP_MARKER} "
        f"/tmp/.babb-ssh-restore* "
        f"{_SSH_ROOT_SHADOW_RESTORE_TEMP}; "
        'do test ! -e "$x" || exit; done; echo BABB_SSH_ROOT_PATHS_FREE=OK',
    ).output
    if "BABB_SSH_ROOT_PATHS_FREE=OK" not in free:
        raise ProfileError("SSH root-login backup path is occupied; inspect existing recovery files before retrying")
    telnet_state = _ssh_root_command(
        client,
        f"test ! -e {_ROOT_SHADOW_BACKUP} && test ! -e {_SECURETTY_BACKUP} "
        f"&& test ! -e {_KEEP_ROOT_EMPTY_MARKER} && echo BABB_TELNET_LOGIN_CLEAR=OK",
    ).output
    if "BABB_TELNET_LOGIN_CLEAR=OK" not in telnet_state:
        raise ProfileError("Telnet login recovery files exist; restore them before changing SSH root login")

    shadow_backup = _ssh_root_command(
        client,
        f"umask 077; test \"$(grep -c '^root:' /etc/shadow)\" = 1 && "
        f"grep '^root:' /etc/shadow > {_SSH_ROOT_SHADOW_BACKUP} "
        "&& echo BABB_SSH_SHADOW_BACKUP_CREATED=OK",
    )
    if not shadow_backup.ok or "BABB_SSH_SHADOW_BACKUP_CREATED=OK" not in shadow_backup.output:
        _ssh_root_command(client, f"rm -f {_SSH_ROOT_SHADOW_BACKUP} {config_backup}")
        raise ProfileError("Could not create the root shadow-entry rollback copy; no login change was made")
    backup = _ssh_root_command(
        client,
        f"cp -p {config} {config_backup} && chmod 600 {_SSH_ROOT_SHADOW_BACKUP} "
        f"&& echo BABB_SSH_ROOT_BACKUPS=OK",
    )
    if not backup.ok or "BABB_SSH_ROOT_BACKUPS=OK" not in backup.output:
        _ssh_root_command(client, f"rm -f {_SSH_ROOT_SHADOW_BACKUP} {config_backup}")
        raise ProfileError("Could not create SSH root-login rollback copies; no login change was made")

    try:
        _stage_ssh_shadow_restore_script(client)
        if pam_spec is not None:
            _prepare_ssh_pam_empty_passwords(client, pam_spec)
        if ttl_seconds:
            _schedule_ssh_root_watchdog(client, spec, ttl_seconds, pam_spec)
        if keep_root_password_empty:
            marker = _ssh_root_command(
                client,
                f"umask 077; : > {_SSH_ROOT_KEEP_MARKER} && echo BABB_SSH_KEEP_ROOT_EMPTY=OK",
            )
            if "BABB_SSH_KEEP_ROOT_EMPTY=OK" not in marker.output:
                raise ProfileError("Could not record the explicit SSH keep-empty choice")
        if root_state == "SET":
            cleared = _ssh_root_command(client, "passwd -d root && echo BABB_SSH_ROOT_PASSWORD_CLEARED=OK")
            if "BABB_SSH_ROOT_PASSWORD_CLEARED=OK" not in cleared.output:
                raise ProfileError("passwd -d root did not confirm success")
        if _root_password_state(client) != "EMPTY":
            raise ProfileError("Root password was not confirmed empty after the requested change")

        changed = _ssh_root_command(
            client,
            f"sed -i 's/^PermitEmptyPasswords no$/PermitEmptyPasswords yes/' {config} "
            f"&& grep -q '^PermitEmptyPasswords yes$' {config} && echo BABB_SSH_EMPTY_PASSWORD_SET=OK",
        )
        if "BABB_SSH_EMPTY_PASSWORD_SET=OK" not in changed.output:
            raise ProfileError("Could not enable PermitEmptyPasswords in the reviewed SSH config")
        valid = _ssh_root_command(
            client,
            f"{shlex.join(spec.validate_argv)} >/dev/null 2>&1 && echo BABB_SSHD_CONFIG_VALID=OK",
        )
        if "BABB_SSHD_CONFIG_VALID=OK" not in valid.output:
            raise ProfileError("sshd rejected the temporary config; rolling back")
        effective = _ssh_effective_settings(client, spec)
        if effective.get("permitrootlogin") != "yes" or effective.get("passwordauthentication") != "yes" or effective.get("permitemptypasswords") != "yes":
            raise ProfileError("Effective sshd settings did not confirm temporary empty-password root access")
        reloaded = _ssh_root_command(
            client,
            f"{shlex.join(spec.reload_argv)} >/dev/null 2>&1 && echo BABB_SSHD_RELOADED=OK",
        )
        if "BABB_SSHD_RELOADED=OK" not in reloaded.output:
            raise ProfileError("Could not reload sshd with the validated temporary config")
        if pam_spec is not None:
            _activate_ssh_pam_empty_passwords(client, pam_spec)
    except Exception as exc:
        try:
            restore_ssh_root_password(client, profile, restore_password=True)
        except Exception as restore_error:
            raise ProfileError(
                f"SSH root-login setup failed ({exc}); rollback also failed ({restore_error}); "
                f"inspect {_SSH_ROOT_SHADOW_BACKUP} and {spec.backup_path}."
            ) from restore_error
        raise


def restore_ssh_root_password(
    client: AcpClient,
    profile: DeviceProfile,
    *,
    restore_password: bool = True,
) -> bool:
    """Restore the reviewed sshd config and, unless retained, root's prior shadow entry."""
    spec = profile.ssh_root_login
    if spec is None:
        return False
    config = shlex.quote(spec.config_path)
    config_backup = shlex.quote(spec.backup_path)
    state = _ssh_root_command(
        client,
        f"test -f {_SSH_ROOT_SHADOW_BACKUP} && echo BABB_SSH_SHADOW_BACKUP=YES; "
        f"test -f {config_backup} && echo BABB_SSH_CONFIG_BACKUP=YES; "
        f"test -f {_SSH_ROOT_KEEP_MARKER} && echo BABB_SSH_KEEP_ROOT_EMPTY=YES",
    ).output
    has_shadow = "BABB_SSH_SHADOW_BACKUP=YES" in state
    has_config = "BABB_SSH_CONFIG_BACKUP=YES" in state
    has_marker = "BABB_SSH_KEEP_ROOT_EMPTY=YES" in state
    pam_spec = spec.pam_empty_password
    pam_state = ""
    if pam_spec is not None:
        pam_state = _ssh_root_command(
            client,
            f"test -f {shlex.quote(pam_spec.backup_path)} && echo BABB_SSH_PAM_BACKUP=YES; "
            f"test -e {shlex.quote(pam_spec.override_path)} && echo BABB_SSH_PAM_OVERRIDE=YES",
        ).output
    has_pam_backup = "BABB_SSH_PAM_BACKUP=YES" in pam_state
    has_pam_override = "BABB_SSH_PAM_OVERRIDE=YES" in pam_state
    if not has_shadow and not has_config and not has_pam_backup and not has_pam_override:
        if has_marker:
            raise ProfileError("SSH keep-empty marker exists without recovery files; inspect the NAS manually")
        return False
    if has_marker and not has_shadow:
        raise ProfileError("SSH keep-empty marker exists without the root-password backup; inspect the NAS manually")

    restoration_errors: list[str] = []
    if pam_spec is not None and (has_pam_backup or has_pam_override):
        try:
            _restore_ssh_pam_empty_passwords(client, pam_spec)
        except (AcpTransportError, ProfileError) as exc:
            restoration_errors.append(str(exc))
    if has_config:
        config_restored = False
        try:
            copied = _ssh_root_command(
                client,
                f"cp -p {config_backup} {config} && echo BABB_SSH_CONFIG_RESTORED=OK",
            )
            if "BABB_SSH_CONFIG_RESTORED=OK" not in copied.output:
                raise ProfileError(f"Could not restore SSH config; backup remains at {spec.backup_path}")
            valid = _ssh_root_command(
                client,
                f"{shlex.join(spec.validate_argv)} >/dev/null 2>&1 && echo BABB_SSHD_CONFIG_VALID=OK",
            )
            if "BABB_SSHD_CONFIG_VALID=OK" not in valid.output:
                raise ProfileError("Restored SSH config did not validate; backup remains available")
            if client.tcp_port_open(client.target_ip, 22):
                reloaded = _ssh_root_command(
                    client,
                    f"{shlex.join(spec.reload_argv)} >/dev/null 2>&1 && echo BABB_SSHD_RELOADED=OK",
                )
                if "BABB_SSHD_RELOADED=OK" not in reloaded.output:
                    raise ProfileError("Could not reload restored SSH config; backup remains available")
            config_restored = True
        except (AcpTransportError, ProfileError) as exc:
            restoration_errors.append(str(exc))
        if config_restored:
            removed = _ssh_root_command(client, f"rm -f {config_backup} && echo BABB_SSH_CONFIG_BACKUP_REMOVED=OK")
            if "BABB_SSH_CONFIG_BACKUP_REMOVED=OK" not in removed.output:
                restoration_errors.append("Could not clean the SSH config backup after restoration")

    if restore_password and has_shadow:
        try:
            helper = _ssh_root_command(
                client,
                f"test -r {_SSH_ROOT_SHADOW_RESTORE_SCRIPT} && echo BABB_SSH_HELPER_PRESENT=YES",
            )
            if "BABB_SSH_HELPER_PRESENT=YES" not in helper.output:
                _stage_ssh_shadow_restore_script(client)
            restored = _ssh_root_command(
                client,
                f"/bin/sh {_SSH_ROOT_SHADOW_RESTORE_SCRIPT} && echo BABB_SSH_ROOT_PASSWORD_RESTORED=OK",
            )
            if "BABB_SSH_ROOT_PASSWORD_RESTORED=OK" not in restored.output:
                restoration_errors.append("Could not restore the original root password; its backup remains available")
        except (AcpTransportError, ProfileError) as exc:
            restoration_errors.append(str(exc))
    elif restore_password and has_marker and not has_shadow:
        restoration_errors.append("SSH keep-empty marker exists without the root-password backup")
    if restoration_errors:
        raise ProfileError("; ".join(restoration_errors))
    return has_shadow and not restore_password


def _telnetd_staged(client: AcpClient) -> bool:
    command = (
        "test -x /tmp/busybox && /tmp/busybox --list | "
        "while IFS= read -r applet; do if [ \"$applet\" = telnetd ]; then "
        "printf 'BABB_TELNETD=YES\\n'; break; fi; done"
    )
    reply = client.command(command)
    return "BABB_TELNETD=YES" in reply.output


def _backup_telnet_login_files(client: AcpClient) -> None:
    state = client.command(
        f"if test -f {_KEEP_ROOT_EMPTY_MARKER}; then "
        f"test -f {_ROOT_SHADOW_BACKUP} && test -f {_SECURETTY_BACKUP} "
        "&& echo BABB_TELNET_BACKUPS=REUSE; "
        "else echo BABB_TELNET_BACKUPS=NEW; fi"
    ).output
    if "BABB_TELNET_BACKUPS=REUSE" in state:
        return
    if "BABB_TELNET_BACKUPS=NEW" not in state:
        raise ProfileError("Keep-empty marker exists without both recovery files; inspect the NAS before retrying")
    command = (
        f"test ! -e {_ROOT_SHADOW_BACKUP} && test ! -e {_SECURETTY_BACKUP} && "
        f"cp -p /etc/shadow {_ROOT_SHADOW_BACKUP} && cp -p /etc/securetty {_SECURETTY_BACKUP} "
        "&& printf 'BABB_TELNET_BACKUPS=OK\\n'"
    )
    reply = client.command(command)
    if "BABB_TELNET_BACKUPS=OK" not in reply.output:
        raise ProfileError(
            "Could not create Telnet rollback copies, or rollback files already exist; no login changes were made. "
            f"Inspect {_ROOT_SHADOW_BACKUP} and {_SECURETTY_BACKUP} before retrying."
        )


def _set_keep_root_empty_marker(client: AcpClient) -> None:
    reply = client.command(
        f"umask 077; : > {_KEEP_ROOT_EMPTY_MARKER} && printf 'BABB_KEEP_ROOT_EMPTY=OK\\n'"
    )
    if "BABB_KEEP_ROOT_EMPTY=OK" not in reply.output:
        raise ProfileError("Could not record the explicit keep-root-empty choice")


def _prepare_telnet_login(
    client: AcpClient,
    *,
    ttl_seconds: int,
    clear_root_password: bool,
    keep_root_password_empty: bool,
) -> None:
    _backup_telnet_login_files(client)
    try:
        if clear_root_password and _root_password_state(client) == "SET":
            reply = client.command("passwd -d root && printf 'BABB_ROOT_PASSWORD_CLEARED=OK\\n'")
            if "BABB_ROOT_PASSWORD_CLEARED=OK" not in reply.output:
                raise ProfileError("passwd -d root did not confirm success")
        if clear_root_password and _root_password_state(client) != "EMPTY":
            raise ProfileError("root password was not confirmed empty after the requested change")
        if not _securetty_allows_pty(client):
            # Permit only devpts terminal names. Never delete or replace
            # /etc/securetty wholesale.
            command = (
                "i=0; while [ \"$i\" -lt 64 ]; do printf 'pts/%s\\n' \"$i\" >> /etc/securetty || exit 1; "
                "i=$((i + 1)); done; printf 'BABB_SECURETTY_PTS_ADDED=OK\\n'"
            )
            reply = client.command(command)
            if "BABB_SECURETTY_PTS_ADDED=OK" not in reply.output:
                raise ProfileError("Could not allow Telnet pseudo-terminals in /etc/securetty")
        if not _securetty_allows_pty(client):
            raise ProfileError("/etc/securetty still does not allow pseudo-terminals")
        if keep_root_password_empty:
            _set_keep_root_empty_marker(client)
    except Exception as exc:
        try:
            _restore_telnet_login_files(client)
        except Exception as restore_error:
            raise ProfileError(
                f"Telnet preparation failed ({exc}); automatic restoration also failed ({restore_error}). "
                f"The backups remain at {_ROOT_SHADOW_BACKUP} and {_SECURETTY_BACKUP}."
            ) from restore_error
        raise


def _restore_telnet_login_files(client: AcpClient) -> None:
    state = client.command(
        f"test -f {_ROOT_SHADOW_BACKUP} && echo BABB_SHADOW_BACKUP=YES; "
        f"test -f {_SECURETTY_BACKUP} && echo BABB_SECURETTY_BACKUP=YES; "
        f"test -f {_KEEP_ROOT_EMPTY_MARKER} && echo BABB_KEEP_ROOT_EMPTY=YES"
    ).output
    has_shadow = "BABB_SHADOW_BACKUP=YES" in state
    has_securetty = "BABB_SECURETTY_BACKUP=YES" in state
    if not has_shadow and not has_securetty:
        if "BABB_KEEP_ROOT_EMPTY=YES" in state:
            raise ProfileError("Keep-empty marker exists but recovery backups are missing; inspect the NAS manually")
        return
    if has_shadow != has_securetty:
        raise ProfileError(
            f"Only one Telnet rollback file exists; inspect {_ROOT_SHADOW_BACKUP} and {_SECURETTY_BACKUP} before proceeding."
        )
    command = (
        f"cp -p {_ROOT_SHADOW_BACKUP} /etc/shadow && "
        f"cp -p {_SECURETTY_BACKUP} /etc/securetty && "
        f"rm -f {_ROOT_SHADOW_BACKUP} {_SECURETTY_BACKUP} {_KEEP_ROOT_EMPTY_MARKER} && "
        "printf 'BABB_TELNET_LOGIN_RESTORED=OK\\n'"
    )
    reply = client.command(command)
    if "BABB_TELNET_LOGIN_RESTORED=OK" not in reply.output:
        raise ProfileError(
            f"Could not restore both Telnet login files; retain and inspect {_ROOT_SHADOW_BACKUP} and {_SECURETTY_BACKUP}."
        )


def _keep_root_password_empty(client: AcpClient) -> bool:
    reply = client.command(
        f"test -f {_KEEP_ROOT_EMPTY_MARKER} && printf 'BABB_KEEP_ROOT_EMPTY=YES\\n'"
    )
    return "BABB_KEEP_ROOT_EMPTY=YES" in reply.output


def _restore_securetty_only(client: AcpClient) -> None:
    command = (
        f"test -f {_SECURETTY_BACKUP} && cp -p {_SECURETTY_BACKUP} /etc/securetty "
        "&& printf 'BABB_SECURETTY_RESTORED=OK\\n'"
    )
    reply = client.command(command)
    if "BABB_SECURETTY_RESTORED=OK" not in reply.output:
        raise ProfileError("Could not restore /etc/securetty; original login backups remain available")


def _schedule_telnet_watchdog(client: AcpClient, ttl_seconds: int) -> None:
    # These are fallback timers for finite sessions. A deliberate no-auto-
    # shutdown session does not schedule a timer.
    delay = ttl_seconds + 15
    commands = (
        f"(sleep {delay}; if test -s {_TELNETD_PIDFILE}; then kill \"$(cat {_TELNETD_PIDFILE})\" 2>/dev/null; rm -f {_TELNETD_PIDFILE}; fi) >/dev/null 2>&1 &",
        f"(sleep {delay + 5}; if test -f {_SECURETTY_BACKUP}; then cp -p {_SECURETTY_BACKUP} /etc/securetty; "
        f"if test ! -f {_KEEP_ROOT_EMPTY_MARKER}; then rm -f {_SECURETTY_BACKUP}; fi; fi) >/dev/null 2>&1 &",
        f"(sleep {delay + 5}; if test ! -f {_KEEP_ROOT_EMPTY_MARKER} && test -f {_ROOT_SHADOW_BACKUP}; "
        f"then cp -p {_ROOT_SHADOW_BACKUP} /etc/shadow && rm -f {_ROOT_SHADOW_BACKUP}; fi) >/dev/null 2>&1 &",
    )
    for command in commands:
        if len(command.encode("ascii")) > 210:
            raise ProfileError("Telnet watchdog command exceeds ACP's 210-byte limit")
        reply = client.command(command)
        if not reply.ok:
            raise AcpTransportError(f"Could not schedule target-side Telnet watchdog: {reply.status_name}")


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


def enable_channel(
    client: AcpClient,
    profile: DeviceProfile,
    channel: str,
    *,
    allow_experimental: bool = False,
    allow_empty_root_password: bool = False,
    keep_root_password_empty: bool = False,
    ttl_seconds: int = 900,
) -> None:
    spec = profile.channels.get(channel)
    if spec is None:
        raise ProfileError(f"Profile {profile.profile_id!r} has no {channel} channel action")
    if spec.experimental and not allow_experimental:
        raise ProfileError("This channel is marked experimental; pass --allow-experimental to run it explicitly.")
    if ttl_seconds < 0 or ttl_seconds > 14400:
        raise ProfileError("TTL must be 0 (explicit no-auto-shutdown) or at most 240 minutes")
    if channel == "telnet" and ttl_seconds not in {0} and not 60 <= ttl_seconds <= 7200:
        raise ProfileError("A timed Telnet session needs a TTL between 1 and 120 minutes")
    if allow_empty_root_password and (channel != "telnet" or not spec.supports_empty_root_password):
        raise ProfileError("This profile does not support an empty root password for this channel")
    if keep_root_password_empty and not allow_empty_root_password:
        raise ProfileError("Keeping root's password empty also requires --allow-empty-root-password")
    if ttl_seconds == 0 and allow_empty_root_password and not keep_root_password_empty:
        raise ProfileError(
            "No-auto-shutdown with an empty root password also requires the explicit keep-root-empty option; otherwise use a finite TTL."
        )
    if client.tcp_port_open(client.target_ip, spec.port):
        raise ProfileError(f"TCP {spec.port} is already open; refusing to start another service")
    prepared_auth = False
    if channel == "telnet":
        root_state = _root_password_state(client)
        if root_state == "UNKNOWN":
            raise ProfileError("Could not read a recognizable root password state from /etc/shadow")
        if root_state == "LOCKED":
            raise ProfileError("The root account is locked; refusing to unlock it automatically")
        if _keep_root_password_empty(client) and not keep_root_password_empty:
            raise ProfileError(
                "A prior explicit keep-empty state is present; run babb restore-login first or repeat --keep-root-password-empty."
            )
        if root_state == "EMPTY" and not allow_empty_root_password:
            raise ProfileError("Root already has an empty password; pass --allow-empty-root-password only after reviewing the risk")
        if allow_empty_root_password and root_state not in {"SET", "EMPTY"}:
            raise ProfileError("Root password state is not eligible for the requested empty-password mode")
        needs_pts = not _securetty_allows_pty(client)
        if needs_pts and not spec.supports_pts_root_login:
            raise ProfileError("Profile does not permit changing /etc/securetty for pseudo-terminal root login")
        required = ["kill", "cat"]
        if ttl_seconds:
            required.append("sleep")
        if allow_empty_root_password or needs_pts:
            required.extend(("cp", "rm"))
        if allow_empty_root_password:
            required.append("passwd")
        check = "for x in " + " ".join(required) + "; do command -v \"$x\" >/dev/null 2>&1 || exit 1; done; "
        tools = client.command(check + "test -x /bin/sh && test -x /bin/login && printf 'BABB_TELNET_TOOLS=OK\\n'")
        if "BABB_TELNET_TOOLS=OK" not in tools.output:
            raise ProfileError("Required service/login utilities or /bin/login are unavailable")
        if allow_empty_root_password or needs_pts:
            writable = client.command(
                "test -r /etc/shadow && test -w /etc/shadow && test -r /etc/securetty && "
                "test -w /etc/securetty && test -w /etc && printf 'BABB_TELNET_ETC_RW=yes\\n'"
            )
            if "BABB_TELNET_ETC_RW=yes" not in writable.output:
                raise ProfileError("Telnet needs readable/writable /etc/shadow and /etc/securetty on this profile")
        if not _telnetd_staged(client):
            raise ProfileError("/tmp/busybox is missing or lacks the telnetd applet; stage and verify BusyBox first")
        if not _devpts_mounted(client):
            if not spec.prepare_argvs:
                if prepared_auth:
                    _restore_telnet_login_files(client)
                raise ProfileError(
                    "devpts is not mounted at /dev/pts and this profile has no verified prepare_argvs; refusing to start Telnet."
                )
            try:
                _run_argvs(client, spec.prepare_argvs)
            except Exception:
                if prepared_auth:
                    _restore_telnet_login_files(client)
                try:
                    _run_argvs(client, spec.cleanup_argvs)
                except Exception:
                    pass
                raise
            if not _devpts_mounted(client):
                try:
                    _run_argvs(client, spec.cleanup_argvs)
                finally:
                    if prepared_auth:
                        _restore_telnet_login_files(client)
                    raise ProfileError("Profile did not establish /dev/pts as a devpts mount; Telnet was not started.")
            client._babb_prepared_devpts = (profile.profile_id, channel)
        if ttl_seconds:
            _schedule_telnet_watchdog(client, ttl_seconds)
        if allow_empty_root_password or needs_pts:
            try:
                _prepare_telnet_login(
                    client,
                    ttl_seconds=ttl_seconds,
                    clear_root_password=allow_empty_root_password,
                    keep_root_password_empty=keep_root_password_empty,
                )
            except Exception:
                try:
                    _cleanup_prepared_devpts(client, profile, channel)
                except Exception:
                    pass
                raise
            prepared_auth = True
    reply = client.command(spec.start_command())
    if not reply.ok:
        try:
            client.command(spec.stop_command())
        except Exception as rollback_error:
            try:
                _cleanup_prepared_devpts(client, profile, channel)
            except Exception:
                pass
            if prepared_auth:
                try:
                    _restore_telnet_login_files(client)
                except Exception:
                    pass
            raise AcpTransportError(
                f"Profile start failed ({reply.status_name}); rollback also failed: {rollback_error}"
            ) from rollback_error
        _cleanup_prepared_devpts(client, profile, channel)
        if prepared_auth:
            _restore_telnet_login_files(client)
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
        if prepared_auth:
            try:
                _restore_telnet_login_files(client)
            except Exception:
                pass
        raise AcpTransportError(
            f"TCP {spec.port} did not open; rollback also failed: {rollback_error}"
        ) from rollback_error
    _cleanup_prepared_devpts(client, profile, channel)
    if prepared_auth:
        _restore_telnet_login_files(client)
    raise AcpTransportError(f"TCP {spec.port} did not open; rollback was sent")


def disable_channel(client: AcpClient, profile: DeviceProfile, channel: str) -> bool:
    spec = profile.channels.get(channel)
    if spec is None:
        raise ProfileError(f"Profile {profile.profile_id!r} has no {channel} channel action")
    reply = client.command(spec.stop_command())
    if not reply.ok and client.tcp_port_open(client.target_ip, spec.port):
        raise AcpTransportError(f"Profile stop command failed: {reply.status_name} {reply.output}".strip())
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if not client.tcp_port_open(client.target_ip, spec.port):
            kept_empty = False
            if channel == "telnet":
                if _keep_root_password_empty(client):
                    _restore_securetty_only(client)
                    kept_empty = True
                else:
                    _restore_telnet_login_files(client)
            _cleanup_prepared_devpts(client, profile, channel)
            return kept_empty
        time.sleep(0.5)
    raise AcpTransportError(f"TCP {spec.port} remains open after the profile stop action")


def restore_telnet_login(client: AcpClient) -> None:
    """Explicitly restore backed-up root and securetty files after a keep-empty choice."""
    if client.tcp_port_open(client.target_ip, 23):
        raise ProfileError("Stop Telnet before restoring the login files")
    _restore_telnet_login_files(client)
