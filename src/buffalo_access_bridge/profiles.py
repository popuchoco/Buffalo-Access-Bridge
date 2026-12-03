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
        if channel != "telnet" and (empty_root or allow_pts):
            raise ProfileError("root-password/securetty changes are Telnet-only")
        if empty_root and not experimental:
            raise ProfileError("empty-root Telnet capability requires experimental=true")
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
        f"if test -f {_ROOT_SHADOW_BACKUP}; then printf 'BABB_SHADOW_BACKUP=YES\\n'; fi; "
        f"if test -f {_SECURETTY_BACKUP}; then printf 'BABB_SECURETTY_BACKUP=YES\\n'; fi; "
        f"if test -f {_KEEP_ROOT_EMPTY_MARKER}; then printf 'BABB_KEEP_ROOT_EMPTY=YES\\n'; fi"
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
