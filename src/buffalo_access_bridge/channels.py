"""Profile-driven SSH/Telnet service start and stop orchestration."""

from __future__ import annotations

import shlex
import time

from .client import AcpClient, AcpTransportError
from .profile_data import DeviceProfile, ProfileError
from .login_state import (
    _devpts_mounted,
    _root_password_state,
    _securetty_allows_pty,
)
from .telnet import (
    _keep_root_password_empty,
    _prepare_telnet_login,
    _restore_securetty_only,
    _restore_telnet_login_files,
    _schedule_telnet_watchdog,
    _telnetd_staged,
)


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
