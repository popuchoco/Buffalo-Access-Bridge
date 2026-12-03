"""Telnet prerequisite, login-file, and recovery operations."""

from __future__ import annotations

from .client import AcpClient, AcpTransportError
from .profile_data import ProfileError
from .login_state import (
    _KEEP_ROOT_EMPTY_MARKER,
    _ROOT_SHADOW_BACKUP,
    _SECURETTY_BACKUP,
    _TELNETD_PIDFILE,
    _root_password_state,
    _securetty_allows_pty,
)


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


def restore_telnet_login(client: AcpClient) -> None:
    """Explicitly restore backed-up root and securetty files after a keep-empty choice."""
    if client.tcp_port_open(client.target_ip, 23):
        raise ProfileError("Stop Telnet before restoring the login files")
    _restore_telnet_login_files(client)
