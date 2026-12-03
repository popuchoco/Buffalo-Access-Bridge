"""Shared read-only login and terminal-state probes for channel workflows."""

from __future__ import annotations

from .client import AcpClient, ROOT_PASSWORD_STATE_COMMAND

_ROOT_SHADOW_BACKUP = "/etc/.babb-shadow"
_SECURETTY_BACKUP = "/etc/.babb-tty"
_KEEP_ROOT_EMPTY_MARKER = "/etc/.babb-keep-root-empty"
_TELNETD_PIDFILE = "/tmp/babb-telnetd.pid"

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
