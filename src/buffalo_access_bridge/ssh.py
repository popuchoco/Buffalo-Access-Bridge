"""Guarded SSH root-password and sshd/PAM lifecycle operations."""

from __future__ import annotations

from pathlib import Path
import shlex
import time

from .client import AcpClient, AcpTransportError
from .protocol import MAX_ACP_COMMAND_BYTES
from .profile_data import DeviceProfile, ProfileError, SshPamEmptyPasswordSpec, SshRootLoginSpec
from .login_state import (
    _KEEP_ROOT_EMPTY_MARKER,
    _ROOT_SHADOW_BACKUP,
    _SECURETTY_BACKUP,
    _root_password_state,
)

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
