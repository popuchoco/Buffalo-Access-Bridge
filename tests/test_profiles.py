import json
from pathlib import Path
import tempfile
import unittest

from buffalo_access_bridge.client import AcpClient, AcpTransportError, ROOT_PASSWORD_STATE_COMMAND
from buffalo_access_bridge.profiles import (
    ProfileError,
    disable_channel,
    enable_channel,
    load_profile,
    reset_ssh_root_password,
    restore_ssh_root_password,
    restore_telnet_login,
)
from buffalo_access_bridge.protocol import AcpReply, DeviceInfo


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.data = {
            "schema_version": 2,
            "id": "fixture-v1",
            "verified": True,
            "match": {
                "product_id_string": "LS-FIXTURE",
                "firmware_regex": r"^3\.34$",
            },
            "verification": {
                "hardware_model": "LS fixture",
                "firmware": "3.34",
            },
            "channels": {
                "ssh": {
                    "port": 22,
                    "start_argv": ["/usr/sbin/dropbear", "-p", "22"],
                    "stop_argv": ["/usr/sbin/dropbear-stop"],
                },
                "telnet": {
                    "port": 23,
                    "prepare_argvs": [
                        ["/tmp/busybox", "mkdir", "-p", "/dev/pts"],
                        ["/tmp/busybox", "mount", "-t", "devpts", "devpts", "/dev/pts"],
                    ],
                    "cleanup_argvs": [["/tmp/busybox", "umount", "/dev/pts"]],
                    "start_argv": ["/usr/sbin/telnetd"],
                    "stop_argv": ["/usr/sbin/telnet-stop"],
                },
            },
        }

    def test_profile_load_and_match(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "profile.json"
            path.write_text(json.dumps(self.data), encoding="utf-8")
            profile = load_profile(path)
        device = DeviceInfo(
            ip="192.0.2.11",
            hostname="nas",
            product_id_string="LS-FIXTURE",
            product_id="0001",
            product_id_raw="01000000",
            firmware_version="3.34",
            firmware_raw="01020304",
            mac="00:11:22:33:44:55",
            key=bytes(4),
        )
        self.assertTrue(profile.matches(device))
        self.assertIn(">/dev/null 2>&1 &", profile.channels["ssh"].start_command())

    def test_legacy_profile_schema_requires_migration(self):
        self.data["schema_version"] = 1
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "profile.json"
            path.write_text(json.dumps(self.data), encoding="utf-8")
            with self.assertRaisesRegex(ProfileError, "schema_version must be 2"):
                load_profile(path)

    def test_requires_absolute_executable(self):
        self.data["channels"]["ssh"]["start_argv"] = ["dropbear"]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "profile.json"
            path.write_text(json.dumps(self.data), encoding="utf-8")
            with self.assertRaises(ProfileError):
                load_profile(path)

    def test_client_rejects_command_without_auth(self):
        client = AcpClient("192.0.2.1")
        with self.assertRaises(AcpTransportError):
            client.command("uname -r")

    def test_telnet_profile_prepares_and_cleans_devpts_without_blank_password(self):
        class FakeClient:
            target_ip = "192.0.2.5"

            def __init__(self):
                self.mounted = False
                self.port_open = False
                self.commands = []

            def tcp_port_open(self, host, port):
                return self.port_open

            def command(self, command, timeout=60.0):
                self.commands.append(command)
                if "BABB_ROOT_PASSWORD" in command:
                    output = "BABB_ROOT_PASSWORD=SET"
                elif "BABB_SECURETTY_PTS" in command:
                    output = "BABB_SECURETTY_PTS=yes"
                elif "BABB_TELNETD=YES" in command:
                    output = "BABB_TELNETD=YES"
                elif "BABB_TELNET_TOOLS=OK" in command:
                    output = "BABB_TELNET_TOOLS=OK"
                elif "BABB_TELNET_BACKUPS=NEW" in command:
                    output = "BABB_TELNET_BACKUPS=NEW"
                elif "BABB_DEVPTS" in command:
                    output = f"BABB_DEVPTS={'yes' if self.mounted else 'no'}"
                elif "mount -t devpts" in command:
                    self.mounted = True
                    output = ""
                elif "telnetd" in command:
                    self.port_open = True
                    output = ""
                elif "telnet-stop" in command:
                    self.port_open = False
                    output = ""
                elif "umount" in command:
                    self.mounted = False
                    output = ""
                else:
                    output = ""
                return AcpReply(command=0xCA10, status=0, status_name="ACP_STATE_OK", output=output)

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "profile.json"
            path.write_text(json.dumps(self.data), encoding="utf-8")
            profile = load_profile(path)
        client = FakeClient()
        enable_channel(client, profile, "telnet")
        self.assertTrue(client.port_open)
        self.assertTrue(client.mounted)
        self.assertTrue(any(command.startswith("(sleep ") for command in client.commands))
        self.assertFalse(any("passwd -d root" in command for command in client.commands))
        disable_channel(client, profile, "telnet")
        self.assertFalse(client.port_open)
        self.assertFalse(client.mounted)

    def test_telnet_refuses_to_bypass_securetty_policy(self):
        class FakeClient:
            target_ip = "192.0.2.5"

            def __init__(self):
                self.commands = []

            def tcp_port_open(self, host, port):
                return False

            def command(self, command, timeout=60.0):
                self.commands.append(command)
                if "BABB_ROOT_PASSWORD" in command:
                    output = "BABB_ROOT_PASSWORD=SET"
                elif "BABB_SECURETTY_PTS" in command:
                    output = "BABB_SECURETTY_PTS=no"
                else:
                    output = ""
                return AcpReply(command=0xCA10, status=0, status_name="ACP_STATE_OK", output=output)

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "profile.json"
            path.write_text(json.dumps(self.data), encoding="utf-8")
            profile = load_profile(path)
        client = FakeClient()
        with self.assertRaisesRegex(ProfileError, "securetty"):
            enable_channel(client, profile, "telnet")
        self.assertFalse(any("telnetd" in command for command in client.commands))
        self.assertFalse(any("passwd -d root" in command for command in client.commands))

    def test_experimental_telnet_requires_explicit_opt_in(self):
        data = json.loads(json.dumps(self.data))
        data["channels"]["telnet"].update({
            "experimental": True,
            "supports_empty_root_password": True,
            "supports_pts_root_login": True,
        })
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "profile.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            profile = load_profile(path)

        class FakeClient:
            target_ip = "192.0.2.5"

            def __init__(self):
                self.commands = []

            def tcp_port_open(self, host, port):
                return False

            def command(self, command, timeout=60.0):
                self.commands.append(command)
                return AcpReply(command=0xCA10, status=0, status_name="ACP_STATE_OK")

        client = FakeClient()
        with self.assertRaisesRegex(ProfileError, "marked experimental"):
            enable_channel(client, profile, "telnet")
        self.assertEqual(client.commands, [])

    def test_temporary_empty_root_telnet_restores_backups_on_disable(self):
        data = json.loads(json.dumps(self.data))
        data["channels"]["telnet"].update({
            "experimental": True,
            "supports_empty_root_password": True,
            "supports_pts_root_login": True,
        })
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "profile.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            profile = load_profile(path)

        class FakeClient:
            target_ip = "192.0.2.5"

            def __init__(self):
                self.commands = []
                self.root_state = "SET"
                self.backups = False
                self.keep = False
                self.port_open = False

            def tcp_port_open(self, host, port):
                return self.port_open

            def command(self, command, timeout=60.0):
                self.commands.append(command)
                output = ""
                if command == ROOT_PASSWORD_STATE_COMMAND:
                    output = f"BABB_ROOT_PASSWORD={self.root_state}"
                elif "BABB_TELNET_BACKUPS=NEW" in command:
                    output = "BABB_TELNET_BACKUPS=NEW"
                elif "BABB_TELNET_BACKUPS=REUSE" in command:
                    output = "BABB_TELNET_BACKUPS=REUSE" if self.keep and self.backups else ""
                elif "BABB_TELNET_ETC_RW" in command:
                    output = "BABB_TELNET_ETC_RW=yes"
                elif "BABB_TELNET_TOOLS=OK" in command:
                    output = "BABB_TELNET_TOOLS=OK"
                elif "BABB_TELNETD=YES" in command:
                    output = "BABB_TELNETD=YES"
                elif "BABB_TELNET_BACKUPS=OK" in command:
                    self.backups = True
                    output = "BABB_TELNET_BACKUPS=OK"
                elif "passwd -d root" in command:
                    self.root_state = "EMPTY"
                    output = "BABB_ROOT_PASSWORD_CLEARED=OK"
                elif "BABB_SECURETTY_PTS_ADDED" in command:
                    output = "BABB_SECURETTY_PTS_ADDED=OK"
                elif "BABB_SECURETTY_PTS" in command:
                    output = "BABB_SECURETTY_PTS=yes"
                elif "BABB_DEVPTS" in command:
                    output = "BABB_DEVPTS=yes"
                elif "BABB_SHADOW_BACKUP=YES" in command:
                    output = (
                        "BABB_SHADOW_BACKUP=YES BABB_SECURETTY_BACKUP=YES "
                        + ("BABB_KEEP_ROOT_EMPTY=YES" if self.keep else "")
                    ) if self.backups else ""
                elif "BABB_TELNET_LOGIN_RESTORED=OK" in command:
                    self.backups = False
                    self.root_state = "SET"
                    output = "BABB_TELNET_LOGIN_RESTORED=OK"
                elif "telnetd" in command and "kill" not in command:
                    self.port_open = True
                elif "telnet-stop" in command:
                    self.port_open = False
                return AcpReply(command=0xCA10, status=0, status_name="ACP_STATE_OK", output=output)

        client = FakeClient()
        enable_channel(
            client,
            profile,
            "telnet",
            allow_experimental=True,
            allow_empty_root_password=True,
            ttl_seconds=60,
        )
        self.assertTrue(client.port_open)
        self.assertEqual(client.root_state, "EMPTY")
        self.assertTrue(client.backups)
        self.assertTrue(any("passwd -d root" in command for command in client.commands))
        disable_channel(client, profile, "telnet")
        self.assertFalse(client.port_open)
        self.assertFalse(client.backups)
        self.assertEqual(client.root_state, "SET")
        oversized = [(len(command.encode("ascii")), command) for command in client.commands if len(command.encode("ascii")) > 210]
        self.assertEqual(oversized, [])

    def test_empty_root_without_auto_shutdown_requires_keep_choice(self):
        data = json.loads(json.dumps(self.data))
        data["channels"]["telnet"].update({
            "experimental": True,
            "supports_empty_root_password": True,
            "supports_pts_root_login": True,
        })
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "profile.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            profile = load_profile(path)

        class FakeClient:
            target_ip = "192.0.2.5"

            def __init__(self):
                self.commands = []

            def tcp_port_open(self, host, port):
                return False

            def command(self, command, timeout=60.0):
                self.commands.append(command)
                return AcpReply(command=0xCA10, status=0, status_name="ACP_STATE_OK")

        client = FakeClient()
        with self.assertRaisesRegex(ProfileError, "keep-root-empty"):
            enable_channel(
                client,
                profile,
                "telnet",
                allow_experimental=True,
                allow_empty_root_password=True,
                ttl_seconds=0,
            )
        self.assertEqual(client.commands, [])

    def test_keep_empty_choice_survives_disable_until_explicit_restore(self):
        data = json.loads(json.dumps(self.data))
        data["channels"]["telnet"].update({
            "experimental": True,
            "supports_empty_root_password": True,
            "supports_pts_root_login": True,
        })
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "profile.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            profile = load_profile(path)

        class FakeClient:
            target_ip = "192.0.2.5"

            def __init__(self):
                self.commands = []
                self.root_state = "SET"
                self.backups = False
                self.keep = False
                self.port_open = False

            def tcp_port_open(self, host, port):
                return self.port_open

            def command(self, command, timeout=60.0):
                self.commands.append(command)
                output = ""
                if command == ROOT_PASSWORD_STATE_COMMAND:
                    output = f"BABB_ROOT_PASSWORD={self.root_state}"
                elif "BABB_TELNET_BACKUPS=NEW" in command:
                    output = "BABB_TELNET_BACKUPS=NEW"
                elif "BABB_TELNET_BACKUPS=REUSE" in command:
                    output = "BABB_TELNET_BACKUPS=REUSE" if self.keep and self.backups else ""
                elif "BABB_TELNET_ETC_RW" in command:
                    output = "BABB_TELNET_ETC_RW=yes"
                elif "BABB_TELNET_TOOLS=OK" in command:
                    output = "BABB_TELNET_TOOLS=OK"
                elif "BABB_TELNETD=YES" in command:
                    output = "BABB_TELNETD=YES"
                elif "BABB_TELNET_BACKUPS=OK" in command:
                    self.backups = True
                    output = "BABB_TELNET_BACKUPS=OK"
                elif "passwd -d root" in command:
                    self.root_state = "EMPTY"
                    output = "BABB_ROOT_PASSWORD_CLEARED=OK"
                elif "BABB_KEEP_ROOT_EMPTY=OK" in command:
                    self.keep = True
                    output = "BABB_KEEP_ROOT_EMPTY=OK"
                elif "BABB_KEEP_ROOT_EMPTY=YES" in command and self.keep and "BABB_SHADOW_BACKUP=YES" not in command:
                    output = "BABB_KEEP_ROOT_EMPTY=YES"
                elif "BABB_SECURETTY_PTS" in command:
                    output = "BABB_SECURETTY_PTS=yes"
                elif "BABB_DEVPTS" in command:
                    output = "BABB_DEVPTS=yes"
                elif "BABB_SHADOW_BACKUP=YES" in command:
                    output = (
                        "BABB_SHADOW_BACKUP=YES BABB_SECURETTY_BACKUP=YES "
                        + ("BABB_KEEP_ROOT_EMPTY=YES" if self.keep else "")
                    ) if self.backups else ""
                elif "BABB_SECURETTY_RESTORED=OK" in command:
                    output = "BABB_SECURETTY_RESTORED=OK"
                elif "BABB_TELNET_LOGIN_RESTORED=OK" in command:
                    self.backups = False
                    self.keep = False
                    self.root_state = "SET"
                    output = "BABB_TELNET_LOGIN_RESTORED=OK"
                elif "telnetd" in command and "kill" not in command:
                    self.port_open = True
                elif "telnet-stop" in command:
                    self.port_open = False
                return AcpReply(command=0xCA10, status=0, status_name="ACP_STATE_OK", output=output)

        client = FakeClient()
        enable_channel(
            client,
            profile,
            "telnet",
            allow_experimental=True,
            allow_empty_root_password=True,
            keep_root_password_empty=True,
            ttl_seconds=0,
        )
        self.assertTrue(client.port_open)
        self.assertEqual(client.root_state, "EMPTY")
        self.assertTrue(client.backups)
        self.assertTrue(client.keep)
        self.assertFalse(any(command.startswith("(sleep ") for command in client.commands))

        self.assertTrue(disable_channel(client, profile, "telnet"))
        self.assertFalse(client.port_open)
        self.assertEqual(client.root_state, "EMPTY")
        self.assertTrue(client.backups)
        self.assertTrue(client.keep)

        restore_telnet_login(client)
        self.assertEqual(client.root_state, "SET")
        self.assertFalse(client.backups)
        self.assertFalse(client.keep)

    def test_root_password_status_command_fits_acp_limit(self):
        self.assertLessEqual(len(ROOT_PASSWORD_STATE_COMMAND.encode("ascii")), 210)

    def _ssh_root_profile(self):
        data = json.loads(json.dumps(self.data))
        data["ssh_root_login"] = {
            "experimental": True,
            "config_path": "/etc/ssh/sshd_config",
            "backup_path": "/etc/.babb-sshd-config",
            "validate_argv": ["/usr/sbin/sshd", "-t"],
            "effective_argv": ["/usr/sbin/sshd", "-T"],
            "reload_argv": ["/etc/init.d/ssh.bak", "reload"],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "profile.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            return load_profile(path)

    def _ssh_root_pam_profile(self):
        data = json.loads(json.dumps(self.data))
        data["ssh_root_login"] = {
            "experimental": True,
            "config_path": "/etc/ssh/sshd_config",
            "backup_path": "/etc/.babb-sshd-config",
            "validate_argv": ["/usr/sbin/sshd", "-t"],
            "effective_argv": ["/usr/sbin/sshd", "-T"],
            "reload_argv": ["/etc/init.d/ssh.bak", "reload"],
            "pam_empty_password": {
                "service_path": "/etc/pam.d/sshd",
                "auth_stack_path": "/etc/pam.d/common-auth",
                "backup_path": "/etc/.babb-pam-sshd",
                "override_path": "/etc/pam.d/babb-sshd-auth",
                "include_line": "@include common-auth",
            },
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "profile.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            return load_profile(path)

    def test_ssh_empty_root_password_is_ttl_backed_and_restorable(self):
        class FakeClient:
            target_ip = "192.0.2.5"

            def __init__(self):
                self.commands = []
                self.root_state = "SET"
                self.empty_allowed = False
                self.shadow_backup = False
                self.config_backup = False
                self.keep_marker = False
                self.other_empty = False
                self.usepam = "no"
                self.reload_fail = False
                self.watchdog_fail = False

            def tcp_port_open(self, host, port):
                return port == 22

            def command(self, command, timeout=60.0):
                self.commands.append(command)
                self.assert_command_size(command)
                output = ""
                status = 0
                if command == ROOT_PASSWORD_STATE_COMMAND:
                    output = f"BABB_ROOT_PASSWORD={self.root_state}"
                elif "grep -E '^(permitrootlogin" in command:
                    empty = "yes" if self.empty_allowed else "no"
                    output = f"usepam {self.usepam}\npermitrootlogin yes\npasswordauthentication yes\npermitemptypasswords {empty}"
                elif "BABB_OTHER_EMPTY" in command:
                    output = "BABB_OTHER_EMPTY=YES" if self.other_empty else "BABB_OTHER_EMPTY=NO"
                elif "grep -c '^PermitEmptyPasswords no$'" in command:
                    output = "1"
                elif "BABB_SSH_ROOT_TOOLS=OK" in command:
                    output = "BABB_SSH_ROOT_TOOLS=OK"
                elif "BABB_SSH_ROOT_PATHS_FREE=OK" in command:
                    output = "BABB_SSH_ROOT_PATHS_FREE=OK" if not self.shadow_backup and not self.config_backup else ""
                elif "BABB_TELNET_LOGIN_CLEAR=OK" in command:
                    output = "BABB_TELNET_LOGIN_CLEAR=OK"
                elif "BABB_SSH_SHADOW_BACKUP_CREATED=OK" in command:
                    self.shadow_backup = True
                    output = "BABB_SSH_SHADOW_BACKUP_CREATED=OK"
                elif "BABB_SSH_ROOT_BACKUPS=OK" in command:
                    self.config_backup = True
                    output = "BABB_SSH_ROOT_BACKUPS=OK"
                elif "BABB_SSH_HELPER_LINE=" in command:
                    output = "BABB_SSH_HELPER_LINE=" + command.rsplit("=", 1)[-1]
                elif "BABB_SSH_HELPER_READY=OK" in command:
                    output = "BABB_SSH_HELPER_READY=OK"
                elif command.startswith("(sleep "):
                    output = "WD1" if command.endswith("echo WD1") else "WD2"
                    if self.watchdog_fail:
                        status = 0x80000008
                elif "passwd -d root" in command:
                    self.root_state = "EMPTY"
                    output = "BABB_SSH_ROOT_PASSWORD_CLEARED=OK"
                elif "sed -i 's/^PermitEmptyPasswords no$/PermitEmptyPasswords yes/'" in command:
                    self.empty_allowed = True
                    output = "BABB_SSH_EMPTY_PASSWORD_SET=OK"
                elif "/usr/sbin/sshd -t" in command:
                    output = "BABB_SSHD_CONFIG_VALID=OK"
                elif "/etc/init.d/ssh.bak reload" in command:
                    output = "" if self.reload_fail else "BABB_SSHD_RELOADED=OK"
                elif "BABB_SSH_SHADOW_BACKUP=YES" in command:
                    output = (
                        ("BABB_SSH_SHADOW_BACKUP=YES\n" if self.shadow_backup else "")
                        + ("BABB_SSH_CONFIG_BACKUP=YES\n" if self.config_backup else "")
                        + ("BABB_SSH_KEEP_ROOT_EMPTY=YES\n" if self.keep_marker else "")
                    )
                elif "cp -p /etc/.babb-sshd-config /etc/ssh/sshd_config" in command:
                    self.empty_allowed = False
                    output = "BABB_SSH_CONFIG_RESTORED=OK"
                elif "BABB_SSH_CONFIG_BACKUP_REMOVED=OK" in command:
                    self.config_backup = False
                    output = "BABB_SSH_CONFIG_BACKUP_REMOVED=OK"
                elif "/bin/sh /tmp/.babb-ssh-restore && echo BABB_SSH_ROOT_PASSWORD_RESTORED=OK" in command:
                    self.root_state = "SET"
                    self.shadow_backup = False
                    self.keep_marker = False
                    output = "BABB_SSH_ROOT_PASSWORD_RESTORED=OK"
                return AcpReply(command=0xCA10, status=status, status_name="ACP_STATE_OK", output=output)

            def assert_command_size(self, command):
                if len(command.encode("ascii")) > 210:
                    raise AssertionError(f"ACP command exceeds 210 bytes ({len(command.encode('ascii'))}): {command}")

        client = FakeClient()
        profile = self._ssh_root_profile()
        reset_ssh_root_password(
            client,
            profile,
            ttl_seconds=60,
            allow_experimental=True,
        )
        self.assertEqual(client.root_state, "EMPTY")
        self.assertTrue(client.empty_allowed)
        self.assertTrue(client.shadow_backup)
        self.assertTrue(client.config_backup)
        self.assertTrue(any("grep '^root:' /etc/shadow > /etc/.babb-ssh-shadow" in command for command in client.commands))
        self.assertFalse(any("cp -p /etc/shadow" in command for command in client.commands))

        restore_ssh_root_password(client, profile)
        self.assertEqual(client.root_state, "SET")
        self.assertFalse(client.empty_allowed)
        self.assertFalse(client.shadow_backup)
        self.assertFalse(client.config_backup)

        client.other_empty = True
        with self.assertRaisesRegex(ProfileError, "Another account has an empty password"):
            reset_ssh_root_password(client, profile, ttl_seconds=60, allow_experimental=True)
        self.assertEqual(client.root_state, "SET")
        self.assertFalse(client.config_backup)

        client.usepam = "1"
        with self.assertRaisesRegex(ProfileError, "UsePAM is enabled"):
            reset_ssh_root_password(client, profile, ttl_seconds=60, allow_experimental=True)
        self.assertEqual(client.root_state, "SET")
        self.assertFalse(client.config_backup)

        client.usepam = "no"
        client.other_empty = False
        client.watchdog_fail = True
        with self.assertRaisesRegex(ProfileError, "Could not confirm that the SSH root-login WD1 watchdog was scheduled"):
            reset_ssh_root_password(client, profile, ttl_seconds=60, allow_experimental=True)
        self.assertEqual(client.root_state, "SET")
        self.assertFalse(client.config_backup)

        client.watchdog_fail = False
        client.reload_fail = True
        with self.assertRaisesRegex(ProfileError, "rollback also failed"):
            reset_ssh_root_password(client, profile, ttl_seconds=60, allow_experimental=True)
        self.assertEqual(client.root_state, "SET")
        self.assertTrue(client.config_backup)

    def test_ssh_empty_root_requires_explicit_experimental_opt_in(self):
        profile = self._ssh_root_profile()

        class FakeClient:
            target_ip = "192.0.2.5"
            commands = []

            def command(self, command, timeout=60.0):
                self.commands.append(command)
                return AcpReply(command=0xCA10, status=0, status_name="ACP_STATE_OK")

        client = FakeClient()
        with self.assertRaisesRegex(ProfileError, "experimental"):
            reset_ssh_root_password(client, profile, ttl_seconds=60)
        self.assertEqual(client.commands, [])

    def test_usepam_requires_explicit_pam_authorization_and_restores_overlay(self):
        profile = self._ssh_root_pam_profile()

        class FakeClient:
            target_ip = "192.0.2.5"

            def __init__(self):
                self.commands = []
                self.root_state = "SET"
                self.empty_allowed = False
                self.shadow_backup = False
                self.config_backup = False
                self.pam_backup = False
                self.pam_override = False
                self.keep_marker = False

            def tcp_port_open(self, host, port):
                return port == 22

            def command(self, command, timeout=60.0):
                self.commands.append(command)
                if len(command.encode("ascii")) > 210:
                    raise AssertionError(f"ACP command too long: {len(command.encode('ascii'))}")
                output = ""
                if command == ROOT_PASSWORD_STATE_COMMAND:
                    output = f"BABB_ROOT_PASSWORD={self.root_state}"
                elif "grep -E '^(permitrootlogin" in command:
                    empty = "yes" if self.empty_allowed else "no"
                    output = f"usepam yes\npermitrootlogin yes\npasswordauthentication yes\npermitemptypasswords {empty}"
                elif "BABB_OTHER_EMPTY" in command:
                    output = "BABB_OTHER_EMPTY=NO"
                elif "grep -c '^PermitEmptyPasswords no$'" in command:
                    output = "1"
                elif "BABB_SSH_ROOT_TOOLS=OK" in command:
                    output = "BABB_SSH_ROOT_TOOLS=OK"
                elif "BABB_SSH_ROOT_PATHS_FREE=OK" in command:
                    if not any((self.shadow_backup, self.config_backup)):
                        output = "BABB_SSH_ROOT_PATHS_FREE=OK"
                elif "BABB_TELNET_LOGIN_CLEAR=OK" in command:
                    output = "BABB_TELNET_LOGIN_CLEAR=OK"
                elif "BABB_SSH_SHADOW_BACKUP_CREATED=OK" in command:
                    self.shadow_backup = True
                    output = "BABB_SSH_SHADOW_BACKUP_CREATED=OK"
                elif "BABB_SSH_ROOT_BACKUPS=OK" in command:
                    self.config_backup = True
                    output = "BABB_SSH_ROOT_BACKUPS=OK"
                elif "BABB_SSH_HELPER_LINE=" in command:
                    output = "BABB_SSH_HELPER_LINE=" + command.rsplit("=", 1)[-1]
                elif "BABB_SSH_HELPER_READY=OK" in command:
                    output = "BABB_SSH_HELPER_READY=OK"
                elif "BABB_SSH_PAM_PATHS_FREE=OK" in command:
                    if not self.pam_backup and not self.pam_override:
                        output = "BABB_SSH_PAM_PATHS_FREE=OK"
                elif "grep -Fxc" in command:
                    output = "1"
                elif "grep -c 'pam_unix.so nullok_secure'" in command:
                    output = "1"
                elif "BABB_SSH_PAM_TOOLS=OK" in command:
                    output = "BABB_SSH_PAM_TOOLS=OK"
                elif "BABB_SSH_PAM_BACKUP=OK" in command:
                    self.pam_backup = True
                    output = "BABB_SSH_PAM_BACKUP=OK"
                elif "BABB_SSH_PAM_COPY=OK" in command:
                    self.pam_override = True
                    output = "BABB_SSH_PAM_COPY=OK"
                elif "BABB_SSH_PAM_NULL_OK=OK" in command:
                    output = "BABB_SSH_PAM_NULL_OK=OK"
                elif command.startswith("(sleep "):
                    output = "WD1" if command.endswith("echo WD1") else "WD2" if command.endswith("echo WD2") else "WD3"
                elif "passwd -d root" in command:
                    self.root_state = "EMPTY"
                    output = "BABB_SSH_ROOT_PASSWORD_CLEARED=OK"
                elif "sed -i 's/^PermitEmptyPasswords no$/PermitEmptyPasswords yes/'" in command:
                    self.empty_allowed = True
                    output = "BABB_SSH_EMPTY_PASSWORD_SET=OK"
                elif "/usr/sbin/sshd -t" in command:
                    output = "BABB_SSHD_CONFIG_VALID=OK"
                elif "/usr/sbin/sshd -T" in command:
                    empty = "yes" if self.empty_allowed else "no"
                    output = f"usepam yes\npermitrootlogin yes\npasswordauthentication yes\npermitemptypasswords {empty}"
                elif "/etc/init.d/ssh.bak reload" in command:
                    output = "BABB_SSHD_RELOADED=OK"
                elif "BABB_SSH_PAM_OVERRIDE_ACTIVE=OK" in command:
                    output = "BABB_SSH_PAM_OVERRIDE_ACTIVE=OK"
                elif "BABB_SSH_SHADOW_BACKUP=YES" in command:
                    output = (
                        ("BABB_SSH_SHADOW_BACKUP=YES\n" if self.shadow_backup else "")
                        + ("BABB_SSH_CONFIG_BACKUP=YES\n" if self.config_backup else "")
                        + ("BABB_SSH_KEEP_ROOT_EMPTY=YES\n" if self.keep_marker else "")
                    )
                elif "BABB_SSH_PAM_OVERRIDE=YES" in command:
                    output = (
                        ("BABB_SSH_PAM_BACKUP=YES\n" if self.pam_backup else "")
                        + ("BABB_SSH_PAM_OVERRIDE=YES\n" if self.pam_override else "")
                    )
                elif "BABB_SSH_PAM_RESTORED=OK" in command:
                    self.pam_backup = False
                    self.pam_override = False
                    output = "BABB_SSH_PAM_RESTORED=OK"
                elif "cp -p /etc/.babb-sshd-config /etc/ssh/sshd_config" in command:
                    self.empty_allowed = False
                    output = "BABB_SSH_CONFIG_RESTORED=OK"
                elif "BABB_SSH_CONFIG_BACKUP_REMOVED=OK" in command:
                    self.config_backup = False
                    output = "BABB_SSH_CONFIG_BACKUP_REMOVED=OK"
                elif "BABB_SSH_HELPER_PRESENT=YES" in command:
                    output = "BABB_SSH_HELPER_PRESENT=YES"
                elif "/bin/sh /tmp/.babb-ssh-restore && echo BABB_SSH_ROOT_PASSWORD_RESTORED=OK" in command:
                    self.root_state = "SET"
                    self.shadow_backup = False
                    self.keep_marker = False
                    output = "BABB_SSH_ROOT_PASSWORD_RESTORED=OK"
                return AcpReply(command=0xCA10, status=0, status_name="ACP_STATE_OK", output=output)

        client = FakeClient()
        with self.assertRaisesRegex(ProfileError, "explicit --allow-sshd-pam-nullok"):
            reset_ssh_root_password(client, profile, ttl_seconds=60, allow_experimental=True)
        self.assertFalse(client.shadow_backup)

        reset_ssh_root_password(
            client,
            profile,
            ttl_seconds=60,
            allow_experimental=True,
            allow_pam_empty_passwords=True,
        )
        self.assertTrue(client.pam_backup)
        self.assertTrue(client.pam_override)
        self.assertEqual(client.root_state, "EMPTY")
        self.assertTrue(client.empty_allowed)
        self.assertTrue(any(command.endswith("echo WD3") for command in client.commands))

        restore_ssh_root_password(client, profile)
        self.assertFalse(client.pam_backup)
        self.assertFalse(client.pam_override)
        self.assertEqual(client.root_state, "SET")
        self.assertFalse(client.empty_allowed)


if __name__ == "__main__":
    unittest.main()
