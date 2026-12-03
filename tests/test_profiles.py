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
        oversized = [(len(command.encode("ascii")), command) for command in client.commands if len(command.encode("ascii")) > 210]
        self.assertEqual(oversized, [])
        disable_channel(client, profile, "telnet")
        self.assertFalse(client.port_open)
        self.assertFalse(client.backups)
        self.assertEqual(client.root_state, "SET")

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


if __name__ == "__main__":
    unittest.main()
