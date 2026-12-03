from contextlib import redirect_stderr
import io
import unittest

from buffalo_access_bridge.cli import _client, _requested_ttl_minutes, build_parser
from buffalo_access_bridge.protocol import DEFAULT_TARGET_MAC


class CliTargetTests(unittest.TestCase):
    def test_target_mac_override(self):
        args = build_parser().parse_args(
            ["discover", "--target", "192.0.2.1", "--mac", "00:11:22:33:44:55"]
        )
        client = _client(args)
        self.assertEqual(client.target_mac, bytes.fromhex("001122334455"))

    def test_broadcast_mac_remains_default(self):
        args = build_parser().parse_args(["discover", "--target", "192.0.2.1"])
        self.assertEqual(_client(args).target_mac, DEFAULT_TARGET_MAC)

    def test_rejects_invalid_target_mac(self):
        args = build_parser().parse_args(
            ["discover", "--target", "192.0.2.1", "--mac", "not-a-mac"]
        )
        with self.assertRaises(ValueError):
            _client(args)

    def test_no_auto_shutdown_is_an_explicit_enable_option(self):
        default_args = build_parser().parse_args(
            ["enable", "ssh", "--target", "192.0.2.1"]
        )
        self.assertIsNone(default_args.ttl_minutes)
        self.assertEqual(_requested_ttl_minutes(default_args), 15)
        args = build_parser().parse_args(
            ["enable", "ssh", "--target", "192.0.2.1", "--no-auto-shutdown", "--apply"]
        )
        self.assertTrue(args.no_auto_shutdown)
        self.assertEqual(_requested_ttl_minutes(args), 0)
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            build_parser().parse_args(
                ["enable", "ssh", "--target", "192.0.2.1", "--no-auto-shutdown", "--ttl-minutes", "15"]
            )

    def test_restore_login_is_available(self):
        args = build_parser().parse_args(
            ["restore-login", "--target", "192.0.2.1", "--profile", "profile.json", "--apply"]
        )
        self.assertEqual(args.action, "restore-login")

    def test_ssh_root_reset_is_ttl_guarded(self):
        args = build_parser().parse_args(
            [
                "reset-ssh-root",
                "--target",
                "192.0.2.1",
                "--ttl-minutes",
                "5",
                "--keep-root-password-empty",
                "--allow-experimental",
                "--allow-sshd-pam-nullok",
                "--apply",
            ]
        )
        self.assertEqual(args.action, "reset-ssh-root")
        self.assertEqual(args.ttl_minutes, 5)
        self.assertTrue(args.keep_root_password_empty)
        self.assertTrue(args.allow_experimental)
        self.assertTrue(args.allow_sshd_pam_nullok)
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            build_parser().parse_args(
                [
                    "reset-ssh-root",
                    "--target",
                    "192.0.2.1",
                    "--no-auto-restore",
                    "--ttl-minutes",
                    "5",
                ]
            )


if __name__ == "__main__":
    unittest.main()
