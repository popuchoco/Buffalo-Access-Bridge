import unittest

from buffalo_access_bridge.cli import _client, build_parser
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


if __name__ == "__main__":
    unittest.main()
