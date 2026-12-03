import unittest

from buffalo_access_bridge.protocol import (
    ACP_COMMAND,
    ACP_DISCOVER,
    DEFAULT_TARGET_MAC,
    AcpProtocolError,
    encrypt_acp_password,
    make_command_packet,
    make_discovery_packets,
    make_special_auth_packet,
    parse_discovery_reply,
    parse_reply,
)


class ProtocolTests(unittest.TestCase):
    def test_java_documented_password_vector(self):
        self.assertEqual(
            encrypt_acp_password("ap_servd", bytes.fromhex("6ae2ad78")),
            bytes.fromhex("19a4f79baf7bc4dd"),
        )

    def test_discovery_packets(self):
        conn = bytes.fromhex("010203040506")
        old, new = make_discovery_packets(conn)
        self.assertEqual(len(old), 72)
        self.assertEqual(len(new), 32)
        self.assertEqual(int.from_bytes(old[8:10], "little"), ACP_DISCOVER)
        self.assertEqual(old[16:22], conn)
        self.assertEqual(old[22:28], DEFAULT_TARGET_MAC)

    def test_command_packet_limits_and_layout(self):
        packet = make_command_packet(bytes(6), DEFAULT_TARGET_MAC, "uname -r")
        self.assertEqual(int.from_bytes(packet[8:10], "little"), ACP_COMMAND)
        self.assertEqual(packet[32], len("uname -r"))
        self.assertEqual(packet[40:48], b"uname -r")
        with self.assertRaises(AcpProtocolError):
            make_command_packet(bytes(6), DEFAULT_TARGET_MAC, "x" * 211)
        with self.assertRaises(AcpProtocolError):
            make_command_packet(bytes(6), DEFAULT_TARGET_MAC, "uname -r 雪")

    def test_auth_packet(self):
        packet = make_special_auth_packet(bytes(6), DEFAULT_TARGET_MAC, bytes(8), authenticate=True)
        self.assertEqual(packet[32], 0x0C)
        self.assertEqual(len(packet), 72)

    def test_discovery_parse_bounds_and_fields(self):
        packet = bytearray(317)
        packet[8:10] = (0xC020).to_bytes(2, "little")
        packet[32:36] = bytes((11, 1, 168, 192))
        packet[44:48] = bytes.fromhex("78563412")
        packet[48:56] = b"nas-test"
        packet[80:89] = b"LS-Test01"
        packet[187:191] = bytes((1, 2, 3, 4))
        packet[192:196] = bytes.fromhex("01000000")
        packet[311:317] = bytes.fromhex("001122334455")
        result = parse_discovery_reply(bytes(packet), "192.0.2.11")
        self.assertEqual(result.ip, "192.0.2.11")
        self.assertEqual(result.hostname, "nas-test")
        self.assertEqual(result.product_id_string, "LS-Test01")
        self.assertEqual(result.mac, "00:11:22:33:44:55")
        self.assertEqual(result.key, bytes.fromhex("12345678"))
        self.assertEqual(result.firmware_version, "3.34")
        self.assertEqual(result.product_id, "0001")
        with self.assertRaises(AcpProtocolError):
            parse_discovery_reply(b"short")

    def test_reply_status_and_output(self):
        packet = bytearray(48)
        packet[8:10] = (0xCA10).to_bytes(2, "little")
        packet[40:48] = b"ready\0\0\0"
        reply = parse_reply(bytes(packet))
        self.assertTrue(reply.ok)
        self.assertEqual(reply.output, "ready")


if __name__ == "__main__":
    unittest.main()
