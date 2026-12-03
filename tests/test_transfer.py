import unittest
import shlex
from urllib.error import HTTPError
from urllib.request import urlopen

from buffalo_access_bridge.protocol import AcpReply
from buffalo_access_bridge.transfer import OneFileHttpServer, TransferError, stage_busybox_in_tmp


class TransferServerTests(unittest.TestCase):
    def test_serves_only_the_requested_object(self):
        payload = b"small local test payload"
        with OneFileHttpServer("127.0.0.1", payload, "fixture-bin") as server:
            self.assertGreater(server.server.server_port, 0)
            with urlopen(server.url, timeout=3) as response:
                self.assertEqual(response.read(), payload)
            self.assertTrue(server.wait_for_request(0.1))
            self.assertEqual(server.request_count, 1)
            with self.assertRaises(HTTPError) as error:
                urlopen(server.url.rsplit("/", 1)[0] + "/other", timeout=3)
            error.exception.close()

    def test_rejects_invalid_listener_port(self):
        with self.assertRaises(TransferError):
            OneFileHttpServer("127.0.0.1", b"payload", port=65536)

    def test_stages_payload_via_authenticated_command_adapter(self):
        class FakeClient:
            target_ip = "127.0.0.1"

            def __init__(self):
                self.staged = None
                self.commands = []
                self.timeouts = []

            def command(self, command, timeout=60.0):
                self.commands.append(command)
                self.timeouts.append(timeout)
                parts = shlex.split(command)
                output = ""
                if parts[:2] == ["test", "!"]:
                    output = "BABB_STAGE_PATH_FREE=yes"
                elif parts and parts[0] == "wget":
                    with urlopen(parts[-1], timeout=3) as response:
                        self.staged = response.read()
                return AcpReply(command=0xCA10, status=0, status_name="ACP_STATE_OK", output=output)

        client = FakeClient()
        payload = b"validated static test binary"
        result = stage_busybox_in_tmp(client, payload)
        self.assertEqual(client.staged, payload)
        self.assertEqual(result.target_path, "/tmp/babb-busybox")
        self.assertEqual(result.size, len(payload))
        self.assertGreater(result.host_port, 0)
        self.assertIn("BABB_STAGE_PATH_FREE", client.commands[0])
        self.assertEqual(client.timeouts[1], 30.0)
        self.assertIn("-T 15 -t 1", client.commands[1])
        self.assertIn("chmod", client.commands[2])
        self.assertIn("true", client.commands[3])


if __name__ == "__main__":
    unittest.main()
