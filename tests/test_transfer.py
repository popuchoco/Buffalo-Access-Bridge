import unittest
import shlex
from urllib.error import HTTPError
from urllib.request import urlopen

from buffalo_access_bridge.protocol import AcpReply
from buffalo_access_bridge.transfer import (
    BUSYBOX_MIRROR_URL,
    OneFileHttpServer,
    TransferError,
    stage_busybox_from_nas_mirror,
    stage_busybox_in_tmp,
)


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
                if "BABB_STAGE_PATH_FREE" in command:
                    output = "BABB_STAGE_PATH_FREE=yes"
                elif parts and parts[0] == "wget":
                    with urlopen(parts[-1], timeout=3) as response:
                        self.staged = response.read()
                return AcpReply(command=0xCA10, status=0, status_name="ACP_STATE_OK", output=output)

        client = FakeClient()
        payload = b"validated static test binary"
        result = stage_busybox_in_tmp(client, payload)
        self.assertEqual(client.staged, payload)
        self.assertEqual(result.target_path, "/tmp/busybox")
        self.assertEqual(result.size, len(payload))
        self.assertGreater(result.host_port, 0)
        self.assertIn("BABB_STAGE_PATH_FREE", client.commands[0])
        self.assertEqual(client.timeouts[1], 30.0)
        self.assertIn("-T 15 -t 1", client.commands[1])
        self.assertIn("chmod", client.commands[2])
        self.assertIn("true", client.commands[3])

    def test_stages_from_pinned_nas_mirror_and_cleans_extraction(self):
        class FakeClient:
            target_ip = "192.0.2.5"

            def __init__(self):
                self.commands = []

            def command(self, command, timeout=60.0):
                self.commands.append(command)
                output = ""
                if "BABB_DIRECT_PATHS_FREE=OK" in command:
                    output = "BABB_DIRECT_PATHS_FREE=OK"
                elif "BABB_DIRECT_TOOLS=OK" in command:
                    output = "BABB_DIRECT_TOOLS=OK"
                elif "BABB_DEB_DOWNLOADED=OK" in command:
                    output = "BABB_DEB_DOWNLOADED=OK"
                elif "BABB_DEB_HASH_OK" in command:
                    output = "BABB_DEB_HASH_OK"
                elif "BABB_DEB_EXTRACTED=OK" in command:
                    output = "BABB_DEB_EXTRACTED=OK"
                elif "BABB_BUSYBOX_COPIED=OK" in command:
                    output = "BABB_BUSYBOX_COPIED=OK"
                elif "BABB_BUSYBOX_HASH_OK" in command:
                    output = "BABB_BUSYBOX_HASH_OK"
                elif "BABB_BUSYBOX_EXEC=OK" in command:
                    output = "BABB_BUSYBOX_EXEC=OK BABB_BUSYBOX_RC=0"
                elif "BABB_TELNETD_APPLET=YES" in command:
                    output = "BABB_TELNETD_APPLET=YES"
                elif "BABB_STAGE_SCRATCH_CLEAN=OK" in command:
                    output = "BABB_STAGE_SCRATCH_CLEAN=OK"
                return AcpReply(command=0xCA10, status=0, status_name="ACP_STATE_OK", output=output)

        client = FakeClient()
        archive_hash = "a" * 64
        binary_hash = "b" * 64
        result = stage_busybox_from_nas_mirror(
            client,
            expected_deb_sha256=archive_hash,
            expected_binary_sha256=binary_hash,
            binary_size=1132360,
        )
        self.assertEqual(result.target_path, "/tmp/busybox")
        self.assertEqual(result.sha256, binary_hash)
        self.assertEqual(result.source, "nas-mirror")
        self.assertTrue(any(BUSYBOX_MIRROR_URL in command for command in client.commands))
        self.assertTrue(any("dpkg-deb -x" in command for command in client.commands))
        self.assertFalse(any("dpkg-deb -i" in command for command in client.commands))
        self.assertTrue(all(len(command.encode("ascii")) <= 210 for command in client.commands))

    def test_refuses_bad_hash_from_nas_mirror(self):
        class FakeClient:
            target_ip = "192.0.2.5"

            def __init__(self):
                self.commands = []

            def command(self, command, timeout=60.0):
                self.commands.append(command)
                output = ""
                if "BABB_DIRECT_PATHS_FREE=OK" in command:
                    output = "BABB_DIRECT_PATHS_FREE=OK"
                elif "BABB_DIRECT_TOOLS=OK" in command:
                    output = "BABB_DIRECT_TOOLS=OK"
                elif "BABB_DEB_DOWNLOADED=OK" in command:
                    output = "BABB_DEB_DOWNLOADED=OK"
                return AcpReply(command=0xCA10, status=0, status_name="ACP_STATE_OK", output=output)

        client = FakeClient()
        with self.assertRaisesRegex(TransferError, "SHA-256"):
            stage_busybox_from_nas_mirror(
                client,
                expected_deb_sha256="a" * 64,
                expected_binary_sha256="b" * 64,
                binary_size=1132360,
            )
        self.assertTrue(any("rm -rf /tmp/.babb-busybox-extract" in command for command in client.commands))


if __name__ == "__main__":
    unittest.main()
