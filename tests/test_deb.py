from io import BytesIO
import struct
import tarfile
import unittest

from buffalo_access_bridge.deb import DebPackageError, extract_busybox_armhf


def _tar(files):
    buffer = BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:xz") as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, BytesIO(data))
    return buffer.getvalue()


def _ar_member(name, data):
    encoded_name = (name + "/").encode("ascii").ljust(16, b" ")
    header = (
        encoded_name
        + b"0".ljust(12, b" ")
        + b"0".ljust(6, b" ")
        + b"0".ljust(6, b" ")
        + b"100644".ljust(8, b" ")
        + str(len(data)).encode("ascii").ljust(10, b" ")
        + b"`\n"
    )
    return header + data + (b"\n" if len(data) & 1 else b"")


def _arm_elf(dynamic=False):
    elf = bytearray(84)
    elf[:4] = b"\x7fELF"
    elf[4] = 1  # ELFCLASS32
    elf[5] = 1  # little endian
    struct.pack_into("<H", elf, 18, 40)  # EM_ARM
    struct.pack_into("<I", elf, 28, 52)  # program-header offset
    struct.pack_into("<H", elf, 42, 32)  # program-header entry size
    struct.pack_into("<H", elf, 44, 1)  # one program header
    struct.pack_into("<I", elf, 36, 0x400)  # EF_ARM_ABI_FLOAT_HARD
    struct.pack_into("<I", elf, 52, 3 if dynamic else 1)  # PT_INTERP or PT_LOAD
    return bytes(elf)


def _deb(architecture="armhf", binary=None):
    control = _tar({"./control": f"Package: busybox-static\nArchitecture: {architecture}\n".encode()})
    data = _tar({"./bin/busybox": binary or _arm_elf()})
    return b"!<arch>\n" + _ar_member("debian-binary", b"2.0\n") + _ar_member("control.tar.xz", control) + _ar_member("data.tar.xz", data)


class DebianPackageTests(unittest.TestCase):
    def test_extracts_static_armhf_busybox(self):
        expected = _arm_elf()
        self.assertEqual(extract_busybox_armhf(_deb(binary=expected)), expected)

    def test_rejects_wrong_package_architecture(self):
        with self.assertRaises(DebPackageError):
            extract_busybox_armhf(_deb(architecture="armel"))

    def test_rejects_dynamic_arm_binary(self):
        with self.assertRaises(DebPackageError):
            extract_busybox_armhf(_deb(binary=_arm_elf(dynamic=True)))

    def test_rejects_non_deb(self):
        with self.assertRaises(DebPackageError):
            extract_busybox_armhf(b"not a package")


if __name__ == "__main__":
    unittest.main()
