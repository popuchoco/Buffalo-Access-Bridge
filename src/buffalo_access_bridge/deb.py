"""Small, read-only Debian .deb reader for a local BusyBox payload.

This intentionally extracts a single executable instead of running dpkg or
installing a package on the NAS. Only 32-bit little-endian static ARM binaries
from packages identifying themselves as armhf are accepted.
"""

from __future__ import annotations

from dataclasses import dataclass
from io import BytesIO
import struct
import tarfile


class DebPackageError(ValueError):
    pass


@dataclass(frozen=True)
class ElfInfo:
    bits: int
    endian: str
    machine: int
    flags: int
    is_static: bool


def inspect_elf(data: bytes) -> ElfInfo:
    if len(data) < 52 or data[:4] != b"\x7fELF":
        raise DebPackageError("BusyBox payload is not a valid ELF executable")
    elf_class, encoding = data[4], data[5]
    if elf_class not in (1, 2) or encoding not in (1, 2):
        raise DebPackageError("Unsupported ELF class or byte order")
    bits = 32 if elf_class == 1 else 64
    endian = "little" if encoding == 1 else "big"
    order = "<" if endian == "little" else ">"
    machine = struct.unpack_from(order + "H", data, 18)[0]
    if bits == 32:
        phoff = struct.unpack_from(order + "I", data, 28)[0]
        flags = struct.unpack_from(order + "I", data, 36)[0]
        phentsize = struct.unpack_from(order + "H", data, 42)[0]
        phnum = struct.unpack_from(order + "H", data, 44)[0]
    else:
        phoff = struct.unpack_from(order + "Q", data, 32)[0]
        flags = struct.unpack_from(order + "I", data, 48)[0]
        phentsize = struct.unpack_from(order + "H", data, 54)[0]
        phnum = struct.unpack_from(order + "H", data, 56)[0]
    if not phnum or phentsize < 4 or phoff + phentsize * phnum > len(data):
        raise DebPackageError("ELF program header table is truncated")
    # PT_INTERP (3) indicates a dynamic loader, which contradicts the static
    # rescue binary expected by this transfer workflow.
    has_interpreter = any(
        struct.unpack_from(order + "I", data, phoff + index * phentsize)[0] == 3
        for index in range(phnum)
    )
    return ElfInfo(bits, endian, machine, flags, not has_interpreter)


def _ar_members(data: bytes) -> dict[str, bytes]:
    if not data.startswith(b"!<arch>\n"):
        raise DebPackageError("Input is not an ar-based Debian .deb package")
    members: dict[str, bytes] = {}
    offset = 8
    long_names = b""
    while offset < len(data):
        if offset + 60 > len(data):
            raise DebPackageError("Truncated ar member header")
        header = data[offset : offset + 60]
        if header[58:60] != b"`\n":
            raise DebPackageError("Malformed ar member header")
        raw_name = header[:16].decode("ascii", errors="replace").strip()
        try:
            size = int(header[48:58].decode("ascii").strip())
        except ValueError as exc:
            raise DebPackageError("Malformed ar member size") from exc
        start = offset + 60
        end = start + size
        if size < 0 or end > len(data):
            raise DebPackageError("Truncated ar member data")
        payload = data[start:end]
        name = raw_name.rstrip("/")
        if raw_name == "//":
            long_names = payload
        elif name.startswith("#1/"):
            raise DebPackageError("BSD extended ar filenames are not supported")
        elif name.startswith("/") and name[1:].isdigit():
            index = int(name[1:])
            terminator = long_names.find(b"/\n", index)
            if terminator < 0:
                raise DebPackageError("Invalid GNU ar long filename table")
            name = long_names[index:terminator].decode("utf-8", errors="strict")
            members[name] = payload
        elif name not in {"", "/"}:
            members[name] = payload
        offset = end + (size & 1)
    return members


def _tar_member(archive_data: bytes, expected_name: str) -> bytes:
    try:
        with tarfile.open(fileobj=BytesIO(archive_data), mode="r:*") as archive:
            for member in archive.getmembers():
                normalized = member.name.removeprefix("./")
                if normalized != expected_name or not member.isfile():
                    continue
                stream = archive.extractfile(member)
                if stream is None:
                    break
                return stream.read()
    except (tarfile.TarError, OSError) as exc:
        raise DebPackageError(f"Invalid {expected_name} tar archive: {exc}") from exc
    raise DebPackageError(f"Debian package does not contain {expected_name}")


def extract_busybox_armhf(package_data: bytes) -> bytes:
    """Extract and validate `bin/busybox` from a local armhf .deb package."""
    members = _ar_members(package_data)
    control_archive = next((value for name, value in members.items() if name.startswith("control.tar")), None)
    data_archive = next((value for name, value in members.items() if name.startswith("data.tar")), None)
    if control_archive is None or data_archive is None:
        raise DebPackageError("Debian package must contain control.tar.* and data.tar.*")
    control = _tar_member(control_archive, "control").decode("utf-8", errors="replace")
    fields = {}
    for line in control.splitlines():
        if ":" in line and not line[:1].isspace():
            key, value = line.split(":", 1)
            fields[key.strip().casefold()] = value.strip()
    if fields.get("architecture") != "armhf":
        raise DebPackageError(f"Expected Architecture: armhf, got {fields.get('architecture', 'unknown')}")

    # Debian's package has historically placed the binary at ./bin/busybox.
    busybox = _tar_member(data_archive, "bin/busybox")
    info = inspect_elf(busybox)
    if info.bits != 32 or info.endian != "little" or info.machine != 40:
        raise DebPackageError(
            f"Expected 32-bit little-endian ARM ELF (EM_ARM=40), got {info.bits}-bit {info.endian} machine {info.machine}"
        )
    if not info.flags & 0x400:  # EF_ARM_ABI_FLOAT_HARD
        raise DebPackageError("ARM ELF does not declare the hard-float ABI required by armhf")
    if not info.is_static:
        raise DebPackageError("BusyBox ELF has PT_INTERP and is not statically linked")
    return busybox
