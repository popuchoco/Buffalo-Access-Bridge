# Buffalo Access Bridge

[English](README.md) | [繁體中文](README.zh-TW.md)

An **unofficial** Python CLI for ACP diagnostics and profile-scoped, time-limited SSH/Telnet lifecycle management on selected Buffalo NAS devices.

> **Important:** This project is not affiliated with, endorsed by, or supported by Buffalo. Enabling SSH or Telnet uses an unofficial device access path. Firmware updates, resets, or reboots may change or remove access and may prevent recovery. Use at your own risk.

## Support status

Compatibility is defined by exact product identifiers and firmware patterns in `profiles/`. The repository currently contains one verified profile: **LS520DE firmware 4.54**. That profile is not a template for other models, firmware releases, or hardware revisions. A Linux kernel or CPU match alone does not establish compatibility.

## What it does

- Discovers and diagnoses one explicitly selected NAS over ACP; it does not scan a subnet.
- Uses fixed, reviewed profile commands and fails closed when the device or expected state does not match.
- Can inspect a local Debian package and stage a static ARMHF BusyBox binary in `/tmp` for a matching workflow. It does not install the package or modify boot persistence.
- Provides explicit SSH/Telnet start and stop flows with finite TTL defaults, plus a separate experimental SSH root-empty-password workflow.
- Keeps profile data separate from the protocol client, channel lifecycle, SSH/PAM recovery, and Telnet recovery modules.

## Security and recovery

- **Empty root password SSH is high risk.** The workflow temporarily enables `PermitEmptyPasswords`; with effective `UsePAM=yes`, it can also use a dedicated sshd PAM copy to accept an empty password. Any host that can reach TCP 22 may attempt root login. `PermitEmptyPasswords` is global to sshd, so the tool checks for other empty-password accounts before proceeding.
- **Telnet is plaintext.** Any host that can reach TCP 23 may observe credentials or attempt access. Never expose Telnet to the Internet or an untrusted LAN.
- ACP discovery is unauthenticated UDP, and ACP is not protected by modern TLS transport security. Operate only on a trusted, isolated management network. Treat discovery output—including JSON—as sensitive because it can contain device identifiers and an ACP key.
- Root-password clearing is opt-in. The normal workflow makes a backup and attempts TTL/manual recovery; `--keep-root-password-empty` can retain an empty password and its recovery backup by explicit choice.
- TTL timers and NAS-side watchdogs are **best-effort, not a security boundary**. Power loss, reboot, network interruption, process termination, storage faults, or firmware differences may prevent automatic restoration. Verify service and login state after every operation.

## Install

Requires Python 3.10 or newer. Runtime dependencies are from the Python standard library.

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e .
babb --help
```

Alternatively, from the repository root:

```powershell
$env:PYTHONPATH = "src"
python -m buffalo_access_bridge --help
```

## Quick start

Replace `192.0.2.10` and the example MAC with the address of the single NAS you have verified. The `192.0.2.0/24` address is reserved for documentation examples.

```text
babb discover --target 192.0.2.10 --mac aa:bb:cc:dd:ee:ff
babb doctor --target 192.0.2.10 --mac aa:bb:cc:dd:ee:ff
babb diagnose --target 192.0.2.10 --mac aa:bb:cc:dd:ee:ff
```

`diagnose` runs fixed read-only probes and asks for the ACP administrator password through a hidden prompt. Do not put passwords on the command line. Verify the reported product and firmware against the selected profile before applying any changes. `--mac` is a discovery compatibility option, not authentication.

### Stage BusyBox

Provide a trusted ARMHF static BusyBox Debian package. Verify its SHA-256 independently; the hash is optional for the local-transfer path, but strongly recommended. The mirror path requires it.

```powershell
babb stage-busybox `
  --target 192.0.2.10 `
  --mac aa:bb:cc:dd:ee:ff `
  --deb .\busybox-static.deb `
  --expected-sha256 <DEB_SHA256> `
  --apply
```

The local-transfer mode runs a short-lived, single-file HTTP server; the NAS fetches the binary into `/tmp/busybox`. This transfer is unencrypted, so use an isolated network. `--via-nas-mirror` is an alternative using the program's fixed mirror URL and requires `--expected-sha256`. The tool validates the package/binary and performs a smoke test; it does not install Debian packages or start Telnet.

### Enable and disable a channel

```text
babb enable ssh --target 192.0.2.10 --profile profiles/LS520DE-fw4.54.json --ttl-minutes 15 --apply
babb disable ssh --target 192.0.2.10 --profile profiles/LS520DE-fw4.54.json --apply
```

Telnet is experimental for the verified profile and must be explicitly opted into. It requires a staged BusyBox with the `telnetd` applet and remains a plaintext service:

```text
babb enable telnet --target 192.0.2.10 --profile profiles/LS520DE-fw4.54.json --ttl-minutes 10 --allow-experimental --apply
babb disable telnet --target 192.0.2.10 --profile profiles/LS520DE-fw4.54.json --apply
```

### Temporary empty-password root SSH

SSH TCP 22 must already be open. This experimental operation requires explicit opt-in, an interactive risk acknowledgement, and a finite TTL by default:

```text
babb reset-ssh-root --target 192.0.2.10 --profile profiles/LS520DE-fw4.54.json --ttl-minutes 5 --allow-experimental --allow-sshd-pam-nullok --apply
```

When effective `UsePAM=yes`, the tool verifies the profile-declared PAM layout, creates a dedicated sshd auth copy, and changes only that copy; it does not rewrite the shared auth stack. The separate `--allow-sshd-pam-nullok` flag and acknowledgement authorize this temporary relaxation. After the root-password workflow restores, SSH itself may still be running; stop it separately if it is no longer needed.

To restore existing login backups manually (Telnet must be stopped):

```text
babb restore-login --target 192.0.2.10 --profile profiles/LS520DE-fw4.54.json --apply
```

Avoid `--no-auto-shutdown`, `--no-auto-restore`, and `--keep-root-password-empty` unless you have a deliberate recovery plan. See the operations guide for full workflows and recovery steps.

## Documentation

- [Operations guide](docs/OPERATIONS.md) — Traditional Chinese
- [Architecture and system design](docs/ARCHITECTURE.md) — Traditional Chinese
- [De-identified hardware validation record](docs/VALIDATION.md) — Traditional Chinese; records test scope and untested cases
- [Third-party acknowledgements](THIRD_PARTY.md)
- [Changelog](CHANGELOG.md)

## Development

```powershell
python -m pip install -e .
python -m unittest discover -s tests -v
```

Run from the repository root. Without an editable install, set `PYTHONPATH=src` first.

## License

This project is licensed under **GPL-2.0-only**. See [LICENSE](LICENSE), [LICENSES](LICENSES/), and [THIRD_PARTY.md](THIRD_PARTY.md) for license texts and upstream attribution. No ACP Commander Java source or JAR is bundled.
