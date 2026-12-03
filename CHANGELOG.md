# Changelog

## 0.3.3

* Split device profile schema, shared login-state probes, channel orchestration, SSH/PAM lifecycle, and Telnet recovery into focused modules.
* Keep `profiles.py` as a compatibility facade while the CLI imports the responsibility-specific modules directly.
* Add a de-identified hardware validation record with explicit test scope and untested TTL/watchdog cases.
* Publish English and Traditional Chinese README editions and set an English GitHub repository description.

## 0.3.2

* Add an explicit, profile-scoped sshd-only PAM `nullok` overlay for verified `UsePAM=yes` empty-root SSH sessions; preserve the shared auth stack and restore PAM during TTL/manual recovery.
* Require a separate PAM risk opt-in and document root SSH exposure, watchdog limits, and firmware support risks.

## 0.3.1

* Fail closed when effective SSH `UsePAM` is enabled unless the matching profile explicitly verifies empty-password root SSH support.

## 0.3.0

* Add experimental TTL-guarded SSH root empty-password reset with sshd config backup, root-only shadow-entry rollback, validation, reload, and explicit rollback/keep choices.
* Extend `restore-login` to restore SSH root-login backups as well as Telnet login backups.

## 0.2.2

* Shorten the Telnet rollback-state probe to fit ACP's 210-byte command limit; test the full enable/disable command sequence against that limit.

## 0.2.1

* Keep `--ttl-minutes` unset in argparse and apply the 15-minute default after parsing, making the mutual-exclusion behavior explicit.
* Document editable installation for direct unittest discovery, the single verified profile scope, and unauthenticated UDP discovery.
* Clarify that the NAS mirror URL is fixed and the SHA-256 pin is required for direct mirror downloads.

## 0.2.0

* Add explicit `--no-auto-shutdown` mode for SSH/Telnet, with IP-bound interactive acknowledgement.
* Keep root-password clearing opt-in. Add `--keep-root-password-empty` and `babb restore-login` for an explicitly preserved empty-password state.
* Preserve conservative finite-TTL behavior and target-side best-effort recovery for Telnet.
* Add mandatory official-firmware/support scope messaging and de-identify device-specific diagnostics from public documentation.
* Bump profile schema to version 2; old schemas must be reviewed and migrated before use.
* Update BusyBox transfer, THIRD_PARTY attribution and profile lifecycle documentation.
