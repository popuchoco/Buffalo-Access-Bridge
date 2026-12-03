# Device profiles

Profiles are executable compatibility data. Each must match an exact ACP product string and firmware pattern. A profile must not be copied to another model/version based only on a shared product family or kernel.

The public schema records only the minimum model/firmware identifiers and validation metadata; do not commit serial numbers, MAC/IP addresses, hostnames, credentials, packet captures, root filesystem layouts, password state, firmware-analysis notes, or local test logs.

```json
{
  "schema_version": 2,
  "id": "example-exact-model-firmware",
  "verified": true,
  "match": {
    "product_id_string": "EXACT ACP PRODUCT STRING",
    "firmware_regex": "^3\\.34$"
  },
  "verification": {
    "hardware_model": "model family",
    "firmware": "3.34"
  },
  "channels": {
    "ssh": {
      "port": 22,
      "start_argv": ["/absolute/path/to/verified-start-command"],
      "stop_argv": ["/absolute/path/to/verified-stop-command"]
    },
    "telnet": {
      "port": 23,
      "experimental": true,
      "supports_empty_root_password": true,
      "supports_pts_root_login": true,
      "start_argv": ["/absolute/path/to/verified-telnetd"],
      "stop_argv": ["/absolute/path/to/verified-stop-command"]
    }
  }
}
```

Only add a channel after validating its exact executable paths, ACP command limits, required tools, authentication policy, TCP lifecycle, and rollback on the matching model/firmware. `start_argv` and `stop_argv` are fixed profile commands; arbitrary shell text is not accepted from CLI input.

`supports_empty_root_password` is a capability declaration, not an instruction to clear the password. By default the tool leaves the current root password unchanged. The operator must separately opt in to clearing it. The default finite-TTL workflow backs up `/etc/shadow` and `/etc/securetty`, attempts a target-side watchdog, and restores the backups at stop/expiry. These safeguards are best-effort.

`--keep-root-password-empty` explicitly preserves the empty root password after service stop/TTL expiry. The tool retains recovery backups and provides `babb restore-login`; that command is allowed only after Telnet is stopped. A no-auto-shutdown session requires `--no-auto-shutdown`, an IP-bound risk acknowledgement, and manual `babb disable`.

An SSH `pam_empty_password` profile entry is a narrowly reviewed compatibility procedure for a known `UsePAM=yes` layout. It must name the exact sshd PAM service, auth stack, a dedicated override path and a rollback path. At runtime the tool verifies the expected include/rule before copying the shared auth stack, changing `nullok_secure` to `nullok` only in that copy, and temporarily switching the sshd include. It never edits shared PAM files. The operation requires an additional explicit CLI flag and IP-bound acknowledgement; TTL/manual recovery must restore the original service file and remove the dedicated copy.

No profile creates startup hooks, remounts a read-only root filesystem, changes firewall policy, or guarantees persistence across firmware updates/reboots. Exact firmware restrictions and recovery procedures must be explained to users before deployment.
