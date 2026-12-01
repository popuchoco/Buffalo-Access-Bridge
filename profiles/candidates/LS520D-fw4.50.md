# Candidate notes: LinkStation LS520D, firmware 4.50

**Research candidate only — not a loadable/verified profile.** These are reports
from community posts, not tests performed on this repository's hardware.

## SSH observation

An LS520D owner reports starting the already-installed service with
`/etc/init.d/ssh.bak start`; the post describes the exact device as LS520D with
firmware 4.50. A later forum reply says `/etc` was provided by an overlay. This
is a model/firmware-specific observation; it does not mean the SquashFS root can
be remounted read-write, nor that the same path exists on other Buffalo devices.

Before turning it into a profile, confirm ACP product ID string, `uname -m`,
whether the start action is idempotent, a tested stop action, root authentication,
and whether the SSH service survives reboot. The community instructions do not
specify a reliable stop command, so this repository deliberately does not invent
one.

## Telnet observation

The ACP Commander workflow stages a static ARM BusyBox in `/tmp`, then starts its
`telnetd` applet. ACP Commander's `-xfer` implementation runs a temporary HTTP
server on the management host and asks the NAS to fetch the file with `wget`;
the NAS does not need `dpkg` or an installed BusyBox for the transfer. It does
still need a compatible downloader, writable/executable `/tmp`, and a `chmod`
utility. The old `-o` workflow also clears the root password, removes
`/etc/securetty`, and prepares `/dev/pts` with a devpts mount. Buffalo Access
Bridge **does not clear the root password or edit `/etc/securetty`**; its profile
executor can prepare devpts only through explicit per-model `prepare_argvs`.

The new generic helper can extract an armhf package on the management PC and
stage the static executable in `/tmp/babb-busybox`; it does not start Telnet.
The channel profile layer requires a readable, non-empty, unlocked root password
before it will start Telnet, and it never clears that password or edits
`/etc/securetty`. If the firmware's login policy blocks Telnet root login, that
candidate should remain unsupported rather than removing the restriction.

## Sources

* [Reddit: Buffalo NAS LS520D SSH Access](https://www.reddit.com/r/HomeNetworking/comments/ibw312/buffalo_nas_ls520d_ssh_access/)
* [Buffalo forum: SSH access on LS520D](https://forums.buffalotech.com/index.php?topic=34455.0)
* [ACP Commander fork source](https://github.com/1000001101000/acp-commander)
* [Taiwan mirror of Debian's historical BusyBox packages](https://ftp.kh.edu.tw/Linux/Debian/debian-security/pool/main/b/busybox/)
