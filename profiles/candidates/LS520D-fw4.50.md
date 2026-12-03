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
utility. The old `-o` workflow also clears the root password and modifies
terminal-login policy. Buffalo Access Bridge does not copy that workflow by
default: it leaves the root password unchanged unless the matching profile
declares the capability and the operator supplies an explicit option and
interactive risk confirmation. When required, it backs up both login files and
only adds pseudo-terminal entries; it never removes `/etc/securetty` wholesale.

The helper can extract an armhf package on the management PC and stage the static
executable in `/tmp/busybox`; it does not start Telnet. Telnet remains unavailable
unless an exact profile matches and required preconditions pass. Finite sessions
restore backups on stop/expiry; an explicit keep-empty mode retains recovery
backups and requires `babb restore-login` to revert. No-auto-shutdown is
separately opt-in. If firmware policy or an executable is incompatible, the
profile must fail closed rather than guessing a bypass.

## Sources

* [Reddit: Buffalo NAS LS520D SSH Access](https://www.reddit.com/r/HomeNetworking/comments/ibw312/buffalo_nas_ls520d_ssh_access/)
* [Buffalo forum: SSH access on LS520D](https://forums.buffalotech.com/index.php?topic=34455.0)
* [ACP Commander fork source](https://github.com/1000001101000/acp-commander)
* [Taiwan mirror of Debian's historical BusyBox packages](https://ftp.kh.edu.tw/Linux/Debian/debian-security/pool/main/b/busybox/)
