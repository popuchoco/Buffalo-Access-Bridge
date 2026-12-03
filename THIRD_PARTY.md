# Third-party acknowledgements

Buffalo Access Bridge is a Python implementation informed by the public ACP
protocol implementation and documentation in these projects:

1. **ACP Commander by Georg / Stonie** — <https://github.com/Stonie/acp-commander>
2. **ACP Commander fork by 1000001101000** — <https://github.com/1000001101000/acp-commander>
3. **LinkStationWiki developerzone** — <https://sourceforge.net/projects/linkstationwiki/>
4. **LS520D community SSH/Telnet reports** — [Reddit thread](https://www.reddit.com/r/HomeNetworking/comments/ibw312/buffalo_nas_ls520d_ssh_access/) and [Buffalo forum thread](https://forums.buffalotech.com/index.php?topic=34455.0)
5. **Historical Debian BusyBox mirror listing** — <https://ftp.kh.edu.tw/Linux/Debian/debian-security/pool/main/b/busybox/>
6. **Debian archive copy of the same package** — <https://archive.debian.org/debian-archive/debian-security/pool/updates/main/b/busybox/>

The implementation ports ACP packet layout, discovery parsing, and the legacy
password transformation from ACP Commander source into Python. It deliberately
does not port the original `-ba` authentication-bypass option, arbitrary
interactive shell, or reverse-shell functionality. An experimental Telnet
profile may clear the root password only after explicit opt-in and IP-bound risk
confirmation. The conservative default restores backups on stop/expiry; the
separate `--keep-root-password-empty` and `--no-auto-shutdown` options can leave
that state in place and require manual recovery. This is an explicit, high-risk
operator choice, not the original commander's unguarded workflow.

The SourceForge project page lists **GPLv2** and **LGPLv2**. That project-level
metadata does not identify which license applies to each historical source file;
the GitHub mirrors also do not provide a root `LICENSE` file. This repository
therefore uses GPL-2.0-only for the Python port, includes both referenced license
texts under `LICENSES/`, and preserves this attribution. Before redistributing a
binary or making a definitive file-by-file upstream license claim, verify the
license headers and provenance of the exact upstream revision used.

No ACP Commander Java source or JAR is bundled. The runtime has no third-party
Python dependencies; it uses only the Python standard library.

The LS520D 4.50 posts are treated as candidate hardware notes, not as verified
instructions. The Taiwan-hosted BusyBox package is not bundled or downloaded by
default; users provide a local `.deb`, and the extractor checks its package
architecture and ELF properties before a separately confirmed `/tmp` transfer.
The referenced `busybox-static_1.22.0-9+deb8u4_armhf.deb` mirror copy was compared
byte-for-byte with the Debian archive copy; its SHA-256 is documented in the
README for optional CLI verification.
