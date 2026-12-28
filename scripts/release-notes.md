
## Tested, and not

New in this version, checked on Windows, macOS and Linux test machines but not yet on real cables: the next free port and the "Port" field, the "Easy addresses" switch, and the new download command with its folder window and progress bars. The administrator prompt of the switch was not seen on Windows or macOS.

Checked with v0.6.0 on one Windows 11 PC with a Mac (Apple silicon) on USB4 and a second Windows laptop on a direct Ethernet cable, both at once: finding and naming both computers, `--dhcp` giving each an address, and the share page on both.

Not tried on real hardware: file transfers over the Ethernet cable, two cables on a Mac or a Linux computer, `--dhcp` started on a Mac or Linux, the Intel Mac build and the Linux builds.

Known with `--dhcp` on Windows: the port's `169.254` address goes away while it runs, so until the other computer has asked for its new address, only IPv6 and the `.local` name work. If that takes long, unplug the cable and plug it in again.

Proof of concept.

| System | File |
|---|---|
| Windows 11 (x64) | `cablecopy-windows-amd64.exe` |
| macOS (Apple silicon) | `cablecopy-darwin-arm64` |
| macOS (Intel) | `cablecopy-darwin-amd64` |
| Linux (x86_64) | `cablecopy-linux-amd64` |
| Linux (arm64) | `cablecopy-linux-arm64` |

The binaries are unsigned. On macOS and Linux, make the file runnable first; on macOS also clear the download flag:

```
chmod +x cablecopy-darwin-arm64
xattr -c cablecopy-darwin-arm64
```

On Windows, SmartScreen warns on the first start: "More info", then "Run anyway".

Then follow the Usage section of the README. `SHA256SUMS` has the checksums.
