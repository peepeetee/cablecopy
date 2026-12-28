
## Tested, and not

Tried between a Windows 11 PC and a Mac (Apple silicon) on USB4, with v0.7.0 or a build with the fixes of this version:

- Sending between two cablecopy apps, both ways: a 4 GiB file plain, encrypted, and interrupted and resumed, and folders of 500 small files. All files were identical afterwards. PC to Mac ran at 22 to 24 Gb/s, Mac to PC at about 9 Gb/s.
- The share page with no app on the other side, both ways: folders, Chinese names, 4 GiB files, uploads and resumed downloads.
- The Mac lists the paired PC on the cable.

Tried on the PC alone, with v0.7.0: the PowerShell command, pasted into PowerShell, with the folder window and both progress bars.

Not tried on real computers: the PowerShell command with a Mac sharing, the "Easy addresses" switch with its administrator prompt, the "Port" field in the app, and the page in the Safari and Edge apps. They ran only on test machines or not at all.

Known: a Windows PC may not open a Mac's share page by its `.local` name; use the address with numbers. The Mac's `ditto` command cannot unpack some .zip files over 4 GiB; Finder and `unzip` can.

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
