
Proof of concept, tested on one Apple silicon Mac ↔ Windows 11 pair over USB4. A direct Ethernet cable, the Intel Mac build and the Linux builds have not been tried on real hardware yet.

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
