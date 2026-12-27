# cablecopy

Fast file transfer between two computers joined by one cable: USB4 / Thunderbolt, or plain Ethernet.

It works between macOS and Windows 11 over USB4. A direct Ethernet cable is supported but has not been tried on real hardware yet, and neither have the Linux builds. One binary, no installer, no account.

Status: proof of concept (v0.3.0-poc), tested on one Mac ↔ Windows pair. The binaries are unsigned. What works, the measurements and the known limits are in [STATUS.md](STATUS.md).

![cablecopy app: a paired Windows PC on the cable, an 8 GiB encrypted send in progress](docs/app.png)

## Speed

ASUS GU605CM (Windows 11) ↔ MacBook Pro (M1 Max), one cable, Mac bridge MTU 9000:

| Direction | Test | Result |
|---|---|---|
| PC → Mac | 8 GiB file | 21.8–22.5 Gb/s |
| PC → Mac | 8 GiB file, `--encrypt` | 23.4–24.1 Gb/s |
| Mac → PC | 8 GiB file | 9.51 Gb/s |
| Mac → PC | 2,000 small files (245 MiB) | 1.29–1.37 s |

These are over USB4. Mac → PC stops at about 10 Gb/s because the Windows USB4 network driver receives on one core. Over Ethernet the port sets the limit (1, 2.5 or 10 Gb/s).

## Install

Download the binary for your system from the [latest release](https://github.com/peepeetee/cablecopy/releases/latest) and put it anywhere:

| System | File |
|---|---|
| Windows 11 (x64) | `cablecopy-windows-amd64.exe` |
| macOS (Apple silicon) | `cablecopy-darwin-arm64` |
| macOS (Intel) | `cablecopy-darwin-amd64` |
| Linux (x86_64) | `cablecopy-linux-amd64` |
| Linux (arm64) | `cablecopy-linux-arm64` |

The commands below call it `cablecopy`, so rename it or type the full name. On macOS and Linux, make it runnable first, and on macOS clear the download flag:

```
chmod +x cablecopy-darwin-arm64
xattr -c cablecopy-darwin-arm64
```

On Windows, SmartScreen warns on the first start: "More info", then "Run anyway". PowerShell needs `.\` in front of a program in the current folder: `.\cablecopy-windows-amd64.exe`.

`SHA256SUMS` in the release has the checksums (`shasum -a 256 FILE` on macOS, `sha256sum FILE` on Linux, `Get-FileHash FILE` in PowerShell).

To build it yourself, with Rust (stable, from [rustup](https://rustup.rs)):

```
cargo build --release          # -> target/release/cablecopy (cablecopy.exe on Windows)
```

Cross-building and how releases are made: [docs/build.md](docs/build.md).

## Usage

Plug the cable in, then on both computers:

```
cablecopy setup                 # once: firewall rules, network profile, MTU (one admin prompt)
cablecopy doctor                # checks the link, the address, the peer and the firewall
```

Pair the two computers once:

```
cablecopy pair                  # on one: shows a 6-digit code
cablecopy pair --to auto        # on the other: type the code
```

Then send:

```
cablecopy serve                           # on the receiver; saves into ~/Downloads/cablecopy
cablecopy send ~/Movies/project notes.txt # on the sender; finds the receiver by itself
cablecopy send secret.zip --encrypt       # AES-256-GCM
cablecopy bench --size 16GiB              # memory to memory, no disk
```

- Folders keep their structure. Nothing is overwritten unless asked: an item that is already there is saved as `name (1)`. `--on-exist skip` skips identical files and `--on-exist overwrite` replaces them. Both `serve` and `send` take it, and a receiver honours an overwrite request from a sender only if it was set up to allow it.
- Every chunk is hashed and checked. Files get their real name only once verified.
- A send that was cut off resumes when the same `send` is run again.
- A receiver only accepts paired senders, unless started with `--open`.

`cablecopy` with no command (a double-click on Windows) opens the app from the screenshot above. It runs in the browser on 127.0.0.1 and does all of this without a terminal.

`cablecopy --help` lists every command. More detail:

- [docs/setup.md](docs/setup.md): what `setup` changes on macOS, Windows and Linux, and how to do it by hand
- [docs/usage.md](docs/usage.md): all flags, on-exist rules, resume, ports
- [docs/app.md](docs/app.md): the app

## Browser mode

For a computer that does not have cablecopy:

```
cablecopy web ~/Movies/project  # offer these; uploads go to ~/Downloads/cablecopy
cablecopy web                   # offer the upload folder itself
```

It prints an address and a six-character key to open in any browser on the other computer. The page downloads files, folders as one .zip, previews, and uploads with resume.

| Light | Dark |
| --- | --- |
| ![The share page in light mode](docs/web-light-desktop.png) | ![The share page in dark mode](docs/web-dark-desktop.png) |

Details and more screenshots: [docs/browser-mode.md](docs/browser-mode.md).

## How it works

macOS has no supported raw Thunderbolt host-to-host API, only IP networking over the cable, and Windows 11 ships a matching driver. So two connected computers already share a point-to-point link with `169.254.x.x` and `fe80::` addresses. Two computers on one Ethernet cable end up the same way: no DHCP server answers, so each gives itself a `169.254.x.x` address. cablecopy finds that interface, binds only to it, discovers the other computer with multicast beacons, and sends files over parallel TCP streams.

Ports: TCP 46702 for transfers, UDP 46703 for discovery, TCP 46704 for browser mode.

Protocol, threading and the source layout: [docs/how-it-works.md](docs/how-it-works.md).

## Security

Authentication is on by default: Ed25519 identities, paired once with a 6-digit code through SPAKE2. Encryption is off by default. Without `--encrypt`, data on the cable is not encrypted and its integrity check is not cryptographic. Browser mode needs its key but serves plain HTTP, so it is meant for the direct cable only.

An Ethernet port counts as a cable only while all its addresses are link-local. A port on a home or office network has an address from DHCP or the router, and cablecopy does not listen there.

Details: [docs/security.md](docs/security.md).

## Coming from usb4xfer or tbxfer

cablecopy was called usb4xfer up to v0.2.1 and tbxfer before that. Old configs, pairings, partial files, `USB4XFER_*` and `TBXFER_*` variables and firewall rules keep working, and machines on any of the three names still talk to each other. See [STATUS.md](STATUS.md#compatibility-with-usb4xfer-and-tbxfer).

## License

GPL-3.0-or-later, see [LICENSE](LICENSE). Copyright (C) 2026 The cablecopy authors.

The third-party crates are under permissive licenses (MIT, Apache-2.0, BSL-1.0, Unicode-3.0, Unlicense), all compatible with GPLv3.
