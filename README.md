# cablecopy

Fast file transfer between two computers over one USB4 / Thunderbolt or Ethernet cable

Works between macOS and Windows 11 over USB4. The Linux builds have not been tested on real hardware yet, and file transfers over an Ethernet cable have not either.

Status: proof of concept, tested on one MacBook Pro (M1 Max) and one ASUS GU605CM. An 8 GiB file goes at about 22 Gb/s from PC to Mac and 9.5 Gb/s from Mac to PC, where the Windows USB4 driver is the limit. All measurements and known limits: [STATUS.md](STATUS.md).

## Install

Download the file for your system from the [latest release](https://github.com/peepeetee/cablecopy/releases/latest) and rename it to `cablecopy` (`cablecopy.exe` on Windows). The binaries are unsigned:

- Windows: SmartScreen warns on the first start. Click "More info", then "Run anyway"
- macOS: run `chmod +x cablecopy` and `xattr -c cablecopy` first
- Linux: run `chmod +x cablecopy` first

Checksums are in `SHA256SUMS`.

Or build it with Rust: `cargo build --release`. See [docs/build.md](docs/build.md).

## Usage

Run `cablecopy` with no command to open the app in your browser, or use the terminal. In a folder that is not on your PATH, type `./cablecopy` (`.\cablecopy` in PowerShell).

Once, with the cable plugged in:

```
cablecopy setup              # on both: firewall, network profile, MTU
cablecopy pair               # on one: shows a 6-digit code
cablecopy pair --to auto     # on the other: type the code
```

Then:

```
cablecopy serve              # on the receiver, saves into ~/Downloads/cablecopy
cablecopy send FILE FOLDER   # on the sender, finds the receiver by itself
```

- Nothing is overwritten by default. A file that already exists is saved as `name (1)`; `--on-exist` changes that
- Every file is checked after transfer
- If a send is cut off, run it again to resume
- Data is not encrypted unless you add `--encrypt`
- With several computers plugged in, `send` asks which one
- If something doesn't work, run `cablecopy doctor`

All commands and flags: [docs/usage.md](docs/usage.md). Setup by hand: [docs/setup.md](docs/setup.md).

### Without installing on the other computer

```
cablecopy web FOLDER
```

This prints a short address. Open it in any browser on the other computer to download and upload files. There is no key on a direct cable; add `--with-key` to ask for one. With `--dhcp` the address is always `http://192.168.67.1`. With several computers plugged in, each gets its own address, listed with its name. It is plain HTTP, so only use it over the cable. See [docs/browser-mode.md](docs/browser-mode.md).

## How it works

macOS and Windows both give a USB4 cable a network interface with a `169.254.x.x` address, and a direct Ethernet cable ends up the same way. cablecopy finds that interface, listens only there by default, and sends files over parallel TCP streams. Only paired computers can send, unless the receiver runs with `--open`.

More: [docs/how-it-works.md](docs/how-it-works.md), [docs/security.md](docs/security.md).

## Older names

cablecopy used to be called usb4xfer, and tbxfer before that. Old pairings and settings [carry over](STATUS.md#compatibility-with-usb4xfer-and-tbxfer).

## License

GPL-3.0-or-later
