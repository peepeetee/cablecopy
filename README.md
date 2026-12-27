# usb4xfer

[![CI](https://github.com/peepeetee/usb4xfer/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/peepeetee/usb4xfer/actions/workflows/ci.yml)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)

Fast file transfer between two computers joined by a USB4 or Thunderbolt
3/4/5 cable. macOS ↔ Windows 11, with Linux builds too (not yet tested on a
Linux cable). Free and open source, written in Rust: one small binary, no
installer, no cloud, no account.

![usb4xfer app: a paired Windows PC on the cable, an 8 GiB encrypted send in progress](docs/app.png)

- **Fast.** Up to 22–25 Gb/s on a real cable (see [Speed](#speed)), with
  parallel TCP streams and every chunk verified.
- **Nothing to configure.** It finds the USB4 link and the other computer by
  itself; `usb4xfer setup` handles the firewall and MTU in one admin prompt.
- **Three ways to use it.** A [desktop-style app](#the-app) in the browser, a
  [command line](#usage), and a [share page](#browser-mode-the-other-computer-has-no-usb4xfer)
  for a computer that does not have usb4xfer at all.
- **Safe by default.** Machines pair once with a 6-digit code; after that a
  receiver only accepts paired senders. Encryption is one flag (see
  [Security](#security)).
- **Resumes.** An interrupted send picks up where it stopped.

> **Status: proof of concept** (v0.2.0-poc). It works and is tested on one
> real Mac ↔ Windows pair, but the binaries are unsigned and there are no
> installers yet. [STATUS.md](STATUS.md) has what works, the measurements and
> the known limits.

## Quick start

There are no release downloads yet, so build it on each computer (needs
[Rust](https://rustup.rs); cross-building is under [Build](#build)):

```sh
git clone https://github.com/peepeetee/usb4xfer
cd usb4xfer
cargo build --release          # -> target/release/usb4xfer (usb4xfer.exe on Windows)
```

Connect the two computers with a USB4 / Thunderbolt cable, then on both:

```sh
usb4xfer setup                 # once: firewall rules, network profile, MTU
usb4xfer doctor                # checks the link, the address and the firewall
```

Pair them once, then send:

```sh
usb4xfer pair                  # on one computer: shows a 6-digit code
usb4xfer pair --to auto        # on the other: type the code

usb4xfer serve                 # on the receiving computer
usb4xfer send ~/Movies/project # on the sending computer
```

Or run `usb4xfer` with no command on both and do all of this in the app.

## Speed

Measured on one cable between an ASUS GU605CM (Windows 11) and a MacBook Pro
(M1 Max), Mac bridge MTU 9000:

| Direction | Test | Result |
|---|---|---|
| PC → Mac | 8 GiB file, plain / `--encrypt` | 21.8–22.5 / 23.4–24.1 Gb/s |
| PC → Mac | `bench` (memory to memory), plain / `--encrypt` | 24.2–25.1 / 26.5 Gb/s |
| Mac → PC | 8 GiB file, plain / `--encrypt` | 9.51 / 9.25–9.55 Gb/s |
| Mac → PC | 2,000 small files (245 MiB) | 1.29–1.37 s |

Mac → PC stops at about 10 Gb/s because the Windows USB4 network driver
handles all receive traffic on one core. More numbers are in
[STATUS.md](STATUS.md#measured).

## The app

`usb4xfer app` (or `usb4xfer` with no command, e.g. a double-click on Windows)
opens a window in your default browser, served only to this computer
(127.0.0.1, a random port and a random access token). It is the screenshot at
the top of this page.

- **Machines on the cable**: every usb4xfer receiver discovery finds, with its
  OS, addresses, MTU (and a warning when it does not match), key, and
  whether it is paired with this machine. "Other address" sends anywhere.
- **Pairing**: show a 6-digit code here, or type the code the other machine
  shows.
- **Send**: "Choose files…" / "Choose folder…" open the system file dialog
  (osascript on macOS, Windows Forms through PowerShell on Windows, zenity or
  kdialog on Linux), so files go straight from disk. One dialog is open at a
  time; it closes by itself after 5 minutes, or when the page is closed or
  reloaded. Dropping files on the
  page works too: the browser cannot give the app their paths, so they are
  first copied into a staging folder (in the temp folder, removed after the
  send). Progress, speed and the result of each send, an encrypt switch, and
  what to do when the item is already there.
- **Receive**: a switch that runs the receiver inside the app (the same as
  `usb4xfer serve`, on port 46702, so stop a running `serve` first), the
  folder, whether unpaired machines may send, and the recent transfers.
- **Doctor**: runs `usb4xfer doctor` and shows the checks.
- **Share via browser**: starts browser mode (below) for a computer without
  usb4xfer and shows the address and access key to type there (IPv4 addresses
  and the mDNS name; browsers cannot open IPv6 link-local addresses).

`usb4xfer app --receive` starts receiving at once; `--no-browser` only prints
the address; `--dir` sets the receive folder.

## Why IP over Thunderbolt?

There is no supported raw Thunderbolt host-to-host API on macOS — Apple's
developer support points to **Thunderbolt IP networking** as the only supported
path. Windows 11 ships a matching driver: a USB4/Thunderbolt **P2P network
adapter** (`USB4\USB4NET`, shown as "USB4 P2P Network Adapter" or Intel
"Thunderbolt Networking"). Plug a cable between the two machines and both get a
point-to-point Ethernet-like link with self-assigned `169.254.x.x` (and
`fe80::` IPv6) addresses.

usb4xfer is a transfer tool tuned for that link: it finds the Thunderbolt
interface, binds only to it, discovers the peer automatically, and pushes files
over parallel TCP streams, verifying every chunk.

## Setup

### Mac

1. System Settings → Network: there should be a **Thunderbolt Bridge** service.
   If not: "…" menu → Add Service → Interface: Thunderbolt Bridge.
2. Leave it on "Using DHCP" (it self-assigns a 169.254 address once the cable is
   in and the other side answers).
3. Plug the cable. `usb4xfer interfaces` should show `bridge0` as `up` with an
   address.
4. If the application firewall is on, allow incoming connections for usb4xfer when
   macOS asks.

Note: there is a user report that Mac → Windows IP over Thunderbolt broke on
macOS 26.2. `usb4xfer doctor` prints the macOS version and this warning.

### Windows 11

1. Plug the cable. Open `ncpa.cpl` (Network Connections): a new adapter
   described as **USB4 P2P Network Adapter** or **Thunderbolt Networking**
   should appear. If not, check Device Manager → Network adapters and update the
   USB4 / Thunderbolt driver from the laptop vendor.
2. Wait until it shows a `169.254.x.x` address (`ipconfig`; can take a minute).
3. Run **`usb4xfer setup`** once. It shows one UAC prompt, then adds inbound
   firewall rules for TCP 46702, UDP 46703 and TCP 46704 (`usb4xfer web`) that
   accept **only link-local peers** (169.254.0.0/16, fe80::/10), and marks the USB4 network as Private.
   If another interface (Tailscale, a VPN) claims 169.254.0.0/16 with a
   better metric, it also sets the USB4 adapter's IPv4 interface metric to 1
   (and, if that is still not enough, the metric of its 169.254.0.0/16 route
   to 0) in the same elevated run, so browsers (`usb4xfer web`) and other
   programs that cannot pin their sockets reach the peer over the cable;
   `--keep-metric` leaves it alone.
   `usb4xfer setup --undo` removes the rules and restores the automatic metric; `--dry-run` shows the exact
   PowerShell it would run. The manual equivalent, in an admin PowerShell:

   ```powershell
   New-NetFirewallRule -DisplayName usb4xfer -Direction Inbound -Protocol TCP -LocalPort 46702 -RemoteAddress 169.254.0.0/16,fe80::/10 -Action Allow
   New-NetFirewallRule -DisplayName usb4xfer-discovery -Direction Inbound -Protocol UDP -LocalPort 46703 -RemoteAddress 169.254.0.0/16,fe80::/10 -Action Allow
   New-NetFirewallRule -DisplayName usb4xfer-web -Direction Inbound -Protocol TCP -LocalPort 46704 -RemoteAddress 169.254.0.0/16,fe80::/10 -Action Allow
   ```

### Linux

The kernel's `thunderbolt-net` driver gives an interface named
`thunderbolt0` once the cable is in and the other machine has Thunderbolt
networking on. usb4xfer recognises it by name, by its driver
(`/sys/class/net/*/device/driver` → `thunderbolt-net`) or by its bus
(`device/subsystem` → `thunderbolt`), so a renamed interface is found too;
any non-Wi-Fi interface with a 169.254 address is a fallback candidate.

`usb4xfer setup` loads the module if needed (`modprobe thunderbolt-net`),
brings the link up and sets MTU 9000 (`ip link set dev thunderbolt0 mtu
9000`), with one pkexec (desktop) or sudo prompt; `--undo` restores 1500,
`--dry-run` shows the commands. It does not touch the firewall, but prints
the rules: for ufw, `sudo ufw allow from 169.254.0.0/16 to any port 46702
proto tcp` (and UDP 46703, TCP 46704, and the same for fe80::/10); for
firewalld, `sudo firewall-cmd --permanent --zone=trusted
--add-interface=thunderbolt0 && sudo firewall-cmd --reload`. If the link
has no 169.254 address (IPv6 link-local works without one), it prints a
NetworkManager command for a link-local profile. `ip link` MTU changes do
not survive a reboot; the NetworkManager profile (`ethernet.mtu 9000`) does.

### MTU and firewall on macOS

On macOS, `usb4xfer setup` checks the application firewall, the Thunderbolt
Bridge service and the bridge MTU, and fixes them through the standard admin
password dialog, but only if something needs changing. The MTU is raised to
9000 by default (`networksetup -setMTU bridge0 9000`, kept across reboots; the
bridge passes it to its member ports). That took PC → Mac from ~5 to ~16–18
Gb/s. `--mtu N` picks another value (macOS accepts 1280–65518; values above
9000 print a warning, as they are untested with a Windows peer), `--keep-mtu`
leaves it alone, and `--undo` restores 1500.

## Usage

```sh
usb4xfer app                   # the app, in the browser (also: usb4xfer with no command)
usb4xfer interfaces            # list interfaces; TB = Thunderbolt/USB4, ? = possible
usb4xfer doctor                # check link, address, peer, firewall
usb4xfer setup                 # firewall rules + network profile (one admin prompt)
usb4xfer version               # version and the git commit it was built from

# once: pair the two machines
usb4xfer pair                  # on one: shows a 6-digit code (or `usb4xfer serve --pair`)
usb4xfer pair --to auto        # on the other: type the code
usb4xfer pair --list           # this machine's key and its paired machines

# on the receiving machine
usb4xfer serve                 # saves into ~/Downloads/usb4xfer (Windows: %USERPROFILE%\Downloads\usb4xfer)
usb4xfer serve --dir D:\incoming --port 46702

# on the sending machine
usb4xfer peers                 # who is serving on the link?
usb4xfer send ~/Movies/project ~/notes.txt          # --to auto (discovery) is the default
usb4xfer send big.iso --to 169.254.20.7
usb4xfer send big.iso --to 'fe80::1c2b:3aff:fe4d:5e6f%bridge0'   # IPv6 link-local needs %zone
usb4xfer bench --to auto --size 16GiB                # memory-to-memory, no disk
usb4xfer bench --reverse --size 16GiB                # the other machine sends (iperf3 -R)
usb4xfer send secret.zip --encrypt                   # AES-256-GCM (paired machines)
```

Flags: `serve [--dir DIR] [--port 46702] [--any] [--bind ADDR] [--on-exist rename|skip|overwrite] [--sender-on-exist safe|all|never] [--open] [--pair] [--no-beacon]`,
`send PATH... [--to HOST|auto] [--streams 2] [--chunk 8MiB] [--encrypt] [--on-exist rename|skip|overwrite]`,
`bench [--to HOST|auto] [--size 8GiB] [--streams 2] [--chunk 8MiB] [--reverse] [--encrypt]`,
`pair [--to HOST|auto] [--code CODE] [--list] [--forget NAME]`,
`doctor [--to HOST|auto] [--port 46702]`,
`setup [--dry-run] [--undo] [--mtu 9000 | --keep-mtu] [--keep-metric]`,
`web [PATH...] [--port 46704] [--upload-dir DIR] [--no-upload] [--on-exist rename|skip|overwrite] [--key KEY] [--any] [--bind ADDR]` (`--key` keeps the same access key across restarts).
`usb4xfer --help` lists everything.

- `serve` binds only to Thunderbolt/USB4 interface addresses (re-scanned every
  3 s, so it is fine to start it before plugging in). `--any` binds everywhere.
- Folders keep their relative structure. When something with the same name
  is already there, `--on-exist` decides (on the receiver):
  - `rename` (default): nothing is overwritten. Only the top-level item is
    renamed: sending `photos/` again creates `photos (1)/`, and a file
    `a.txt` becomes `a (1).txt`.
  - `skip`: folders are merged; a file with the same size and modification
    time is hashed on both sides, chunk by chunk, and if it is identical it
    is not sent at all. Files that differ are saved as `name (1).ext`.
  - `overwrite`: folders are merged and files replaced (`--overwrite` is
    kept as a shorter spelling).

  The sender can ask for one with `send --on-exist ...`. Receivers take
  `rename` and `skip` (they never replace a file), and `overwrite` only if
  their own setting is `overwrite` or they run with `--sender-on-exist all`;
  `--sender-on-exist never` refuses any request. A refused request stops
  the transfer before anything is sent, with the reason.
- Incoming files are written under temp names and renamed only once
  verified, so an interrupted transfer leaves nothing half-written under a
  real name. Files over one chunk (8 MiB) go to a staging folder,
  `.usb4xfer-partial` in the destination (hidden on Windows too), where they
  can be resumed; smaller files are written next to their destination as
  `name.usb4xfer-part-<session>`, because moving thousands of small files
  between folders at the end cost ~10 ms each on Windows (2,000 files:
  23 s instead of under 1 s). A top-level folder is claimed (`photos (1)`)
  when the transfer starts; folders a failed transfer created are removed
  again if empty.
- After the data, the sender shows `all data sent; finalizing on
  receiver...` while the receiver checks and moves files, and prints how
  long that took if it was over a second; the receiver's log splits it into
  checks and moving.
- **Resume.** If a `send` is cut off (Ctrl-C, cable pulled, either side
  killed), run the same `send` again: the receiver kept each partly received
  file with a small sidecar listing the chunks it wrote (saved every 5 s and
  when the transfer stops). It re-hashes those chunks from disk and lists
  them in its answer; the sender hashes the same chunks of its own files and
  sends only what is missing or differs. The final per-file check is the
  same as for a fresh transfer. Partial files are matched by path, size,
  modification time and chunk size, so a changed source starts over; they
  are deleted after 24 hours. If the receiver has not noticed the cut yet
  (a pulled cable can look like silence), the new transfer stops the stale
  one and takes over its files. TCP keepalive notices a dead peer in about
  30 s.
- `bench` vs `send` separates link speed from disk speed. `bench --reverse`
  has the receiver send, so one machine measures both directions; receivers
  older than this feature are detected from their hello and refused with a
  clear message.
- Progress: an updating line on a terminal; plain `progress:` lines every 5 s
  when stderr is a log or pipe.
- `--to auto` never picks a receiver running on this machine (recognised by
  its beacons coming from one of our own addresses); use `--to 127.0.0.1` to
  test locally.
- Socket buffers: 4 MiB SO_SNDBUF/SO_RCVBUF by default; `USB4XFER_SOCKBUF=8MiB`
  (or `0` for the OS autotuning) overrides it for experiments.
- Addresses: with `--to auto` every address the peer's beacons came from is
  tried, scoped IPv6 link-local first, then IPv4, 250 ms apart (happy
  eyeballs). IPv4 sockets are pinned to the Thunderbolt interface (IP_BOUND_IF
  on macOS; IP_UNICAST_IF plus a source bind on Windows), because a VPN such
  as Tailscale, or Wi-Fi on macOS, may hold a 169.254.0.0/16 route that would
  otherwise win. `doctor` reports such routes.
- Ports: TCP 46702 for transfers, UDP 46703 for discovery, TCP 46704 for
  `usb4xfer web`. All are unassigned
  in the IANA registry and below the 49152–65535 range that macOS and Windows
  use for outgoing connections. Change with `--port`.

## Browser mode: the other computer has no usb4xfer

`usb4xfer web` serves a web page on the Thunderbolt link, so a computer without
usb4xfer can download and upload with any browser (Safari, Chrome, Edge,
Firefox):

```sh
usb4xfer web ~/Movies/project ~/notes.txt   # offer these; uploads go to ~/Downloads/usb4xfer
usb4xfer web                                # offer the upload folder itself
usb4xfer web big.iso --no-upload            # download only
```

It prints what to type on the other computer, one line per link address:

```
  On the other computer, open this in a browser:

      http://169.254.10.1:46704/?k=k7m2qp

  Access key: k7m2qp   (asked for if the address is typed without ?k=)
```

| Light | Dark |
| --- | --- |
| ![The share page in light mode: a folder list with thumbnails, sizes and dates](docs/web-light-desktop.png) | ![The share page in dark mode](docs/web-dark-desktop.png) |
| ![On a phone: two photos selected for one .zip](docs/web-light-phone.png) | ![On a phone, dark mode](docs/web-dark-phone.png) |

![Uploads: four files, two sending at once, with speed and time left](docs/web-upload.png)

| Preview | Key page |
| --- | --- |
| ![An image preview, with previous/next and download](docs/web-preview.png) | ![The key page on a phone, dark mode](docs/web-key.png) |

The page (`src/web/`: HTML, CSS and script compiled into the binary, no
external assets) follows the system's light or dark mode and works at phone
width:

- **Browse** subfolders without reloading (the back button works), sort by
  name, size or date, filter with `/`, move with the arrow keys and select
  with space. The list refreshes by itself every few seconds when files
  change, keeping the selection and the scroll position.
- **Select** several files or folders and download them as one .zip (`POST
  /zip`, sent through a hidden frame, so the page stays and an error shows as
  a message); a folder or "Download all" is also one .zip. Zips have an exact
  `Content-Length`, so the browser shows their progress.
- **Preview** images (small ones as thumbnails), video, audio and text in the
  page, PDFs in a new tab (`/v/`, with `Content-Security-Policy: sandbox`;
  HTML and SVG are shown as plain text, never run). "Copy link" copies a
  download link that includes the key, for curl or another browser.
- **Upload** with a drop zone (or drop anywhere on the page), file and folder
  pickers, three files at a time, a progress bar with speed and time left for
  each, cancel and retry. Files over 64 MiB go in 64 MiB chunks
  (`Content-Range` PUTs to a hidden `.usb4xfer-part-ID` file), so a dropped
  connection or a retry resumes where it stopped (the speed shown counts only
  what was sent after the resume). A name that is taken is reported as "Saved
  as name (1).ext". While the page shows a folder inside the upload folder,
  uploads go into that folder (`&into=`); elsewhere the page says where they
  go.
- **Header**: the machine name and whether this browser reached it over the
  USB4 cable (the interface name is in the tooltip; or, in amber, over Wi-Fi
  or another network), with the speed of the last large transfer. "Open elsewhere" shows the
  address with the key as text and as a QR code.
- **Get usb4xfer** highlights the build for the visitor's system and gives the
  one command that starts it.
- **Keyboard and screen readers**: real buttons and links, visible focus,
  labelled controls, `aria-sort` on the columns, live regions for upload
  status.

- **Key.** Every request needs the six-character key, once as `?k=` (or typed
  into the page), then an HttpOnly cookie. A wrong key costs a one-second
  delay. The key is new on every start. `curl "http://.../f/NAME?k=KEY"` also
  works.
- **Download.** The page lists the shared files and folders with sizes. Files
  are sent with `Content-Length` and byte ranges, so the browser shows
  progress and can resume an interrupted download. Folders (and "Download
  all") stream as a .zip: stored, no compression, ZIP64 above 4 GiB, length
  known in advance. Symlinks are not listed or followed.
- **Upload.** Drop files or folders on the page, or use the file / folder
  pickers. Each file streams to disk (a `.usb4xfer-part-*` temp file, renamed
  when complete), with the same path checks and the same `--on-exist`
  choices as `serve`: by default a folder that is already there is uploaded
  as `folder (1)/` (one drop or pick is one batch), a file as `name (1).ext`.
  With `skip`, an upload identical to the file already there (size, time,
  contents) is discarded after it arrives (a browser cannot hash the file
  before sending it). The modification time is kept.
- **Same origin only.** Uploads and zip requests (PUT, POST) are refused when
  the browser says they come from another site (`Origin`, `Sec-Fetch-Site`);
  the session cookie is `SameSite=Strict` as well.
- **Get usb4xfer.** The page offers the running executable itself, under its
  release name (`usb4xfer-windows-amd64.exe`, `usb4xfer-darwin-arm64`, ...), plus
  release builds for other systems with exactly those names next to the
  executable or in a `dist` folder beside or above it (nothing else: no
  backups such as `usb4xfer-prev-*.exe`). Each comes with the commands to start
  it under the name it downloads as.
- The terminal shows each transfer as it runs and its final speed. On
  loopback (M1 Max) one 8 GiB file downloads at about 68 Gb/s with curl and a
  5 GiB folder zip at about 18 Gb/s, so the cable, not the server, is the
  limit.
- It binds only to Thunderbolt/USB4 addresses like `serve` (`--any` to widen).
  Browsers cannot use IPv6 zone ids (`fe80::1%en5`), so the printed URLs are
  IPv4. If the machine's mDNS name resolves to a link address it is printed
  too (`http://MacBookPro.local:46704/`).
- **Tailscale / VPN on the PC.** usb4xfer pins its own sockets to the USB4
  interface, but a browser cannot. If a VPN holds a 169.254.0.0/16 route with
  a better metric (Tailscale does), the browser's traffic to the Mac goes into
  the VPN and the page never loads. `usb4xfer doctor` on the PC detects this;
  the fix, in an admin PowerShell on the PC:

  ```powershell
  Get-NetAdapter | ? InterfaceDescription -match 'USB4|Thunderbolt' | % { Set-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -InterfaceMetric 1 }
  ```

  When `usb4xfer web` runs on Windows it runs the same check and prints the fix
  for that machine.
- Windows serving: `usb4xfer setup` adds the inbound rule for TCP 46704
  (link-local peers only); `doctor` checks it.

## How it works

```
control conn:  Hello(v1, session) → HelloAck → Manifest(files, sizes, modes, mtimes)
               ← Accept  ...data...  Done(per-file digests) → ← Result
data conns ×N: Hello(v1, session) → Chunk(file, offset, xxh3, payload)* → End
```

- Frames: `type u8 | length u32 BE | payload`. Control payloads are JSON; chunk
  frames are binary (20-byte header + data). The headers and the first 1 MiB
  of data go in one `writev`, the rest in 1 MiB writes; reads are 1 MiB at
  most too. One 8 MiB write per chunk was slower: the PC sending to the Mac
  reached 22.1–24.9 Gb/s with 8 MiB writes and 25.0–25.3 Gb/s with
  512 KiB–2 MiB (`USB4XFER_IO_MAX` overrides the size, for measuring).
- Files ≥ 8 MiB are split into 8 MiB chunks spread over N (default 2) TCP
  connections; smaller files are batched into ~8 MiB work items. On the
  USB4 Mac ↔ Windows link, 1–16 streams all gave the same rate.
- The sender reads ahead on 6 threads (at least one per stream): they open,
  read and hash work items into a fixed pool of buffers, and the stream
  threads only send. Opening a file on Windows can take milliseconds (the
  virus scanner looks at it), and one open at a time per stream held a
  2,000-file PC → Mac send to 0.34 Gb/s while the link carried 21 Gb/s of
  128 KiB frames from memory.
- The receiver checks free space and creates sized (sparse) temp files
  `.usb4xfer-partial/<id>.part` for multi-chunk files on 8 threads (empty
  files get theirs next to the destination); files of one chunk are created
  next to their destination when their data arrives (one open instead of
  two). Each data connection has one socket-reading thread and 4 writer
  threads, which write chunks at their offsets with `pwrite` (an offset
  `WriteFile` on Windows), set mode and mtime through the open handle, and
  close. Files are renamed to their final names only when every chunk has
  arrived and verified; the destination lookups and renames run on 16
  threads (32 on Windows, where a rename can wait for the virus scanner). It used to
  F_PREALLOCATE on macOS, but closing an 8 GiB preallocated APFS file takes
  ~1.4 s, which the sender spent idle.
- Integrity: every chunk carries its xxh3-64 and is checked on arrival; the
  per-file digest (xxh3 over the ordered chunk hashes) is compared at the end,
  which also proves no chunk is missing. Mismatches are reported as errors and
  the file is discarded.
- Path safety: the receiver refuses absolute paths, drive letters, `..`,
  backslashes, control characters and (on Windows) reserved names like `CON`.
- Discovery: `serve` sends a JSON beacon (host, OS, version, port, and the MTU
  of the interface it is sent on) every second
  to `239.255.74.78:46703` and `[ff02::7478:1%iface]:46703`, hop limit 1, on the
  Thunderbolt interfaces only. `peers` listens for 3 s; `send`/`bench --to
  auto` stop 0.3 s after the first other machine is heard. `peers` and
  `doctor` show the peer's MTU and warn when one side is far below the other
  (TCP uses the smaller). IPv6 link-local
  addresses keep their zone (`fe80::…%en5`).

Source layout: `src/proto.rs` (framing), `src/plan.rs` (chunk planning),
`src/sanitize.rs` (path safety), `src/server.rs` / `src/client.rs` (receiver /
sender), `src/connect.rs` (interface-pinned connects, happy eyeballs),
`src/netif/` (interface detection per OS), `src/discovery.rs`,
`src/main.rs` + `src/doctor.rs` (CLI), `tests/loopback.rs` (integration tests).

## Build

Needs Rust (stable, via [rustup](https://rustup.rs)).

```sh
cargo test --release && cargo clippy --all-targets -- -D warnings
cargo build --release                      # -> target/release/usb4xfer

# Windows exe from a Mac (no MinGW needed): Zig + cargo-zigbuild
rustup target add x86_64-pc-windows-gnu
cargo install --locked cargo-zigbuild      # and put zig on PATH
cargo zigbuild --release --target x86_64-pc-windows-gnu
```

On a Windows PC, `cargo build --release` builds it natively.

Linux, static (musl) binaries from a Mac, the same way:

```sh
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
cargo zigbuild --release --target x86_64-unknown-linux-musl
cargo zigbuild --release --target aarch64-unknown-linux-musl
```

CI (GitHub Actions, `.github/workflows/ci.yml`) runs `cargo fmt --check`,
clippy with `-D warnings` and the tests on Ubuntu, Windows and macOS on
every push, then builds release binaries for Linux (x86_64 musl), Windows
and macOS (arm64) as downloadable artifacts.

## Security

**Pairing.** Each machine makes an Ed25519 identity on first use, kept in
its config folder (`~/Library/Application Support/usb4xfer` on macOS,
`%APPDATA%\usb4xfer` on Windows, `~/.config/usb4xfer` on Linux;
`USB4XFER_CONFIG_DIR` overrides; a `tbxfer` folder of the former name is
copied on first use). `usb4xfer pair` on one machine shows a 6-digit
code; `usb4xfer pair --to auto` on the other asks for it. The code goes
through SPAKE2 (a password-authenticated key exchange: someone watching the
cable learns nothing about the code, and someone actively attacking gets one
guess per attempt; the pairing stops after 3 wrong codes), and the resulting
key authenticates both identities, which each side stores in `peers.json`.
`usb4xfer pair --list` shows the key fingerprints to compare;
`--forget NAME` removes a machine. A running `serve` re-reads `peers.json`
when it changes, so a pairing made in another window works at once (its
log prints the new list).

**Authentication (on by default).** On every connection the receiver
offers its identity and a fresh X25519 key; the sender answers with its own
and an Ed25519 signature over the whole handshake (both identities, both
keys, the session); the receiver checks the sender is a paired machine and
signs too. A receiver only accepts paired senders unless started with
`serve --open` (anyone on the link, as before pairing existed; paired
senders still authenticate). A sender only talks to a receiver it is paired
with, or to an `--open` one without authentication.

**Encryption (`--encrypt`, off by default).** HKDF over the X25519 secret
and the handshake hash gives AES-256-GCM keys for each direction of each
connection; everything after the handshake travels in sealed 256 KiB
records. Without it, data on the cable is not encrypted and its integrity
check (xxh3) is not cryptographic: authentication stops strangers from
sending or receiving, not someone who can rewrite traffic on the cable.
Cost, M1 Max, loopback (one core encrypts while another decrypts):
memory-to-memory 27.6 Gb/s on one stream, 48.5 on two, 83 on four, against
57–95 Gb/s unencrypted; the cable tops out near 25 Gb/s, so two streams keep
up.

`usb4xfer app` listens on 127.0.0.1 only. Its page carries no secrets; every
API call needs the random token from the address the app opened (kept in
the `#t=` part, which browsers do not send to servers or in `Referer`), and
requests whose `Host` or `Origin` is not 127.0.0.1/localhost on its port
are refused (DNS rebinding). Any program running as you on the same
computer could still talk to it, as it could run usb4xfer itself.

`usb4xfer web` is separate: it needs its access key, but serves plain HTTP,
meant for the direct cable only. Do not run `serve --any --open` on a shared
network.

Other known PoC limits: symlinks and special files are skipped by the sender;
a pre-existing symlink inside the destination folder is followed.

## Roadmap

- [x] First real Mac ↔ Windows cable test (2026-12-16): Mac → PC
      ~9.8 Gb/s, PC → Mac ~5 Gb/s, flat over 1–16 streams and 1–32 MiB chunks
- [x] Raise the Mac bridge MTU (1500 by default; the Windows USB4 adapter uses
      62000): at 9000, PC → Mac 16–18.7 Gb/s (was ~5–8); Mac → PC unchanged
      at ~10 Gb/s, flat over 1–8 streams and 1–8 MiB socket buffers, with no
      Mac core saturated (the cap looks to be on the Windows receive side)
- [ ] Try Mac MTU 62000 (matching Windows) for Mac → PC
- [x] Mac → PC ~10 Gb/s cap explained: the Windows USB4 P2P adapter
      (usb4p2pnetadapter.sys 10.0.26100.10270) has no RSS, so one kernel
      thread (94–99 % busy) handles all receive. RSC works. `doctor` on
      Windows now reports RSS/RSC and warns when RSS is missing
- [x] Small files: sender read-ahead, receiver writer pool. A 2,000-file
      (245 MiB) loopback send on the M1 Max: receiver file work 0.21 s → 0.15 s
- [x] Auth/pairing (code shown on receiver, mutual key pinning, encryption opt-in);
      paired over the cable 2026-12-16
- [x] Resume interrupted transfers (chunk bitmap persisted next to the temp file);
      tested over the cable: 2.73 GiB reused, identical
- [x] Small files into Windows: written next to their destination, renamed
      in place: Mac → PC 2,000 files 1.29–1.37 s over the cable (was 23 s)
- [x] GUI: `usb4xfer app` in the browser (peers, pairing, send with native
      file dialogs or drag & drop, receive, doctor, share via browser)
- [ ] Native window / tray icon, receive prompt (accept or decline a send)
- [x] Linux (`thunderbolt-net`) support: builds, interface detection, setup
- [ ] Linux tested on a real cable
- [ ] Windows: sparse/valid-data-length preallocation, code signing
- [ ] Jumbo frames / MTU probing where the drivers allow it

## Coming from tbxfer

usb4xfer was called **tbxfer** before v0.2.0. Existing setups keep working:
the first run copies the old config folder (identity and pairings), partial
files in `.tbxfer-partial` resume, `TBXFER_*` environment variables still
apply, the Windows firewall rules named `tbxfer*` count (the next
`usb4xfer setup` replaces them), and usb4xfer and tbxfer machines find, pair
with and send to each other.

## License

Copyright (C) 2026 The usb4xfer authors.

usb4xfer is free software: you can redistribute it and/or modify it under the
terms of the GNU General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version. See [LICENSE](LICENSE) for the full text. Every source file carries an
`SPDX-License-Identifier: GPL-3.0-or-later` header.

Third-party crates used are under permissive licenses (MIT, Apache-2.0,
BSL-1.0, Unicode-3.0, Unlicense), all compatible with GPLv3.
