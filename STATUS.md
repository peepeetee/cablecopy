# Status

cablecopy is a working proof of concept (v0.3.1-poc). Everything below was
measured on one real cable: ASUS GU605CM (Windows 11) ↔ MacBookPro18,2
(M1 Max), USB4 / Thunderbolt networking, Mac bridge MTU 9000, on
2026-12-16. Numbers are from the cablecopy summary line (sender wall time,
setup included) unless noted.

## Summary

| Direction | Feature | Result |
|---|---|---|
| PC → Mac | `bench` plain / `--encrypt` | 24.2–25.1 / 26.5 Gb/s |
| PC → Mac | `send` 8 GiB plain / `--encrypt` | 21.8–22.5 / 23.4–24.1 Gb/s |
| PC → Mac | `cablecopy app` on Windows, 8 GiB by path / dropped (v0.4.0, from a staging folder) | 18.6 / 21.8 Gb/s |
| PC → Mac | 2,000 small files (245 MiB) | data 0.16–0.20 s, finished in 0.08–0.09 s |
| PC → Mac | resume after a cut, 8 GiB | 2.73 GiB reused, 5.27 GiB sent, sha256 match |
| Mac → PC | `bench --reverse`, plain and encrypted | 10.18 Gb/s (Windows receive cap) |
| Mac → PC | `send` 8 GiB plain / `--encrypt` | 9.51 / 9.25–9.55 Gb/s |
| Mac → PC | 2,000 small files, rename | 1.29–1.37 s |
| Mac → PC | `--on-exist skip`, all 2,000 there | "nothing to send", 0.41 s |
| Mac loopback | `web` download 8 GiB with curl / 5 GiB folder zip | ~68 / ~18 Gb/s |

Tests: 120 (53 library, 26 app/CLI, 41 integration), run in CI on Linux,
Windows and macOS.

## v0.2.0 release check (2026-12-27)

The published v0.2.0 downloads (then named `usb4xfer-windows-amd64.exe`
and `usb4xfer-darwin-arm64`) on the same pair, the Mac freshly reinstalled
(macOS 27.3.1), after `setup` on the Mac (MTU 1500 → 9000). Every
transfer was checked by SHA-256 on the receiving side.

| Direction | Test | Result |
|---|---|---|
| PC → Mac | `bench` 16 GiB, plain / `--encrypt` | 21.4–24.1 / 23.8–24.7 Gb/s |
| PC → Mac | `send` 8 GiB, plain / `--encrypt` | 20.0–20.7 / 14.0 Gb/s (one encrypted run) |
| PC → Mac | 2,000 small files (240 MiB) | 1.42 s |
| PC → Mac | resume after killing the sender | 2.70 GiB reused, verified |
| Mac → PC | `bench` 16 GiB, plain / `--encrypt` | 10.0 / 9.9 Gb/s |
| Mac → PC | `send` 8 GiB, plain / `--encrypt` | 9.0–9.8 / 9.6 Gb/s |
| Mac → PC | 2,000 small files (240 MiB) | 1.90 s |
| Mac → PC | resume after killing the sender | 1.86 GiB reused, verified |
| PC → Mac | `web`: 4 GiB download on the Mac, to disk | 9.0 Gb/s (24.1 discarded) |
| Mac → PC | `web`: 4 GiB download on the PC, to disk | 8.9 Gb/s (10.2 discarded) |
| both | `web`: 2 GiB upload in one PUT | 8.9–9.7 Gb/s |

Also checked: pairing by hand with the 6-digit code, then `doctor` reports
"paired" on both sides; a fresh unpaired identity is refused ("not paired
with ..."); `--on-exist skip` sends nothing for identical files; browser
mode key handling (401 without or with a wrong key), ranges, resumed
downloads, folder and "all" zips, names with spaces and accents, " (1)"
names for uploads that exist, `../` refused; the share page rendered in
headless Chrome on Windows ("Connected over the USB4 cable").

Seen once and not reproduced in 92 further sends: the first `send` on the
Mac (to itself, over loopback) stopped with `No buffer space available (os
error 55)`; running it again resumed and finished. The cause is not known.
Since then `send` does that by itself (tested with made-up failures only; the
real one has not come back).

Not checked: clicking, drag and drop and uploads in a real browser window;
the Gatekeeper and SmartScreen warnings on a browser download; `setup` on a
PC without the firewall rules; the Intel Mac and Linux builds.

## Unpaired senders (2026-12-27)

Checked on Linux over loopback, not over the cable: the published v0.3.0
receiver and a `send` whose own pairing check was defeated by adding the
receiver to its `peers.json`. The receiver refused it ("this receiver is
not paired with the sender") and wrote no file. `tests/auth.rs` covers more
ways in: a paired identity without its key, a replayed handshake, no
authentication, on control and data connections.

Found on the way and fixed after v0.3.0: many pairing connections opened at
once each got a guess at the code, past the limit of 3.

## v0.3.1 release check (2026-12-27)

The published v0.3.1 files on the same pair over USB4, still paired from
v0.3.0. One run each.

| Direction | Test | Plain | `--encrypt` |
|---|---|---|---|
| PC → Mac | bench, 8 GiB | 24.5 Gb/s | 26.5 Gb/s |
| Mac → PC | bench, 8 GiB | 10.2 Gb/s | 10.2 Gb/s |
| PC → Mac | 4 GiB file | 22.9 Gb/s | 22.8 Gb/s |
| Mac → PC | 4 GiB file | 9.3 Gb/s | 9.5 Gb/s |

Both ways: `--on-exist skip` sent nothing, a send killed partway resumed
and verified, and a fresh unpaired identity was refused, by the sender's own
check. SHA-256 of the files received on the Mac matched; on the PC only
cablecopy's own verification was used. The network buffer retry never
triggered. Not tested over the cable: pairing with this version (the fix is
covered by `tests/auth.rs`), a direct Ethernet cable, the share page, the
Intel Mac and Linux builds.

## v0.3.0 release check (2026-12-27)

The published v0.3.0 files, built on the Mac (macOS, Linux) and the PC
(Windows), on the same pair over USB4. One run each.

| Direction | Test | Plain | `--encrypt` |
|---|---|---|---|
| PC → Mac | bench, 8 GiB | 24.9 Gb/s | 26.9 Gb/s |
| Mac → PC | bench, 8 GiB | 10.2 Gb/s | 10.2 Gb/s |
| PC → Mac | 4 GiB file | 23.5 Gb/s | 22.0 Gb/s |

SHA-256 of the received files matched. Both machines copied their usb4xfer
config folder on the first run and stayed paired, discovery (`peers`,
`--to auto`) worked, and `doctor` on the PC accepted the `usb4xfer*`
firewall rules. Not tested: a direct Ethernet cable, the share page with
this version, the Intel Mac and Linux builds.

## What works

- **`cablecopy app`**: the GUI, a page in the default browser served on
  127.0.0.1 (random port and token). Peers from discovery (OS, addresses,
  MTU, key, paired or not), pairing (show or enter a code), send with
  native file dialogs (osascript / WinForms / zenity or kdialog) or drag and
  drop (read through the page, no copy), progress, speed, encrypt, on-exist; receive
  in-process with recent transfers; the doctor checks; Share via browser
  (web mode, URL and key). `cablecopy` with no command opens it. Tried on the
  Mac against the PC over the cable (small2000 1.41 s, 8 GiB encrypted
  9.3 Gb/s, skip with nothing to send) and on the PC against the Mac (8 GiB
  18.6 Gb/s by path, 21.8 Gb/s staged).
- `serve`, `send`, `peers`, `bench`, `bench --reverse`, `doctor`, `setup`,
  `pair`, `web` on macOS (arm64) and Windows 11 (x64), one binary each, no
  installer. Linux (x86_64, aarch64; static musl) builds, with interface
  detection and `setup`; not yet tried on a Linux cable.
- Automatic discovery on the Thunderbolt link (`--to auto`): IPv6 link-local
  and IPv4 169.254, never picks our own receiver, pins IPv4 to the Thunderbolt
  interface.
- Parallel TCP streams, xxh3 per chunk plus a per-file digest; every run
  ended with "all files verified".
- **Pairing over the cable** (6-digit code, SPAKE2). Ed25519 authentication on every
  connection; receivers accept only paired senders unless `--open`. A running
  `serve` picks up pairings made in another window (re-reads
  `peers.json`). A wrong code is covered by tests (unit and over loopback:
  3 wrong codes close the window); not tried on the cable.
- **Encryption** (`--encrypt`, AES-256-GCM, 256 KiB records), both
  directions; a test flips one bit in the reverse stream and the run fails
  with "decryption failed".
- **Resume over the cable**: an interrupted 8 GiB PC → Mac send, sent again,
  reused 2.73 GiB and sent 5.27 GiB; sha256 matched.
- `--on-exist rename|skip|overwrite` on the receiver (collision rename and
  skip checked on the cable), and `send --on-exist` to ask for one
  (receivers take rename/skip; overwrite only if set up for it).
- `web`: browser mode for a computer without cablecopy (downloads with ranges,
  folders as streamed ZIP64, uploads, the cablecopy binaries to install).
- `setup`: Windows firewall rules (link-local peers only) and metric fix,
  one UAC prompt; Mac firewall/bridge/MTU, one password dialog; Linux
  module/link/MTU through pkexec or sudo, plus printed ufw/firewalld rules.
  `setup --dry-run` checked on the PC.
- CI on GitHub Actions: fmt, clippy `-D warnings`, tests on Ubuntu, Windows
  and macOS; release binaries as artifacts.

## Measured

Clean baseline, PC otherwise idle (the PC runs the commands):

| Direction | Test | Result |
|---|---|---|
| PC → Mac | `bench`, plain / `--encrypt` | 24.2–25.1 / 26.5 Gb/s |
| PC → Mac | 8 GiB file, plain / `--encrypt` | 19.7–22.4 / 24.1 Gb/s |
| Mac → PC | `bench --reverse`, plain and encrypted | 10.18 Gb/s (Windows receive cap) |
| PC → Mac | 2,000 small files (245 MiB), Mac log | data 0.16–0.20 s (10.5–13.0 Gb/s), finished in 0.08–0.09 s |

Send size per socket write, PC sending (Mac runs `bench --reverse`, 16 GiB,
old PC build with `--chunk` as the write size):

| Write size | Gb/s |
|---|---|
| 8 MiB (the old plain path) | 22.10, 23.26, 24.85 |
| 2 MiB | 25.12 |
| 1 MiB | 25.10, 25.31 |
| 512 KiB | 25.16 |
| 256 KiB | 24.89, 25.00 |
| `--encrypt` (256 KiB records) | 26.61 |

So plain writes now go out 1 MiB at a time (chunks stay 8 MiB). This
accounts for most of "encrypted is faster than plain"; the last ~1.3 Gb/s
is not explained yet (encrypted sends one contiguous buffer per record,
plain a header + payload `writev`). Mac → PC is capped at ~10.2 Gb/s by the
Windows receiver, with 8 MiB or 1 MiB writes alike (10.19–10.22 Gb/s);
the Mac's sending CPU is the same (sys 2.85 vs 3.05 s for 16 GiB). On Mac
loopback all sizes give 99–103 Gb/s.

Small files into Windows, fixed: the receiver writes files ≤ 8 MiB next to their
destination and renames within the folder. Mac → PC over the cable, 2,000
files (245 MiB), `--on-exist rename`, three runs: **1.30, 1.37, 1.29 s**
(receiver 2.41–2.58 Gb/s, setup 0.09–0.10 s), against 23 s before; the PC's
own loopback: 1.27–1.35 s, "finished in" 0.46–0.53 s (was 22 s). Mac → PC
8 GiB: 9.51 Gb/s plain, 9.25–9.55 encrypted (the Windows receive cap).
`--on-exist skip` with all 2,000 files already there: "nothing to send",
compared in 0.41 s on the PC (0.15 s Mac loopback). That time is reading and
hashing the 245 MiB on both sides, which is how "identical" is checked; it
is the "setup" the PC saw (0.19 s vs 0.05 s). PC → Mac with that change (PC ran
them): 8 GiB 21.8–22.5 Gb/s plain, 23.4 encrypted; `bench` 24.9 / 26.5.


## Known limits

- **Windows receive is capped at about 10 Gb/s.** The Windows USB4 P2P network
  driver has no RSS, so all receive processing lands on one core. This is the
  ceiling for every Mac → PC transfer (bench --reverse shows it without disks).
- **The Mac MTU must be 9000 for PC → Mac speed.** `cablecopy setup` sets it.
- **A Mac starts each share page download in small pieces** (`src/pace.rs`).
  Without that, some downloads to Windows over USB4 stayed at 1.3 MB/s: the
  PC's receive window never grew past 65,280 bytes, one 62 KB block filled it,
  and each block waited about 48 ms for its acknowledgement. Seen 2026-12-29
  with macOS's default socket options too. With a test server that sent small
  pieces: 0 of 12,000 downloads, against 17 of 12,000 without. This version
  over the real cable: 0 of 4,000 downloads of 4 MB took over a second, 5 of
  4,000 with v0.7.2 next to it. The median went from 8 to 12 ms; 1 GiB files
  are as fast as before. A smaller `TCP_MAXSEG` does not help, the blocks
  stay as large.
- Small files into Windows are bound by file creation/close cost (NTFS,
  Defender), not by the link.
- Encryption is off by default (`--encrypt`); authentication is on.
- Resume keeps partial files of > 8 MiB for 24 h in `.cablecopy-partial` inside
  the receiving folder; smaller files are sent again in full.
- A receiver that is killed (not a cut connection) can leave
  `name.cablecopy-part-*` temp files of small files in the destination folders.
- The app's receive switch uses port 46702 like `serve`: only one of them can
  receive at a time.
- Dropped files are read through the page (after v0.4.0): tried on Linux with
  Chrome (2 GiB sent, 5 GiB shared, sha256 match), not yet on the cable pair.
- The app closes an open file dialog when the page's connection closes
  (tab closed or reloaded); a page that stays open but is forgotten keeps
  the dialog until the 5-minute timeout.
- Browser share URLs are IPv4 (and the mDNS name); a PC with Tailscale needs
  `cablecopy setup` before its browser can reach them.
- Binaries are unsigned: Gatekeeper (`xattr -c`) and SmartScreen warnings.
- macOS can keep its 169.254.0.0/16 route on Wi-Fi. cablecopy pins its own
  sockets, but a browser on the Mac opening a PC's share page by IPv4
  address may not connect (`doctor` warns; the `.local` name uses IPv6).
- Senders whose duplicate session the receiver cancels only print "Broken
  pipe".
- Linux: builds and unit tests only (CI on Ubuntu); no Linux cable test yet.
  `ip link` MTU changes do not survive a reboot.

## Next

1. A native window or tray icon around the app, with a "receive these
   files?" prompt for unpaired senders.
2. Signed installers: a signed and notarized macOS .pkg, a signed Windows
   .msi/.exe, both running `setup` at install time (firewall rules,
   MTU 9000); then release downloads and auto-update.
3. Linux cable test (Thunderbolt networking on a Linux laptop).
4. Mac → PC above 10 Gb/s needs RSS in the Windows USB4 network driver;
   nothing to do on our side except keep the cap documented.
5. The last ~1.3 Gb/s between plain and encrypted PC → Mac sends.

## Compatibility with usb4xfer and tbxfer

cablecopy was named tbxfer before v0.2.0 and usb4xfer in v0.2.0 and v0.2.1.
The binary, crate, CI artifacts, config folder, firewall rules, staging
folder (`.cablecopy-partial`) and environment variables (`CABLECOPY_SOCKBUF`,
`CABLECOPY_IO_MAX`, `CABLECOPY_CONFIG_DIR`) use the new name. Kept for
compatibility:

- Config: the first run copies the config folder of a former name
  (`usb4xfer`, else `tbxfer`: identity.pk8, peers.json) to the `cablecopy`
  one, so existing pairings keep working. The old folder is left in place.
- `USB4XFER_*` and `TBXFER_*` environment variables are read when the
  `CABLECOPY_*` one is not set.
- A receiver moves partial files from `.usb4xfer-partial` and
  `.tbxfer-partial` into `.cablecopy-partial` when it starts, so they resume.
- `doctor` counts Windows firewall rules named `usb4xfer*` or `tbxfer*` as
  ours; `setup` replaces them with `cablecopy*` rules, and `setup --undo`
  removes all of them.
- Wire protocol unchanged (version 1): the Hello magic `TBXF`, the
  authentication and pairing labels and the beacon program id `"tbxfer"`
  keep the first name, because older builds only listen to that id and both
  sides must agree on the labels. cablecopy, usb4xfer and tbxfer machines
  transfer to and pair with each other.
