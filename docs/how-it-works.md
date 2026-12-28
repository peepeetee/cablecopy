# How it works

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
  512 KiB–2 MiB (`CABLECOPY_IO_MAX` overrides the size, for measuring).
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
  `.cablecopy-partial/<id>.part` for multi-chunk files on 8 threads (empty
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

- Several cables: they all use 169.254.0.0/16, so an address does not say
  which cable it is on. A receiver is tried on the cable its beacons arrived on, a
  typed address on every cable. Outgoing connections are tied to that interface
  (`src/connect.rs`), and answers of the share page and the receiver go back
  through the cable they came from: on Linux the listeners are tied to it, on
  Windows the system does that by itself; on macOS it is left to the system
  and not tested with two cables.
- Names: `src/neighbors.rs` takes the addresses on each cable from the system's
  neighbor table, mDNS, a ping to `ff02::1` and a question for each paired
  computer by name, and asks each one for its
  name (mDNS, LLMNR, NetBIOS, the system's resolver; packets in
  `src/names.rs`). Nothing is asked on other networks.

Source layout: `src/proto.rs` (framing), `src/plan.rs` (chunk planning),
`src/sanitize.rs` (path safety), `src/server.rs` / `src/client.rs` (receiver /
sender), `src/connect.rs` (interface-pinned connects, happy eyeballs),
`src/netif/` (interface detection per OS), `src/discovery.rs`,
`src/neighbors.rs` + `src/names.rs` (names of the computers on the cables),
`src/dhcp.rs` + `src/cabledhcp.rs` + `src/dhcpcli.rs` (`web --dhcp`: messages,
the elevated process, the command),
`src/tarstream.rs` / `src/zipstream.rs` (folders as one stream),
`src/dropped.rs` (files dropped on the app page, read through the page),
`src/main.rs` + `src/doctor.rs` (CLI), `tests/loopback.rs` (integration tests).

## Why IP over Thunderbolt?

There is no supported raw Thunderbolt host-to-host API on macOS — Apple's
developer support points to **Thunderbolt IP networking** as the only supported
path. Windows 11 ships a matching driver: a USB4/Thunderbolt **P2P network
adapter** (`USB4\USB4NET`, shown as "USB4 P2P Network Adapter" or Intel
"Thunderbolt Networking"). Plug a cable between the two machines and both get a
point-to-point Ethernet-like link with self-assigned `169.254.x.x` (and
`fe80::` IPv6) addresses.

cablecopy is a transfer tool tuned for that link: it finds the Thunderbolt
interface, binds only to it, discovers the peer automatically, and pushes files
over parallel TCP streams, verifying every chunk.
