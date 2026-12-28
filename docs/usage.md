# Usage

```sh
cablecopy app                   # the app, in the browser (also: cablecopy with no command)
cablecopy interfaces            # list interfaces; TB = Thunderbolt/USB4, DC = direct cable (Ethernet)
cablecopy doctor                # check link, address, peer, firewall
cablecopy setup                 # firewall rules + network profile (one admin prompt)
cablecopy version               # version and the git commit it was built from

# once: pair the two machines
cablecopy pair                  # on one: shows a 6-digit code (or `cablecopy serve --pair`)
cablecopy pair --to auto        # on the other: type the code
cablecopy pair --list           # this machine's key and its paired machines

# on the receiving machine
cablecopy serve                 # saves into ~/Downloads/cablecopy (Windows: %USERPROFILE%\Downloads\cablecopy)
cablecopy serve --dir D:\incoming --port 46702

# on the sending machine
cablecopy peers                 # who is serving on the link?
cablecopy send ~/Movies/project ~/notes.txt          # --to auto (discovery) is the default
cablecopy send big.iso --to 169.254.20.7
cablecopy send big.iso --to 'fe80::1c2b:3aff:fe4d:5e6f%bridge0'   # IPv6 link-local needs %zone
cablecopy bench --to auto --size 16GiB                # memory-to-memory, no disk
cablecopy bench --reverse --size 16GiB                # the other machine sends (iperf3 -R)
cablecopy send secret.zip --encrypt                   # AES-256-GCM (paired machines)
```

Flags: `serve [--dir DIR] [--port 46702] [--any] [--bind ADDR] [--on-exist rename|skip|overwrite] [--sender-on-exist safe|all|never] [--open] [--pair] [--no-beacon]`,
`send PATH... [--to HOST|auto] [--streams 2] [--chunk 8MiB] [--encrypt] [--on-exist rename|skip|overwrite]`,
`bench [--to HOST|auto] [--size 8GiB] [--streams 2] [--chunk 8MiB] [--reverse] [--encrypt]`,
`pair [--to HOST|auto] [--code CODE] [--list] [--forget NAME]`,
`doctor [--to HOST|auto] [--port 46702]`,
`setup [--dry-run] [--undo] [--mtu 9000 | --keep-mtu] [--keep-metric]`,
`web [PATH...] [--port PORT] [--upload-dir DIR] [--no-upload] [--on-exist rename|skip|overwrite] [--with-key] [--key KEY] [--any] [--bind ADDR] [--dhcp[=ADDRESS]] [--dhcp-port NAME]...` (no key is asked on a direct cable; `--with-key` asks for a new 4-digit one, `--key` for yours).
`cablecopy --help` lists everything.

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
  `.cablecopy-partial` in the destination (hidden on Windows too), where they
  can be resumed; smaller files are written next to their destination as
  `name.cablecopy-part-<session>`, because moving thousands of small files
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
- If the sending computer runs out of network buffers (`No buffer space
  available`), `send` waits a moment, starts the transfer again and resumes,
  up to 5 times, and says so in its summary.
- `bench` vs `send` separates link speed from disk speed. `bench --reverse`
  has the receiver send, so one machine measures both directions; receivers
  older than this feature are detected from their hello and refused with a
  clear message.
- Progress: an updating line on a terminal; plain `progress:` lines every 5 s
  when stderr is a log or pipe.
- With receivers on several computers, `--to auto` asks which one; without a
  terminal it stops and lists them (`--to ADDRESS`). A typed address is
  tried on every cable.
- `--to auto` never picks a receiver running on this machine (recognised by
  its beacons coming from one of our own addresses); use `--to 127.0.0.1` to
  test locally.
- Socket buffers: 4 MiB SO_SNDBUF/SO_RCVBUF by default; `CABLECOPY_SOCKBUF=8MiB`
  (or `0` for the OS autotuning) overrides it for experiments.
- Addresses: with `--to auto` every address the peer's beacons came from is
  tried, scoped IPv6 link-local first, then IPv4, 250 ms apart (happy
  eyeballs). IPv4 sockets are pinned to the Thunderbolt interface (IP_BOUND_IF
  on macOS; IP_UNICAST_IF plus a source bind on Windows), because a VPN such
  as Tailscale, or Wi-Fi on macOS, may hold a 169.254.0.0/16 route that would
  otherwise win. `doctor` reports such routes.
- Ports: TCP 46702 for transfers, UDP 46703 for discovery, TCP 46704 for
  `cablecopy web`, or the next free one up to 46713 (and TCP 80 where it can be had). `web --dhcp` also uses UDP 67, 68 and 46705. The first three are unassigned
  in the IANA registry and below the 49152–65535 range that macOS and Windows
  use for outgoing connections. Change with `--port`.
