# Security

**Pairing.** Each machine makes an Ed25519 identity on first use, kept in
its config folder (`~/Library/Application Support/cablecopy` on macOS,
`%APPDATA%\cablecopy` on Windows, `~/.config/cablecopy` on Linux;
`CABLECOPY_CONFIG_DIR` overrides; a `usb4xfer` or `tbxfer` folder of a former name is
copied on first use). `cablecopy pair` on one machine shows a 6-digit
code; `cablecopy pair --to auto` on the other asks for it. The code goes
through SPAKE2 (a password-authenticated key exchange: someone watching the
cable learns nothing about the code, and someone actively attacking gets one
guess per attempt; the pairing stops after 3 wrong codes, however many
connections try at once), and the resulting
key authenticates both identities, which each side stores in `peers.json`.
`cablecopy pair --list` shows the key fingerprints to compare;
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

`cablecopy app` listens on 127.0.0.1 only. Its page carries no secrets; every
API call needs the random token from the address the app opened (kept in
the `#t=` part, which browsers do not send to servers or in `Referer`), and
requests whose `Host` or `Origin` is not 127.0.0.1/localhost on its port
are refused (DNS rebinding). The page may read files dropped on it, and only those, until it is closed. Any program running as you on the same
computer could still talk to it, as it could run cablecopy itself.

`cablecopy web` is separate: plain HTTP, meant for the direct cable only.
There it asks for no key, so anyone using the computer at the other end can
download the shared files and upload; `--with-key` asks for one. Over anything
else (`--any`, `--bind`, a port with a routable address) it always asks. The
4-digit key allows ten wrong tries. An address from `web --dhcp` counts as a
direct cable only while the cablecopy that gave it out confirms it. Without a key the page answers only when
asked for by IP address or `.local` name, so that a web site cannot read it
through the other computer's browser (DNS rebinding). Do not run `serve --any --open` on a shared
network.

**Which interfaces.** cablecopy listens only on cable links: interfaces the
system names as Thunderbolt/USB4, and wired interfaces whose every address
is link-local (a direct Ethernet cable; [setup.md](setup.md#ethernet-cable)
says how that is decided and where it can be wrong). Wi-Fi, VPNs and ports
with an address from DHCP or a router are not used unless you pass `--any`
or `--bind`.

**`web --dhcp`.** A second process runs with administrator rights while
sharing. It takes no commands from the first one: its settings are fixed at the
start, and it ends when the first one does. It parses DHCP messages from the
cables, adds and removes one address on each, and on Windows one group of firewall rules
(`cablecopy-dhcp`: this program, those ports). Only one device on each cable gets an address.

**Names.** The names shown for computers on a cable are what those computers
say about themselves. They are for display only: who may send is decided by
pairing, never by name.

Other known PoC limits: symlinks and special files are skipped by the sender;
a pre-existing symlink inside the destination folder is followed.
