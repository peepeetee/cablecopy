# Changes

## v0.3.1

- Security: the limit of 3 wrong pairing codes now also holds for connections opened at the same time. Before, a machine on the cable could open many connections while `cablecopy pair` was waiting and get one guess at the 6-digit code on each.
- The receiver reads at most 16 KiB from a sender that has not authenticated yet (was 256 MiB).
- New tests: a sender that skips its own pairing check is refused by the receiver, on every connection type, and nothing is written.
- `send` (and the app) resumes by itself when the system runs out of network buffers ("No buffer space available", seen once on a Mac), up to 5 times.
- No protocol change: v0.3.1 works with v0.3.0 and v0.2.x machines.

## v0.3.0

- Renamed from usb4xfer to cablecopy. The config folder, pairings, partial files, `USB4XFER_*` variables and firewall rules of usb4xfer (and tbxfer) carry over. On Windows, run `cablecopy setup` once to rename the firewall rules.
- Direct Ethernet cable: a wired port whose addresses are all link-local is used like the USB4 link (`DC` in `cablecopy interfaces`). A port on a network with DHCP or a router is not. Not tested on real hardware yet.
- A wired port with a 169.254 address next to a routable one (for example on an IPv6-only network) is no longer used.
- Two more tests that depended on timing wait instead.
- No protocol change: v0.3.0 works with v0.2.x machines.

## v0.2.1

- Share page: the key page fits a phone screen.
- Share page: "Get usb4xfer" says when none of the offered builds runs on the visitor's system and points to the releases page.
- A test that depended on timing no longer fails on slow machines.
- No protocol change: v0.2.1 and v0.2.0 machines work with each other.

## v0.2.0

First release. Renamed from tbxfer.
