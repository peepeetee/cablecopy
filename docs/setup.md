# Setup

## Mac

1. System Settings → Network: there should be a **Thunderbolt Bridge** service.
   If not: "…" menu → Add Service → Interface: Thunderbolt Bridge.
2. Leave it on "Using DHCP" (it self-assigns a 169.254 address once the cable is
   in and the other side answers).
3. Plug the cable. `cablecopy interfaces` should show `bridge0` as `up` with an
   address.
4. If the application firewall is on, allow incoming connections for cablecopy when
   macOS asks.

Note: there is a user report that Mac → Windows IP over Thunderbolt broke on
macOS 26.2. `cablecopy doctor` prints the macOS version and this warning.

## Windows 11

1. Plug the cable. Open `ncpa.cpl` (Network Connections): a new adapter
   described as **USB4 P2P Network Adapter** or **Thunderbolt Networking**
   should appear. If not, check Device Manager → Network adapters and update the
   USB4 / Thunderbolt driver from the laptop vendor.
2. Wait until it shows a `169.254.x.x` address (`ipconfig`; can take a minute).
3. Run **`cablecopy setup`** once. It shows one UAC prompt, then adds inbound
   firewall rules for TCP 46702, UDP 46703 and TCP 46704-46713 (`cablecopy web`; also 80 and any port you choose, only for this program) that
   accept **only the other end of a cable** (169.254.0.0/16, fe80::/10, and the few
   addresses `web --dhcp` gives out), and marks the USB4 network as Private.
   If another interface (Tailscale, a VPN) claims 169.254.0.0/16 with a
   better metric, it also sets the IPv4 interface metric of the cable's adapter to 1
   (and, if that is still not enough, the metric of its 169.254.0.0/16 route
   to 0) in the same elevated run, so browsers (`cablecopy web`) and other
   programs that cannot pin their sockets reach the peer over the cable;
   `--keep-metric` leaves it alone.
   Firewall rules that block cablecopy are turned off. `--dry-run` shows the exact
   PowerShell it would run; for `--undo` see [Undo](#undo). The manual equivalent, in an admin PowerShell:

   ```powershell
   New-NetFirewallRule -DisplayName cablecopy -Direction Inbound -Protocol TCP -LocalPort 46702 -RemoteAddress 169.254.0.0/16,fe80::/10,192.168.67.0/27,172.16.67.0/27,10.67.67.0/27 -Action Allow
   New-NetFirewallRule -DisplayName cablecopy-discovery -Direction Inbound -Protocol UDP -LocalPort 46703 -RemoteAddress 169.254.0.0/16,fe80::/10,192.168.67.0/27,172.16.67.0/27,10.67.67.0/27 -Action Allow
   New-NetFirewallRule -DisplayName cablecopy-web -Direction Inbound -Protocol TCP -LocalPort 46704-46713 -RemoteAddress 169.254.0.0/16,fe80::/10,192.168.67.0/27,172.16.67.0/27,10.67.67.0/27 -Action Allow
   New-NetFirewallRule -DisplayName cablecopy-web-80 -Direction Inbound -Protocol TCP -LocalPort 80 -Program C:\path\to\cablecopy.exe -RemoteAddress 169.254.0.0/16,fe80::/10,192.168.67.0/27,172.16.67.0/27,10.67.67.0/27 -Action Allow
   New-NetFirewallRule -DisplayName cablecopy-web-any-port -Direction Inbound -Protocol TCP -LocalPort Any -Program C:\path\to\cablecopy.exe -RemoteAddress 169.254.0.0/16,fe80::/10,192.168.67.0/27,172.16.67.0/27,10.67.67.0/27 -Action Allow
   ```

## Linux

The kernel's `thunderbolt-net` driver gives an interface named
`thunderbolt0` once the cable is in and the other machine has Thunderbolt
networking on. cablecopy recognises it by name, by its driver
(`/sys/class/net/*/device/driver` → `thunderbolt-net`) or by its bus
(`device/subsystem` → `thunderbolt`), so a renamed interface is found too.
A wired interface with only link-local addresses counts as a direct cable
(see Ethernet cable below).

`cablecopy setup` loads the module if needed (`modprobe thunderbolt-net`),
brings the link up and sets MTU 9000 (`ip link set dev thunderbolt0 mtu
9000`), with one pkexec (desktop) or sudo prompt; `--dry-run` shows the commands. It does not touch the firewall, but prints
the rules: for ufw, `sudo ufw allow from 169.254.0.0/16 to any port 46702
proto tcp` (and UDP 46703, TCP 46704:46713, and the same for fe80::/10); for
firewalld, `sudo firewall-cmd --permanent --zone=trusted
--add-interface=thunderbolt0 && sudo firewall-cmd --reload`. If the link
has no 169.254 address (IPv6 link-local works without one), it prints a
NetworkManager command for a link-local profile. `ip link` MTU changes do
not survive a reboot; the NetworkManager profile (`ethernet.mtu 9000`) does.

## Ethernet cable

Tried between two Windows computers: finding each other, names, `web --dhcp` and opening the share page.
No file transfers over a real Ethernet cable yet.

Join the two computers with one Ethernet cable, with no router or switch in
between. Any cable works: ports made in the last twenty years cross over by
themselves. A USB or Thunderbolt Ethernet adapter counts as a port.

1. Leave both ports on automatic addressing (DHCP). No server answers on a
   bare cable, so after up to a minute macOS and Windows give themselves a
   `169.254.x.x` address. On Linux with NetworkManager, set the wired
   connection's IPv4 method to "Link-Local Only"
   (`nmcli connection modify NAME ipv4.method link-local`).
2. `cablecopy interfaces` marks the port `DC` (direct cable). `cablecopy
   doctor` checks the rest.
3. On Windows, run `cablecopy setup` once for the firewall rules. They only
   accept the other end of a cable, whatever the adapter.

cablecopy treats a wired port as a direct cable only while every address on
it is link-local (169.254.0.0/16, fe80::/10) or given out by `web --dhcp`. A port on a home or office
network has an address from DHCP or from the router (IPv6 included) and is
left alone: `interfaces` says "not a direct cable: on a network". `serve
--any` or `--bind` still listen anywhere you tell them to.

What this cannot tell apart: a switch with no DHCP server and no router,
joining a few machines that all gave themselves addresses, looks like one
cable. Receivers still only accept paired senders, but the share page asks for
no key there: use `cablecopy web --with-key`, and keep `serve --open` for a
cable you can see both ends of.

The port can be used next to a USB4 cable to another computer; cablecopy keeps the
two apart.

To always have the same address, start `cablecopy web --dhcp`:
[browser-mode.md](browser-mode.md#the-same-address-every-time---dhcp).

`setup` does not raise the MTU of an Ethernet port. 1500 is fine up to
about 10 Gb/s.

## MTU and firewall on macOS

On macOS, `cablecopy setup` checks the application firewall, the Thunderbolt
Bridge service and the bridge MTU, and fixes them through the standard admin
password dialog, but only if something needs changing. The MTU is raised to
9000 by default (`networksetup -setMTU bridge0 9000`, kept across reboots; the
bridge passes it to its member ports). That took PC → Mac from ~5 to ~16–18
Gb/s. `--mtu N` picks another value (macOS accepts 1280–65518; values above
9000 print a warning, as they are untested with a Windows peer), `--keep-mtu`
leaves it alone.

## Undo

`cablecopy setup` stores each setting before it changes it, and `cablecopy
setup --undo` puts exactly that back:

- Windows: the network profile (Public or Private), the interface and route
  metrics, and the firewall rules that blocked cablecopy. cablecopy's own rules
  are removed. Stored in the registry under `HKLM\SOFTWARE\cablecopy\setup`.
- macOS: the MTU, the firewall entry, and the Thunderbolt Bridge service (removed
  if setup made it, off if it was off). Stored in
  `/Library/Application Support/cablecopy/setup.json`.
- Linux: the MTU, the link (down if it was down) and the driver (unloaded if
  setup loaded it). Stored in `/run/cablecopy/setup.json`; a restart clears both
  the changes and the file.

A setting you changed yourself after setup is left alone. Running setup again
keeps the first stored values. On Windows, undo with the cable plugged in: if the
adapter is not there, its settings stay stored, and undo says to run it again.

v0.7.2 and older stored nothing. If one of those ran setup, `--undo` uses the
defaults: MTU 1500 and automatic metrics. The network profile stays Private, with
the command to make it Public. Firewall rules that those versions deleted
cannot be brought back.
