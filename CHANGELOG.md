# Changes

## Unreleased

- Sharing from a Mac to a Windows PC over USB4 / Thunderbolt: a download from the share page no longer crawls at about 1.3 MB/s now and then (about 1 in 250 downloads in a two-hour test). The Mac now starts each download in small pieces. No change on Windows and Linux.

## v0.8.0

- `cablecopy setup --undo` puts back the exact earlier settings instead of the defaults: MTU, metrics, and now also the network profile on Windows, the Thunderbolt Bridge service and firewall entry on macOS, and the link and driver on Linux. A setting you changed after setup is left alone.
- On Windows, `cablecopy setup` turns off firewall rules that block this program instead of deleting them, and `--undo` turns them on again.
- What v0.7.2 or older changed was not stored, so `--undo` still uses the defaults for that.
- No protocol change: v0.8.0 works with v0.7.x, v0.6.x and older machines, down to v0.2.x.

## v0.7.2

- Share page: the download command for Windows and the one for Mac and Linux are both shown, this computer's first. Before, only the one for the computer that opened the page was there.
- Share page: the PowerShell command no longer stops with "(404) Not Found" at a file or folder whose name ends with a dot, such as a Mac folder `Acme Inc.`. Windows PowerShell 5.1 drops that dot from an address.
- No protocol change: v0.7.2 works with v0.7.x, v0.6.x and older machines, down to v0.2.x.

## v0.7.1

- Share page: files with `:` or `\` in the name, or a line break as in the `Icon` files macOS makes, can be downloaded one by one and as a selection. Before, the page listed them but answered "not found", and the PowerShell command stopped there.
- Share page: a .zip or the PowerShell command on Windows replaces what Windows does not allow in a name (`a:b.txt` becomes `a_b.txt`). Before, one such name could make Windows unpack nothing at all from the .zip.
- Share page: a file whose name the sharing computer cannot store is now saved under a changed name, and the page says so. Before, the upload was refused.
- Files unpacked from a .zip have the right time in programs that read only the zip format's own time, such as `Expand-Archive`. It was off by the time zone.
- Share page on phones: a long upload folder no longer makes the page scroll sideways, and the header has its space above and below again in narrow windows.
- On a Mac with a recent macOS (seen on 27.3), `interfaces`, `doctor` and the app list a paired computer on the cable again. macOS hides it from cablecopy in the system's list of computers, so cablecopy now asks for paired computers by name. An unpaired computer that answers no question may still be missing.
- No protocol change: v0.7.1 works with v0.7.0, v0.6.x and older machines, down to v0.2.x.

## v0.7.0

- Share page: one large choice between loose files and one .zip, at the top of the page. The same choice opens for a folder and for selected items, so a selection can now be fetched with a command too. The page remembers it.
- Share page: the command is one short line, and shows two progress bars: the whole download, with speed and time left, and the current file.
- Share page: the other computer chooses where to save. The command for loose files opens the system's folder window (Windows, macOS, and Linux with zenity or kdialog). Untick "Ask where to save" for the folder the terminal is in, as before. For a .zip, the page says how to choose the folder in the browser.
- The app has an "Easy addresses" switch on "Share via browser": the same as `cablecopy web --dhcp`, so the address to open is `http://192.168.67.1` (or the next free range) instead of `169.254.x.x`. It is off at first and remembered. While it is on, you are asked for administrator approval each time sharing starts; if you decline, the usual addresses are used. It can be changed while sharing, which interrupts transfers in progress.
- Sharing via browser no longer stops with "port 46704 is in use": the app and `cablecopy web` take the next free port, up to 46713. The addresses, the QR codes and the copy-paste command have the port that is used.
- The app has a "Port" field to choose the port yourself, also while sharing. It is kept until the app is closed. A chosen port that is taken is refused with a message, not replaced; `cablecopy web --port` does the same now.
- On Windows, run `cablecopy setup` again: its firewall rules now cover ports 46704 to 46713, and any other port you choose for this program (cable only, as before). Until then the app and `cablecopy web` say so when the firewall may block the port.
- On Windows, `cablecopy setup` also removes firewall rules that block this program. Windows adds them when its firewall question is closed, and they win over the rules that allow.
- Two share pages on one computer, both with a key, no longer sign each other's visitors out.
- A computer whose address just changed (as when `--dhcp` starts) is no longer named twice.
- `--dhcp`: when it uses another range than `192.168.67.x`, it says that the range is in use, not that one address.
- The short command runs a small script that the sharing computer sends over plain `http`. That is fine on a direct cable; on a shared network, somebody could change it on the way.
- No protocol change: v0.7.0 works with v0.6.x and older machines, down to v0.2.x.

## v0.6.0

- Several computers at once: with one on Ethernet and one on Thunderbolt (or two of either), each is now reached on its own cable. Before, both cables looked the same (`169.254.x.x`), so a page or a transfer could go to the wrong one.
- cablecopy shows the name of every computer on a cable, also when it does not run cablecopy: in the app, in `cablecopy web`, `interfaces` and `doctor`. A computer whose firewall or settings hide its name is shown by its address.
- The app and `cablecopy web` show one address for each cable, with the name of the computer it is for. The app has a QR code for each.
- `cablecopy send` asks which computer when it finds more than one. In a script it stops with the list, as before.
- `cablecopy doctor` lists the computers on each cable and tests every receiver it hears. On Windows, its VPN check names the cable it is about.
- `cablecopy web --dhcp` (new, optional): on a direct cable, the address to open is always `http://192.168.67.1` and the other computer needs no setup. With several cables, each gets its own range of addresses. cablecopy gives out addresses only while it shares, only on those ports and only if no DHCP server is there. Asks for administrator rights. See docs/browser-mode.md.
- On Windows, the firewall rules of `cablecopy setup` also accept the addresses `--dhcp` gives out (three blocks of 32 addresses). Run `cablecopy setup` again to get them.
- The app, the share page and its key page are in Chinese for every Chinese locale (`zh-TW`, `zh-HK`, `zh-CN`, `zh`, ...), and in English for the others. The terminal commands stay in English.
- Not solved: a browser on the computer with several cables, opening a page that one of the others shares. Its `169.254` address may go to the wrong cable, because a browser cannot choose one. Start `cablecopy web --dhcp` on the computer with the cables, or share from there.
- No protocol change: v0.6.0 works with v0.5.x, v0.4.x, v0.3.x and v0.2.x machines.

## v0.5.0

- Share page: folders can be downloaded without a .zip, right from the top of the page: with a command to paste on the other computer, which keeps the subfolders (PowerShell on Windows, `curl` and `tar` elsewhere), or file by file.
- Share page: a shared folder is listed itself, also when it is the only one. Before, the page opened straight into its contents.
- The app no longer copies dropped files to a staging folder. They are read from where they are while they are sent. Keep the app window open until a send of dropped files is done; files picked with the buttons do not need it.
- The app opens on "Share via browser". It shares the files and folders you choose or drop there, not only the receive folder, and the list can be changed while sharing.
- "Share via browser" can turn uploads off, ask for a key, choose what happens to an upload that is already there, and shows transfers with their speed.
- Share page: opening this computer's name (`http://my-laptop.local`) over a direct cable no longer asks for a key when the browser uses IPv6. The printed `169.254` address was not affected.
- No protocol change: v0.5.0 works with v0.4.x, v0.3.x and v0.2.x machines.

## v0.4.0

- Share page: an address that is easy to type, such as `http://169.254.10.1`. No `?k=` part, and no port where port 80 can be used. On Windows, run `cablecopy setup` once for that.
- Share page: no key on a direct cable. `cablecopy web --with-key` asks for one. Other networks (`--any`, `--bind`, a port with a routable address) always ask. The app's "Share via browser" does the same.
- The key is now 4 digits (was 6 letters and digits) and stops working after 10 different wrong tries.
- A test that depended on timing no longer fails on slow machines.
- No protocol change: v0.4.0 works with v0.3.x and v0.2.x machines.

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
