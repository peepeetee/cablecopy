# The app

`cablecopy app` (or `cablecopy` with no command, e.g. a double-click on Windows)
opens a window in your default browser, served only to this computer
(127.0.0.1, a random port and a random access token). It is in Chinese
when the browser prefers Chinese (any `zh` locale), else in English.

![cablecopy app: a paired Windows PC on the cable, an 8 GiB encrypted send in progress](app.png)

- **Share via browser** (the first tab): starts [browser mode](browser-mode.md)
  for a computer without cablecopy and shows the address to type there, and the
  key where one is asked (IPv4 addresses and the mDNS name; browsers cannot open
  IPv6 link-local addresses). With several computers plugged in there is one
  address for each, with its name and its own QR code. Choose or drop the files and folders to share; with
  none chosen it shares the receive folder. The list, uploads on or off, the key
  and what to do with an upload that is already here can be changed while
  sharing. Dropped items are shared while the window is open.
  "Easy addresses" gives each cable a short address such as
  `http://192.168.67.1`, as [`cablecopy web --dhcp`](browser-mode.md#the-same-address-every-time---dhcp)
  does. It is off at first and the choice is remembered. While it is on, you are
  asked for administrator approval each time sharing starts; without it, the
  usual addresses are used. Turning it on or off while sharing changes the
  addresses, which interrupts transfers in progress. `cablecopy app --dhcp-port
  NAME` limits it to one network port.
- **Machines on the cable**: every cablecopy receiver discovery finds, with its
  cable, OS, addresses, MTU (and a warning when it does not match), key, and
  whether it is paired with this machine. "Other address" sends anywhere.
  Computers on a cable without a cablecopy receiver are listed below, by name
  where they tell it.
- **Pairing**: show a 6-digit code here, or type the code the other machine
  shows.
- **Send**: "Choose files…" / "Choose folder…" open the system file dialog
  (osascript on macOS, Windows Forms through PowerShell on Windows, zenity or
  kdialog on Linux), so files go straight from disk. One dialog is open at a
  time; it closes by itself after 5 minutes, or when the page is closed or
  reloaded. Dropping files on the page works too, without a copy: a browser
  does not tell the app where they are, so the page reads them and passes them
  on while they are sent. Keep the window open until the send is done. If it is
  closed, drop the same files again: parts of large files that already arrived
  are not sent twice. Progress, speed and the result of each send, an encrypt
  switch, and what to do when the item is already there.
- **Receive**: a switch that runs the receiver inside the app (the same as
  `cablecopy serve`, on port 46702, so stop a running `serve` first), the
  folder, whether unpaired machines may send, and the recent transfers.
- **Doctor**: runs `cablecopy doctor` and shows the checks.

`cablecopy app --receive` starts receiving at once; `--no-browser` only prints
the address; `--dir` sets the receive folder.
