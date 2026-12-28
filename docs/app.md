# The app

`cablecopy app` (or `cablecopy` with no command, e.g. a double-click on Windows)
opens a window in your default browser, served only to this computer
(127.0.0.1, a random port and a random access token). 

![cablecopy app: a paired Windows PC on the cable, an 8 GiB encrypted send in progress](app.png)

- **Machines on the cable**: every cablecopy receiver discovery finds, with its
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
  `cablecopy serve`, on port 46702, so stop a running `serve` first), the
  folder, whether unpaired machines may send, and the recent transfers.
- **Doctor**: runs `cablecopy doctor` and shows the checks.
- **Share via browser**: starts [browser mode](browser-mode.md) for a computer without
  cablecopy and shows the address to type there, and the key where one is asked (IPv4 addresses
  and the mDNS name; browsers cannot open IPv6 link-local addresses).

`cablecopy app --receive` starts receiving at once; `--no-browser` only prints
the address; `--dir` sets the receive folder.
