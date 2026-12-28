# Browser mode: the other computer has no cablecopy

`cablecopy web` serves a web page on the Thunderbolt link, so a computer without
cablecopy can download and upload with any browser (Safari, Chrome, Edge,
Firefox):

```sh
cablecopy web ~/Movies/project ~/notes.txt   # offer these; uploads go to ~/Downloads/cablecopy
cablecopy web                                # offer the upload folder itself
cablecopy web big.iso --no-upload            # download only
```

It prints what to type on the other computer:

```
  On the other computer, open this in a browser:

      http://169.254.10.1
      http://my-laptop.local   (the same by name)

  If it does not load, add :46704 to the end of the address.

  No key is needed on a direct cable (--with-key asks for one).
```

With several computers plugged in, there is one address for each cable, with
the name of the computer on it:

```
  Open this in a browser on the other computers. Each has its own address:

    Thunderbolt: MacBook-Pro
      http://169.254.151.134

    Ethernet: office-pc
      http://169.254.20.1
```

The names come from the other computers themselves (mDNS, NetBIOS, LLMNR), which
need no cablecopy for that. One that does not answer, for example because of its
firewall, is shown by its address. The other way round, a browser on the
computer with several cables may not reach a page that one of the others shares:
all cables use `169.254` addresses and a browser cannot choose one. Share from
the computer with the cables, or start `--dhcp` there.

## The same address every time: `--dhcp`

```sh
cablecopy web ~/Movies/project --dhcp        # the other computer opens http://192.168.67.1
```

Without it, both computers give themselves a `169.254` address, which can take
up to a minute and differs between computers. With `--dhcp` this computer is
`192.168.67.1`, and a small DHCP server gives the other one `192.168.67.2`. The
other computer needs no cablecopy and no setup, only automatic addressing,
which is the default. Tried on real cables from one Windows PC, with a Mac on
USB4 and a Windows laptop on Ethernet at once; started on macOS and Linux only
on virtual cables. In [the app](app.md), it is the "Easy addresses" switch.

- **Administrator rights.** cablecopy asks once at each start. A second
  process does the part that needs them and ends with sharing.
- **Which address.** `192.168.67.1`; if this computer already uses that range,
  `172.16.67.1`, then `10.67.67.1`; if all three are taken, no DHCP and the
  usual `169.254` address. `--dhcp=192.168.5.1` sets your own, and stops if it
  is taken. cablecopy cannot see the networks of the other computer: if the
  page does not load there, try your own address.
- **Not on a network.** A second DHCP server can cut other devices off, so
  cablecopy looks for one before it starts, again before its first answer and
  every 10 seconds after that. It stops on that port if one answers, if the port
  gets an address from a network, or if more than one other device asks for an
  address there.
  Plug the cable in again to have it look anew.
- **Nothing is left behind.** The port keeps its automatic settings; it only
  gets one more address, which is never stored. It is removed when sharing
  stops, also after a crash or a closed window, and by a restart at the latest.
  The other computer returns to its own settings within two minutes.
- **Its internet keeps working.** It is told no router and no name server, so
  it goes on using its Wi-Fi.
- **Which port.** Every one with a cable and no network. `--dhcp-port NAME`
  picks one (names as in `cablecopy interfaces`); repeat it for more.
- **Several cables.** Each has its own addresses: `192.168.67.1` on the first,
  `172.16.67.1` on the second, then `10.67.67.1`, `192.168.67.5` and so on. The
  addresses are printed with the name of the computer on each cable. Two
  computers on different cables do not reach each other through this one.
- **On Windows, the `169.254` address of the port goes away** while `--dhcp` runs
  (Windows drops it when a port gets another address). Until the other computer
  has its new address, only IPv6 and the `.local` name reach this one.
- **Already plugged in?** If the other computer does not connect within a few
  seconds, unplug the cable and plug it in again: after a minute without an
  answer computers only ask every few minutes.
- **On both computers.** The first to start gives out the addresses; if both
  start together, they agree on one. A computer with several cables always does
  it for all of them. Each can open the other's page.

| Light | Dark |
| --- | --- |
| ![The share page in light mode: a folder list with thumbnails, sizes and dates](web-light-desktop.png) | ![The share page in dark mode](web-dark-desktop.png) |
| ![On a phone: two photos selected for one .zip](web-light-phone.png) | ![On a phone, dark mode](web-dark-phone.png) |

![Uploads: four files, two sending at once, with speed and time left](web-upload.png)

| Preview | Key page |
| --- | --- |
| ![An image preview, with previous/next and download](web-preview.png) | ![The key page on a phone, dark mode](web-key.png) |

The page (`src/web/`: HTML, CSS and script compiled into the binary, no
external assets) follows the system's light or dark mode and works at phone
width:

- **Browse** subfolders without reloading (the back button works), sort by
  name, size or date, filter with `/`, move with the arrow keys and select
  with space. The list refreshes by itself every few seconds when files
  change, keeping the selection and the scroll position.
- **Loose files or one .zip**: the choice at the top of the page, for everything
  in the folder shown. The download button of a folder, and of a selection,
  opens the same choice. The page remembers it.
  - *Loose files* are fetched with a command to run on the other computer:
    `irm http://169.254.10.1/ps/Photos | iex` in PowerShell on Windows,
    `curl -fsS http://169.254.10.1/sh/Photos | sh` on Mac and Linux. The page
    shows both, the one for the visitor's system first. It opens the
    system's folder window to ask where to save, then shows two progress
    bars: the whole download, with the speed and the time left, and the file it
    is at. With "Ask where
    to save" unticked, or on Linux without zenity and kdialog, it saves into
    the folder the terminal is in. Subfolders are kept, no space for an archive
    is needed, and other files of the same name are replaced. On Windows, run
    again, it skips the files it has finished; elsewhere it starts over. Or the
    page downloads the files one by one, without the subfolders.
  - The command runs a short script (`src/web/get.ps1`, `get.sh`) that comes
    over plain HTTP, like the page itself. On a direct cable only the other
    computer can send it. On a shared network somebody there could change it on
    the way; `curl -f 'http://ADDRESS/t/Photos' | tar -xf -` runs nothing.
  - *One .zip* has an exact `Content-Length`, so the browser shows its progress.
  - `?n=NAME` (repeated) picks items in a folder: `/z/Photos?n=a&n=b`, and the
    same for `/t/`, `/api/files/`, `/all.zip` and `/all.tar`. A selection too
    long for an address is a form (`POST /zip`), only as a .zip or one by one.
- **Where downloads go.** The browser decides, not the page: right-click a
  download and pick "Save link as" (Safari: "Download Linked File As"), or turn
  on "Ask where to save each file" in the browser's settings. A page can open a
  folder window itself only in Chrome and Edge and only over HTTPS, which here
  would mean a certificate warning; that is why the command does it.
- **Preview** images (small ones as thumbnails), video, audio and text in the
  page, PDFs in a new tab (`/v/`, with `Content-Security-Policy: sandbox`;
  HTML and SVG are shown as plain text, never run). "Copy link" copies a
  download link (it includes the key, if there is one), for curl or another browser.
- **Upload** with a drop zone (or drop anywhere on the page), file and folder
  pickers, three files at a time, a progress bar with speed and time left for
  each, cancel and retry. Files over 64 MiB go in 64 MiB chunks
  (`Content-Range` PUTs to a hidden `.cablecopy-part-ID` file), so a dropped
  connection or a retry resumes where it stopped (the speed shown counts only
  what was sent after the resume). A name that is taken is reported as "Saved
  as name (1).ext". While the page shows a folder inside the upload folder,
  uploads go into that folder (`&into=`); elsewhere the page says where they
  go.
- **Header**: the machine name and whether this browser reached it over the
  USB4 cable (the interface name is in the tooltip; or, in amber, over Wi-Fi
  or another network), with the speed of the last large transfer. "Open elsewhere" shows the
  address (with the key, if there is one) as text and as a QR code.
- **Get cablecopy** highlights the build for the visitor's system and gives the
  one command that starts it.
- **Keyboard and screen readers**: real buttons and links, visible focus,
  labelled controls, `aria-sort` on the columns, live regions for upload
  status.

- **Address.** The page is served on port 80 as well as 46704, so there is no
  port to type. Port 80 is not always available: Windows needs `cablecopy
  setup` run once (it adds a firewall rule for this program), macOS and Linux
  keep it for root, and another web server may have it. The printed address
  then ends in `:46704`.
- **Port.** When 46704 is in use, the next free port up to 46713 is taken,
  and the printed address has it. `--port PORT`, or "Port" in the app, uses
  that port only, and stops with a message if it is taken; port 80 is then
  not used (unless PORT is 46704). Browsers refuse to open some ports, such as 6000 and 10080. On
  Windows the firewall must allow the port: run `cablecopy setup` once with
  this version.
- **Key.** None on a direct cable: the page opens for whoever is at the other
  end. That holds only while every address on the port is link-local and the
  browser's is too; a Thunderbolt or Ethernet port on a home or office
  network asks for a key, and so do `--any` and `--bind`. A small switch with
  no router looks like a direct cable, and everyone on it can then open the
  page; use `--with-key` there.
- **When there is a key** it is four digits, new on every start, and typed on
  the page (or given once as `?k=`, also for `curl "http://.../f/NAME?k=KEY"`);
  an HttpOnly cookie remembers it. After ten different wrong keys no key works
  until sharing is started again. `--key KEY` sets your own, 4 to 20 letters or
  digits; one of 6 or more has no limit on tries.
- **Download.** The page lists the shared files and folders with sizes. Files
  are sent with `Content-Length` and byte ranges, so the browser shows
  progress and can resume an interrupted download. Folders (and "Download
  all") stream as a .zip: stored, no compression, ZIP64 above 4 GiB, length
  known in advance. Symlinks are not listed or followed.
- **Upload.** Drop files or folders on the page, or use the file / folder
  pickers. Each file streams to disk (a `.cablecopy-part-*` temp file, renamed
  when complete), with the same path checks and the same `--on-exist`
  choices as `serve`: by default a folder that is already there is uploaded
  as `folder (1)/` (one drop or pick is one batch), a file as `name (1).ext`.
  With `skip`, an upload identical to the file already there (size, time,
  contents) is discarded after it arrives (a browser cannot hash the file
  before sending it). The modification time is kept.
- **Same origin only.** Uploads and zip requests (PUT, POST) are refused when
  the browser says they come from another site (`Origin`, `Sec-Fetch-Site`);
  the session cookie is `SameSite=Strict` as well.
- **Get cablecopy.** The page offers the running executable itself, under its
  release name (`cablecopy-windows-amd64.exe`, `cablecopy-darwin-arm64`, ...), plus
  release builds for other systems with exactly those names next to the
  executable or in a `dist` folder beside or above it (nothing else: no
  backups such as `cablecopy-prev-*.exe`). Each comes with the commands to start
  it under the name it downloads as.
- The terminal shows each transfer as it runs and its final speed. On
  loopback (M1 Max) one 8 GiB file downloads at about 68 Gb/s with curl and a
  5 GiB folder zip at about 18 Gb/s, so the cable, not the server, is the
  limit.
- It binds only to Thunderbolt/USB4 addresses like `serve` (`--any` to widen).
  Browsers cannot use IPv6 zone ids (`fe80::1%en5`), so the printed URLs are
  IPv4. If the machine's mDNS name resolves to a link address it is printed
  too (`http://my-mac.local:46704`).
- **Tailscale / VPN on the PC.** cablecopy pins its own sockets to the USB4
  interface, but a browser cannot. If a VPN holds a 169.254.0.0/16 route with
  a better metric (Tailscale does), the browser's traffic to the Mac goes into
  the VPN and the page never loads. `cablecopy doctor` on the PC detects this;
  the fix, in an admin PowerShell on the PC:

  ```powershell
  Get-NetAdapter | ? InterfaceDescription -match 'USB4|Thunderbolt' | % { Set-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -InterfaceMetric 1 }
  ```

  When `cablecopy web` runs on Windows it runs the same check and prints the fix
  for that machine.
- Windows serving: `cablecopy setup` adds the inbound rules for TCP 46704-46713
  and 80 (link-local peers only; 80, and any port you choose, only for the cablecopy.exe that ran setup); `doctor` checks it.

The page is in Chinese when the browser prefers Chinese (any `zh`
locale), else in English.

## What needs cablecopy on both computers

A browser cannot encrypt or pair here (the page is plain HTTP), find the other
computer by itself, check a download against the original, resume a folder,
or save one with its subfolders other than as a .zip or with the command above.
Unpacking a .zip needs as much space again. For folders of hundreds of
gigabytes, `cablecopy send` or the app's Send tab does all of this.
