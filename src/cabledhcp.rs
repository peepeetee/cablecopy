// SPDX-License-Identifier: GPL-3.0-or-later
//! Runs the DHCP server of `cablecopy web --dhcp` on every cable port, with
//! administrator rights, for as long as the `cablecopy web` that started it
//! lives. Each cable has a thread and a block of addresses of its own, so
//! that an address says which cable it is on.
//!
//! A port keeps its automatic settings the whole time. It only gets one
//! more address, which no system stores: closing the window, a crash of
//! `cablecopy web` (this process notices and cleans up) and a restart of the
//! computer all end with the port as it was.

use crate::dhcp::{self, judge, Answer, Host, Mac, Msg, Network, Nonce, Verdict};
use crate::netif::{self, IfAddr, Iface};
use crate::util::random_bytes;
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::collections::HashMap;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// UDP: answers "is this address from cablecopy?". TCP on loopback: held by
/// the one running instance.
pub const CHECK_PORT: u16 = 46705;
const CHECK_ASK: &[u8] = b"cablecopy cable?";
const CHECK_YES: &[u8] = b"cablecopy cable!";

const TICK: Duration = Duration::from_millis(30);
/// How long to wait for another DHCP server before being one.
const PROBE_FOR: Duration = Duration::from_millis(3500);
const PROBE_EVERY: Duration = Duration::from_secs(1);
/// While serving: how often to look for another server.
const RECHECK_EVERY: Duration = Duration::from_secs(10);
/// The first offer waits this long for another server to answer.
const LAST_LOOK: Duration = Duration::from_millis(900);
const SCAN_EVERY: Duration = Duration::from_secs(2);

/// What happened, told to `cablecopy web` as lines of JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Status {
    /// No cable is plugged in.
    NoLink,
    /// Work on these ports begins; each will say how it went.
    Looking { ports: Vec<String> },
    /// This computer gives out addresses on `port` and has `ip` there.
    Host { ip: Ipv4Addr, port: String },
    /// The other computer runs `web --dhcp` too and gave us `ip`.
    Client { ip: Ipv4Addr, port: String },
    /// The other computer took its address, and maybe said its name.
    Leased {
        ip: Ipv4Addr,
        port: String,
        name: Option<String>,
    },
    /// The port is on a network: not touched.
    Network { port: String, why: String },
    /// Every address clashes with a network in use, or the one the user
    /// `chose` does.
    NoAddress {
        port: String,
        chose: Option<Ipv4Addr>,
    },
    /// This port cannot be used; others go on.
    PortFailed { port: String, why: String },
    /// Cannot go on.
    Failed { why: String },
}

/// `a`'s address, if cablecopy gave it out: it is one end of a block of four
/// and the server at one of the ends says so.
pub fn confirmed(a: &IfAddr) -> Option<Ipv4Addr> {
    let IpAddr::V4(ip) = a.ip else { return None };
    if a.prefix != dhcp::PREFIX || !ip.is_private() {
        return None;
    }
    let peer = dhcp::other_end(ip)?;
    let s = UdpSocket::bind((ip, 0)).ok()?;
    s.set_read_timeout(Some(Duration::from_millis(100))).ok()?;
    let mut buf = [0u8; 64];
    // A lost packet should not take the page off the cable: ask twice.
    for _ in 0..2 {
        for host in [ip, peer] {
            let _ = s.send_to(CHECK_ASK, (host, CHECK_PORT));
        }
        // Windows reports "port unreachable" from one end as an error.
        for _ in 0..2 {
            match s.recv_from(&mut buf) {
                Ok((n, SocketAddr::V4(from)))
                    if &buf[..n] == CHECK_YES
                        && [ip, peer].contains(from.ip())
                        && from.port() == CHECK_PORT =>
                {
                    return Some(ip)
                }
                _ => {}
            }
        }
    }
    None
}

fn bind(it: &Iface, ip: Ipv4Addr, port: u16) -> io::Result<UdpSocket> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_broadcast(true)?;
    s.set_nonblocking(true)?;
    // The system's own DHCP client may hold the client port. On macOS our
    // sockets for two cables have the same address; a DHCP server of the
    // system does not share it, and still shows as an error.
    if port == dhcp::CLIENT_PORT || cfg!(target_os = "macos") {
        s.set_reuse_address(true)?;
        #[cfg(unix)]
        s.set_reuse_port(true)?;
    }
    // Only this port, in both directions. Windows delivers broadcasts to a
    // socket bound to the address they arrived at; the others only to one
    // bound to any address, so there the device is pinned instead.
    #[cfg(target_os = "linux")]
    s.bind_device(Some(it.name.as_bytes()))?;
    #[cfg(any(target_os = "macos", windows))]
    crate::connect::pin_v4(&s, it.index)?;
    let _ = it;
    let at = if cfg!(windows) {
        ip
    } else {
        Ipv4Addr::UNSPECIFIED
    };
    s.bind(&SockAddr::from(SocketAddrV4::new(at, port)))?;
    Ok(s.into())
}

/// An address we added, taken away again when dropped.
struct Added {
    it: Iface,
    ip: Ipv4Addr,
    prefix: u8,
}

impl Added {
    fn new(it: &Iface, ip: Ipv4Addr, prefix: u8) -> io::Result<Added> {
        note_added(|v| v.push((it.name.clone(), ip, prefix)));
        netif::add_addr4(it, ip, prefix)?;
        Ok(Added {
            it: it.clone(),
            ip,
            prefix,
        })
    }
}

impl Drop for Added {
    fn drop(&mut self) {
        // An error means it is gone already (unplugged adapter).
        let _ = netif::remove_addr4(&self.it, self.ip, self.prefix);
        let me = (self.it.name.clone(), self.ip, self.prefix);
        note_added(|v| v.retain(|a| *a != me));
    }
}

/// Where the added addresses are written down, for the next run to clean up if
/// this process is killed. Only administrators can write there, and on Unix
/// it is emptied at a restart, as are the addresses.
fn note_path() -> PathBuf {
    if cfg!(windows) {
        let base = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        PathBuf::from(base).join("cablecopy-dhcp.json")
    } else {
        PathBuf::from("/var/run/cablecopy-dhcp.json")
    }
}

type Note = Vec<(String, Ipv4Addr, u8)>;

fn note_added(change: impl FnOnce(&mut Note)) {
    static NOW: Mutex<Note> = Mutex::new(Vec::new());
    let mut v = NOW.lock().unwrap();
    change(&mut v);
    let _ = if v.is_empty() {
        std::fs::remove_file(note_path())
    } else {
        std::fs::write(note_path(), serde_json::to_vec(&*v).unwrap_or_default())
    };
}

/// Take away addresses left by an instance that was killed.
fn clean_up_leftover() {
    let Ok(b) = std::fs::read(note_path()) else {
        return;
    };
    let ifs = netif::list_raw().unwrap_or_default();
    for (name, ip, prefix) in serde_json::from_slice::<Note>(&b).unwrap_or_default() {
        // Nothing but what we add ourselves.
        let ours = (prefix == dhcp::PREFIX && ip.is_private()) || ip.is_link_local();
        if let Some(it) = ifs.iter().find(|i| i.name == name && ours) {
            if it.addrs.iter().any(|a| a.ip == ip && a.prefix == prefix) {
                let _ = netif::remove_addr4(it, ip, prefix);
            }
        }
    }
    note_added(Vec::clear);
}

/// Why work on a port ended.
enum End {
    /// `cablecopy web` is gone.
    Parent,
    /// The cable was unplugged, or the port needs a new look.
    Again,
    /// Leave the port alone until the cable is plugged in anew.
    Leave,
}

/// What the threads have in common.
struct Shared {
    /// To write to; the lines must not mix.
    parent: Mutex<TcpStream>,
    nonce: Mutex<Nonce>,
}

/// Everything the work on one port needs.
struct Run {
    /// To notice that it is gone.
    parent: TcpStream,
    told: Option<Status>,
    shared: Arc<Shared>,
}

/// The sockets for one address on the port.
struct Socks {
    #[cfg(unix)]
    ip: Ipv4Addr,
    mac: Mac,
    server: UdpSocket,
    /// Only holds the port on Unix, where [`Seen`] does the reading.
    #[cfg_attr(unix, allow(dead_code))]
    client: UdpSocket,
    #[cfg(unix)]
    seen: Seen,
}

/// The DHCP messages on the port, read and sent below the IP stack, as DHCP
/// clients do. Linux drops packets from an address it has no route to
/// (rp_filter), and other DHCP servers on the cable have just such
/// addresses. The UDP
/// sockets hold the ports and answer renewals.
#[cfg(unix)]
struct Seen {
    raw: Raw,
    /// Read but not asked for yet: (port it was sent to, message).
    got: std::cell::RefCell<Vec<(u16, Msg)>>,
}

#[cfg(unix)]
impl Seen {
    fn new(it: &Iface) -> io::Result<Seen> {
        Ok(Seen {
            raw: Raw::new(it)?,
            got: Default::default(),
        })
    }

    /// The messages sent to `port`.
    fn take(&self, port: u16) -> Vec<Msg> {
        let mut got = self.got.borrow_mut();
        self.raw.read(|packet| {
            got.extend(udp_payload(packet).and_then(|(p, b)| Some((p, Msg::parse(b)?))))
        });
        let (now, later) = got.drain(..).partition(|(p, _)| *p == port);
        *got = later;
        now.into_iter().map(|(_, m): (u16, Msg)| m).collect()
    }
}

/// IPv4 packets of one port.
#[cfg(target_os = "linux")]
struct Raw {
    s: Socket,
    everyone: SockAddr,
}

#[cfg(target_os = "linux")]
impl Raw {
    fn new(it: &Iface) -> io::Result<Raw> {
        let ip = (libc::ETH_P_IP as u16).to_be();
        // Protocol 0: nothing arrives before the filter is there.
        let s = Socket::new(Domain::PACKET, Type::DGRAM, None)?;
        s.set_nonblocking(true)?;
        let f = dhcp_only(0).map(|(code, jt, jf, k)| socket2::SockFilter::new(code, jt, jf, k));
        s.attach_filter(&f)?;
        let at = |to: &[u8]| -> io::Result<SockAddr> {
            // SAFETY: a zeroed sockaddr_ll is valid, and it fits the storage.
            let ((), addr) = unsafe {
                SockAddr::try_init(|storage, len| {
                    let mut a: libc::sockaddr_ll = std::mem::zeroed();
                    a.sll_family = libc::AF_PACKET as u16;
                    a.sll_protocol = ip;
                    a.sll_ifindex = it.index as i32;
                    a.sll_halen = to.len() as u8;
                    a.sll_addr[..to.len()].copy_from_slice(to);
                    storage.cast::<libc::sockaddr_ll>().write(a);
                    *len = std::mem::size_of::<libc::sockaddr_ll>() as _;
                    Ok(())
                })
            }?;
            Ok(addr)
        };
        s.bind(&at(&[])?)?;
        Ok(Raw {
            s,
            everyone: at(&[255; 6])?,
        })
    }

    fn send(&self, _from: Mac, packet: &[u8]) -> io::Result<()> {
        self.s.send_to(packet, &self.everyone).map(drop)
    }

    fn read(&self, mut on: impl FnMut(&[u8])) {
        use std::io::Read;
        let mut buf = [0u8; 2048];
        for _ in 0..64 {
            match (&self.s).read(&mut buf) {
                Ok(n) => on(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => {}
            }
        }
    }
}

/// IPv4 packets of one port, through a BPF device.
#[cfg(target_os = "macos")]
struct Raw {
    dev: std::fs::File,
    /// Reads must ask for exactly this many bytes.
    buf_len: usize,
}

#[cfg(target_os = "macos")]
impl Raw {
    /// Length of the Ethernet header.
    const ETH: usize = 14;

    fn new(it: &Iface) -> io::Result<Raw> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;
        let mut last = io::Error::from(io::ErrorKind::NotFound);
        let mut dev = None;
        for n in 0..256 {
            match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(format!("/dev/bpf{n}"))
            {
                Ok(d) => {
                    dev = Some(d);
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                Err(e) => last = e, // in use by another program
            }
        }
        let dev = dev.ok_or(last)?;
        let fd = dev.as_raw_fd();
        let ok = |r: libc::c_int| match r {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        };
        let mut filter =
            dhcp_only(Self::ETH as u32).map(|(code, jt, jf, k)| libc::bpf_insn { code, jt, jf, k });
        let program = libc::bpf_program {
            bf_len: filter.len() as u32,
            bf_insns: filter.as_mut_ptr(),
        };
        // SAFETY: zeroed is a valid ifreq, and its name stays terminated.
        let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
        for (to, from) in req.ifr_name[..libc::IFNAMSIZ - 1]
            .iter_mut()
            .zip(it.name.bytes())
        {
            *to = from as libc::c_char;
        }
        let on: libc::c_uint = 1;
        let mut buf_len: libc::c_uint = 0;
        // SAFETY: each request gets a pointer to the type it is defined with.
        unsafe {
            ok(libc::ioctl(fd, libc::BIOCSETF, &program))?;
            ok(libc::ioctl(fd, libc::BIOCIMMEDIATE, &on))?;
            ok(libc::ioctl(fd, libc::BIOCSETIF, &req))?;
            // Our frames are complete. Without this, a port that has no IPv4
            // address yet cannot send.
            ok(libc::ioctl(fd, libc::BIOCSHDRCMPLT, &on))?;
            ok(libc::ioctl(fd, libc::BIOCGBLEN, &mut buf_len))?;
        }
        Ok(Raw {
            dev,
            buf_len: buf_len as usize,
        })
    }

    fn send(&self, from: Mac, packet: &[u8]) -> io::Result<()> {
        let mut frame = vec![255u8; 6];
        frame.extend(from);
        frame.extend([8, 0]); // IPv4
        frame.extend(packet);
        (&self.dev).write_all(&frame)
    }

    fn read(&self, mut on: impl FnMut(&[u8])) {
        use std::io::Read;
        let mut buf = vec![0u8; self.buf_len];
        for _ in 0..16 {
            let n = match (&self.dev).read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            // Each frame comes after a header that says how long both are.
            let mut rest = &buf[..n];
            while rest.len() >= std::mem::size_of::<libc::bpf_hdr>() {
                // SAFETY: long enough, any bytes are valid, and the read
                // does not need alignment.
                let h: libc::bpf_hdr = unsafe { std::ptr::read_unaligned(rest.as_ptr().cast()) };
                let start = usize::from(h.bh_hdrlen);
                let end = start + h.bh_caplen as usize;
                let Some(frame) = rest.get(start..end) else {
                    break;
                };
                if frame.len() > Self::ETH && frame[12..14] == [8, 0] {
                    on(&frame[Self::ETH..]);
                }
                // The next one starts at a multiple of four.
                rest = rest.get(end.next_multiple_of(4)..).unwrap_or(&[]);
            }
        }
    }
}

/// A classic BPF program (code, jump if true, jump if false, value) that
/// lets only unfragmented UDP packets to the DHCP ports through, so that a
/// transfer over the same port costs nothing here. `ip`: where the IPv4
/// packet starts.
#[cfg(unix)]
fn dhcp_only(ip: u32) -> [(u16, u8, u8, u32); 10] {
    const BYTE: u16 = 0x30; // A = byte at k
    const HALF: u16 = 0x28; // A = two bytes at k
    const HEAD: u16 = 0xb1; // X = length of the IP header at k
    const HALF_X: u16 = 0x48; // A = two bytes at X + k
    const EQ: u16 = 0x15;
    const ANY_BIT: u16 = 0x45;
    const RETURN: u16 = 0x06; // how many bytes to keep
    [
        (BYTE, 0, 0, ip + 9),
        (EQ, 0, 7, 17),
        (HALF, 0, 0, ip + 6),
        (ANY_BIT, 5, 0, 0x3fff),
        (HEAD, 0, 0, ip),
        (HALF_X, 0, 0, ip + 2),
        (EQ, 1, 0, dhcp::SERVER_PORT as u32),
        (EQ, 0, 1, dhcp::CLIENT_PORT as u32),
        (RETURN, 0, 0, 0xffff),
        (RETURN, 0, 0, 0),
    ]
}

/// An IPv4 UDP packet to everyone on the port. Questions go out from
/// 0.0.0.0, as DHCP clients send them: servers may drop one from an address
/// that is not of their network.
#[cfg(unix)]
fn packet_to_all(from: SocketAddrV4, to: u16, content: &[u8]) -> Vec<u8> {
    let len = |n: usize| (n as u16).to_be_bytes();
    let mut p = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0];
    p[2..4].copy_from_slice(&len(28 + content.len()));
    p.extend(from.ip().octets());
    p.extend([255; 4]);
    let sum: u32 = p
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], c[1]])))
        .sum();
    let sum = (sum & 0xffff) + (sum >> 16);
    p[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    p.extend(from.port().to_be_bytes());
    p.extend(to.to_be_bytes());
    p.extend(len(8 + content.len()));
    p.extend([0, 0]); // no UDP checksum
    p.extend(content);
    p
}

/// Destination port and content of an unfragmented IPv4 UDP packet.
#[cfg(any(unix, test))]
fn udp_payload(b: &[u8]) -> Option<(u16, &[u8])> {
    let head = usize::from(b.first()? & 15) * 4;
    let udp = b.get(head..)?;
    let fragment = u16::from_be_bytes([*b.get(6)?, *b.get(7)?]) & 0x3fff;
    if b[0] >> 4 != 4 || head < 20 || b[9] != 17 || fragment != 0 || udp.len() < 8 {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    Some((u16::from_be_bytes([udp[2], udp[3]]), udp.get(8..len)?))
}

impl Socks {
    fn new(it: &Iface, mac: Mac, ip: Ipv4Addr) -> io::Result<Socks> {
        // Windows may need a moment until a new address can be used.
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            let r = bind(it, ip, dhcp::SERVER_PORT)
                .and_then(|server| Ok((server, bind(it, ip, dhcp::CLIENT_PORT)?)));
            match r {
                Ok((server, client)) => {
                    return Ok(Socks {
                        #[cfg(unix)]
                        ip,
                        mac,
                        server,
                        client,
                        #[cfg(unix)]
                        seen: Seen::new(it)?,
                    })
                }
                Err(e) if e.kind() == io::ErrorKind::AddrNotAvailable && Instant::now() < until => {
                    std::thread::sleep(Duration::from_millis(100))
                }
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                    return Err(io::Error::new(
                        e.kind(),
                        "another DHCP server is running on this computer (UDP port 67 is in use)",
                    ))
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// What clients sent.
    fn questions(&self) -> Vec<Msg> {
        #[cfg(unix)]
        return self.seen.take(dhcp::SERVER_PORT);
        #[cfg(windows)]
        messages(&self.server)
    }

    /// What other servers sent.
    fn answers(&self) -> Vec<Msg> {
        #[cfg(unix)]
        return self.seen.take(dhcp::CLIENT_PORT);
        #[cfg(windows)]
        messages(&self.client)
    }

    /// Ask whether another DHCP server is there.
    fn probe(&self, nonce: &Nonce) -> io::Result<()> {
        let m = Msg::probe(u32::from_be_bytes(random_bytes()), self.mac, nonce);
        #[cfg(unix)]
        return self.to_all(Ipv4Addr::UNSPECIFIED, dhcp::CLIENT_PORT, &m);
        #[cfg(windows)]
        broadcast(&self.client, &m, dhcp::SERVER_PORT)
    }

    /// Send to a client that has no address yet.
    fn reply(&self, m: &Msg) -> io::Result<()> {
        #[cfg(unix)]
        return self.to_all(self.ip, dhcp::SERVER_PORT, m);
        #[cfg(windows)]
        broadcast(&self.server, m, dhcp::CLIENT_PORT)
    }

    /// Not through the UDP sockets: macOS cannot broadcast on a port that has
    /// no route to everywhere.
    #[cfg(unix)]
    fn to_all(&self, from: Ipv4Addr, port: u16, m: &Msg) -> io::Result<()> {
        let to = dhcp::SERVER_PORT + dhcp::CLIENT_PORT - port;
        let p = packet_to_all(SocketAddrV4::new(from, port), to, &m.bytes());
        self.seen.raw.send(self.mac, &p)
    }
}

#[cfg(any(windows, test))]
fn broadcast(s: &UdpSocket, m: &Msg, port: u16) -> io::Result<()> {
    s.send_to(&m.bytes(), (Ipv4Addr::BROADCAST, port)).map(drop)
}

/// Every DHCP message waiting on a socket.
#[cfg(any(windows, test))]
fn messages(s: &UdpSocket) -> Vec<Msg> {
    let mut buf = [0u8; 2048];
    let mut out = Vec::new();
    // Bounded, so that a flood cannot keep us from noticing anything else.
    for _ in 0..32 {
        match s.recv_from(&mut buf) {
            Ok((n, _)) => out.extend(Msg::parse(&buf[..n])),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            // Windows: an ICMP answer to something we sent.
            Err(_) => {}
        }
    }
    out
}

/// A wired port with a cable in it that cablecopy may use, by its
/// properties other than addresses.
fn usable(it: &Iface, all: &[Iface]) -> bool {
    it.up
        && it.running
        && !it.loopback
        && !it.wifi
        && it.mac.is_some_and(|m| m != [0; 6])
        && !netif::is_virtual(&it.name, &it.description)
        // Software interfaces (bridges, bonds) have no driver or hardware
        // port behind them.
        && !it.description.is_empty()
        && !all.iter().any(|b| b.members.contains(&it.name))
}

/// The ports to try, best first: Ethernet, then USB4, which also works well
/// without DHCP. Ports of a network come last, so that their name is told
/// when there is nothing better.
fn ports(all: &[Iface], only: &[String]) -> Vec<Iface> {
    if !only.is_empty() {
        // In the order given.
        return only
            .iter()
            .filter_map(|n| all.iter().find(|i| i.name.eq_ignore_ascii_case(n)))
            .filter(|i| i.up && i.running && i.mac.is_some())
            .cloned()
            .collect();
    }
    let mut v: Vec<Iface> = all.iter().filter(|i| usable(i, all)).cloned().collect();
    v.sort_by_key(|i| (on_network(i).is_some(), i.os_says_tb));
    v
}

/// The address for each port, kept while this process lives.
struct Plan {
    chose: Option<Ipv4Addr>,
    given: Vec<(String, Ipv4Addr)>,
}

impl Plan {
    /// Our address on `port`. The one the user chose goes to the first port
    /// that asks. `Err`: none is free, with the one chosen if it was that.
    fn address(
        &mut self,
        port: &str,
        used: &[(Ipv4Addr, u8)],
    ) -> Result<Ipv4Addr, Option<Ipv4Addr>> {
        let had = self.given.iter().position(|g| g.0 == port);
        let had = had.map(|i| self.given.remove(i).1);
        let mut used = used.to_vec();
        used.extend(self.given.iter().map(|g| (g.1, dhcp::PREFIX)));
        let chose = self.chose.filter(|c| !self.given.iter().any(|g| g.1 == *c));
        let ip = match (chose, had) {
            (Some(c), _) => dhcp::pick_host(Some(c), &used).ok_or(Some(c))?,
            (None, Some(ip)) if !dhcp::clashes(ip, &used, false) => ip,
            _ => dhcp::pick_host(None, &used).ok_or(None)?,
        };
        self.given.push((port.to_string(), ip));
        Ok(ip)
    }
}

/// The address of a network on this port, ignoring one that is left of an
/// earlier `web --dhcp` at the other end: it runs out within two minutes.
fn on_network(it: &Iface) -> Option<IpAddr> {
    let left = it.addrs.iter().find_map(|a| match a.ip {
        IpAddr::V4(v) if a.prefix == dhcp::PREFIX => {
            let host = dhcp::other_end(v)?;
            dhcp::host_ips().any(|h| h == host).then_some(v)
        }
        _ => None,
    });
    dhcp::network_address(&it.addrs, left)
}

/// Addresses and routes of this computer other than those of the port.
fn in_use(all: &[Iface], port: &Iface) -> Vec<(Ipv4Addr, u8)> {
    let addrs = all
        .iter()
        .filter(|i| i.name != port.name)
        .flat_map(|i| &i.addrs)
        .filter_map(|a| match a.ip {
            IpAddr::V4(v) => Some((v, a.prefix)),
            _ => None,
        });
    let routes = netif::routes4()
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.2 != port.name)
        .map(|r| (r.0, r.1));
    addrs.chain(routes).collect()
}

/// Ask the system's DHCP client to look for an address now: after a minute
/// without an answer it only does so every few minutes.
fn renew(it: &Iface) {
    let (cmd, args): (&str, Vec<&str>) = if cfg!(windows) {
        ("ipconfig", vec!["/renew", &it.name])
    } else if cfg!(target_os = "macos") {
        ("/usr/sbin/ipconfig", vec!["set", &it.name, "DHCP"])
    } else {
        ("nmcli", vec!["device", "connect", &it.name])
    };
    let child = std::process::Command::new(cmd)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    if let Ok(mut c) = child {
        std::thread::spawn(move || c.wait());
    }
}

impl Run {
    fn tell(&mut self, s: Status) {
        if self.told.as_ref() == Some(&s) {
            return;
        }
        let mut line = serde_json::to_vec(&s).unwrap_or_default();
        line.push(b'\n');
        let _ = self.shared.parent.lock().unwrap().write_all(&line);
        self.told = Some(s);
    }

    /// `cablecopy web` never writes: anything but "nothing yet" means that
    /// it ended.
    fn parent_gone(&mut self) -> bool {
        match self.parent.peek(&mut [0u8; 1]) {
            Err(e) => {
                e.kind() != io::ErrorKind::WouldBlock && e.kind() != io::ErrorKind::Interrupted
            }
            Ok(_) => true,
        }
    }

    /// Wait a tick; true if it is time to end.
    fn tick(&mut self) -> bool {
        std::thread::sleep(TICK);
        self.parent_gone() || stop_asked()
    }

    fn nonce(&self) -> Nonce {
        *self.shared.nonce.lock().unwrap()
    }

    /// Work on one port, with `ip` for our end of its cable.
    fn port(&mut self, it: &Iface, ip: Ipv4Addr) -> io::Result<End> {
        if let Some(ip) = on_network(it) {
            return Ok(self.leave(it, Network::Address(ip)));
        }
        let Some(mac) = it.mac else {
            return Ok(End::Leave);
        };
        match self.look(it, mac)? {
            Look::Free => self.serve(it, mac, ip),
            Look::Yield => self.join(it),
            Look::Taken(s) => Ok(self.leave(it, Network::Server(s))),
            Look::End(e) => Ok(e),
        }
    }

    fn leave(&mut self, it: &Iface, why: Network) -> End {
        self.tell(Status::Network {
            port: it.name.clone(),
            why: why.to_string(),
        });
        End::Leave
    }

    /// Ask whether a DHCP server is there already.
    fn look(&mut self, it: &Iface, mac: Mac) -> io::Result<Look> {
        // Windows sends nothing without an address: use a random link-local
        // one while asking. A server may ignore a question from there, so
        // let the system's own client ask as well; if it gets an address,
        // that shows below.
        #[cfg(windows)]
        let (_added, ip) = {
            renew(it);
            let r: [u8; 2] = random_bytes();
            let ip = Ipv4Addr::new(169, 254, 1 + r[0] % 254, r[1]);
            (Added::new(it, ip, 16)?, ip)
        };
        #[cfg(not(windows))]
        let ip = Ipv4Addr::UNSPECIFIED;
        let s = Socks::new(it, mac, ip)?;
        let nonce = self.nonce();
        let start = Instant::now();
        let mut asked: Option<Instant> = None;
        while start.elapsed() < PROBE_FOR {
            if asked.is_none_or(|t| t.elapsed() >= PROBE_EVERY) {
                s.probe(&nonce)?;
                asked = Some(Instant::now());
            }
            if self.tick() {
                return Ok(Look::End(End::Parent));
            }
            for m in s.answers().into_iter().chain(s.questions()) {
                match judge(&m, &nonce, None) {
                    Verdict::Clear => {}
                    Verdict::Yield => {
                        // It may not have heard of us yet.
                        s.probe(&nonce)?;
                        return Ok(Look::Yield);
                    }
                    Verdict::Taken(ip) => return Ok(Look::Taken(ip)),
                }
            }
        }
        let Some(now) = still_there(it) else {
            return Ok(Look::End(End::Again));
        };
        if let Some(ip) = on_network(&now) {
            return Ok(Look::End(self.leave(it, Network::Address(ip))));
        }
        Ok(Look::Free)
    }

    /// Give out addresses until something changes.
    fn serve(&mut self, it: &Iface, mac: Mac, ip: Ipv4Addr) -> io::Result<End> {
        let nonce = self.nonce();
        let mut host = Host::new(ip, nonce, mac)
            .ok_or_else(|| io::Error::other(format!("{ip} cannot be used on a cable")))?;
        let _added = Added::new(it, ip, dhcp::PREFIX)?;
        let s = Socks::new(it, mac, ip)?;
        let check = UdpSocket::bind((ip, CHECK_PORT))?;
        check.set_nonblocking(true)?;
        self.tell(Status::Host {
            ip,
            port: it.name.clone(),
        });
        let mut probed = Instant::now();
        let mut scanned = Instant::now();
        let mut waiting: Option<(Instant, Msg)> = None;
        loop {
            if self.tick() {
                return Ok(End::Parent);
            }
            for m in s.answers() {
                match host.on_server(&m) {
                    Verdict::Clear => {}
                    Verdict::Yield => return Ok(End::Again),
                    Verdict::Taken(ip) => return Ok(self.leave(it, Network::Server(ip))),
                }
            }
            for m in s.questions() {
                match host.on_client(&m) {
                    Answer::Ignore => {}
                    // Asked again before the last look was over.
                    Answer::Send(r) if waiting.is_some() && r.kind() == Some(dhcp::kind::OFFER) => {
                    }
                    Answer::Send(r) => {
                        // A renewal comes from an address that works.
                        if r.ciaddr == host.client_ip() {
                            let _ = s.server.send_to(&r.bytes(), (r.ciaddr, dhcp::CLIENT_PORT));
                        } else {
                            s.reply(&r)?;
                        }
                        if r.kind() == Some(dhcp::kind::ACK) && !r.yiaddr.is_unspecified() {
                            self.tell(Status::Leased {
                                ip: r.yiaddr,
                                port: it.name.clone(),
                                name: host.client_name.clone(),
                            });
                        }
                    }
                    Answer::SendAfterCheck(r) => {
                        s.probe(&nonce)?;
                        waiting = Some((Instant::now() + LAST_LOOK, r));
                    }
                    Answer::Stop(why) => return Ok(self.leave(it, why)),
                }
            }
            if let Some((_, r)) = waiting.take_if(|(at, _)| Instant::now() >= *at) {
                s.reply(&r)?;
            }
            let mut buf = [0u8; 64];
            for _ in 0..32 {
                match check.recv_from(&mut buf) {
                    Ok((n, from)) => {
                        let ours = [IpAddr::V4(ip), IpAddr::V4(host.client_ip())];
                        if &buf[..n] == CHECK_ASK && ours.contains(&from.ip()) {
                            let _ = check.send_to(CHECK_YES, from);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => {}
                }
            }
            if probed.elapsed() >= RECHECK_EVERY {
                probed = Instant::now();
                s.probe(&nonce)?;
            }
            if scanned.elapsed() >= SCAN_EVERY {
                scanned = Instant::now();
                let Some(now) = still_there(it) else {
                    return Ok(End::Again);
                };
                if let Some(ip) = dhcp::network_address(&now.addrs, Some(ip)) {
                    return Ok(self.leave(it, Network::Address(ip)));
                }
                if !now.addrs.iter().any(|a| a.ip == ip) {
                    // The system reset the port (NetworkManager does when its
                    // own DHCP client gives up).
                    netif::add_addr4(&now, ip, dhcp::PREFIX)?;
                }
            }
        }
    }

    /// The other computer gives out addresses: take one.
    fn join(&mut self, it: &Iface) -> io::Result<End> {
        renew(it);
        let nonce = self.nonce();
        let start = Instant::now();
        let mut missing_since: Option<Instant> = None;
        let mut scanned: Option<Instant> = None;
        loop {
            if self.tick() {
                return Ok(End::Parent);
            }
            if scanned.is_some_and(|t| t.elapsed() < SCAN_EVERY) {
                continue;
            }
            scanned = Some(Instant::now());
            let Some(now) = still_there(it) else {
                return Ok(End::Again);
            };
            if self.nonce() != nonce {
                // A second cable was plugged in: see [`dhcp::hub`].
                return Ok(End::Again);
            }
            match now.addrs.iter().find_map(confirmed) {
                Some(ip) => {
                    missing_since = None;
                    self.tell(Status::Client {
                        ip,
                        port: it.name.clone(),
                    });
                }
                None => {
                    // Not there yet, or the other side stopped: look again.
                    let since = *missing_since.get_or_insert_with(Instant::now);
                    let patience = if start.elapsed() < Duration::from_secs(30) {
                        Duration::from_secs(30)
                    } else {
                        Duration::from_secs(6)
                    };
                    if since.elapsed() >= patience {
                        return Ok(End::Again);
                    }
                }
            }
        }
    }
}

enum Look {
    Free,
    Yield,
    Taken(Ipv4Addr),
    End(End),
}

/// The port as it is now, if its cable is still in.
fn still_there(it: &Iface) -> Option<Iface> {
    netif::list_raw()
        .ok()?
        .into_iter()
        .find(|i| i.name == it.name && i.up && i.running)
}

#[cfg(unix)]
static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Ctrl-C and a closed terminal reach this process as well as `cablecopy
/// web`. They must not end it before it has cleaned up.
#[cfg(unix)]
fn catch_signals() {
    extern "C" fn on(_: libc::c_int) {
        STOP.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    let f: extern "C" fn(libc::c_int) = on;
    for s in [libc::SIGINT, libc::SIGHUP, libc::SIGTERM, libc::SIGQUIT] {
        // SAFETY: the handler only stores to an atomic.
        unsafe { libc::signal(s, f as libc::sighandler_t) };
    }
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
}

#[cfg(not(unix))]
fn catch_signals() {}

#[cfg(unix)]
fn stop_asked() -> bool {
    STOP.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(not(unix))]
fn stop_asked() -> bool {
    false
}

/// The whole life of the elevated process. `parent`: where `cablecopy web`
/// listens on loopback; `token` proves to it that this is the process it
/// started. `only`: the ports to use, or none for all cables. `open_port`
/// lets the cable through the firewall, for the port with the name it gets.
pub fn run(
    parent: SocketAddr,
    token: &str,
    chose: Option<Ipv4Addr>,
    only: &[String],
    mut open_port: impl FnMut(&str),
) -> io::Result<()> {
    catch_signals();
    if !parent.ip().is_loopback() {
        return Err(io::Error::other("the parent must be on this computer"));
    }
    let mut parent = TcpStream::connect_timeout(&parent, Duration::from_secs(5))?;
    parent.write_all(format!("{token}\n").as_bytes())?;
    parent.set_nonblocking(true)?;
    let shared = Arc::new(Shared {
        parent: Mutex::new(parent.try_clone()?),
        nonce: Mutex::new(dhcp::new_nonce(false)),
    });
    let new_run = || -> io::Result<Run> {
        Ok(Run {
            parent: parent.try_clone()?,
            told: None,
            shared: shared.clone(),
        })
    };
    let mut r = new_run()?;
    // One at a time: a second one would fight over the ports and the cleanup.
    // One that was just told to stop may still be cleaning up.
    let until = Instant::now() + Duration::from_secs(4);
    let only_one = loop {
        match TcpListener::bind((Ipv4Addr::LOCALHOST, CHECK_PORT)) {
            Err(_) if Instant::now() < until => std::thread::sleep(Duration::from_millis(100)),
            r => break r,
        }
    };
    let Ok(_only_one) = only_one else {
        r.tell(Status::Failed {
            why: "another cablecopy is already running on this computer and gives out addresses"
                .into(),
        });
        return Ok(());
    };
    clean_up_leftover();
    let mut work: HashMap<String, Port> = HashMap::new();
    let mut plan = Plan {
        chose,
        given: vec![],
    };
    let end = supervise(&mut r, &mut work, &mut plan, &new_run, only, &mut open_port);
    // The others end when `cablecopy web` does, or when it hears of the
    // error; they take their addresses away.
    if end.is_err() {
        let _ = parent.shutdown(std::net::Shutdown::Both);
    }
    for (_, p) in work {
        if let Port::Busy(h, _) = p {
            let _ = h.join();
        }
    }
    end
}

/// What became of a port.
enum Port {
    /// A thread works on it; errors in a row before that.
    Busy(JoinHandle<io::Result<End>>, u32),
    /// To be tried again, not before.
    Retry(Instant, u32),
    /// Not touched again until its cable has been out.
    Left,
}

/// Have a thread on every cable until `cablecopy web` is gone.
fn supervise(
    r: &mut Run,
    work: &mut HashMap<String, Port>,
    plan: &mut Plan,
    new_run: &dyn Fn() -> io::Result<Run>,
    only: &[String],
    open_port: &mut dyn FnMut(&str),
) -> io::Result<()> {
    let mut opened: Vec<String> = Vec::new();
    loop {
        let all = netif::list_raw()?;
        // The threads that ended.
        let ended: Vec<String> = work
            .iter()
            .filter(|(_, p)| matches!(p, Port::Busy(h, _) if h.is_finished()))
            .map(|(n, _)| n.clone())
            .collect();
        for name in ended {
            let Some(Port::Busy(h, errors)) = work.remove(&name) else {
                continue;
            };
            let end = h
                .join()
                .unwrap_or_else(|_| Err(io::Error::other("a bug in cablecopy")));
            match end {
                Ok(End::Parent) => return Ok(()),
                Ok(End::Again) => {}
                Ok(End::Leave) => {
                    plan.given.retain(|g| g.0 != name);
                    work.insert(name, Port::Left);
                }
                // A port that is just coming up or going away; not forever.
                Err(_) if errors < 5 => {
                    let at = Instant::now() + Duration::from_secs(1);
                    work.insert(name, Port::Retry(at, errors + 1));
                }
                Err(e) => {
                    r.tell(Status::PortFailed {
                        port: name.clone(),
                        why: e.to_string(),
                    });
                    work.insert(name, Port::Left);
                }
            }
        }
        let found = ports(&all, only);
        work.retain(|n, p| matches!(p, Port::Busy(..)) || found.iter().any(|f| f.name == *n));
        // Ports of a network only matter when there is nothing better: then
        // the first one is named.
        let busy = |n: &str| matches!(work.get(n), Some(Port::Busy(..)));
        let free = |f: &&Iface| busy(&f.name) || on_network(f).is_none();
        let mut use_now: Vec<Iface> = found.iter().filter(free).cloned().collect();
        if use_now.len() > 1 && !dhcp::hub(&r.nonce()) {
            *r.shared.nonce.lock().unwrap() = dhcp::new_nonce(true);
        }
        if use_now.is_empty() {
            use_now.extend(found.first().cloned());
        }
        if use_now.is_empty() {
            r.tell(Status::NoLink);
        }
        use_now.retain(|f| match work.get(&f.name) {
            None => true,
            Some(Port::Retry(at, _)) => Instant::now() >= *at,
            Some(_) => false,
        });
        if !use_now.is_empty() {
            r.tell(Status::Looking {
                ports: use_now.iter().map(|f| f.name.clone()).collect(),
            });
        }
        // First all addresses, in order, then the threads: which cable gets
        // which must not depend on who is faster.
        let mut start = Vec::new();
        for it in use_now {
            let ip = match on_network(&it) {
                // Its thread only says so.
                Some(_) => Ipv4Addr::UNSPECIFIED,
                None => match plan.address(&it.name, &in_use(&all, &it)) {
                    Ok(ip) => ip,
                    Err(chose) => {
                        r.tell(Status::NoAddress {
                            port: it.name.clone(),
                            chose,
                        });
                        work.insert(it.name, Port::Left);
                        continue;
                    }
                },
            };
            if !ip.is_unspecified() && !opened.contains(&it.name) {
                open_port(&it.name);
                opened.push(it.name.clone());
            }
            start.push((it, ip));
        }
        for (it, ip) in start {
            let errors = match work.get(&it.name) {
                Some(Port::Retry(_, n)) => *n,
                _ => 0,
            };
            let mut run = new_run()?;
            let name = it.name.clone();
            let h = std::thread::spawn(move || run.port(&it, ip));
            work.insert(name, Port::Busy(h, errors));
        }
        let t = Instant::now();
        while t.elapsed() < SCAN_EVERY {
            if r.tick() {
                return Ok(());
            }
            if work
                .values()
                .any(|p| matches!(p, Port::Busy(h, _) if h.is_finished()))
            {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(name: &str, desc: &str, addrs: &[(&str, u8)]) -> Iface {
        let mut it = Iface::new(name);
        it.description = desc.into();
        it.up = true;
        it.running = true;
        it.mac = Some([2, 0, 0, 0, 0, name.len() as u8]);
        it.addrs = addrs
            .iter()
            .map(|(ip, prefix)| IfAddr {
                ip: ip.parse().unwrap(),
                prefix: *prefix,
            })
            .collect();
        it
    }

    #[test]
    fn which_port() {
        let mut usb4 = iface("Ethernet 5", "USB4(TM) P2P Network Adapter", &[]);
        usb4.os_says_tb = true;
        let mut wifi = iface("Wi-Fi", "Intel Wi-Fi 7", &[]);
        wifi.wifi = true;
        let mut out = iface("Ethernet 2", "Realtek USB GbE", &[]);
        out.running = false;
        let lan = iface("Ethernet 3", "Intel I226", &[("192.168.1.5", 24)]);
        let free = iface("Ethernet", "Realtek GbE", &[("fe80::1", 64)]);
        let hyperv = iface("vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter", &[]);
        let bond = iface("bond0", "", &[]);
        let all = [usb4, wifi, out, lan, free, hyperv, bond];
        let names = |only: &[&str]| -> Vec<String> {
            let only: Vec<String> = only.iter().map(|s| s.to_string()).collect();
            ports(&all, &only).into_iter().map(|i| i.name).collect()
        };
        assert_eq!(names(&[]), ["Ethernet", "Ethernet 5", "Ethernet 3"]);
        assert_eq!(names(&["ethernet 5"]), ["Ethernet 5"]);
        assert_eq!(
            names(&["Ethernet 5", "ethernet"]),
            ["Ethernet 5", "Ethernet"]
        );
        assert!(names(&["Ethernet 2"]).is_empty());
    }

    #[test]
    fn each_cable_has_its_own_address() {
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        let mut p = Plan {
            chose: None,
            given: vec![],
        };
        assert_eq!(p.address("a", &[]), Ok(ip("192.168.67.1")));
        assert_eq!(p.address("b", &[]), Ok(ip("172.16.67.1")));
        // The same after a cable was out and in again.
        assert_eq!(p.address("a", &[]), Ok(ip("192.168.67.1")));
        assert_eq!(p.address("b", &[]), Ok(ip("172.16.67.1")));
        // Unless a network took it meanwhile.
        let vpn = [(ip("172.16.0.0"), 12)];
        assert_eq!(p.address("b", &vpn), Ok(ip("10.67.67.1")));
        assert_eq!(p.address("c", &vpn), Ok(ip("192.168.67.5")));

        let mut p = Plan {
            chose: Some(ip("10.1.1.1")),
            given: vec![],
        };
        assert_eq!(p.address("a", &[]), Ok(ip("10.1.1.1")));
        assert_eq!(p.address("b", &[]), Ok(ip("192.168.67.1")));
        assert_eq!(p.address("a", &[]), Ok(ip("10.1.1.1")));
        let lan = [(ip("10.1.1.0"), 24)];
        assert_eq!(p.address("a", &lan), Err(Some(ip("10.1.1.1"))));
        assert_eq!(p.address("b", &[(ip("0.0.0.0"), 8)]), Ok(ip("10.1.1.1")));
    }

    #[test]
    fn an_old_lease_is_not_a_network() {
        let it = iface("en5", "USB LAN", &[("192.168.67.2", 30)]);
        assert_eq!(on_network(&it), None);
        for a in [
            ("192.168.67.2", 24),
            ("192.168.5.2", 30),
            ("2001:db8::1", 64),
        ] {
            assert!(
                on_network(&iface("en5", "USB LAN", &[a])).is_some(),
                "{a:?}"
            );
        }
    }

    #[test]
    fn packets() {
        let mut p = vec![0x45, 0, 0, 32, 0, 0, 0x40, 0, 64, 17, 0, 0];
        p.extend([192, 168, 67, 1, 255, 255, 255, 255]);
        p.extend([0, 67, 0, 68, 0, 12, 0, 0]);
        p.extend(b"abcd");
        assert_eq!(udp_payload(&p), Some((68, &b"abcd"[..])));
        // Ethernet padding after the packet, a cut packet, garbage.
        let mut long = p.clone();
        long.extend([0; 14]);
        assert_eq!(udp_payload(&long), Some((68, &b"abcd"[..])));
        for n in 0..p.len() {
            assert_eq!(udp_payload(&p[..n]), None, "{n}");
        }
        #[cfg(unix)]
        {
            let q = packet_to_all(SocketAddrV4::new(dhcp::HOST_IPS[0], 68), 67, b"what?");
            assert_eq!(udp_payload(&q), Some((67, &b"what?"[..])));
            let sum: u32 = q[..20]
                .chunks(2)
                .map(|c| u32::from(u16::from_be_bytes([c[0], c[1]])))
                .sum();
            assert_eq!((sum & 0xffff) + (sum >> 16), 0xffff, "IP checksum");
        }
        for (i, v) in [(0, 0x65), (0, 0x44), (0, 0x4f), (6, 0x20), (9, 6), (25, 3)] {
            let mut bad = p.clone();
            bad[i] = v;
            assert_eq!(udp_payload(&bad), None, "byte {i}");
        }
    }

    #[test]
    fn status_lines() {
        for s in [
            Status::NoLink,
            Status::Host {
                ip: dhcp::HOST_IPS[0],
                port: "Ethernet 3".into(),
            },
            Status::Failed { why: "x".into() },
        ] {
            let l = serde_json::to_string(&s).unwrap();
            assert_eq!(serde_json::from_str::<Status>(&l).unwrap(), s, "{l}");
        }
    }

    #[test]
    fn an_address_alone_is_not_confirmed() {
        let a = |ip: &str, prefix| IfAddr {
            ip: ip.parse().unwrap(),
            prefix,
        };
        assert_eq!(confirmed(&a("192.168.67.2", 24)), None);
        assert_eq!(confirmed(&a("192.168.67.2", 30)), None);
        assert_eq!(confirmed(&a("127.0.0.1", 30)), None);
    }

    /// Changes this computer's network for a moment, so only on request, as
    /// an administrator: `cargo test --lib real_port -- --ignored`.
    /// Checks what no other test can: that the system lets us add an address
    /// to a port without touching the rest, use the DHCP ports next to its
    /// own client, and send and receive broadcasts there.
    #[test]
    #[ignore = "changes the network settings of this computer"]
    fn real_port() {
        let find = |name: Option<&str>| {
            netif::list_raw()
                .unwrap()
                .into_iter()
                .find(|i| match name {
                    Some(n) => i.name == n,
                    None => i.up && !i.loopback && i.mac.is_some() && i.ipv4().is_some(),
                })
                .expect("a network port with an address")
        };
        let before = find(None);
        let theirs = before.ipv4().unwrap();
        let ip = dhcp::pick_host(None, &in_use(&[], &before)).expect("a free address");
        {
            let _added = Added::new(&before, ip, dhcp::PREFIX).unwrap();
            let now = find(Some(&before.name));
            for a in before.addrs.iter().filter(|a| a.ip.is_ipv4()) {
                assert!(now.addrs.contains(a), "lost {a:?}");
            }
            assert!(now.addrs.contains(&IfAddr {
                ip: ip.into(),
                prefix: dhcp::PREFIX
            }));
            let ours = Socks::new(&before, before.mac.unwrap(), ip).unwrap();
            let client = bind(&before, theirs, dhcp::CLIENT_PORT).unwrap();
            let nonce = [7; 8];
            let probe = Msg::probe(77, [2, 0, 0, 0, 0, 9], &nonce);
            let mut host = Host::new(ip, nonce, [0; 6]).unwrap();
            let (mut asked, mut offered) = (false, false);
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(5) && !offered {
                broadcast(&client, &probe, dhcp::SERVER_PORT).unwrap();
                std::thread::sleep(Duration::from_millis(200));
                for m in messages(&ours.server) {
                    asked |= m == probe;
                    if let Answer::Send(r) | Answer::SendAfterCheck(r) = host.on_client(&m) {
                        broadcast(&ours.server, &r, dhcp::CLIENT_PORT).unwrap();
                    }
                }
                std::thread::sleep(Duration::from_millis(100));
                offered |= messages(&client).iter().any(|m| m.server_id() == Some(ip));
            }
            assert!(asked, "the question did not arrive");
            assert!(offered, "the offer did not arrive");
        }
        let after = find(Some(&before.name));
        assert!(after.addrs.iter().all(|a| a.ip != ip), "address left");
        assert!(!note_path().exists());
    }

    /// Whether the DHCP client of macOS takes what we send. Both ends are on
    /// one machine: feth0 and feth1, joined. The server's address is not
    /// added, because macOS ignores messages from an address of its own.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "needs a pair of feth ports"]
    fn mac_client() {
        let port = |name: &str| {
            let all = netif::list_raw().unwrap();
            all.into_iter().find(|i| i.name == name).expect(name)
        };
        let (it, mac) = (port("feth0"), port("feth0").mac.unwrap());
        let ip = dhcp::HOST_IPS[0];
        let seen = Seen::new(&it).unwrap();
        let mut host = Host::new(ip, [7; 8], mac).unwrap();
        renew(&port("feth1"));
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(20) {
            std::thread::sleep(TICK);
            for m in seen.take(dhcp::SERVER_PORT) {
                if let Answer::Send(r) | Answer::SendAfterCheck(r) = host.on_client(&m) {
                    println!("{:?} -> {:?}", m.kind(), r.kind());
                    let from = SocketAddrV4::new(ip, dhcp::SERVER_PORT);
                    let p = packet_to_all(from, dhcp::CLIENT_PORT, &r.bytes());
                    seen.raw.send(mac, &p).unwrap();
                }
            }
            let got = port("feth1").addrs;
            if got.iter().any(|a| a.ip == IpAddr::V4(host.client_ip())) {
                return;
            }
        }
        panic!("no address: {:?}", port("feth1").addrs);
    }
}
