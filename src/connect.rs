// SPDX-License-Identifier: GPL-3.0-or-later
//! Connecting to a peer over the right interface.
//!
//! Every IPv4 link-local subnet is 169.254.0.0/16, so with a second
//! interface claiming it (a VPN like Tailscale on Windows, Wi-Fi on macOS)
//! the OS may route a connection to the peer away from the Thunderbolt link.
//! A [`Target`] therefore carries the interface the peer was seen on, and
//! IPv4 sockets are pinned to it (IP_BOUND_IF on macOS, IP_UNICAST_IF plus a
//! source-address bind on Windows, a source bind elsewhere). Scoped IPv6
//! link-local addresses carry their interface in the scope id already.

use crate::netif::{self, Iface};
use crate::util::out_of_buffers;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Delay before starting the next address when the previous one has not
/// connected yet (RFC 8305 uses 250 ms).
pub const STAGGER: Duration = Duration::from_millis(250);

/// One way to reach a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target {
    pub addr: SocketAddr,
    /// Local interface to send through (0: let the OS route).
    pub ifindex: u32,
    /// Local address on that interface, used as the IPv4 source.
    pub local: Option<IpAddr>,
}

impl Target {
    pub fn unbound(addr: SocketAddr) -> Target {
        Target {
            addr,
            ifindex: 0,
            local: None,
        }
    }

    /// `host:port`, with the zone for scoped IPv6.
    pub fn dial_string(&self) -> String {
        netif::dial_string(&self.addr)
    }

    /// Human description: `169.254.1.2:46702 via Ethernet 5`.
    pub fn describe(&self) -> String {
        match (self.addr, self.ifindex) {
            (SocketAddr::V4(_), i) if i != 0 => {
                let name = netif::index_to_name(i).unwrap_or_else(|| i.to_string());
                format!("{} via {name}", self.dial_string())
            }
            _ => self.dial_string(),
        }
    }

    /// Preference order: scoped IPv6 link-local, then interface-bound IPv4,
    /// then anything else.
    fn rank(&self) -> u8 {
        match self.addr {
            SocketAddr::V6(v) if v.scope_id() != 0 => 0,
            SocketAddr::V4(_) if self.ifindex != 0 => 1,
            SocketAddr::V4(_) => 2,
            SocketAddr::V6(_) => 3,
        }
    }
}

/// Sort targets into preference order and drop duplicates.
pub fn order(ts: &mut Vec<Target>) {
    ts.sort_by_key(Target::rank);
    let mut seen = Vec::new();
    ts.retain(|t| {
        if seen.contains(&t.addr) {
            false
        } else {
            seen.push(t.addr);
            true
        }
    });
}

/// The interface (and its address) whose IPv4 subnet holds `ip`.
pub fn iface_for_v4(ifaces: &[Iface], ip: &IpAddr) -> Option<(u32, IpAddr)> {
    ifaces.iter().find_map(|i| {
        i.addrs
            .iter()
            .find(|a| a.ip.is_ipv4() && same_subnet(&a.ip, ip, a.prefix))
            .map(|a| (i.index, a.ip))
    })
}

/// Pin a Target for `addr`: link-local IPv4 gets the Thunderbolt interface
/// whose subnet holds it.
pub fn target_for(addr: SocketAddr, tb: &[Iface]) -> Target {
    let mut t = Target::unbound(addr);
    match addr {
        SocketAddr::V4(v) if v.ip().is_link_local() => {
            if let Some((idx, local)) = iface_for_v4(tb, &addr.ip()) {
                t.ifindex = idx;
                t.local = Some(local);
            }
        }
        SocketAddr::V6(v) => t.ifindex = v.scope_id(),
        _ => {}
    }
    t
}

/// Resolve `host:port` into ordered targets.
pub fn targets_for(addr: &str) -> io::Result<Vec<Target>> {
    let tb = netif::candidates().unwrap_or_default();
    let mut v: Vec<Target> = netif::resolve(addr)?
        .into_iter()
        .map(|a| target_for(a, &tb))
        .collect();
    order(&mut v);
    Ok(v)
}

pub fn same_subnet(a: &IpAddr, b: &IpAddr, prefix: u8) -> bool {
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let m = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix.min(32))
            };
            u32::from(*a) & m == u32::from(*b) & m
        }
        _ => false,
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn pin_v4(s: &Socket, ifindex: u32) -> io::Result<()> {
    s.bind_device_by_index_v4(std::num::NonZeroU32::new(ifindex))
}

#[cfg(windows)]
pub(crate) fn pin_v4(s: &Socket, ifindex: u32) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{setsockopt, IPPROTO_IP, IP_UNICAST_IF};
    // IPv4 takes the index in network byte order.
    let v: u32 = ifindex.to_be();
    let r = unsafe {
        setsockopt(
            s.as_raw_socket() as _,
            IPPROTO_IP,
            IP_UNICAST_IF,
            &v as *const u32 as *const u8,
            4,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(any(target_os = "macos", windows)))]
pub(crate) fn pin_v4(_s: &Socket, _ifindex: u32) -> io::Result<()> {
    Ok(()) // the source-address bind below does the work on Linux
}

/// Waits between attempts when the system is out of network buffers.
const BUFFER_WAITS_MS: [u64; 5] = [50, 100, 200, 400, 800];

/// Connect to one target, pinned to its interface. Tries again, with a new
/// socket, while the system is out of network buffers.
pub fn connect(t: &Target, timeout: Duration) -> io::Result<TcpStream> {
    retry_out_of_buffers(|| connect_once(t, timeout))
}

fn retry_out_of_buffers<T>(mut f: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    for ms in BUFFER_WAITS_MS {
        match f() {
            Err(e) if out_of_buffers(&e) => std::thread::sleep(Duration::from_millis(ms)),
            r => return r,
        }
    }
    f()
}

fn connect_once(t: &Target, timeout: Duration) -> io::Result<TcpStream> {
    let dom = if t.addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let s = Socket::new(dom, Type::STREAM, Some(Protocol::TCP))?;
    if t.addr.is_ipv4() && t.ifindex != 0 {
        pin_v4(&s, t.ifindex)?;
        if let Some(local) = t.local.filter(|l| l.is_ipv4()) {
            s.bind(&SockAddr::from(SocketAddr::new(local, 0)))?;
        }
    }
    s.connect_timeout(&t.addr.into(), timeout)?;
    Ok(s.into())
}

/// Try `targets` in order, starting the next one every [`STAGGER`] while
/// earlier attempts are still pending (happy eyeballs). Returns the first
/// connection and the target it used.
pub fn connect_any(targets: &[Target], timeout: Duration) -> io::Result<(TcpStream, Target)> {
    if targets.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "no addresses"));
    }
    if targets.len() == 1 {
        return connect(&targets[0], timeout).map(|s| (s, targets[0]));
    }
    let (tx, rx) = mpsc::channel();
    let deadline = Instant::now() + timeout;
    let mut started = 0;
    let mut failed = Vec::new();
    loop {
        if started < targets.len() {
            let t = targets[started];
            let tx = tx.clone();
            std::thread::spawn(move || {
                let _ = tx.send((t, connect(&t, timeout)));
            });
            started += 1;
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        // Wait for a result, but no longer than the stagger while there are
        // targets left to start.
        let wait = if started < targets.len() {
            STAGGER.min(deadline - now)
        } else {
            deadline - now
        };
        match rx.recv_timeout(wait) {
            Ok((t, Ok(s))) => return Ok((s, t)),
            Ok((t, Err(e))) => {
                failed.push(format!("{}: {e}", t.describe()));
                if failed.len() == targets.len() {
                    break;
                }
                // Loop: a fast failure starts the next target right away.
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if started >= targets.len() {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    if failed.len() < targets.len() {
        failed.push("timed out".into());
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("could not connect ({})", failed.join("; ")),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netif::IfAddr;
    use std::net::TcpListener;

    fn tb_iface() -> Iface {
        let mut it = Iface::new("Ethernet 5");
        it.index = 7;
        it.addrs = vec![
            IfAddr {
                ip: "169.254.10.2".parse().unwrap(),
                prefix: 16,
            },
            IfAddr {
                ip: "fe80::1".parse().unwrap(),
                prefix: 64,
            },
        ];
        it
    }

    #[test]
    fn v4_link_local_is_pinned_to_the_tb_interface() {
        let t = target_for("169.254.10.1:46702".parse().unwrap(), &[tb_iface()]);
        assert_eq!(t.ifindex, 7);
        assert_eq!(t.local, Some("169.254.10.2".parse().unwrap()));
        let t = target_for("10.0.0.2:46702".parse().unwrap(), &[tb_iface()]);
        assert_eq!((t.ifindex, t.local), (0, None));
    }

    #[test]
    fn scoped_v6_first() {
        let v6 = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::2".parse().unwrap(),
            46702,
            0,
            7,
        ));
        let mut ts = vec![
            target_for("169.254.10.1:46702".parse().unwrap(), &[tb_iface()]),
            Target::unbound("169.254.10.1:46702".parse().unwrap()),
            target_for(v6, &[]),
        ];
        order(&mut ts);
        assert_eq!(ts.len(), 2, "duplicate address dropped");
        assert!(ts[0].addr.is_ipv6());
        assert_eq!(ts[1].ifindex, 7);
    }

    #[test]
    fn happy_eyeballs_skips_a_dead_address() {
        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let good = ln.local_addr().unwrap();
        // A closed port on loopback fails fast; the good one must still win.
        let dead = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let ts = [Target::unbound(dead), Target::unbound(good)];
        let (_s, t) = connect_any(&ts, Duration::from_secs(3)).unwrap();
        assert_eq!(t.addr, good);
        assert!(connect_any(&ts[..1], Duration::from_secs(1)).is_err());
    }

    #[test]
    fn retries_only_when_out_of_buffers() {
        #[cfg(unix)]
        let code = libc::ENOBUFS;
        #[cfg(windows)]
        let code = windows_sys::Win32::Networking::WinSock::WSAENOBUFS;
        let mut n = 0;
        let r = retry_out_of_buffers(|| {
            n += 1;
            if n < 3 {
                Err(io::Error::from_raw_os_error(code))
            } else {
                Ok(n)
            }
        });
        assert_eq!(r.unwrap(), 3);
        let mut n = 0;
        let r: io::Result<()> = retry_out_of_buffers(|| {
            n += 1;
            Err(io::ErrorKind::ConnectionRefused.into())
        });
        assert_eq!(
            (r.unwrap_err().kind(), n),
            (io::ErrorKind::ConnectionRefused, 1)
        );
    }

    #[test]
    fn subnet_match() {
        let a: IpAddr = "169.254.10.1".parse().unwrap();
        assert!(same_subnet(&a, &"169.254.200.7".parse().unwrap(), 16));
        assert!(!same_subnet(&a, &"169.253.0.1".parse().unwrap(), 16));
    }
}
