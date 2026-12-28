// SPDX-License-Identifier: GPL-3.0-or-later
//! Which computers are at the other ends of the cables, and their names,
//! whether or not they run cablecopy.
//!
//! Only direct cables are asked, never a network. A computer shows its
//! address by talking to this one (the system's neighbor table) or by
//! answering a question to everyone, or to the paired computers by name; then it is asked for its name in every
//! way that some system answers. One that gives none keeps its address.
//!
//! macOS 27 leaves computers out of the neighbor table when a program that is
//! not Apple's reads it, without an error. Nothing here may depend on it.

use crate::names;
use crate::netif::{self, Iface, Kind};
use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// An entry of the system's neighbor table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub ifindex: u32,
    pub ip: IpAddr,
    pub mac: [u8; 6],
}

/// A computer at the other end of a cable.
#[derive(Debug, Clone)]
pub struct Neighbor {
    pub ifindex: u32,
    pub ips: Vec<IpAddr>,
    pub name: Option<String>,
    mac: Option<[u8; 6]>,
    /// It said the name itself, to cablecopy: better than a looked up one.
    sure: bool,
    seen: Instant,
    /// Lookups so far, and when the next one is due.
    asked: u32,
    next: Instant,
}

impl Neighbor {
    /// Its address, IPv4 if known: easier to read.
    pub fn ip(&self) -> Option<IpAddr> {
        let v4 = self.ips.iter().find(|i| i.is_ipv4());
        v4.or(self.ips.first()).copied()
    }

    /// Its name, or else its address.
    pub fn show(&self) -> Option<String> {
        self.name
            .clone()
            .or_else(|| self.ip().map(|i| i.to_string()))
    }
}

/// Forgotten when neither seen nor in the neighbor table for this long.
const FORGET: Duration = Duration::from_secs(60);
/// More than a few on one cable means a switch; enough is enough.
const MOST: usize = 8;

#[derive(Default)]
pub struct Neighbors {
    list: Mutex<Vec<Neighbor>>,
    /// The cables at the last look.
    cables: Mutex<Vec<Iface>>,
}

impl Neighbors {
    /// Look now and keep looking, on whatever cables there are.
    pub fn watch() -> Arc<Neighbors> {
        let me = Arc::new(Neighbors::default());
        let weak = Arc::downgrade(&me);
        std::thread::spawn(move || {
            let mut rounds = 0;
            let mut heard = Overheard::default();
            while let Some(me) = weak.upgrade() {
                let cables = netif::cables();
                *me.cables.lock().unwrap() = cables.clone();
                heard.follow(&cables);
                me.round(&cables);
                me.overheard(&heard, &cables);
                drop(me);
                rounds += 1;
                std::thread::sleep(Duration::from_secs(if rounds < 5 { 2 } else { 5 }));
            }
        });
        me
    }

    /// Look once, for as long as it takes (about two seconds).
    pub fn once() -> Arc<Neighbors> {
        let me = Arc::new(Neighbors::default());
        let cables = netif::cables();
        if !cables.is_empty() {
            let mut heard = Overheard::default();
            heard.follow(&cables);
            me.round(&cables);
            me.overheard(&heard, &cables);
        }
        me
    }

    fn overheard(&self, heard: &Overheard, cables: &[Iface]) {
        heard.take(|ifindex, b, ip| {
            let on = cables.iter().find(|c| c.index == ifindex);
            let ours = |c: &Iface| c.addrs.iter().any(|a| a.ip == ip);
            if on.is_some_and(|c| !ours(c)) && usable(&ip, &[]) {
                self.note(ifindex, ip, None, names::host_in(b, &ip), false);
            }
        });
    }

    /// The cables that are watched, as of a few seconds ago at most.
    pub fn cables(&self) -> Vec<Iface> {
        self.cables.lock().unwrap().clone()
    }

    /// The computers on the cable `ifindex`.
    pub fn on(&self, ifindex: u32) -> Vec<Neighbor> {
        let l = self.list.lock().unwrap();
        l.iter().filter(|n| n.ifindex == ifindex).cloned().collect()
    }

    /// `ip` is there, and maybe its name. `sure`: it told cablecopy itself.
    pub fn learn(&self, ifindex: u32, ip: IpAddr, name: Option<&str>, sure: bool) {
        self.note(ifindex, ip, None, name.and_then(names::clean), sure);
    }

    fn note(
        &self,
        ifindex: u32,
        ip: IpAddr,
        mac: Option<[u8; 6]>,
        name: Option<String>,
        sure: bool,
    ) {
        let mut l = self.list.lock().unwrap();
        let now = Instant::now();
        // All that is known of this computer so far. That may be two entries
        // that only now turn out to be one.
        let mut mine: Vec<Neighbor> = Vec::new();
        l.retain(|n| {
            let hit =
                n.ifindex == ifindex && (n.ips.contains(&ip) || (mac.is_some() && n.mac == mac));
            if hit {
                mine.push(n.clone());
            }
            !hit
        });
        if mine.is_empty() && l.iter().filter(|n| n.ifindex == ifindex).count() >= MOST {
            return;
        }
        let mut n = mine.pop().unwrap_or(Neighbor {
            ifindex,
            ips: vec![],
            name: None,
            mac: None,
            sure: false,
            seen: now,
            asked: 0,
            next: now,
        });
        for o in mine {
            n.ips.extend(o.ips);
            if n.name.is_none() || (o.sure && !n.sure) {
                n.name = o.name.or(n.name);
                n.sure |= o.sure;
            }
        }
        n.seen = now;
        if mac.is_some() && n.mac.is_some() && n.mac != mac {
            // Another computer has the address now.
            (n.ips, n.name, n.sure, n.asked, n.next) = (vec![], None, false, 0, now);
        }
        n.mac = mac.or(n.mac);
        if !n.ips.contains(&ip) {
            n.ips.push(ip);
        }
        if name.is_some() && (sure || !n.sure) {
            n.name = name;
            n.sure = sure;
        }
        // Without hardware addresses, the name shows that two addresses on
        // one cable are one computer.
        l.retain(|o| {
            let same = o.ifindex == ifindex
                && o.name.is_some()
                && o.name == n.name
                && (o.mac.is_none() || n.mac.is_none() || o.mac == n.mac);
            if same {
                let more: Vec<IpAddr> = o
                    .ips
                    .iter()
                    .filter(|i| !n.ips.contains(i))
                    .copied()
                    .collect();
                n.ips.extend(more);
                n.mac = n.mac.or(o.mac);
                n.sure |= o.sure;
            }
            !same
        });
        n.ips.sort(); // IPv4 first
        l.push(n);
        l.sort_by_key(|n| (n.ifindex, n.ip()));
    }

    /// One look at every cable.
    pub fn round(self: &Arc<Self>, cables: &[Iface]) {
        let ours: Vec<IpAddr> = netif::list_raw()
            .unwrap_or_default()
            .iter()
            .flat_map(|i| i.addrs.iter().map(|a| a.ip))
            .collect();
        // A cable that is out takes its computer with it.
        self.list
            .lock()
            .unwrap()
            .retain(|n| cables.iter().any(|c| c.index == n.ifindex));
        let socks: Vec<Socks> = cables.iter().map(Socks::new).collect();
        let pings: Vec<_> = cables
            .iter()
            .map(|c| {
                let c = c.clone();
                std::thread::spawn(move || {
                    let v = netif::ping_all(&c, Duration::from_millis(500));
                    (c.index, v)
                })
            })
            .collect();
        let paired = crate::auth::peer_names();
        for s in &socks {
            s.ask_everyone();
            for host in &paired {
                s.ask_for(host);
            }
        }
        self.hear(&socks, &ours, Duration::from_millis(600));
        for (ifindex, ips) in pings.into_iter().filter_map(|p| p.join().ok()) {
            for ip in ips.into_iter().map(IpAddr::V6) {
                if usable(&ip, &ours) {
                    self.note(ifindex, ip, None, None, false);
                }
            }
        }
        self.read_table(cables, &ours);
        let mut asked = false;
        for s in &socks {
            for ip in self.unnamed(s.ifindex) {
                asked = true;
                s.ask(&ip);
                // The system may know more ways, and is let through its own
                // firewall. It can take long, so nobody waits for it.
                let (me, ifindex) = (Arc::downgrade(self), s.ifindex);
                std::thread::spawn(move || {
                    let name = netif::name_of(&ip, ifindex);
                    if let (Some(me), Some(name)) = (me.upgrade(), name) {
                        me.learn(ifindex, ip, Some(&name), false);
                    }
                });
            }
        }
        if asked {
            self.hear(&socks, &ours, Duration::from_millis(1200));
            // Those that answered are in the table now, with one hardware
            // address for all of their addresses.
            self.read_table(cables, &ours);
        }
        self.list
            .lock()
            .unwrap()
            .retain(|n| n.seen.elapsed() < FORGET);
    }

    fn read_table(&self, cables: &[Iface], ours: &[IpAddr]) {
        for e in netif::neighbors().unwrap_or_default() {
            let on = cables.iter().any(|c| c.index == e.ifindex);
            if on && usable(&e.ip, ours) && e.mac != [0; 6] && e.mac[0] & 1 == 0 {
                self.note(e.ifindex, e.ip, Some(e.mac), None, false);
            }
        }
    }

    /// Addresses of computers on this cable that have no name yet and were
    /// not asked lately. Marks them as asked.
    fn unnamed(&self, ifindex: u32) -> Vec<IpAddr> {
        let now = Instant::now();
        let mut out = Vec::new();
        for n in self.list.lock().unwrap().iter_mut() {
            if n.ifindex != ifindex || n.name.is_some() || n.next > now {
                continue;
            }
            n.asked += 1;
            // Often at first: it may still be starting up.
            n.next = now + Duration::from_secs([1, 1, 5, 20][n.asked.min(4) as usize - 1]);
            out.extend(n.ips.iter().take(4));
        }
        out
    }

    fn hear(&self, socks: &[Socks], ours: &[IpAddr], d: Duration) {
        let until = Instant::now() + d;
        let mut buf = [0u8; 9000];
        while Instant::now() < until {
            let mut quiet = true;
            for s in socks {
                for u in s.v4.iter().chain(&s.v6) {
                    if let Ok((n, from)) = u.recv_from(&mut buf) {
                        quiet = false;
                        let ip = from.ip();
                        if usable(&ip, ours) {
                            let name = names::host_in(&buf[..n], &ip);
                            self.note(s.ifindex, ip, None, name, false);
                        }
                    }
                }
            }
            if quiet {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

/// An address that another computer can have.
fn usable(ip: &IpAddr, ours: &[IpAddr]) -> bool {
    let odd = match ip {
        IpAddr::V4(v) => v.is_broadcast() || v.octets()[3] == 255 && v.is_link_local(),
        IpAddr::V6(v) => !netif::is_link_local6(v),
    };
    !odd && !ip.is_multicast() && !ip.is_unspecified() && !ip.is_loopback() && !ours.contains(ip)
}

/// What computers tell everyone by themselves over mDNS, such as their name
/// when a cable is plugged in. Only on Unix: a socket for the group's address
/// takes nothing from the system's own responder there, and the Windows
/// firewall lets only that one hear it.
#[derive(Default)]
struct Overheard {
    /// With the addresses they were made for.
    socks: Vec<(UdpSocket, u32, Ipv4Addr)>,
}

impl Overheard {
    fn follow(&mut self, cables: &[Iface]) {
        let want: Vec<(u32, Ipv4Addr)> = cables
            .iter()
            .filter_map(|c| Some((c.index, c.ipv4()?)))
            .collect();
        self.socks.retain(|s| want.contains(&(s.1, s.2)));
        for (i, ip) in want {
            if cfg!(unix) && !self.socks.iter().any(|s| (s.1, s.2) == (i, ip)) {
                if let Ok(s) = Self::open(i, ip) {
                    self.socks.push((s, i, ip));
                }
            }
        }
    }

    fn open(ifindex: u32, ip: Ipv4Addr) -> io::Result<UdpSocket> {
        let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        s.set_reuse_address(true)?;
        #[cfg(unix)]
        s.set_reuse_port(true)?;
        crate::connect::pin_v4(&s, ifindex)?;
        s.set_nonblocking(true)?;
        s.bind(&SocketAddr::from((names::MDNS4, names::MDNS_PORT)).into())?;
        s.join_multicast_v4(&names::MDNS4, &ip)?;
        Ok(s.into())
    }

    fn take(&self, mut on: impl FnMut(u32, &[u8], IpAddr)) {
        let mut buf = [0u8; 9000];
        for (s, ifindex, _) in &self.socks {
            for _ in 0..64 {
                let Ok((n, from)) = s.recv_from(&mut buf) else {
                    break;
                };
                on(*ifindex, &buf[..n], from.ip());
            }
        }
    }
}

/// Sockets on one cable.
struct Socks {
    ifindex: u32,
    v4: Option<UdpSocket>,
    v6: Option<UdpSocket>,
    /// Everyone on the cable, for NetBIOS.
    broadcast: Ipv4Addr,
}

impl Socks {
    fn new(it: &Iface) -> Socks {
        let v4 = it.addrs.iter().find_map(|a| match a.ip {
            IpAddr::V4(v) => Some((v, a.prefix)),
            _ => None,
        });
        let open4 = |ip: Ipv4Addr| -> io::Result<UdpSocket> {
            let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
            crate::connect::pin_v4(&s, it.index)?;
            s.set_broadcast(true)?;
            s.set_multicast_if_v4(&ip)?;
            s.set_multicast_loop_v4(false)?;
            s.set_nonblocking(true)?;
            s.bind(&SocketAddr::from((ip, 0)).into())?;
            Ok(s.into())
        };
        let open6 = || -> io::Result<UdpSocket> {
            let s = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
            s.set_only_v6(true)?;
            s.set_multicast_if_v6(it.index)?;
            s.set_multicast_loop_v6(false)?;
            s.set_nonblocking(true)?;
            s.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into())?;
            Ok(s.into())
        };
        let has6 = it
            .addrs
            .iter()
            .any(|a| matches!(a.ip, IpAddr::V6(v) if netif::is_link_local6(&v)));
        Socks {
            ifindex: it.index,
            v4: v4.and_then(|(ip, _)| open4(ip).ok()),
            v6: if has6 { open6().ok() } else { None },
            broadcast: v4.map_or(Ipv4Addr::BROADCAST, |(ip, p)| {
                Ipv4Addr::from(u32::from(ip) | u32::MAX.checked_shr(p.into()).unwrap_or(0))
            }),
        }
    }

    /// Errors do not matter: what is not answered is asked again.
    fn send(&self, to: IpAddr, port: u16, b: &[u8]) {
        let _ = match (to, &self.v4, &self.v6) {
            (IpAddr::V4(ip), Some(s), _) => s.send_to(b, (ip, port)),
            (IpAddr::V6(ip), _, Some(s)) => {
                s.send_to(b, SocketAddrV6::new(ip, port, 0, self.ifindex))
            }
            _ => return,
        };
    }

    /// Get whoever is there to show an address.
    fn ask_everyone(&self) {
        let q = names::ptr_query(names::ANY_SERVICE, 1);
        self.send(names::MDNS4.into(), names::MDNS_PORT, &q);
        self.send(names::MDNS6.into(), names::MDNS_PORT, &q);
        let q = names::netbios_anyone(2);
        self.send(self.broadcast.into(), names::NETBIOS_PORT, &q);
    }

    /// Get the computer called `host` to show its addresses, if it is there.
    fn ask_for(&self, host: &str) {
        for (mdns, port, v4, v6) in [
            (true, names::MDNS_PORT, names::MDNS4, names::MDNS6),
            (false, names::LLMNR_PORT, names::LLMNR4, names::LLMNR6),
        ] {
            for (to, is6) in [(IpAddr::from(v4), false), (IpAddr::from(v6), true)] {
                if let Some(q) = names::host_query(host, mdns, is6, 5) {
                    self.send(to, port, &q);
                }
            }
        }
    }

    /// Ask the computer at `ip` for its name.
    fn ask(&self, ip: &IpAddr) {
        let q = names::ptr_query(&names::reverse_name(ip), 3);
        let (mdns, llmnr): (IpAddr, IpAddr) = match ip {
            IpAddr::V4(_) => (names::MDNS4.into(), names::LLMNR4.into()),
            IpAddr::V6(_) => (names::MDNS6.into(), names::LLMNR6.into()),
        };
        for to in [mdns, *ip] {
            self.send(to, names::MDNS_PORT, &q);
        }
        for to in [llmnr, *ip] {
            self.send(to, names::LLMNR_PORT, &q);
        }
        if ip.is_ipv4() {
            self.send(*ip, names::NETBIOS_PORT, &names::netbios_status(4));
        }
    }
}

/// A cable as people see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cable {
    pub ifindex: u32,
    /// "Thunderbolt" or "Ethernet", with the port's name where there are
    /// several of a kind.
    pub port: String,
    /// The computers there: names, or addresses for those without.
    pub who: Vec<String>,
}

impl Cable {
    /// "Thunderbolt: MacBook-Pro", or just the port if nobody was seen.
    pub fn label(&self) -> String {
        if self.who.is_empty() {
            return self.port.clone();
        }
        format!("{}: {}", self.port, self.who.join(", "))
    }
}

/// Describe `cables`.
pub fn describe(cables: &[Iface], n: &Neighbors) -> Vec<Cable> {
    let kind = |i: &Iface| match i.kind {
        Kind::Thunderbolt => "Thunderbolt",
        _ => "Ethernet",
    };
    cables
        .iter()
        .map(|i| {
            let k = kind(i);
            // One computer can be there twice, until the system's table shows
            // that a new address of it belongs to the same hardware.
            let mut who: Vec<String> = Vec::new();
            for w in n.on(i.index).iter().filter_map(Neighbor::show) {
                if !who.contains(&w) {
                    who.push(w);
                }
            }
            let several = cables.iter().filter(|o| kind(o) == k).count() > 1;
            Cable {
                ifindex: i.index,
                port: if several {
                    format!("{k} ({})", i.name)
                } else {
                    k.to_string()
                },
                who,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn one_computer_with_two_addresses() {
        let n = Neighbors::default();
        let mac = Some([2, 0, 0, 0, 0, 1]);
        n.note(7, ip("fe80::1"), None, Some("mac".into()), false);
        n.note(7, ip("169.254.1.1"), None, None, false);
        assert_eq!(n.on(7).len(), 2);
        // The neighbor table shows that both are one.
        n.note(7, ip("fe80::1"), mac, None, false);
        n.note(7, ip("169.254.1.1"), mac, None, false);
        let v = n.on(7);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].name.as_deref(), Some("mac"));
        assert_eq!(v[0].ip(), Some(ip("169.254.1.1")));
        // What it says itself wins, and stays.
        n.learn(7, ip("fe80::1"), Some("Mac"), true);
        n.learn(7, ip("169.254.1.1"), Some("other"), false);
        assert_eq!(n.on(7)[0].show().unwrap(), "Mac");
        // Another computer with the first one's address.
        n.note(7, ip("169.254.1.1"), Some([2, 0, 0, 0, 0, 9]), None, false);
        assert_eq!(n.on(7)[0].show().unwrap(), "169.254.1.1");
        n.learn(7, ip("169.254.1.1"), Some("Mac"), true);
        // The same address on another cable is another computer.
        n.learn(9, ip("169.254.1.1"), None, false);
        assert_eq!(n.on(9)[0].show().unwrap(), "169.254.1.1");
        assert_eq!(n.on(7)[0].show().unwrap(), "Mac");
    }

    #[test]
    fn one_computer_by_its_name() {
        let n = Neighbors::default();
        n.note(7, ip("fe80::1"), None, Some("PC".into()), false);
        n.note(7, ip("169.254.1.1"), None, Some("PC".into()), false);
        assert_eq!(n.on(7).len(), 1);
        assert_eq!(n.on(7)[0].ips, [ip("169.254.1.1"), ip("fe80::1")]);
        // Two with one name, but different hardware, or on another cable.
        n.note(7, ip("fe80::1"), Some([2, 0, 0, 0, 0, 1]), None, false);
        let other = Some([2, 0, 0, 0, 0, 2]);
        n.note(7, ip("169.254.1.9"), other, Some("PC".into()), false);
        n.note(9, ip("169.254.1.1"), None, Some("PC".into()), false);
        assert_eq!((n.on(7).len(), n.on(9).len()), (2, 1));
    }

    #[test]
    fn labels() {
        let cable = |name: &str, index, kind| {
            let mut i = Iface::new(name);
            i.index = index;
            i.kind = kind;
            i
        };
        let n = Neighbors::default();
        n.learn(7, ip("169.254.1.1"), Some("MacBook-Pro.local"), false);
        n.learn(9, ip("169.254.2.2"), None, false);
        let mut c = vec![
            cable("Ethernet 5", 7, Kind::Thunderbolt),
            cable("Ethernet", 9, Kind::Direct),
        ];
        let l = |c: &[Iface]| -> Vec<String> { describe(c, &n).iter().map(Cable::label).collect() };
        assert_eq!(l(&c), ["Thunderbolt: MacBook-Pro", "Ethernet: 169.254.2.2"]);
        n.learn(7, ip("10.67.67.6"), Some("MacBook-Pro"), true);
        assert_eq!(l(&c)[0], "Thunderbolt: MacBook-Pro");
        c.push(cable("Ethernet 3", 11, Kind::Direct));
        assert_eq!(
            l(&c)[1..],
            ["Ethernet (Ethernet): 169.254.2.2", "Ethernet (Ethernet 3)"]
        );
    }

    #[test]
    fn whose_addresses_count() {
        let ours = [ip("169.254.1.1")];
        assert!(usable(&ip("169.254.1.2"), &ours) && usable(&ip("fe80::2"), &ours));
        for bad in [
            "169.254.1.1",
            "169.254.255.255",
            "224.0.0.251",
            "ff02::1",
            "2001:db8::1",
        ] {
            assert!(!usable(&ip(bad), &ours), "{bad}");
        }
    }
}
