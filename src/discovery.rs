// SPDX-License-Identifier: GPL-3.0-or-later
//! UDP beacons: a receiver announces itself once a second on each
//! Thunderbolt interface (IPv4 and IPv6 link-scoped multicast, hop limit 1);
//! `cablecopy peers` listens and reports.

use crate::connect::{self, Target};
use crate::netif::{self, Iface};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::collections::{HashMap, HashSet};
use std::io;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// UDP port beacons are sent to.
pub const PORT: u16 = 46703;
pub const GROUP4: Ipv4Addr = Ipv4Addr::new(239, 255, 74, 78);
pub const GROUP6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0x7478, 1);
/// Program id sent in beacons. The app was called tbxfer, then usb4xfer; releases
/// up to that name only listen to "tbxfer", so beacons keep it on the wire
/// and both old and new builds find each other.
pub const BEACON_APP: &str = "tbxfer";
/// Program ids a beacon may carry: the wire id and the app's current name.
pub const BEACON_APPS: [&str; 3] = [BEACON_APP, "usb4xfer", "cablecopy"];

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Beacon {
    /// [`BEACON_APP`] (any of [`BEACON_APPS`] is accepted).
    pub app: String,
    pub proto: u16,
    pub ver: String,
    pub host: String,
    pub os: String,
    pub port: u16,
    pub id: String,
    /// MTU of the interface the beacon was sent on (0: unknown / old peer).
    #[serde(default)]
    pub mtu: u32,
}

/// A receiver seen on the network.
#[derive(Debug, Clone)]
pub struct Peer {
    pub beacon: Beacon,
    /// Every address the beacon arrived from, pinned to the local interface
    /// it arrived on, in preference order (scoped IPv6 link-local first).
    pub targets: Vec<Target>,
    /// Local interface the beacon arrived on.
    pub iface: String,
}

impl Peer {
    /// Preferred `host:port` to connect to.
    pub fn dial(&self) -> Option<String> {
        self.targets.first().map(Target::dial_string)
    }

    pub fn addrs(&self) -> Vec<SocketAddr> {
        self.targets.iter().map(|t| t.addr).collect()
    }

    /// This peer is a receiver running on this machine: its beacons came
    /// from one of our own addresses. Host names are only a fallback (no
    /// addresses), since two machines can share one and Windows and macOS
    /// may spell the same one differently.
    pub fn is_self(&self, me_host: &str, local: &HashSet<IpAddr>) -> bool {
        if self.targets.is_empty() {
            return self.beacon.host.eq_ignore_ascii_case(me_host);
        }
        self.targets.iter().any(|t| local.contains(&t.addr.ip()))
    }
}

/// Every address configured on this machine (any interface).
pub fn local_ips() -> HashSet<IpAddr> {
    netif::list_raw()
        .unwrap_or_default()
        .into_iter()
        .flat_map(|i| i.addrs.into_iter().map(|a| a.ip))
        .collect()
}

/// Outcome of looking for the one other receiver.
#[derive(Debug)]
pub enum Pick {
    /// Exactly one receiver on another machine.
    One(Peer),
    /// Nothing heard at all.
    None,
    /// Only receivers on this machine answered.
    OnlySelf(Vec<Peer>),
    /// More than one other machine.
    Many(Vec<Peer>),
}

/// Choose the receiver for `--to auto`: never one on this machine.
pub fn pick_other(peers: Vec<Peer>, me_host: &str, local: &HashSet<IpAddr>) -> Pick {
    let (mine, mut others): (Vec<Peer>, Vec<Peer>) =
        peers.into_iter().partition(|p| p.is_self(me_host, local));
    match others.len() {
        1 => Pick::One(others.remove(0)),
        0 if mine.is_empty() => Pick::None,
        0 => Pick::OnlySelf(mine),
        _ => Pick::Many(others),
    }
}

/// Smallest MTU at which no warning is given (jumbo frames).
pub const GOOD_MTU: u32 = 9000;

/// A warning when one side's MTU is far below the other's: TCP uses the
/// smaller one (MSS) in both directions, so the larger side gains nothing.
pub fn mtu_mismatch(local: u32, peer: u32) -> Option<String> {
    if local == 0 || peer == 0 {
        return None;
    }
    let (lo, hi) = (local.min(peer), local.max(peer));
    if lo >= GOOD_MTU || hi < 2 * lo {
        return None;
    }
    let who = if local < peer {
        "this machine"
    } else {
        "the peer"
    };
    Some(format!(
        "MTU mismatch: this machine {local}, peer {peer}. TCP uses the smaller value, so {who} \
         limits throughput (raise it to {GOOD_MTU}: `cablecopy setup` on macOS)"
    ))
}

fn v4_socket() -> io::Result<Socket> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_multicast_ttl_v4(1)?;
    s.set_multicast_loop_v4(true)?;
    Ok(s)
}

fn v6_socket() -> io::Result<Socket> {
    let s = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_only_v6(true)?;
    s.set_multicast_hops_v6(1)?;
    s.set_multicast_loop_v6(true)?;
    Ok(s)
}

/// Send `b` on each interface returned by `ifaces` (re-evaluated every tick,
/// since Thunderbolt links come and go) every `interval` until `stop`.
pub fn announce(
    b: &Beacon,
    ifaces: impl Fn() -> Vec<Iface>,
    interval: Duration,
    stop: Arc<AtomicBool>,
) {
    let mut b = b.clone();
    let s4 = v4_socket().ok();
    let s6 = v6_socket().ok();
    let dst4: SockAddr = SocketAddrV4::new(GROUP4, PORT).into();
    while !stop.load(Ordering::Relaxed) {
        for it in ifaces() {
            b.mtu = it.mtu;
            let payload = serde_json::to_vec(&b).expect("beacon serialises");
            if let (Some(s), Some(v4)) = (&s4, it.ipv4()) {
                if s.set_multicast_if_v4(&v4).is_ok() {
                    let _ = s.send_to(&payload, &dst4);
                }
            }
            if let Some(s) = &s6 {
                if it.index != 0 && s.set_multicast_if_v6(it.index).is_ok() {
                    let dst: SockAddr = SocketAddrV6::new(GROUP6, PORT, 0, it.index).into();
                    let _ = s.send_to(&payload, &dst);
                }
            }
        }
        std::thread::sleep(interval);
    }
}

fn bind_reuse(s: &Socket, addr: SocketAddr) -> io::Result<()> {
    s.set_reuse_address(true)?;
    #[cfg(unix)]
    s.set_reuse_port(true)?;
    s.bind(&addr.into())
}

fn recv_loop(s: Socket, deadline: &Mutex<Instant>, mut on: impl FnMut(&[u8], SocketAddr)) {
    let mut buf = [MaybeUninit::<u8>::uninit(); 2048];
    loop {
        let now = Instant::now();
        let dl = *deadline.lock().unwrap();
        if now >= dl {
            return;
        }
        // Short slices so a deadline brought forward is noticed.
        let wait = (dl - now).clamp(Duration::from_millis(10), Duration::from_millis(100));
        let _ = s.set_read_timeout(Some(wait));
        match s.recv_from(&mut buf) {
            Ok((n, from)) => {
                // SAFETY: recv_from initialised the first n bytes.
                let data: Vec<u8> = buf[..n]
                    .iter()
                    .map(|b| unsafe { b.assume_init() })
                    .collect();
                if let Some(a) = from.as_socket() {
                    on(&data, a);
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(_) => return,
        }
    }
}

/// After the first beacon from another host, keep listening this long for
/// its other addresses (each tick sends IPv4 and IPv6 back to back).
pub const SETTLE: Duration = Duration::from_millis(300);

/// Collect beacons arriving on the given interfaces for `d`.
pub fn listen(ifaces: &[Iface], d: Duration) -> io::Result<Vec<Peer>> {
    listen_until(ifaces, d, None)
}

/// Like [`listen`], but given this machine's addresses, return [`SETTLE`]
/// after the first beacon from another machine instead of waiting out `d`.
pub fn listen_until(
    ifaces: &[Iface],
    d: Duration,
    first_other: Option<HashSet<IpAddr>>,
) -> io::Result<Vec<Peer>> {
    let deadline = Arc::new(Mutex::new(Instant::now() + d));
    let me = first_other;
    let peers: Arc<Mutex<HashMap<String, Peer>>> = Arc::default();
    let ifaces_v = ifaces.to_vec();
    let record = {
        let (peers, deadline) = (peers.clone(), deadline.clone());
        move |data: &[u8], src: SocketAddr, ifname: String, ifindex: u32, local: Option<IpAddr>| {
            let Ok(b) = serde_json::from_slice::<Beacon>(data) else {
                return;
            };
            if !BEACON_APPS.contains(&b.app.as_str()) || b.port == 0 {
                return;
            }
            if me.as_ref().is_some_and(|me| !me.contains(&src.ip())) {
                let mut dl = deadline.lock().unwrap();
                *dl = (*dl).min(Instant::now() + SETTLE);
            }
            let addr = match src {
                SocketAddr::V4(v) => SocketAddr::new(IpAddr::V4(*v.ip()), b.port),
                SocketAddr::V6(v) => {
                    SocketAddr::V6(SocketAddrV6::new(*v.ip(), b.port, 0, v.scope_id()))
                }
            };
            let t = Target {
                addr,
                ifindex,
                local,
            };
            let mut p = peers.lock().unwrap();
            let e = p.entry(b.id.clone()).or_insert_with(|| Peer {
                beacon: b,
                targets: vec![],
                iface: ifname,
            });
            if !e.targets.iter().any(|x| x.addr == addr) {
                e.targets.push(t);
            }
        }
    };

    let mut threads = Vec::new();
    let mut errs = Vec::new();
    match Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .and_then(|s| bind_reuse(&s, SocketAddr::from((Ipv4Addr::UNSPECIFIED, PORT))).map(|_| s))
    {
        Ok(s) => {
            for it in ifaces {
                if let Some(v4) = it.ipv4() {
                    let _ = s.join_multicast_v4(&GROUP4, &v4);
                }
            }
            let (record, ifs, dl) = (record.clone(), ifaces_v.clone(), deadline.clone());
            threads.push(std::thread::spawn(move || {
                recv_loop(s, &dl, |data, src| {
                    // No IP_PKTINFO here: take the interface whose subnet
                    // holds the source, and remember our address on it so
                    // connections can be pinned to that interface.
                    let hit = connect::iface_for_v4(&ifs, &src.ip());
                    let ifname = hit
                        .and_then(|(idx, _)| ifs.iter().find(|i| i.index == idx))
                        .map(|i| i.name.clone())
                        .unwrap_or_default();
                    let (idx, local) = hit.map_or((0, None), |(i, l)| (i, Some(l)));
                    record(data, src, ifname, idx, local)
                })
            }));
        }
        Err(e) => errs.push(e),
    }
    match Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).and_then(|s| {
        s.set_only_v6(true)?;
        bind_reuse(&s, SocketAddr::from((Ipv6Addr::UNSPECIFIED, PORT)))?;
        Ok(s)
    }) {
        Ok(s) => {
            for it in ifaces {
                if it.index != 0 {
                    let _ = s.join_multicast_v6(&GROUP6, it.index);
                }
            }
            let (record, ifs, dl) = (record.clone(), ifaces_v.clone(), deadline.clone());
            threads.push(std::thread::spawn(move || {
                recv_loop(s, &dl, |data, src| {
                    let idx = match src {
                        SocketAddr::V6(v) => v.scope_id(),
                        _ => 0,
                    };
                    let ifname = ifs
                        .iter()
                        .find(|i| i.index == idx)
                        .map(|i| i.name.clone())
                        .or_else(|| netif::index_to_name(idx))
                        .unwrap_or_default();
                    record(data, src, ifname, idx, None)
                })
            }));
        }
        Err(e) => errs.push(e),
    }
    for t in threads {
        let _ = t.join();
    }
    if errs.len() == 2 {
        return Err(errs.remove(0));
    }
    let mut out: Vec<Peer> = peers.lock().unwrap().values().cloned().collect();
    for p in &mut out {
        connect::order(&mut p.targets);
    }
    out.sort_by(|a, b| a.beacon.host.cmp(&b.beacon.host));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn beacon_json_round_trip() {
        let b = Beacon {
            app: BEACON_APP.into(),
            proto: 1,
            ver: "x".into(),
            host: "h".into(),
            os: "macos".into(),
            port: 46702,
            id: "ab".into(),
            mtu: 9000,
        };
        let j = serde_json::to_vec(&b).unwrap();
        assert_eq!(serde_json::from_slice::<Beacon>(&j).unwrap(), b);
        // Beacons from older builds have no mtu.
        let old = r#"{"app":"tbxfer","proto":1,"ver":"x","host":"h","os":"windows","port":46702,"id":"cd"}"#;
        assert_eq!(serde_json::from_str::<Beacon>(old).unwrap().mtu, 0);
        // Builds named tbxfer only accept "tbxfer": keep sending it.
        assert_eq!(BEACON_APP, "tbxfer");
        assert!(BEACON_APPS.contains(&"cablecopy") && BEACON_APPS.contains(&"usb4xfer"));
    }

    fn peer(host: &str, id: &str, ip: &str) -> Peer {
        Peer {
            beacon: Beacon {
                app: BEACON_APP.into(),
                host: host.into(),
                id: id.into(),
                port: 46702,
                ..Default::default()
            },
            targets: vec![Target {
                addr: SocketAddr::new(ip.parse().unwrap(), 46702),
                ifindex: 15,
                local: None,
            }],
            iface: "bridge0".into(),
        }
    }

    fn mine() -> HashSet<IpAddr> {
        ["169.254.10.1", "fe80::1c2b:3aff:fe4d:5e6f", "127.0.0.1"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect()
    }

    #[test]
    fn auto_skips_own_receiver() {
        // Our own beacon (same machine, whatever its host name says) and the PC's.
        let own = peer("GU605CM", "aa", "169.254.10.1");
        let pc = peer("GU605CM", "bb", "169.254.10.2");
        match pick_other(vec![own.clone(), pc], "MacBook-Pro", &mine()) {
            Pick::One(p) => assert_eq!(p.beacon.id, "bb"),
            other => panic!("{other:?}"),
        }
        // Host name differs in case only: still ours by address.
        let own6 = peer("macbook-pro", "cc", "fe80::1c2b:3aff:fe4d:5e6f");
        assert!(own6.is_self("MacBook-Pro", &mine()));
        // Only ourselves: never pick it.
        assert!(matches!(
            pick_other(vec![own], "x", &mine()),
            Pick::OnlySelf(v) if v.len() == 1
        ));
        assert!(matches!(pick_other(vec![], "x", &mine()), Pick::None));
        let a = peer("a", "1", "169.254.1.1");
        let b = peer("b", "2", "169.254.1.2");
        assert!(matches!(pick_other(vec![a, b], "x", &mine()), Pick::Many(v) if v.len() == 2));
        // No addresses: fall back to the host name.
        let mut bare = peer("MacBook-Pro", "dd", "169.254.9.9");
        bare.targets.clear();
        assert!(bare.is_self("macbook-pro", &mine()));
    }

    #[test]
    fn mtu_warnings() {
        assert!(mtu_mismatch(9000, 9000).is_none());
        assert!(mtu_mismatch(9000, 65522).is_none());
        assert!(mtu_mismatch(0, 9000).is_none());
        assert!(mtu_mismatch(1500, 1500).is_none());
        assert!(mtu_mismatch(1500, 9000)
            .unwrap()
            .contains("this machine limits"));
        assert!(mtu_mismatch(9000, 1500)
            .unwrap()
            .contains("the peer limits"));
        assert!(mtu_mismatch(4000, 9000).unwrap().contains("this machine"));
    }
}
