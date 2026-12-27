// SPDX-License-Identifier: GPL-3.0-or-later
//! Finds the network interfaces that carry a Thunderbolt/USB4 host-to-host
//! IP link, and resolves addresses with IPv6 zone ids.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, ToSocketAddrs};

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos as platform;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use self::windows as platform;

#[cfg(all(unix, not(target_os = "macos")))]
mod linux;
#[cfg(all(unix, not(target_os = "macos")))]
use linux as platform;

#[cfg(unix)]
mod unix;

pub use platform::{index_to_name, list_raw, name_to_index};

/// Linux: why an interface is a Thunderbolt/USB4 network link, from its
/// name and the names of its /sys/class/net/<if>/device/driver and
/// device/subsystem links. `None`: not one (it may still be a
/// [`Kind::Possible`] link through its 169.254 address).
pub fn linux_tb_reason(name: &str, driver: &str, subsystem: &str) -> Option<&'static str> {
    let d = driver.to_ascii_lowercase();
    if d == "thunderbolt-net" || d == "thunderbolt_net" {
        Some("thunderbolt-net driver")
    } else if subsystem == "thunderbolt" {
        Some("on the Thunderbolt bus")
    } else if name.starts_with("thunderbolt") {
        Some("thunderbolt-net interface name")
    } else if d.contains("thunderbolt") || d.contains("usb4") {
        Some("Thunderbolt/USB4 driver")
    } else {
        None
    }
}

/// How an interface was classified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Other,
    /// Link-local IPv4 on a non-Wi-Fi, non-virtual interface: maybe a TB link.
    Possible,
    /// Named/described as Thunderbolt or USB4 by the OS.
    Thunderbolt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IfAddr {
    pub ip: IpAddr,
    pub prefix: u8,
}

#[derive(Debug, Clone)]
pub struct Iface {
    /// OS interface name: en1, bridge0, "Ethernet 3".
    pub name: String,
    /// Hardware port name / adapter description.
    pub description: String,
    pub index: u32,
    pub mtu: u32,
    /// Administratively up.
    pub up: bool,
    /// Link (media) up.
    pub running: bool,
    pub loopback: bool,
    pub multicast: bool,
    pub wifi: bool,
    pub addrs: Vec<IfAddr>,
    pub kind: Kind,
    pub reason: String,
    /// Bridge members (macOS Thunderbolt Bridge).
    pub members: Vec<String>,
    /// Set by the platform layer when the OS itself says this is Thunderbolt/USB4.
    pub(crate) os_says_tb: bool,
}

impl Iface {
    pub fn new(name: &str) -> Iface {
        Iface {
            name: name.to_string(),
            description: String::new(),
            index: 0,
            mtu: 0,
            up: false,
            running: false,
            loopback: false,
            multicast: false,
            wifi: false,
            addrs: vec![],
            kind: Kind::Other,
            reason: String::new(),
            members: vec![],
            os_says_tb: false,
        }
    }

    pub fn ipv4(&self) -> Option<Ipv4Addr> {
        self.addrs.iter().find_map(|a| match a.ip {
            IpAddr::V4(v) => Some(v),
            _ => None,
        })
    }
}

const VIRTUAL_NAME_PREFIXES: &[&str] = &[
    "lo",
    "awdl",
    "llw",
    "utun",
    "gif",
    "stf",
    "anpi",
    "ap",
    "vmenet",
    "bridge1",
    "vEthernet",
    "docker",
    "veth",
    "tailscale",
    "zt",
    "wg",
    "isatap",
    "Teredo",
];
const VIRTUAL_DESC_WORDS: &[&str] = &[
    "virtual",
    "hyper-v",
    "vmware",
    "virtualbox",
    "loopback",
    "tunnel",
    "tap-windows",
    "wireguard",
    "tailscale",
    "zerotier",
    "bluetooth",
];

/// Looks like a VPN/VM/tunnel/AWDL interface that can never be a TB link.
pub fn is_virtual(name: &str, desc: &str) -> bool {
    let d = desc.to_lowercase();
    VIRTUAL_NAME_PREFIXES.iter().any(|p| name.starts_with(p))
        || VIRTUAL_DESC_WORDS.iter().any(|w| d.contains(w))
}

pub fn is_link_local4(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v) if v.is_link_local())
}

pub fn is_link_local6(ip: &Ipv6Addr) -> bool {
    ip.segments()[0] & 0xffc0 == 0xfe80
}

/// All interfaces, classified, Thunderbolt first.
pub fn list() -> io::Result<Vec<Iface>> {
    let mut out = list_raw()?;
    for it in &mut out {
        if it.loopback {
            continue;
        }
        if it.os_says_tb {
            it.kind = Kind::Thunderbolt;
        } else if !it.wifi
            && !is_virtual(&it.name, &it.description)
            && it.addrs.iter().any(|a| is_link_local4(&a.ip))
        {
            it.kind = Kind::Possible;
            it.reason = "169.254/16 address on a non-Wi-Fi interface".into();
        }
    }
    // Members of a Thunderbolt bridge are Thunderbolt too (the bridge carries the IP).
    let bridges: Vec<(String, Vec<String>)> = out
        .iter()
        .filter(|i| i.kind == Kind::Thunderbolt)
        .map(|i| (i.name.clone(), i.members.clone()))
        .collect();
    for (bridge, members) in bridges {
        for it in out
            .iter_mut()
            .filter(|i| members.contains(&i.name) && i.kind != Kind::Thunderbolt)
        {
            it.kind = Kind::Thunderbolt;
            it.reason = format!("member of {bridge}");
        }
    }
    out.sort_by_key(|i| std::cmp::Reverse(i.kind));
    Ok(out)
}

/// Thunderbolt (then possible-Thunderbolt) interfaces that are up and have
/// an address.
pub fn candidates() -> io::Result<Vec<Iface>> {
    let all = list()?;
    let mut v: Vec<Iface> = all
        .into_iter()
        .filter(|i| i.up && !i.addrs.is_empty() && i.kind != Kind::Other)
        .collect();
    v.sort_by_key(|i| std::cmp::Reverse(i.kind));
    Ok(v)
}

/// Socket addresses to listen on for the given interfaces: every IPv4
/// address and every IPv6 link-local address (with its scope id).
pub fn listen_addrs(ifs: &[Iface], port: u16) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for it in ifs {
        for a in &it.addrs {
            match a.ip {
                IpAddr::V4(v) => out.push(SocketAddr::new(IpAddr::V4(v), port)),
                IpAddr::V6(v) if is_link_local6(&v) => {
                    out.push(SocketAddr::V6(SocketAddrV6::new(v, port, 0, it.index)))
                }
                IpAddr::V6(v) => out.push(SocketAddr::new(IpAddr::V6(v), port)),
            }
        }
    }
    out
}

/// Interface names that look virtual (never Thunderbolt). Loopback excluded.
pub fn virtual_set() -> HashMap<String, bool> {
    list_raw()
        .unwrap_or_default()
        .into_iter()
        .filter(|i| !i.loopback && is_virtual(&i.name, &i.description))
        .map(|i| (i.name, true))
        .collect()
}

/// Format an address for display / dialing: `fe80::1%en5` for scoped IPv6.
pub fn host_string(a: &SocketAddr) -> String {
    match a {
        SocketAddr::V6(v) if v.scope_id() != 0 => {
            let zone = index_to_name(v.scope_id()).unwrap_or_else(|| v.scope_id().to_string());
            format!("{}%{}", v.ip(), zone)
        }
        _ => a.ip().to_string(),
    }
}

/// `host:port` string for a socket address, bracketing IPv6 (with zone).
pub fn dial_string(a: &SocketAddr) -> String {
    match a {
        SocketAddr::V6(_) => format!("[{}]:{}", host_string(a), a.port()),
        SocketAddr::V4(_) => a.to_string(),
    }
}

/// Add `port` to a host unless it already has one; handles bare IPv6 with a
/// zone (`fe80::1%en5`) and bracketed forms.
pub fn with_port(h: &str, port: u16) -> String {
    if let Some(rest) = h.strip_prefix('[') {
        if h.contains("]:") {
            return h.to_string();
        }
        return format!("[{}]:{port}", rest.trim_end_matches(']'));
    }
    if h.matches(':').count() == 1 {
        return h.to_string();
    }
    if h.contains(':') {
        return format!("[{h}]:{port}");
    }
    format!("{h}:{port}")
}

/// Resolve `host:port`, understanding IPv6 zone ids by name or number
/// (`[fe80::1%en5]:46702`, `[fe80::1%12]:46702`), which std cannot parse.
pub fn resolve(addr: &str) -> io::Result<Vec<SocketAddr>> {
    let bad = || io::Error::new(io::ErrorKind::InvalidInput, format!("bad address {addr:?}"));
    if let Some(rest) = addr.strip_prefix('[') {
        let (host, port) = rest.split_once("]:").ok_or_else(bad)?;
        let port: u16 = port.parse().map_err(|_| bad())?;
        let (ip, zone) = match host.split_once('%') {
            Some((ip, z)) => (ip, Some(z)),
            None => (host, None),
        };
        let ip: Ipv6Addr = ip.parse().map_err(|_| bad())?;
        let scope = match zone {
            None => 0,
            Some(z) => match z.parse::<u32>() {
                Ok(n) => n,
                Err(_) => name_to_index(z).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, format!("unknown interface {z:?}"))
                })?,
            },
        };
        return Ok(vec![SocketAddr::V6(SocketAddrV6::new(ip, port, 0, scope))]);
    }
    Ok(addr.to_socket_addrs()?.collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_thunderbolt_interfaces() {
        assert_eq!(
            linux_tb_reason("thunderbolt0", "thunderbolt-net", "thunderbolt"),
            Some("thunderbolt-net driver")
        );
        // Renamed by udev/systemd: still found by bus or driver.
        assert!(linux_tb_reason("tb-mac", "", "thunderbolt").is_some());
        assert!(linux_tb_reason("enp0s1", "thunderbolt_net", "").is_some());
        assert!(linux_tb_reason("thunderbolt1", "", "").is_some());
        // Ordinary NICs, a USB Ethernet dongle (usb bus), Wi-Fi.
        assert_eq!(linux_tb_reason("enp3s0", "r8169", "pci"), None);
        assert_eq!(linux_tb_reason("enx00e04c", "r8152", "usb"), None);
        assert_eq!(linux_tb_reason("wlp2s0", "iwlwifi", "pci"), None);
    }

    #[test]
    fn virtual_detection() {
        assert!(!is_virtual("Ethernet 3", "USB4(TM) P2P Network Adapter"));
        assert!(!is_virtual("bridge0", "Thunderbolt Bridge"));
        for (n, d) in [
            ("utun3", ""),
            ("awdl0", ""),
            ("vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter"),
            ("Ethernet 9", "TAP-Windows Adapter V9"),
        ] {
            assert!(is_virtual(n, d), "{n}");
        }
    }

    #[test]
    fn listen_addrs_keep_scope() {
        let mut it = Iface::new("bridge0");
        it.index = 7;
        it.addrs = vec![
            IfAddr {
                ip: "169.254.10.20".parse().unwrap(),
                prefix: 16,
            },
            IfAddr {
                ip: "fe80::1".parse().unwrap(),
                prefix: 64,
            },
        ];
        let got = listen_addrs(&[it], 46702);
        assert_eq!(got[0].to_string(), "169.254.10.20:46702");
        match got[1] {
            SocketAddr::V6(v) => assert_eq!(v.scope_id(), 7),
            _ => panic!(),
        }
        assert!(is_link_local4(&"169.254.1.1".parse().unwrap()));
        assert!(!is_link_local4(&"10.0.0.1".parse().unwrap()));
    }

    #[test]
    fn with_port_forms() {
        for (i, w) in [
            ("169.254.1.2", "169.254.1.2:46702"),
            ("169.254.1.2:9000", "169.254.1.2:9000"),
            ("fe80::1%en5", "[fe80::1%en5]:46702"),
            ("[fe80::1%en5]", "[fe80::1%en5]:46702"),
            ("[fe80::1%en5]:9000", "[fe80::1%en5]:9000"),
            ("pc.local", "pc.local:46702"),
        ] {
            assert_eq!(with_port(i, 46702), w, "{i}");
        }
    }

    #[test]
    fn resolve_numeric_zone() {
        let a = resolve("[fe80::1%3]:46702").unwrap();
        match a[0] {
            SocketAddr::V6(v) => {
                assert_eq!((v.scope_id(), v.port()), (3, 46702));
            }
            _ => panic!(),
        }
        assert_eq!(
            resolve("127.0.0.1:5").unwrap()[0].to_string(),
            "127.0.0.1:5"
        );
        assert!(resolve("[fe80::1%no-such-if0]:1").is_err());
    }
}
