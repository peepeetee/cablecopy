// SPDX-License-Identifier: GPL-3.0-or-later
//! macOS: hardware port names from `networksetup`, link state and bridge
//! members from `ifconfig` (IFF_RUNNING is always set on macOS).

use super::unix::{parse_mac, run};
use super::Iface;
use crate::neighbors::Entry;
use std::collections::HashMap;
use std::io;
use std::net::Ipv4Addr;
use std::process::Command;

pub use super::unix::{index_to_name, name_to_index};

/// Other computers this one talked to.
pub fn neighbors() -> io::Result<Vec<Entry>> {
    let mut v = parse_arp(&run("/usr/sbin/arp", &["-an"])?);
    v.extend(parse_ndp(&run("/usr/sbin/ndp", &["-an"])?));
    Ok(v)
}

/// "? (169.254.1.2) at 2:0:0:0:0:5 on bridge0 [bridge]"
fn parse_arp(s: &str) -> Vec<Entry> {
    s.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let after = |w: &str| f.iter().position(|x| *x == w).and_then(|i| f.get(i + 1));
            Some(Entry {
                ip: f.get(1)?.trim_matches(['(', ')']).parse().ok()?,
                mac: parse_mac(after("at")?)?,
                ifindex: name_to_index(after("on")?)?,
            })
        })
        .collect()
}

/// "fe80::1%bridge0  2:0:0:0:0:5  bridge0 23h59m58s  S  R"
fn parse_ndp(s: &str) -> Vec<Entry> {
    s.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            Some(Entry {
                ip: f.first()?.split('%').next()?.parse().ok()?,
                mac: parse_mac(f.get(1)?)?,
                ifindex: name_to_index(f.get(2)?)?,
            })
        })
        .collect()
}

pub fn list_raw() -> io::Result<Vec<Iface>> {
    let mut ifs = super::unix::getifaddrs_list()?;
    let ports = Command::new("networksetup")
        .arg("-listallhardwareports")
        .output()
        .map(|o| parse_hardware_ports(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default();
    let ifc = Command::new("ifconfig")
        .output()
        .map(|o| parse_ifconfig(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default();
    for it in &mut ifs {
        if let Some(port) = ports.get(&it.name) {
            it.description = port.clone();
            let lp = port.to_lowercase();
            it.wifi = lp.contains("wi-fi") || lp.contains("airport");
            if lp.contains("thunderbolt") {
                it.os_says_tb = true;
                it.reason = format!("hardware port \"{port}\"");
            }
        }
        if let Some(info) = ifc.get(&it.name) {
            if let Some(active) = info.active {
                it.running = it.running && active;
            }
            it.members = info.members.clone();
        }
    }
    Ok(ifs)
}

/// Parse `networksetup -listallhardwareports` into device -> port name.
pub fn parse_hardware_ports(s: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut port: Option<String> = None;
    for line in s.lines().map(str::trim) {
        if let Some(v) = line.strip_prefix("Hardware Port:") {
            port = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("Device:") {
            if let Some(p) = port.take() {
                out.insert(v.trim().to_string(), p);
            }
        }
    }
    out
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct IfconfigInfo {
    /// `status: active` / `inactive`, if reported.
    pub active: Option<bool>,
    pub members: Vec<String>,
}

/// Parse `ifconfig` (all interfaces): media status and bridge members.
pub fn parse_ifconfig(s: &str) -> HashMap<String, IfconfigInfo> {
    let mut out: HashMap<String, IfconfigInfo> = HashMap::new();
    let mut cur: Option<String> = None;
    for line in s.lines() {
        if !line.is_empty() && !line.starts_with('\t') && !line.starts_with(' ') {
            cur = line.split_once(':').map(|(n, _)| n.to_string());
            if let Some(c) = &cur {
                out.entry(c.clone()).or_default();
            }
            continue;
        }
        let Some(c) = &cur else { continue };
        let t = line.trim();
        if let Some(v) = t.strip_prefix("status:") {
            out.get_mut(c).unwrap().active = Some(v.trim() == "active");
        } else if let Some(v) = t.strip_prefix("member:") {
            if let Some(m) = v.split_whitespace().next() {
                out.get_mut(c).unwrap().members.push(m.to_string());
            }
        }
    }
    out
}

/// Give an interface one more IPv4 address, until the next restart. The
/// network service there stays on automatic. Needs root.
pub fn add_addr4(it: &Iface, ip: Ipv4Addr, prefix: u8) -> io::Result<()> {
    let mask = Ipv4Addr::from(u32::MAX << (32 - prefix.clamp(1, 32)));
    run(
        "/sbin/ifconfig",
        &[
            &it.name,
            "inet",
            &ip.to_string(),
            "netmask",
            &mask.to_string(),
            "alias",
        ],
    )
    .map(drop)
}

pub fn remove_addr4(it: &Iface, ip: Ipv4Addr, _prefix: u8) -> io::Result<()> {
    run(
        "/sbin/ifconfig",
        &[&it.name, "inet", &ip.to_string(), "-alias"],
    )
    .map(drop)
}

/// IPv4 routes: network, prefix, interface name.
pub fn routes4() -> io::Result<Vec<(Ipv4Addr, u8, String)>> {
    run("/usr/sbin/netstat", &["-rn", "-f", "inet"]).map(|s| parse_routes(&s))
}

/// Parse `netstat -rn -f inet`, which shortens networks: "10", "169.254",
/// "192.168.1", "172.16/12".
fn parse_routes(s: &str) -> Vec<(Ipv4Addr, u8, String)> {
    s.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let (net, prefix) = match f.first()?.split_once('/') {
                Some((n, p)) => (n, Some(p.parse().ok()?)),
                None => (f[0], None),
            };
            let parts: Vec<u8> = net
                .split('.')
                .map(|p| p.parse().ok())
                .collect::<Option<_>>()?;
            if parts.len() > 4 {
                return None;
            }
            let mut o = [0u8; 4];
            o[..parts.len()].copy_from_slice(&parts);
            let prefix = prefix.unwrap_or(parts.len() as u8 * 8);
            Some((o.into(), prefix, f.get(3)?.to_string()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn neighbor_tables() {
        let lo = name_to_index("lo0").unwrap();
        let v = parse_arp(
            "? (169.254.1.2) at 2:0:0:aa:0:5 on lo0 [ethernet]\n\
             pc.lan (169.254.1.3) at (incomplete) on lo0 [ethernet]\n",
        );
        let mac = [2, 0, 0, 0xaa, 0, 5];
        let ip = "169.254.1.2".parse().unwrap();
        let ifindex = lo;
        assert_eq!(v, [Entry { ifindex, ip, mac }]);
        let v = parse_ndp(
            "Neighbor                        Linklayer Address  Netif Expire    St Flgs Prbs\n\
             fe80::1%lo0                     2:0:0:aa:0:5       lo0   23h59m58s S  R\n\
             fe80::2%lo0                     (incomplete)       lo0   expired   N\n",
        );
        let ip = "fe80::1".parse().unwrap();
        assert_eq!(v, [Entry { ifindex, ip, mac }]);
    }

    const HW: &str = "\nHardware Port: Ethernet Adapter (en4)\nDevice: en4\nEthernet Address: 02:00:00:aa:00:03\n\n\
Hardware Port: Thunderbolt Bridge\nDevice: bridge0\nEthernet Address: 02:00:00:aa:00:02\n\n\
Hardware Port: Wi-Fi\nDevice: en0\nEthernet Address: 02:00:00:aa:00:01\n\n\
Hardware Port: Thunderbolt 1\nDevice: en1\nEthernet Address: 02:00:00:aa:00:02\n\nVLAN Configurations\n===================\n";

    const IFC: &str = "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\
\tether 02:00:00:aa:00:01\n\tstatus: active\n\
bridge0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\
\tmember: en1 flags=3<LEARNING,DISCOVER>\n\t        ifmaxaddr 0 port 10 priority 0 path cost 0\n\
\tmember: en2 flags=3<LEARNING,DISCOVER>\n\tmedia: <unknown type>\n\tstatus: inactive\n\
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n";

    #[test]
    fn routes() {
        let r = parse_routes(
            "Routing tables\n\nInternet:\n\
             Destination        Gateway            Flags               Netif Expire\n\
             default            192.168.1.1        UGScg                 en0\n\
             10                 link#22            UCS                 utun4\n\
             172.16/12          link#22            UCS                 utun4\n\
             192.168.1          link#11            UCS                   en0      !\n\
             192.168.1.5/32     link#11            UCS                   en0      !\n",
        );
        let got: Vec<String> = r.iter().map(|(i, p, d)| format!("{i}/{p} {d}")).collect();
        assert_eq!(
            got,
            [
                "10.0.0.0/8 utun4",
                "172.16.0.0/12 utun4",
                "192.168.1.0/24 en0",
                "192.168.1.5/32 en0"
            ]
        );
    }

    #[test]
    fn hardware_ports() {
        let p = parse_hardware_ports(HW);
        assert_eq!(p.len(), 4);
        assert_eq!(p["bridge0"], "Thunderbolt Bridge");
        assert_eq!(p["en0"], "Wi-Fi");
        assert_eq!(p["en1"], "Thunderbolt 1");
    }

    #[test]
    fn ifconfig_status_and_members() {
        let i = parse_ifconfig(IFC);
        assert_eq!(i["en0"].active, Some(true));
        assert_eq!(i["bridge0"].active, Some(false));
        assert_eq!(i["bridge0"].members, vec!["en1", "en2"]);
        assert_eq!(i["lo0"].active, None);
    }
}
