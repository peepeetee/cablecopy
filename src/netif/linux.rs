// SPDX-License-Identifier: GPL-3.0-or-later
//! Linux: the thunderbolt-net driver names interfaces thunderbolt0...;
//! MTU, link state, driver and bus come from /sys/class/net. Renamed
//! interfaces are still recognised by their driver or bus.

use super::unix::{parse_mac, run};
use super::Iface;
use crate::neighbors::Entry;
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::path::Path;

pub use super::unix::{index_to_name, name_to_index};

pub fn list_raw() -> io::Result<Vec<Iface>> {
    let mut ifs = super::unix::getifaddrs_list()?;
    for it in &mut ifs {
        let base = Path::new("/sys/class/net").join(&it.name);
        if let Ok(m) = fs::read_to_string(base.join("mtu")) {
            it.mtu = m.trim().parse().unwrap_or(0);
        }
        if let Ok(s) = fs::read_to_string(base.join("operstate")) {
            it.running = it.running && matches!(s.trim(), "up" | "unknown");
        }
        it.mac = fs::read_to_string(base.join("address"))
            .ok()
            .and_then(|s| parse_mac(s.trim()));
        let link_name = |p: &str| {
            fs::read_link(base.join(p))
                .ok()
                .and_then(|d| d.file_name().map(|s| s.to_string_lossy().into_owned()))
                .unwrap_or_default()
        };
        let driver = link_name("device/driver");
        let subsystem = link_name("device/subsystem");
        if !driver.is_empty() {
            it.description = driver.clone();
        }
        it.wifi = base.join("wireless").exists();
        if let Some(why) = super::linux_tb_reason(&it.name, &driver, &subsystem) {
            it.os_says_tb = true;
            it.reason = why.into();
        }
    }
    Ok(ifs)
}

/// Other computers this one talked to.
pub fn neighbors() -> io::Result<Vec<Entry>> {
    Ok(parse_neighbors(&run("ip", &["neigh", "show"])?))
}

fn parse_neighbors(s: &str) -> Vec<Entry> {
    s.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let after = |w: &str| f.iter().position(|x| *x == w).and_then(|i| f.get(i + 1));
            // Entries that failed have no "lladdr", or say so.
            if f.contains(&"FAILED") {
                return None;
            }
            Some(Entry {
                ifindex: name_to_index(after("dev")?)?,
                ip: f[0].parse().ok()?,
                mac: parse_mac(after("lladdr")?)?,
            })
        })
        .collect()
}

/// Give an interface one more IPv4 address, until the next restart. What
/// the system configured there stays. Needs root.
pub fn add_addr4(it: &Iface, ip: Ipv4Addr, prefix: u8) -> io::Result<()> {
    run(
        "ip",
        &["addr", "add", &format!("{ip}/{prefix}"), "dev", &it.name],
    )
    .map(drop)
}

pub fn remove_addr4(it: &Iface, ip: Ipv4Addr, prefix: u8) -> io::Result<()> {
    run(
        "ip",
        &["addr", "del", &format!("{ip}/{prefix}"), "dev", &it.name],
    )
    .map(drop)
}

/// IPv4 routes: network, prefix, interface name.
pub fn routes4() -> io::Result<Vec<(Ipv4Addr, u8, String)>> {
    // All tables: Tailscale and other VPNs have their own.
    run("ip", &["-4", "route", "show", "table", "all"]).map(|s| parse_routes(&s))
}

fn parse_routes(s: &str) -> Vec<(Ipv4Addr, u8, String)> {
    s.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            // "local 10.0.0.1 dev ...", "blackhole 10.0.0.0/8": a type first.
            let (ip, prefix) = f.iter().take(2).find_map(|w| {
                let (ip, p) = w.split_once('/').unwrap_or((w, "32"));
                Some((ip.parse().ok()?, p.parse().ok()?))
            })?;
            let dev = f
                .iter()
                .position(|w| *w == "dev")
                .and_then(|i| f.get(i + 1));
            Some((ip, prefix, dev.unwrap_or(&"").to_string()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes() {
        let r = parse_routes(
            "100.64.0.0/10 dev tailscale0 table 52\n\
             default via 192.168.1.1 dev wlan0 proto dhcp\n\
             192.168.1.0/24 dev wlan0 proto kernel scope link src 192.168.1.5\n\
             local 192.168.1.5 dev wlan0 table local\n\
             blackhole 10.0.0.0/8\n",
        );
        let got: Vec<String> = r.iter().map(|(i, p, d)| format!("{i}/{p} {d}")).collect();
        assert_eq!(
            got,
            [
                "100.64.0.0/10 tailscale0",
                "192.168.1.0/24 wlan0",
                "192.168.1.5/32 wlan0",
                "10.0.0.0/8 "
            ]
        );
        let lo = name_to_index("lo").unwrap();
        let n = parse_neighbors(
            "169.254.1.2 dev lo lladdr 02:00:00:00:00:05 REACHABLE\n\
             fe80::1 dev lo lladdr 02:00:00:00:00:05 router STALE\n\
             169.254.1.3 dev lo  INCOMPLETE\n\
             169.254.1.4 dev lo lladdr 02:00:00:00:00:06 FAILED\n",
        );
        assert_eq!(n.len(), 2);
        assert_eq!((n[1].ifindex, n[1].mac), (lo, [2, 0, 0, 0, 0, 5]));
        assert_eq!(parse_mac("02:00:00:aa:00:0f"), Some([2, 0, 0, 0xaa, 0, 15]));
        assert_eq!(parse_mac("00:00:00:00"), None);
    }
}
