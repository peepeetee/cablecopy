// SPDX-License-Identifier: GPL-3.0-or-later
//! macOS: hardware port names from `networksetup`, link state and bridge
//! members from `ifconfig` (IFF_RUNNING is always set on macOS).

use super::Iface;
use std::collections::HashMap;
use std::io;
use std::process::Command;

pub use super::unix::{index_to_name, name_to_index};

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

#[cfg(test)]
mod tests {
    use super::*;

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
