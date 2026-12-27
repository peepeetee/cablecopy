// SPDX-License-Identifier: GPL-3.0-or-later
//! Linux: the thunderbolt-net driver names interfaces thunderbolt0...;
//! MTU, link state, driver and bus come from /sys/class/net. Renamed
//! interfaces are still recognised by their driver or bus.

use super::Iface;
use std::fs;
use std::io;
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
