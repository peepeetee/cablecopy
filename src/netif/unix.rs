// SPDX-License-Identifier: GPL-3.0-or-later
//! getifaddrs(3)-based interface enumeration shared by macOS and Linux.

use super::{IfAddr, Iface};
use std::ffi::{CStr, CString};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn prefix_len(bytes: &[u8]) -> u8 {
    bytes.iter().map(|b| b.count_ones() as u8).sum()
}

pub fn getifaddrs_list() -> io::Result<Vec<Iface>> {
    let mut out: Vec<Iface> = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut cur = head;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
            .to_string_lossy()
            .into_owned();
        let pos = match out.iter().position(|i| i.name == name) {
            Some(p) => p,
            None => {
                let mut it = Iface::new(&name);
                let flags = ifa.ifa_flags as libc::c_int;
                it.up = flags & libc::IFF_UP != 0;
                it.running = flags & libc::IFF_RUNNING != 0;
                it.loopback = flags & libc::IFF_LOOPBACK != 0;
                it.multicast = flags & libc::IFF_MULTICAST != 0;
                it.index = name_to_index(&name).unwrap_or(0);
                out.push(it);
                out.len() - 1
            }
        };
        if ifa.ifa_addr.is_null() {
            continue;
        }
        let fam = unsafe { (*ifa.ifa_addr).sa_family } as libc::c_int;
        match fam {
            libc::AF_INET => {
                let sa = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                let ip = Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr));
                let prefix = if ifa.ifa_netmask.is_null() {
                    32
                } else {
                    let m = unsafe { &*(ifa.ifa_netmask as *const libc::sockaddr_in) };
                    prefix_len(&m.sin_addr.s_addr.to_ne_bytes())
                };
                out[pos].addrs.push(IfAddr {
                    ip: IpAddr::V4(ip),
                    prefix,
                });
            }
            libc::AF_INET6 => {
                let sa = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                let mut b = sa.sin6_addr.s6_addr;
                // KAME (macOS/BSD) embeds the scope id in bytes 2..4 of
                // link-local addresses returned by getifaddrs.
                if b[0] == 0xfe && (b[1] & 0xc0) == 0x80 {
                    b[2] = 0;
                    b[3] = 0;
                }
                let prefix = if ifa.ifa_netmask.is_null() {
                    128
                } else {
                    let m = unsafe { &*(ifa.ifa_netmask as *const libc::sockaddr_in6) };
                    prefix_len(&m.sin6_addr.s6_addr)
                };
                out[pos].addrs.push(IfAddr {
                    ip: IpAddr::V6(Ipv6Addr::from(b)),
                    prefix,
                });
            }
            #[cfg(target_os = "macos")]
            libc::AF_LINK => {
                if !ifa.ifa_data.is_null() {
                    let d = unsafe { &*(ifa.ifa_data as *const libc::if_data) };
                    out[pos].mtu = d.ifi_mtu;
                }
                // The name comes first in sdl_data, then the address; the
                // whole may be longer than the declared struct.
                let sdl = ifa.ifa_addr as *const libc::sockaddr_dl;
                let (nlen, alen) = unsafe { ((*sdl).sdl_nlen, (*sdl).sdl_alen) };
                if alen == 6 {
                    let mut mac = [0u8; 6];
                    unsafe {
                        let data = std::ptr::addr_of!((*sdl).sdl_data) as *const u8;
                        std::ptr::copy_nonoverlapping(data.add(nlen as usize), mac.as_mut_ptr(), 6);
                    }
                    out[pos].mac = Some(mac);
                }
            }
            _ => {}
        }
    }
    unsafe { libc::freeifaddrs(head) };
    Ok(out)
}

pub fn name_to_index(name: &str) -> Option<u32> {
    let c = CString::new(name).ok()?;
    match unsafe { libc::if_nametoindex(c.as_ptr()) } {
        0 => None,
        n => Some(n),
    }
}

pub fn index_to_name(idx: u32) -> Option<String> {
    let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
    let p = unsafe { libc::if_indextoname(idx, buf.as_mut_ptr()) };
    if p.is_null() {
        return None;
    }
    Some(unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned())
}

/// Run a system tool that must succeed; its output, or its error as ours.
pub fn run(cmd: &str, args: &[&str]) -> io::Result<String> {
    let o = std::process::Command::new(cmd).args(args).output()?;
    if o.status.success() {
        return Ok(String::from_utf8_lossy(&o.stdout).into_owned());
    }
    Err(io::Error::other(format!(
        "{cmd} {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&o.stderr).trim()
    )))
}
