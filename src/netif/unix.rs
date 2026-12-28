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

/// The system's own lookup of the name of `ip`, which may take seconds.
pub fn name_of(ip: &IpAddr, ifindex: u32) -> Option<String> {
    let sa: socket2::SockAddr = match ip {
        IpAddr::V4(v) => std::net::SocketAddrV4::new(*v, 0).into(),
        IpAddr::V6(v) => std::net::SocketAddrV6::new(*v, 0, 0, ifindex).into(),
    };
    let mut buf = [0 as libc::c_char; 256];
    // SAFETY: both pointers are valid for the lengths given.
    let r = unsafe {
        libc::getnameinfo(
            sa.as_ptr().cast(),
            sa.len(),
            buf.as_mut_ptr(),
            buf.len() as _,
            std::ptr::null_mut(),
            0,
            libc::NI_NAMEREQD,
        )
    };
    (r == 0).then(|| {
        unsafe { CStr::from_ptr(buf.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    })
}

/// Ping everyone on a link (IPv6, ff02::1) and return the addresses that
/// answer within `wait`; nothing where the system does not let users ping.
pub fn ping_all(it: &Iface, wait: std::time::Duration) -> Vec<Ipv6Addr> {
    use socket2::{Domain, Protocol, Socket, Type};
    let run = || -> io::Result<Vec<Ipv6Addr>> {
        let s = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::ICMPV6))?;
        s.set_multicast_if_v6(it.index)?;
        s.set_multicast_loop_v6(false)?;
        let to =
            std::net::SocketAddrV6::new(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1), 0, 0, it.index);
        // Echo request; the system fills in the checksum.
        s.send_to(&[128, 0, 0, 0, 0xcc, 1, 0, 1], &to.into())?;
        let until = std::time::Instant::now() + wait;
        let mut out = Vec::new();
        let mut buf = [std::mem::MaybeUninit::uninit(); 256];
        while out.len() < 8 {
            let left = until.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                break;
            }
            s.set_read_timeout(Some(left))?;
            let Ok((n, from)) = s.recv_from(&mut buf) else {
                break;
            };
            // SAFETY: recv_from filled in the first n bytes.
            let reply = n > 0 && unsafe { buf[0].assume_init() } == 129;
            if let (true, Some(a)) = (reply, from.as_socket_ipv6()) {
                out.push(*a.ip());
            }
        }
        Ok(out)
    };
    run().unwrap_or_default()
}

/// "0:1b:2:aa:0:f", with or without leading zeros.
pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let v: Vec<u8> = s
        .split(':')
        .map(|h| u8::from_str_radix(h, 16).ok())
        .collect::<Option<_>>()?;
    v.try_into().ok()
}
