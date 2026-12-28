// SPDX-License-Identifier: GPL-3.0-or-later
//! Windows: everything comes from GetAdaptersAddresses. The USB4 host-to-host
//! link shows up as "USB4(TM) P2P Network Adapter" (compatible id
//! USB4\USB4NET) or Intel "Thunderbolt(TM) Networking".

use super::{IfAddr, Iface};
use crate::neighbors::Entry;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use windows_sys::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_OBJECT_ALREADY_EXISTS, INVALID_HANDLE_VALUE, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CreateUnicastIpAddressEntry, DeleteUnicastIpAddressEntry, FreeMibTable, GetAdaptersAddresses,
    GetIpForwardTable2, GetIpNetTable2, Icmp6CreateFile, Icmp6SendEcho2, IcmpCloseHandle,
    InitializeUnicastIpAddressEntry, GAA_FLAG_INCLUDE_PREFIX, ICMPV6_ECHO_REPLY_LH,
    IP_ADAPTER_ADDRESSES_LH, IP_ADAPTER_NO_MULTICAST, MIB_IPFORWARD_TABLE2, MIB_IPNET_ROW2,
    MIB_IPNET_TABLE2, MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::Networking::WinSock::{
    GetNameInfoW, IpDadStatePreferred, NlnsIncomplete, NlnsUnreachable, AF_INET, AF_INET6,
    AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
};

const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
const IF_TYPE_IEEE80211: u32 = 71;
const IF_OPER_STATUS_UP: i32 = 1;

unsafe fn wstr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
}

fn adapters() -> io::Result<(Vec<u64>, u32)> {
    let mut size: u32 = 32 << 10;
    for _ in 0..4 {
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let r = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                GAA_FLAG_INCLUDE_PREFIX,
                std::ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };
        if r == NO_ERROR {
            return Ok((buf, size));
        }
        if r != ERROR_BUFFER_OVERFLOW {
            return Err(io::Error::from_raw_os_error(r as i32));
        }
    }
    Err(io::Error::other(
        "GetAdaptersAddresses: buffer keeps growing",
    ))
}

pub fn list_raw() -> io::Result<Vec<Iface>> {
    let (buf, _) = adapters()?;
    let mut out = Vec::new();
    let mut p = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !p.is_null() {
        let a = unsafe { &*p };
        p = a.Next;
        let name = unsafe { wstr(a.FriendlyName) };
        let desc = unsafe { wstr(a.Description) };
        let mut it = Iface::new(&name);
        it.description = desc.clone();
        it.index = unsafe { a.Anonymous1.Anonymous.IfIndex };
        if it.index == 0 {
            it.index = a.Ipv6IfIndex;
        }
        it.mtu = a.Mtu;
        it.up = a.OperStatus == IF_OPER_STATUS_UP;
        it.running = it.up;
        it.loopback = a.IfType == IF_TYPE_SOFTWARE_LOOPBACK;
        it.wifi = a.IfType == IF_TYPE_IEEE80211;
        it.multicast = unsafe { a.Anonymous2.Flags } & IP_ADAPTER_NO_MULTICAST == 0;
        if a.PhysicalAddressLength == 6 {
            it.mac = a.PhysicalAddress[..6].try_into().ok();
        }
        let ld = desc.to_lowercase();
        if ld.contains("usb4") || ld.contains("thunderbolt") {
            it.os_says_tb = true;
            it.reason = format!("adapter \"{desc}\"");
        }
        let mut u = a.FirstUnicastAddress;
        while !u.is_null() {
            let ua = unsafe { &*u };
            u = ua.Next;
            let sa = ua.Address.lpSockaddr;
            if sa.is_null() {
                continue;
            }
            let fam = unsafe { (*sa).sa_family };
            let ip = if fam == AF_INET {
                let s = unsafe { &*(sa as *const SOCKADDR_IN) };
                IpAddr::V4(Ipv4Addr::from(u32::from_be(unsafe {
                    s.sin_addr.S_un.S_addr
                })))
            } else if fam == AF_INET6 {
                let s = unsafe { &*(sa as *const SOCKADDR_IN6) };
                IpAddr::V6(Ipv6Addr::from(unsafe { s.sin6_addr.u.Byte }))
            } else {
                continue;
            };
            it.addrs.push(IfAddr {
                ip,
                prefix: ua.OnLinkPrefixLength,
            });
        }
        out.push(it);
    }
    Ok(out)
}

pub fn name_to_index(name: &str) -> Option<u32> {
    list_raw()
        .ok()?
        .into_iter()
        .find(|i| i.name.eq_ignore_ascii_case(name))
        .map(|i| i.index)
}

pub fn index_to_name(idx: u32) -> Option<String> {
    // Windows zone ids are interface indexes; "fe80::1%12" is the native form.
    let _ = idx;
    None
}

fn check(r: u32) -> io::Result<()> {
    match r {
        NO_ERROR => Ok(()),
        e => Err(io::Error::from_raw_os_error(e as i32)),
    }
}

fn addr_row(it: &Iface, ip: Ipv4Addr, prefix: u8) -> MIB_UNICASTIPADDRESS_ROW {
    // SAFETY: a plain C struct, for which all zeros is valid; the call below
    // fills in the defaults.
    let mut row: MIB_UNICASTIPADDRESS_ROW = unsafe { std::mem::zeroed() };
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceIndex = it.index;
    row.Address.Ipv4.sin_family = AF_INET;
    row.Address.Ipv4.sin_addr.S_un.S_addr = u32::from(ip).to_be();
    row.OnLinkPrefixLength = prefix;
    // Usable at once, without the seconds of duplicate detection.
    row.DadState = IpDadStatePreferred;
    row
}

/// Give an interface one more IPv4 address. It is never stored: it is gone
/// after a restart or when the adapter is removed, and the adapter's
/// automatic settings stay as they are. Needs an administrator.
pub fn add_addr4(it: &Iface, ip: Ipv4Addr, prefix: u8) -> io::Result<()> {
    match unsafe { CreateUnicastIpAddressEntry(&addr_row(it, ip, prefix)) } {
        ERROR_OBJECT_ALREADY_EXISTS => Ok(()),
        r => check(r),
    }
}

pub fn remove_addr4(it: &Iface, ip: Ipv4Addr, prefix: u8) -> io::Result<()> {
    check(unsafe { DeleteUnicastIpAddressEntry(&addr_row(it, ip, prefix)) })
}

/// Other computers this one talked to.
pub fn neighbors() -> io::Result<Vec<Entry>> {
    let mut t: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
    check(unsafe { GetIpNetTable2(AF_UNSPEC, &mut t) })?;
    // SAFETY: on success `t` holds NumEntries rows, until FreeMibTable.
    let rows = unsafe {
        std::slice::from_raw_parts(
            std::ptr::addr_of!((*t).Table) as *const MIB_IPNET_ROW2,
            (*t).NumEntries as usize,
        )
    };
    let out = rows
        .iter()
        .filter(|r| {
            r.State != NlnsIncomplete && r.State != NlnsUnreachable && r.PhysicalAddressLength == 6
        })
        .filter_map(|r| {
            // SAFETY: si_family says which member of the union is set.
            let ip = unsafe {
                match r.Address.si_family {
                    AF_INET => IpAddr::V4(Ipv4Addr::from(u32::from_be(
                        r.Address.Ipv4.sin_addr.S_un.S_addr,
                    ))),
                    AF_INET6 => IpAddr::V6(Ipv6Addr::from(r.Address.Ipv6.sin6_addr.u.Byte)),
                    _ => return None,
                }
            };
            Some(Entry {
                ifindex: r.InterfaceIndex,
                ip,
                mac: r.PhysicalAddress[..6].try_into().ok()?,
            })
        })
        .collect();
    unsafe { FreeMibTable(t as *const _) };
    Ok(out)
}

/// Ping everyone on a link (IPv6, ff02::1) and return the address that
/// answers first within `wait`.
pub fn ping_all(it: &Iface, wait: std::time::Duration) -> Vec<Ipv6Addr> {
    let Some(us) = it.addrs.iter().find_map(|a| match a.ip {
        IpAddr::V6(v) if super::is_link_local6(&v) => Some(v),
        _ => None,
    }) else {
        return vec![];
    };
    let addr = |ip: Ipv6Addr| {
        // SAFETY: a plain C struct, for which all zeros is valid.
        let mut a: SOCKADDR_IN6 = unsafe { std::mem::zeroed() };
        a.sin6_family = AF_INET6;
        a.sin6_addr.u.Byte = ip.octets();
        a.Anonymous.sin6_scope_id = it.index;
        a
    };
    let from = addr(us);
    let to = addr(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1));
    let data = *b"cablecop";
    // Aligned, and with room for the reply, the data and an error.
    let mut reply = [0u64; 32];
    // SAFETY: every pointer is valid for the length given; the call returns
    // when it is over, as there is no event.
    let n = unsafe {
        let h = Icmp6CreateFile();
        if h == INVALID_HANDLE_VALUE {
            return vec![];
        }
        let n = Icmp6SendEcho2(
            h,
            std::ptr::null_mut(),
            None,
            std::ptr::null(),
            &from,
            &to,
            data.as_ptr().cast(),
            data.len() as u16,
            std::ptr::null(),
            reply.as_mut_ptr().cast(),
            std::mem::size_of_val(&reply) as u32,
            wait.as_millis() as u32,
        );
        IcmpCloseHandle(h);
        n
    };
    if n == 0 {
        return vec![];
    }
    // SAFETY: a reply was written, and the struct has no invalid values.
    let r = unsafe { std::ptr::read_unaligned(reply.as_ptr() as *const ICMPV6_ECHO_REPLY_LH) };
    let words = r.Address.sin6_addr;
    match r.Status {
        0 => vec![Ipv6Addr::from(words.map(u16::from_be))],
        _ => vec![],
    }
}

/// The system's own lookup of the name of `ip`, which may take seconds.
pub fn name_of(ip: &IpAddr, ifindex: u32) -> Option<String> {
    let sa: socket2::SockAddr = match ip {
        IpAddr::V4(v) => std::net::SocketAddrV4::new(*v, 0).into(),
        IpAddr::V6(v) => std::net::SocketAddrV6::new(*v, 0, 0, ifindex).into(),
    };
    const NAME_REQUIRED: i32 = 4;
    let mut buf = [0u16; 256];
    // SAFETY: both pointers are valid for the lengths given.
    let r = unsafe {
        GetNameInfoW(
            sa.as_ptr().cast(),
            sa.len() as _,
            buf.as_mut_ptr(),
            buf.len() as u32,
            std::ptr::null_mut(),
            0,
            NAME_REQUIRED,
        )
    };
    (r == 0).then(|| unsafe { wstr(buf.as_ptr()) })
}

/// IPv4 routes: network, prefix, interface name.
pub fn routes4() -> io::Result<Vec<(Ipv4Addr, u8, String)>> {
    let names = list_raw()?;
    let mut t: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    check(unsafe { GetIpForwardTable2(AF_INET, &mut t) })?;
    // SAFETY: on success `t` holds NumEntries rows, until FreeMibTable.
    let rows = unsafe {
        std::slice::from_raw_parts(
            std::ptr::addr_of!((*t).Table)
                as *const windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_ROW2,
            (*t).NumEntries as usize,
        )
    };
    let out = rows
        .iter()
        .map(|r| {
            let ip = unsafe { r.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr };
            let name = names
                .iter()
                .find(|i| i.index == r.InterfaceIndex)
                .map_or(String::new(), |i| i.name.clone());
            (
                Ipv4Addr::from(u32::from_be(ip)),
                r.DestinationPrefix.PrefixLength,
                name,
            )
        })
        .collect();
    unsafe { FreeMibTable(t as *const _) };
    Ok(out)
}
