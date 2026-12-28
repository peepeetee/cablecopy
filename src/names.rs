// SPDX-License-Identifier: GPL-3.0-or-later
//! The messages that ask a computer for its name: mDNS (macOS, Linux with
//! Avahi, Windows), LLMNR and NetBIOS (Windows). Only building and reading
//! them; [`crate::neighbors`] sends them.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const MDNS_PORT: u16 = 5353;
pub const MDNS4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
pub const LLMNR_PORT: u16 = 5355;
pub const LLMNR4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 252);
pub const LLMNR6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 3);
pub const NETBIOS_PORT: u16 = 137;

const A: u16 = 1;
const PTR: u16 = 12;
const AAAA: u16 = 28;
/// NetBIOS record types.
const NB: u16 = 0x20;
const NBSTAT: u16 = 0x21;

/// Asks which services there are. Any mDNS responder with one answers, which
/// shows its address.
pub const ANY_SERVICE: &str = "_services._dns-sd._udp.local";

/// A question for a PTR record. mDNS and LLMNR share the format.
pub fn ptr_query(name: &str, id: u16) -> Vec<u8> {
    query(name, PTR, id)
}

/// Asks the computer called `host` for its IPv4 or its IPv6 address, over
/// mDNS (`host.local`) or LLMNR (just `host`). `None` if that cannot be a
/// computer's name.
pub fn host_query(host: &str, mdns: bool, v6: bool, id: u16) -> Option<Vec<u8>> {
    let host = clean(host).filter(|h| h.len() < 64)?;
    let name = if mdns { host + ".local" } else { host };
    Some(query(&name, if v6 { AAAA } else { A }, id))
}

fn query(name: &str, kind: u16, id: u16) -> Vec<u8> {
    let mut b = header(id, 0);
    for label in name.split('.') {
        b.push(label.len() as u8);
        b.extend_from_slice(label.as_bytes());
    }
    b.push(0);
    b.extend_from_slice(&kind.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes());
    b
}

fn header(id: u16, flags: u16) -> Vec<u8> {
    [id, flags, 1, 0, 0, 0]
        .iter()
        .flat_map(|v| v.to_be_bytes())
        .collect()
}

/// The name under which the name of `ip` is found.
pub fn reverse_name(ip: &IpAddr) -> String {
    match ip {
        IpAddr::V4(v) => {
            let [a, b, c, d] = v.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(v) => {
            let mut s = String::new();
            for b in v.octets().iter().rev() {
                s += &format!("{:x}.{:x}.", b & 15, b >> 4);
            }
            s + "ip6.arpa"
        }
    }
}

/// NetBIOS: every computer that hears this on the cable answers.
pub fn netbios_anyone(id: u16) -> Vec<u8> {
    netbios(id, 0x0110, NB)
}

/// NetBIOS: asks one computer for its names.
pub fn netbios_status(id: u16) -> Vec<u8> {
    netbios(id, 0, NBSTAT)
}

fn netbios(id: u16, flags: u16, kind: u16) -> Vec<u8> {
    let mut b = header(id, flags);
    b.push(32);
    // The name "*", padded with zeros, each half byte as a letter.
    b.extend_from_slice(b"CK");
    b.extend_from_slice(&[b'A'; 30]);
    b.push(0);
    b.extend_from_slice(&kind.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes());
    b
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(s)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }

    fn name(&mut self) -> Option<String> {
        let mut out: Vec<String> = Vec::new();
        let mut at = self.at;
        let mut jumped = false;
        // Bounded: a message can point in circles.
        for _ in 0..128 {
            let n = *self.b.get(at)? as usize;
            match n {
                0 => {
                    if !jumped {
                        self.at = at + 1;
                    }
                    return Some(out.join("."));
                }
                n if n & 0xc0 == 0xc0 => {
                    let lo = *self.b.get(at + 1)? as usize;
                    if !jumped {
                        self.at = at + 2;
                    }
                    jumped = true;
                    at = (n & 0x3f) << 8 | lo;
                }
                n if n < 64 => {
                    let l = self.b.get(at + 1..at + 1 + n)?;
                    out.push(String::from_utf8_lossy(l).into_owned());
                    at += 1 + n;
                }
                _ => return None,
            }
        }
        None
    }
}

/// The host name in an answer to any of the questions above, given by the
/// computer at `from`.
pub fn host_in(b: &[u8], from: &IpAddr) -> Option<String> {
    let mut r = Reader { b, at: 2 };
    let flags = r.u16()?;
    if flags & 0x8000 == 0 {
        return None; // a question
    }
    let mut counts = [0u16; 4];
    for c in &mut counts {
        *c = r.u16()?;
    }
    for _ in 0..counts[0] {
        r.name()?;
        r.take(4)?;
    }
    let reverse = reverse_name(from);
    let mut by_address = None;
    for _ in 0..counts[1..].iter().map(|c| *c as usize).sum::<usize>() {
        let (Some(name), Some(kind)) = (r.name(), r.u16()) else {
            break;
        };
        if r.take(6).is_none() {
            break;
        }
        let Some(len) = r.u16() else { break };
        let at = r.at;
        let Some(data) = r.take(len as usize) else {
            break;
        };
        match kind {
            PTR if name.eq_ignore_ascii_case(&reverse) => {
                if let Some(n) = (Reader { b, at }).name().and_then(|n| clean(&n)) {
                    return Some(n);
                }
            }
            // "this-computer.local is at 169.254.1.2", often sent along.
            A if <[u8; 4]>::try_from(data).is_ok_and(|b| IpAddr::from(b) == *from) => {
                by_address = by_address.or(clean(&name));
            }
            AAAA if <[u8; 16]>::try_from(data).is_ok_and(|b| IpAddr::from(b) == *from) => {
                by_address = by_address.or(clean(&name));
            }
            NBSTAT => return netbios_name(data),
            _ => {}
        }
    }
    by_address
}

fn netbios_name(data: &[u8]) -> Option<String> {
    let n = *data.first()? as usize;
    data[1..]
        .as_chunks::<18>()
        .0
        .iter()
        .take(n)
        // The workstation name; the same kind with the group bit is the
        // workgroup.
        .find(|e| e[15] == 0 && e[16] & 0x80 == 0)
        .and_then(|e| clean(String::from_utf8_lossy(&e[..15]).trim_end()))
}

/// A name fit to show: without its domain, and only if it is one. It comes
/// from another computer, so nothing in it may be special to a terminal.
pub fn clean(name: &str) -> Option<String> {
    let n = name.trim().trim_end_matches('.');
    if n.parse::<IpAddr>().is_ok() || n.contains('%') || n.contains(':') {
        return None;
    }
    let first: String = n
        .split('.')
        .next()?
        .chars()
        .filter(|c| c.is_alphanumeric() || " -_'()".contains(*c))
        .take(63)
        .collect();
    let first = first.trim().to_string();
    // systemd-resolved makes up names that start with "_".
    let fake = first.is_empty() || first.starts_with('_') || first == "localhost";
    (!fake).then_some(first)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn encode(name: &str) -> Vec<u8> {
        let q = ptr_query(name, 0);
        q[12..q.len() - 4].to_vec()
    }

    /// An answer with these (name, type, data) records.
    fn answer(records: &[(&str, u16, Vec<u8>)]) -> Vec<u8> {
        let mut b = vec![0, 0, 0x84, 0, 0, 0, 0, records.len() as u8, 0, 0, 0, 0];
        for (n, k, d) in records {
            b.extend(encode(n));
            b.extend(k.to_be_bytes());
            b.extend([0x80, 1, 0, 0, 0, 120]);
            b.extend((d.len() as u16).to_be_bytes());
            b.extend(d);
        }
        b
    }

    #[test]
    fn asking_for_a_known_computer() {
        let q = host_query("GU605CM", true, false, 1).unwrap();
        assert_eq!(q[12..], *b"\x07GU605CM\x05local\0\0\x01\0\x01");
        let q = host_query("my-mac.local", false, true, 1).unwrap();
        assert_eq!(q[12..], *b"\x06my-mac\0\0\x1c\0\x01");
        assert_eq!(host_query("169.254.1.2", true, false, 1), None);
        assert_eq!(host_query(&"\u{e9}".repeat(40), true, false, 1), None);
    }

    #[test]
    fn reverse_names() {
        assert_eq!(
            reverse_name(&ip("169.254.1.20")),
            "20.1.254.169.in-addr.arpa"
        );
        let r = reverse_name(&ip("fe80::1:2f"));
        assert!(r.starts_with("f.2.0.0.1.0.0.0.0."), "{r}");
        assert!(r.ends_with(".0.8.e.f.ip6.arpa"), "{r}");
    }

    #[test]
    fn mdns_answers() {
        let from = ip("169.254.1.20");
        let rev = reverse_name(&from);
        let b = answer(&[(&rev, PTR, encode("MacBook-Pro.local"))]);
        assert_eq!(host_in(&b, &from).unwrap(), "MacBook-Pro");
        // Someone else's name is not the sender's.
        assert_eq!(host_in(&b, &ip("169.254.1.21")), None);
        let b = answer(&[
            (ANY_SERVICE, PTR, encode("_ssh._tcp.local")),
            ("other.local", A, vec![169, 254, 1, 9]),
            ("nas.local", A, vec![169, 254, 1, 20]),
        ]);
        assert_eq!(host_in(&b, &from).unwrap(), "nas");
        // A question, and one cut short anywhere.
        assert_eq!(host_in(&ptr_query(&rev, 1), &from), None);
        for n in 0..b.len() {
            host_in(&b[..n], &from);
        }
    }

    #[test]
    fn compressed_and_circular_names() {
        let from = ip("169.254.1.20");
        let mut b = answer(&[]);
        b[5] = 1; // one question, to point at
        b[7] = 1;
        let q = b.len();
        b.extend(encode(&reverse_name(&from)));
        b.extend([0, 12, 0, 1]);
        b.extend([
            0xc0, q as u8, 0, 12, 0, 1, 0, 0, 0, 1, 0, 4, 2, b'p', b'c', 0,
        ]);
        assert_eq!(host_in(&b, &from).unwrap(), "pc");
        let at = b.len();
        let mut b = answer(&[]);
        b[7] = 1;
        b.extend([0xc0, 12, 0, 12]);
        assert!(at > 0 && host_in(&b, &from).is_none());
    }

    #[test]
    fn netbios_answers() {
        assert_eq!(netbios_status(7).len(), 50);
        let mut d = vec![3];
        for (n, kind, flags) in [
            ("WORKGROUP", 0u8, 0x84u8),
            ("DESKTOP-AB12", 0, 4),
            ("DESKTOP-AB12", 0x20, 4),
        ] {
            d.extend(format!("{n:<15}").bytes());
            d.extend([kind, flags, 0]);
        }
        let b = answer(&[("CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", NBSTAT, d)]);
        assert_eq!(host_in(&b, &ip("169.254.1.2")).unwrap(), "DESKTOP-AB12");
    }

    #[test]
    fn only_real_names() {
        assert_eq!(clean("Anna\u{2019}s-Mac.local.").unwrap(), "Annas-Mac");
        assert_eq!(clean("pc\u{1b}[2J.lan").unwrap(), "pc2J");
        for bad in [
            "169.254.1.2",
            "fe80::1%en0",
            "_gateway",
            "localhost",
            "",
            ".",
        ] {
            assert_eq!(clean(bad), None, "{bad}");
        }
    }
}
