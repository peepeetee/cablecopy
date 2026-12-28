// SPDX-License-Identifier: GPL-3.0-or-later
//! The DHCP messages and decisions of `cablecopy web --dhcp`: a server that
//! gives one address to the one computer at the other end of a cable. No
//! sockets here; [`crate::cabledhcp`] runs it.

use crate::netif::IfAddr;
use std::net::{IpAddr, Ipv4Addr};

pub const SERVER_PORT: u16 = 67;
pub const CLIENT_PORT: u16 = 68;

/// Our address on the cable: the first of these that clashes with no network
/// in use. They are in three different ranges because a VPN often claims a
/// whole one.
pub const HOST_IPS: [Ipv4Addr; 3] = [
    Ipv4Addr::new(192, 168, 67, 1),
    Ipv4Addr::new(172, 16, 67, 1),
    Ipv4Addr::new(10, 67, 67, 1),
];
/// For more cables, or when all of the above are taken: the blocks after
/// them.
const MORE_BLOCKS: u32 = 7;
/// The cable gets four addresses, of which two can be used: one per
/// computer.
pub const PREFIX: u8 = 30;

/// Short, so that the other computer goes back to normal soon after sharing
/// stops.
pub const LEASE_SECS: u32 = 120;

/// Vendor class (option 60) of our own messages.
pub const MARK: &[u8] = b"cablecopy";

const MAGIC: [u8; 4] = [99, 130, 83, 99];

pub mod opt {
    pub const SUBNET_MASK: u8 = 1;
    pub const REQUESTED_IP: u8 = 50;
    pub const LEASE_TIME: u8 = 51;
    pub const MESSAGE_TYPE: u8 = 53;
    pub const SERVER_ID: u8 = 54;
    pub const PARAMETERS: u8 = 55;
    pub const RENEWAL_TIME: u8 = 58;
    pub const REBINDING_TIME: u8 = 59;
    pub const HOST_NAME: u8 = 12;
    pub const VENDOR_CLASS: u8 = 60;
    /// Site-specific: the sender's [`super::Nonce`].
    pub const NONCE: u8 = 224;
}

pub mod kind {
    pub const DISCOVER: u8 = 1;
    pub const OFFER: u8 = 2;
    pub const REQUEST: u8 = 3;
    pub const DECLINE: u8 = 4;
    pub const ACK: u8 = 5;
    pub const NAK: u8 = 6;
    pub const INFORM: u8 = 8;
}

pub type Mac = [u8; 6];
/// Random, one per run. Of two computers that both want to give out
/// addresses, the lower one does.
pub type Nonce = [u8; 8];

/// A computer with several cables starts its nonce with 0 and gives out the
/// addresses on all of them, even if the other end already does: two others
/// that know nothing of each other would both choose the same ones.
pub fn hub(n: &Nonce) -> bool {
    n[0] == 0
}

pub fn new_nonce(is_hub: bool) -> Nonce {
    let mut n: Nonce = crate::util::random_bytes();
    n[0] = if is_hub { 0 } else { n[0].max(1) };
    n
}

/// Addresses for our end of a cable, in the order to try them.
pub fn host_ips() -> impl Iterator<Item = Ipv4Addr> {
    (0..=MORE_BLOCKS)
        .flat_map(|n| HOST_IPS.map(|ip| Ipv4Addr::from(u32::from(ip) + (n << (32 - PREFIX)))))
}

/// The other usable address in the block of four that `ip` is in. `None` if
/// `ip` is the first or last of the block, which no computer can have.
pub fn other_end(ip: Ipv4Addr) -> Option<Ipv4Addr> {
    match u32::from(ip) & 3 {
        1 | 2 => Some(Ipv4Addr::from(u32::from(ip) ^ 3)),
        _ => None,
    }
}

/// Check an address given with `--dhcp=ADDRESS`.
pub fn parse_host(s: &str) -> Result<Ipv4Addr, String> {
    let ip: Ipv4Addr = s
        .trim()
        .parse()
        .map_err(|_| format!("{s:?} is not an IPv4 address such as {}", HOST_IPS[0]))?;
    if !ip.is_private() {
        return Err(format!(
            "{ip} is not a private address (10.x.x.x, 172.16-31.x.x or 192.168.x.x)"
        ));
    }
    if other_end(ip).is_none() {
        let first = Ipv4Addr::from((u32::from(ip) & !3) + 1);
        return Err(format!(
            "{ip} is the first or last of its block of four addresses, which a computer cannot have; try {first}"
        ));
    }
    Ok(ip)
}

/// Whether the cable's block around `ip` is taken by something in `used`,
/// addresses and routes of this computer. Routes for (half of) everything do
/// not count. Neither do those wider than a /17 for an address the user
/// `chose`: the cable's is narrower and wins.
pub fn clashes(ip: Ipv4Addr, used: &[(Ipv4Addr, u8)], chose: bool) -> bool {
    let widest = if chose { 17 } else { 8 };
    used.iter().any(|&(net, prefix)| {
        let p = prefix.min(PREFIX);
        prefix >= widest && u32::from(net) >> (32 - p) == u32::from(ip) >> (32 - p)
    })
}

/// The address to use: the one the user `chose`, or the first free one.
/// `None` if there is none.
pub fn pick_host(chose: Option<Ipv4Addr>, used: &[(Ipv4Addr, u8)]) -> Option<Ipv4Addr> {
    match chose {
        Some(ip) => Some(ip).filter(|ip| !clashes(*ip, used, true)),
        None => host_ips().find(|ip| !clashes(*ip, used, false)),
    }
}

/// The first routable address of a port that has nothing to do with the
/// cable, if any: the port is on a network then. `cable` is our own.
pub fn network_address(addrs: &[IfAddr], cable: Option<Ipv4Addr>) -> Option<IpAddr> {
    addrs.iter().map(|a| a.ip).find(|ip| match ip {
        IpAddr::V4(v) => !v.is_link_local() && Some(*v) != cable,
        IpAddr::V6(v) => !crate::netif::is_link_local6(v),
    })
}

/// A DHCP message, as much of it as we use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Msg {
    /// 1 from a client, 2 from a server.
    pub op: u8,
    pub xid: u32,
    pub secs: u16,
    pub flags: u16,
    pub ciaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    pub siaddr: Ipv4Addr,
    pub giaddr: Ipv4Addr,
    pub mac: Mac,
    pub options: Vec<(u8, Vec<u8>)>,
}

impl Msg {
    fn new(op: u8, kind: u8, xid: u32, mac: Mac) -> Msg {
        let zero = Ipv4Addr::UNSPECIFIED;
        Msg {
            op,
            xid,
            secs: 0,
            flags: 0,
            ciaddr: zero,
            yiaddr: zero,
            siaddr: zero,
            giaddr: zero,
            mac,
            options: vec![(opt::MESSAGE_TYPE, vec![kind])],
        }
    }

    /// Our own question whether any DHCP server is on the port.
    pub fn probe(xid: u32, mac: Mac, nonce: &Nonce) -> Msg {
        let mut m = Msg::new(1, kind::DISCOVER, xid, mac);
        m.flags = 0x8000; // answer by broadcast: we have no address yet
        m.options.push((opt::PARAMETERS, vec![opt::SUBNET_MASK, 3]));
        m.options.push((opt::VENDOR_CLASS, MARK.to_vec()));
        m.options.push((opt::NONCE, nonce.to_vec()));
        m
    }

    /// Parse an Ethernet DHCP message; `None` if it is anything else.
    pub fn parse(b: &[u8]) -> Option<Msg> {
        // op, htype 1 (Ethernet), hlen 6 ... chaddr at 28, magic at 236.
        if b.len() < 240 || !(1..=2).contains(&b[0]) || b[1..3] != [1, 6] || b[236..240] != MAGIC {
            return None;
        }
        let ip = |i: usize| Ipv4Addr::new(b[i], b[i + 1], b[i + 2], b[i + 3]);
        let mut options: Vec<(u8, Vec<u8>)> = Vec::new();
        let mut rest = &b[240..];
        while let Some((&code, r)) = rest.split_first() {
            match code {
                0 => {
                    rest = r;
                    continue;
                }
                255 => break,
                _ => {}
            }
            let (&len, r) = r.split_first()?;
            let val = r.get(..len as usize)?;
            options.push((code, val.to_vec()));
            rest = &r[len as usize..];
        }
        let m = Msg {
            op: b[0],
            xid: u32::from_be_bytes(b[4..8].try_into().ok()?),
            secs: u16::from_be_bytes([b[8], b[9]]),
            flags: u16::from_be_bytes([b[10], b[11]]),
            ciaddr: ip(12),
            yiaddr: ip(16),
            siaddr: ip(20),
            giaddr: ip(24),
            mac: b[28..34].try_into().ok()?,
            options,
        };
        m.kind()?;
        Some(m)
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut b = vec![0u8; 240];
        b[0] = self.op;
        b[1] = 1;
        b[2] = 6;
        b[4..8].copy_from_slice(&self.xid.to_be_bytes());
        b[8..10].copy_from_slice(&self.secs.to_be_bytes());
        b[10..12].copy_from_slice(&self.flags.to_be_bytes());
        for (i, ip) in [
            (12, self.ciaddr),
            (16, self.yiaddr),
            (20, self.siaddr),
            (24, self.giaddr),
        ] {
            b[i..i + 4].copy_from_slice(&ip.octets());
        }
        b[28..34].copy_from_slice(&self.mac);
        b[236..240].copy_from_slice(&MAGIC);
        for (code, val) in &self.options {
            b.push(*code);
            b.push(val.len() as u8);
            b.extend_from_slice(val);
        }
        b.push(255);
        // Some clients drop anything shorter than a BOOTP message.
        b.resize(b.len().max(300), 0);
        b
    }

    pub fn option(&self, code: u8) -> Option<&[u8]> {
        self.options
            .iter()
            .find(|(c, _)| *c == code)
            .map(|(_, v)| v.as_slice())
    }

    fn option_ip(&self, code: u8) -> Option<Ipv4Addr> {
        let v: [u8; 4] = self.option(code)?.try_into().ok()?;
        Some(v.into())
    }

    pub fn kind(&self) -> Option<u8> {
        self.option(opt::MESSAGE_TYPE)?.first().copied()
    }

    /// The nonce, if another cablecopy sent this.
    pub fn nonce(&self) -> Option<Nonce> {
        if self.option(opt::VENDOR_CLASS)? != MARK {
            return None;
        }
        self.option(opt::NONCE)?.try_into().ok()
    }

    /// What the sender calls itself.
    pub fn host_name(&self) -> Option<String> {
        crate::names::clean(&String::from_utf8_lossy(self.option(opt::HOST_NAME)?))
    }

    pub fn server_id(&self) -> Option<Ipv4Addr> {
        self.option_ip(opt::SERVER_ID)
    }
}

/// Why handing out addresses must stop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Network {
    /// Another DHCP server answered, or a client named one.
    Server(Ipv4Addr),
    /// The port got a routable address.
    Address(IpAddr),
    /// More than one other computer asked for an address.
    SecondDevice,
}

impl std::fmt::Display for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Network::Server(ip) => write!(f, "a DHCP server ({ip}) is already there"),
            Network::Address(ip) => write!(f, "it has the address {ip} from a network"),
            Network::SecondDevice => write!(f, "more than one device is connected to it"),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    Ignore,
    Send(Msg),
    /// Give another DHCP server a last chance to show up before this one.
    SendAfterCheck(Msg),
    Stop(Network),
}

/// The server's side: one client, one address.
pub struct Host {
    pub ip: Ipv4Addr,
    client_ip: Ipv4Addr,
    nonce: Nonce,
    /// This computer's end of the cable: its DHCP client keeps asking there.
    own: Mac,
    client: Option<Mac>,
    /// The client's name, if it gave one.
    pub client_name: Option<String>,
    answered: bool,
}

impl Host {
    /// `None` if `ip` cannot be one end of a cable; see [`other_end`].
    pub fn new(ip: Ipv4Addr, nonce: Nonce, own: Mac) -> Option<Host> {
        Some(Host {
            ip,
            client_ip: other_end(ip)?,
            nonce,
            own,
            client: None,
            client_name: None,
            answered: false,
        })
    }

    pub fn client_ip(&self) -> Ipv4Addr {
        self.client_ip
    }

    fn reply(&self, to: &Msg, kind: u8) -> Msg {
        let mut m = Msg::new(2, kind, to.xid, to.mac);
        m.flags = to.flags;
        m.giaddr = to.giaddr;
        m.options.push((opt::SERVER_ID, self.ip.octets().to_vec()));
        // No router and no name server on purpose: the other computer keeps
        // using its Wi-Fi for the internet.
        if kind != kind::NAK {
            m.ciaddr = to.ciaddr;
            m.siaddr = self.ip;
            let mask = u32::MAX << (32 - PREFIX);
            m.options
                .push((opt::SUBNET_MASK, mask.to_be_bytes().to_vec()));
            if to.kind() != Some(kind::INFORM) {
                m.yiaddr = self.client_ip;
                for (code, secs) in [
                    (opt::LEASE_TIME, LEASE_SECS),
                    (opt::RENEWAL_TIME, LEASE_SECS / 2),
                    (opt::REBINDING_TIME, LEASE_SECS / 8 * 7),
                ] {
                    m.options.push((code, secs.to_be_bytes().to_vec()));
                }
            }
        }
        m.options.push((opt::VENDOR_CLASS, MARK.to_vec()));
        m.options.push((opt::NONCE, self.nonce.to_vec()));
        m
    }

    /// What to do with a message that arrived on the server port.
    pub fn on_client(&mut self, m: &Msg) -> Answer {
        // Relayed messages (giaddr) only exist on networks with a server.
        if m.op != 1 || m.mac == self.own {
            return Answer::Ignore;
        }
        let Some(k) = m.kind() else {
            return Answer::Ignore;
        };
        if *self.client.get_or_insert(m.mac) != m.mac {
            return Answer::Stop(Network::SecondDevice);
        }
        self.client_name = m.host_name().or(self.client_name.take());
        match k {
            kind::DISCOVER => {
                let offer = self.reply(m, kind::OFFER);
                if std::mem::replace(&mut self.answered, true) {
                    Answer::Send(offer)
                } else {
                    Answer::SendAfterCheck(offer)
                }
            }
            kind::REQUEST => {
                let want = m.option_ip(opt::REQUESTED_IP).unwrap_or(m.ciaddr);
                match m.server_id() {
                    Some(s) if s != self.ip => Answer::Stop(Network::Server(s)),
                    _ if want == self.client_ip => Answer::Send(self.reply(m, kind::ACK)),
                    Some(_) => Answer::Send(self.reply(m, kind::NAK)),
                    // It remembers an address from another network. Saying no
                    // is that network's business; on a cable it gives up by
                    // itself and asks anew.
                    None => Answer::Ignore,
                }
            }
            kind::INFORM => Answer::Send(self.reply(m, kind::ACK)),
            _ => Answer::Ignore,
        }
    }

    /// The same for a message on the client port: other servers' answers.
    pub fn on_server(&self, m: &Msg) -> Verdict {
        judge(m, &self.nonce, Some(self.ip))
    }
}

/// What a message says about who else gives out addresses.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Nothing.
    Clear,
    /// Another cablecopy does, or is about to and goes first.
    Yield,
    /// A DHCP server that is not cablecopy.
    Taken(Ipv4Addr),
}

/// Judge a message seen while (`serving`: our address) or before giving out
/// addresses.
pub fn judge(m: &Msg, nonce: &Nonce, serving: Option<Ipv4Addr>) -> Verdict {
    match (m.op, m.nonce()) {
        (_, Some(n)) if n == *nonce => Verdict::Clear, // our own, looped back
        (_, Some(n)) if hub(&n) != hub(nonce) => {
            if hub(&n) {
                Verdict::Yield
            } else {
                Verdict::Clear
            }
        }
        // The one that already serves keeps doing so.
        (2, Some(_)) if serving.is_none() => Verdict::Yield,
        (2, Some(n)) if n < *nonce => Verdict::Yield,
        // Both just started: the lower nonce goes first.
        (1, Some(n)) if serving.is_none() && n < *nonce => Verdict::Yield,
        (2, None) => {
            let s = m.server_id().unwrap_or(m.siaddr);
            Verdict::Taken(s)
        }
        _ => Verdict::Clear,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST_IP: Ipv4Addr = HOST_IPS[0];
    const US: Mac = [2, 0, 0, 0, 0, 1];
    const PEER: Mac = [2, 0, 0, 0, 0, 2];
    const THIRD: Mac = [2, 0, 0, 0, 0, 3];
    const LOW: Nonce = [1; 8];
    const HIGH: Nonce = [9; 8];

    fn host() -> Host {
        Host::new(HOST_IP, LOW, US).unwrap()
    }

    fn from(mac: Mac, k: u8, options: &[(u8, Ipv4Addr)]) -> Msg {
        let mut m = Msg::new(1, k, 7, mac);
        for (c, ip) in options {
            m.options.push((*c, ip.octets().to_vec()));
        }
        m
    }

    fn sent(a: Answer) -> Msg {
        match a {
            Answer::Send(m) | Answer::SendAfterCheck(m) => m,
            a => panic!("{a:?}"),
        }
    }

    #[test]
    fn addresses() {
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        assert_eq!(other_end(HOST_IP), Some(ip("192.168.67.2")));
        assert_eq!(other_end(ip("10.0.0.10")), Some(ip("10.0.0.9")));
        assert_eq!(other_end(ip("10.0.0.4")), None);
        assert!(parse_host("192.168.5.1").is_ok());
        for bad in ["192.168.5.4", "192.168.5.3", "8.8.8.8", "169.254.1.1", "x"] {
            assert!(parse_host(bad).is_err(), "{bad}");
        }
        // A home network, one address of it, and a VPN with the whole range.
        for (net, prefix) in [
            ("192.168.67.0", 24),
            ("192.168.67.2", 32),
            ("192.168.0.0", 16),
        ] {
            assert!(
                clashes(HOST_IP, &[(ip(net), prefix)], false),
                "{net}/{prefix}"
            );
        }
        // Next door, and default routes.
        for (net, prefix) in [
            ("192.168.1.0", 24),
            ("192.168.67.4", 30),
            ("0.0.0.0", 0),
            ("128.0.0.0", 1),
        ] {
            assert!(
                !clashes(HOST_IP, &[(ip(net), prefix)], false),
                "{net}/{prefix}"
            );
        }
        let (home, docker, work) = (
            (ip("192.168.67.0"), 24),
            (ip("172.16.0.0"), 12),
            (ip("10.0.0.0"), 8),
        );
        assert_eq!(pick_host(None, &[work]), Some(ip("192.168.67.1")));
        assert_eq!(pick_host(None, &[home, work]), Some(ip("172.16.67.1")));
        assert_eq!(pick_host(None, &[home, docker]), Some(ip("10.67.67.1")));
        assert_eq!(pick_host(None, &[home, docker, work]), None);
        // The user's own choice may lie in a wide range, but not in a network.
        let own = ip("10.1.2.1");
        assert_eq!(pick_host(Some(own), &[work]), Some(own));
        assert_eq!(pick_host(Some(own), &[(ip("10.1.2.0"), 24)]), None);
    }

    #[test]
    fn network_addresses() {
        let a = |s: &str| IfAddr {
            ip: s.parse().unwrap(),
            prefix: 24,
        };
        let cable = [a("169.254.3.4"), a("fe80::1"), a("192.168.67.1")];
        assert_eq!(network_address(&cable, Some(HOST_IP)), None);
        assert_eq!(network_address(&cable, None), Some(cable[2].ip));
        assert!(network_address(&[a("2001:db8::1")], Some(HOST_IP)).is_some());
    }

    #[test]
    fn messages_survive_the_wire_and_garbage_does_not() {
        let m = Msg::probe(0xdead_beef, US, &LOW);
        let b = m.bytes();
        assert_eq!(b.len(), 300);
        let back = Msg::parse(&b).unwrap();
        assert_eq!(back, m);
        assert_eq!(back.nonce(), Some(LOW));
        for n in 0..241 {
            assert!(Msg::parse(&b[..n]).is_none(), "{n}");
        }
        // An option that claims more bytes than there are.
        let mut cut = b[..240].to_vec();
        cut.extend([53, 1, 1, 60, 200, 1]);
        assert!(Msg::parse(&cut).is_none());
        // No message type: plain BOOTP.
        let mut bootp = b.clone();
        bootp[240] = 255;
        assert!(Msg::parse(&bootp).is_none());
    }

    #[test]
    fn a_client_gets_the_other_address() {
        let mut h = host();
        let a = h.on_client(&from(PEER, kind::DISCOVER, &[]));
        // The first offer waits for a last look for another server.
        assert!(matches!(a, Answer::SendAfterCheck(_)));
        let offer = sent(a);
        assert_eq!(offer.kind(), Some(kind::OFFER));
        assert_eq!(offer.yiaddr, Ipv4Addr::new(192, 168, 67, 2));
        assert_eq!(offer.server_id(), Some(HOST_IP));
        assert_eq!(
            offer.option(opt::SUBNET_MASK),
            Some(&[255, 255, 255, 252][..])
        );
        // Nothing that would take over the other computer's internet.
        assert_eq!((offer.option(3), offer.option(6)), (None, None));
        let ack = sent(h.on_client(&from(
            PEER,
            kind::REQUEST,
            &[(opt::REQUESTED_IP, offer.yiaddr), (opt::SERVER_ID, HOST_IP)],
        )));
        assert_eq!((ack.kind(), ack.yiaddr), (Some(kind::ACK), offer.yiaddr));
        // Renewal: the address is in ciaddr.
        let mut renew = from(PEER, kind::REQUEST, &[]);
        renew.ciaddr = offer.yiaddr;
        let ack = sent(h.on_client(&renew));
        assert_eq!((ack.kind(), ack.ciaddr), (Some(kind::ACK), offer.yiaddr));
        // The offer is not delayed again.
        let a = h.on_client(&from(PEER, kind::DISCOVER, &[]));
        assert!(matches!(a, Answer::Send(_)));
    }

    #[test]
    fn requests_for_other_addresses() {
        let mut h = host();
        let home = Ipv4Addr::new(192, 168, 1, 20);
        // Remembered from home: silence. Asked of us: no.
        let m = from(PEER, kind::REQUEST, &[(opt::REQUESTED_IP, home)]);
        assert_eq!(h.on_client(&m), Answer::Ignore);
        let m = from(
            PEER,
            kind::REQUEST,
            &[(opt::REQUESTED_IP, home), (opt::SERVER_ID, HOST_IP)],
        );
        assert_eq!(sent(h.on_client(&m)).kind(), Some(kind::NAK));
    }

    #[test]
    fn signs_of_a_network_stop_it() {
        // This computer's own DHCP client does not count.
        let mut h = host();
        assert_eq!(h.on_client(&from(US, kind::DISCOVER, &[])), Answer::Ignore);
        sent(h.on_client(&from(PEER, kind::DISCOVER, &[])));
        assert_eq!(
            h.on_client(&from(THIRD, kind::DISCOVER, &[])),
            Answer::Stop(Network::SecondDevice)
        );
        // The client took another server's offer.
        let router = Ipv4Addr::new(192, 168, 1, 1);
        let mut h = host();
        assert_eq!(
            h.on_client(&from(PEER, kind::REQUEST, &[(opt::SERVER_ID, router)])),
            Answer::Stop(Network::Server(router))
        );
        // Another server's answer.
        let mut offer = Msg::new(2, kind::OFFER, 1, PEER);
        offer
            .options
            .push((opt::SERVER_ID, router.octets().to_vec()));
        assert_eq!(h.on_server(&offer), Verdict::Taken(router));
        assert_eq!(judge(&offer, &LOW, None), Verdict::Taken(router));
    }

    #[test]
    fn two_cablecopies_agree() {
        let probe = |n: &Nonce| Msg::probe(1, PEER, n);
        // Both starting: exactly one yields.
        assert_eq!(judge(&probe(&LOW), &HIGH, None), Verdict::Yield);
        assert_eq!(judge(&probe(&HIGH), &LOW, None), Verdict::Clear);
        assert_eq!(judge(&probe(&LOW), &LOW, None), Verdict::Clear);
        // One serving: it stays, whatever the numbers are.
        assert_eq!(judge(&probe(&LOW), &HIGH, Some(HOST_IP)), Verdict::Clear);
        let mut h = Host::new(HOST_IP, HIGH, US).unwrap();
        let offer = sent(h.on_client(&probe(&LOW)));
        assert_eq!(judge(&offer, &LOW, None), Verdict::Yield);
        // Both serving (each missed the other's first messages).
        let low = Host::new(HOST_IP, LOW, US).unwrap();
        let high = Host::new(HOST_IP, HIGH, US).unwrap();
        let to = from(THIRD, kind::DISCOVER, &[]);
        assert_eq!(high.on_server(&low.reply(&to, kind::OFFER)), Verdict::Yield);
        assert_eq!(low.on_server(&high.reply(&to, kind::OFFER)), Verdict::Clear);
    }

    #[test]
    fn more_cables() {
        let v: Vec<String> = host_ips().map(|i| i.to_string()).collect();
        assert_eq!(
            v[..5],
            [
                "192.168.67.1",
                "172.16.67.1",
                "10.67.67.1",
                "192.168.67.5",
                "172.16.67.5"
            ]
        );
        assert!(host_ips().all(|i| other_end(i).is_some()));
        // What one cable has, the next does not get.
        let first = pick_host(None, &[]).unwrap();
        let second = pick_host(None, &[(first, PREFIX)]).unwrap();
        assert_eq!(second, HOST_IPS[1]);
    }

    #[test]
    fn the_computer_with_several_cables_goes_first() {
        let hub_nonce = new_nonce(true);
        let plain = new_nonce(false);
        assert!(hub(&hub_nonce) && !hub(&plain));
        let msg = |op, n: Nonce| {
            let mut m = Msg::new(
                op,
                if op == 1 { kind::DISCOVER } else { kind::OFFER },
                1,
                PEER,
            );
            m.options.push((opt::VENDOR_CLASS, MARK.to_vec()));
            m.options.push((opt::NONCE, n.to_vec()));
            m
        };
        for serving in [None, Some(HOST_IP)] {
            for op in [1, 2] {
                assert_eq!(judge(&msg(op, hub_nonce), &plain, serving), Verdict::Yield);
                assert_eq!(judge(&msg(op, plain), &hub_nonce, serving), Verdict::Clear);
            }
        }
    }

    #[test]
    fn the_client_says_its_name() {
        let mut h = host();
        let mut m = from(PEER, kind::DISCOVER, &[]);
        m.options.push((opt::HOST_NAME, b"MacBook-Pro".to_vec()));
        h.on_client(&m);
        h.on_client(&from(PEER, kind::DISCOVER, &[]));
        assert_eq!(h.client_name.as_deref(), Some("MacBook-Pro"));
    }
}
