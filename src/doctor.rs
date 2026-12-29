// SPDX-License-Identifier: GPL-3.0-or-later
//! `cablecopy doctor`: checks the link, peer reachability and firewall.

use anyhow::Result;
use cablecopy::connect::{self, Target};
use cablecopy::discovery;
use cablecopy::neighbors::{self, Neighbors};
use cablecopy::netif::{self, Iface, Kind};
use cablecopy::proto::{self, HelloAck};
use std::net::{IpAddr, TcpStream};
use std::process::Command;
use std::time::{Duration, Instant};

#[derive(Default)]
struct Checker {
    warn: usize,
    fail: usize,
}

impl Checker {
    fn ok(&self, s: String) {
        println!("  [ok]   {s}");
    }
    fn info(&self, s: String) {
        println!("  [info] {s}");
    }
    fn bad(&mut self, s: String) {
        self.fail += 1;
        println!("  [FAIL] {s}");
    }
    fn hmm(&mut self, s: String) {
        self.warn += 1;
        println!("  [warn] {s}");
    }
}

fn run_cmd(name: &str, args: &[&str]) -> String {
    Command::new(name)
        .args(args)
        .output()
        .map(|o| {
            let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
            s.push_str(&String::from_utf8_lossy(&o.stderr));
            s.trim().to_string()
        })
        .unwrap_or_default()
}

pub fn run(to: Option<String>, port: u16) -> Result<()> {
    let mut c = Checker::default();

    println!("System");
    os_version(&mut c);

    println!("Cable link (Thunderbolt/USB4 or direct Ethernet)");
    let tb: Vec<_> = netif::list()?
        .into_iter()
        .filter(|i| i.kind != Kind::Other)
        .collect();
    if tb.is_empty() {
        c.bad("no Thunderbolt/USB4 network interface or direct Ethernet link found".into());
        hint_no_interface();
    }
    let mut has_addr = false;
    for it in &tb {
        let state = match (it.up, it.running) {
            (true, true) => "up, link active",
            (true, false) => "up, no link (cable unplugged or peer not bridging)",
            _ => "down",
        };
        let label = if it.description.is_empty() {
            it.name.clone()
        } else {
            format!("{} ({})", it.name, it.description)
        };
        let addrs: Vec<String> = it.addrs.iter().map(|a| a.ip.to_string()).collect();
        has_addr |= it.addrs.iter().any(|a| match a.ip {
            IpAddr::V4(_) => true,
            IpAddr::V6(v) => netif::is_link_local6(&v),
        });
        let line = format!(
            "{label}: {state}, mtu {}, addrs [{}]",
            it.mtu,
            addrs.join(" ")
        );
        if it.kind == Kind::Direct && it.up && it.running {
            c.ok(format!("{line} ({})", it.reason));
        } else if it.up && it.running {
            c.ok(line);
        } else if !it.members.is_empty() || !it.addrs.is_empty() {
            c.hmm(line);
        } else {
            c.info(line);
        }
    }
    // Bridge members must carry the bridge's MTU, or large frames are dropped.
    for br in tb.iter().filter(|i| !i.members.is_empty()) {
        for m in tb.iter().filter(|i| br.members.contains(&i.name)) {
            if m.mtu != 0 && m.mtu < br.mtu {
                c.hmm(format!(
                    "{} has mtu {} but its member {} has {}: frames larger than {} are dropped",
                    br.name, br.mtu, m.name, m.mtu, m.mtu
                ));
            }
        }
        if cfg!(target_os = "macos") && br.mtu < discovery::GOOD_MTU {
            c.hmm(format!(
                "{} mtu {} is below {}: run `cablecopy setup` (jumbo frames took PC->Mac from ~5 to ~16 Gb/s)",
                br.name,
                br.mtu,
                discovery::GOOD_MTU
            ));
        }
    }
    if !tb.is_empty() && !has_addr {
        c.bad("no cable link has an IP address yet".into());
    }

    if cfg!(windows) {
        println!("Receive offloads");
        offloads(&mut c, &tb);
    }

    println!("Computers on the cables");
    let names = Neighbors::once();
    let cables = netif::cables();
    for (it, d) in cables.iter().zip(neighbors::describe(&cables, &names)) {
        let on = names.on(it.index);
        if on.is_empty() {
            c.info(if cfg!(target_os = "macos") {
                format!(
                    "{}: no computer has answered. Recent macOS versions hide computers from \
                     cablecopy until they answer or are paired, so this does not mean that the \
                     cable is broken",
                    d.port
                )
            } else {
                format!(
                    "{}: nobody seen yet (is the computer there awake, and has it an address?)",
                    d.port
                )
            });
        }
        for n in on {
            let at: Vec<String> = n.ips.iter().map(|i| i.to_string()).collect();
            let name = n.name.as_deref().unwrap_or("a computer that gives no name");
            c.ok(format!("{}: {name} ({})", d.port, at.join(", ")));
        }
    }
    if cables.is_empty() {
        c.info("no direct cable to another computer is up".into());
    }

    println!("Routes");
    routes(&mut c, &tb);
    let shared: Vec<&Iface> = cables
        .iter()
        .filter(|i| i.addrs.iter().any(|a| netif::is_link_local4(&a.ip)) && i.cable_ip.is_none())
        .collect();
    if shared.len() > 1 {
        let ports: Vec<&str> = shared.iter().map(|i| i.name.as_str()).collect();
        c.info(format!(
            "{} cables share the addresses 169.254.x.x ({}). cablecopy finds the right one for each \
             computer, and the pages it shares here work on all of them. Other programs on this \
             computer, such as a browser that opens a page shared by one of the others, go to one of \
             the cables only. `cablecopy web --dhcp` here gives each cable its own addresses",
            shared.len(),
            ports.join(", ")
        ));
    }

    println!("Peer");
    let (me, local) = (cablecopy::util::hostname(), discovery::local_ips());
    // One entry for each computer.
    let mut targets: Vec<Vec<Target>> = Vec::new();
    match to.filter(|t| !crate::is_auto(t)) {
        Some(t) => {
            let t = netif::with_port(&t, port);
            match connect::targets_for(&t) {
                Ok(ts) => targets.push(ts),
                Err(e) => c.bad(format!("cannot resolve {t}: {e}")),
            }
        }
        None => match crate::find_peers(Duration::from_secs(3)) {
            Ok(peers) => {
                for p in &peers {
                    let addrs: Vec<String> = p.targets.iter().map(Target::describe).collect();
                    let is_me = p.is_self(&me, &local);
                    if is_me {
                        // Our own `cablecopy serve`, heard on our own link: not a peer.
                        c.info(format!(
                            "own beacon (this machine's cablecopy serve, v{}) at {}",
                            p.beacon.ver,
                            addrs.join(", ")
                        ));
                        continue;
                    }
                    let mtu = if p.beacon.mtu == 0 {
                        "mtu not reported (older cablecopy)".to_string()
                    } else {
                        format!("mtu {}", p.beacon.mtu)
                    };
                    c.ok(format!(
                        "beacon from {} ({}, v{}, {mtu}) at {}",
                        p.beacon.host,
                        p.beacon.os,
                        p.beacon.ver,
                        addrs.join(", ")
                    ));
                    {
                        let lm = crate::local_mtu(&p.iface);
                        match discovery::mtu_mismatch(lm, p.beacon.mtu) {
                            Some(w) => c.hmm(w),
                            None if lm != 0 && p.beacon.mtu != 0 => c.ok(format!(
                                "MTU: this machine {lm} ({}), peer {}",
                                p.iface, p.beacon.mtu
                            )),
                            None => {}
                        }
                    }
                }
                let others: Vec<&cablecopy::discovery::Peer> =
                    peers.iter().filter(|p| !p.is_self(&me, &local)).collect();
                if !others.is_empty() {
                    targets = others.iter().map(|p| p.targets.clone()).collect();
                } else if let Some(p) = peers.first() {
                    c.hmm("only this machine's own beacon was heard; testing it locally".into());
                    targets.push(p.targets.clone());
                }
                if peers.is_empty() {
                    c.hmm(format!(
                        "no beacons heard in 3s (peer not serving, UDP {} blocked by its firewall, or link down)",
                        discovery::PORT
                    ));
                }
            }
            Err(e) => c.hmm(format!("discovery listen failed: {e}")),
        },
    }
    for ts in &targets {
        test_targets(&mut c, ts, port);
    }

    println!("Firewall");
    firewall(&mut c, port);
    println!("\n{} failure(s), {} warning(s)", c.fail, c.warn);
    Ok(())
}

/// Connect to each of the peer's addresses (pinned to its interface, as
/// `send` does) and do the hello exchange.
fn test_targets(c: &mut Checker, targets: &[Target], port: u16) {
    let mut any_ok = false;
    let mut pair_note = None;
    for t in targets {
        let start = Instant::now();
        match connect::connect(t, Duration::from_secs(3)) {
            // A typed address is tried on every cable, and is on one.
            Err(e) if targets.iter().filter(|o| o.addr == t.addr).count() > 1 => {
                c.info(format!("not reached at {}: {e}", t.describe()));
                continue;
            }
            Err(e) => c.hmm(format!("cannot connect to {}: {e}", t.describe())),
            Ok(s) => match hello(s) {
                Ok(ack) => {
                    any_ok = true;
                    c.ok(format!(
                        "connected to {}: {} ({}, cablecopy {}) in {:.1?}",
                        t.describe(),
                        ack.hostname,
                        ack.os,
                        ack.app,
                        start.elapsed()
                    ));
                    pair_note.get_or_insert_with(|| pairing_note(&ack));
                }
                Err(e) => c.bad(format!(
                    "connected to {} but handshake failed: {e}",
                    t.describe()
                )),
            },
        }
        // Would an ordinary (unpinned) IPv4 connection get there too?
        if t.addr.is_ipv4() && t.ifindex != 0 {
            let plain = Target::unbound(t.addr);
            if connect::connect(&plain, Duration::from_secs(2)).is_err() {
                c.hmm(format!(
                    "{} is unreachable without pinning to its cable: another \
                     interface claims 169.254.0.0/16 (see Routes). cablecopy pins its connections, \
                     but other programs (ping, SMB) will go the wrong way",
                    t.addr.ip()
                ));
            }
        }
    }
    match pair_note {
        Some((true, m)) => c.ok(m),
        Some((false, m)) => c.hmm(m),
        None => {}
    }
    if !any_ok {
        c.bad("could not reach the receiver on any address".into());
        c.info(format!(
            "on the receiver: is `cablecopy serve` running, and is TCP {port} allowed through its firewall?"
        ));
    }
}

/// Whether this machine is paired with the receiver: (fine, message).
fn pairing_note(ack: &HelloAck) -> (bool, String) {
    let Some(offer) = &ack.auth else {
        return (
            true,
            format!(
                "{} runs a cablecopy from before pairing (no authentication)",
                ack.hostname
            ),
        );
    };
    let me = cablecopy::auth::Auth::load(&cablecopy::auth::config_dir()).ok();
    let id = cablecopy::auth::unhex(&offer.id).and_then(|v| <[u8; 32]>::try_from(v).ok());
    match (me, id) {
        (Some(me), Some(id)) if me.peer(&id).is_some() => (
            true,
            format!(
                "paired with {} (key {})",
                ack.hostname,
                cablecopy::auth::fingerprint(&id)
            ),
        ),
        (_, id) => (
            offer.open,
            format!(
                "not paired with {} (key {}){}: run `cablecopy pair` there and `cablecopy pair --to ...` here",
                ack.hostname,
                id.map(|i| cablecopy::auth::fingerprint(&i)).unwrap_or_default(),
                if offer.open {
                    "; it accepts unpaired senders (--open)"
                } else {
                    " and it only accepts paired senders"
                }
            ),
        ),
    }
}

fn hello(mut s: TcpStream) -> Result<HelloAck, proto::ProtoError> {
    let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
    proto::write_hello(
        &mut s,
        &proto::Hello {
            version: proto::VERSION,
            role: proto::ROLE_CONTROL,
            session: [0; 16],
        },
    )
    .map_err(proto::ProtoError::from)?;
    proto::read_json::<HelloAck>(&mut s, proto::FRAME_HELLO_ACK)
}

/// A 169.254.0.0/16 route on Windows.
#[derive(Debug, PartialEq, Eq)]
pub struct WinRoute {
    pub ifindex: u32,
    pub alias: String,
    /// Route metric + interface metric: what Windows compares.
    pub metric: u32,
    pub route_metric: u32,
    pub if_metric: u32,
}

/// Parse `ifIndex|alias|routeMetric|interfaceMetric` lines.
pub fn parse_win_routes(out: &str) -> Vec<WinRoute> {
    out.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.trim().split('|').collect();
            if f.len() != 4 {
                return None;
            }
            let ifindex = f[0].trim().parse().ok()?;
            let route_metric: u32 = f[2].trim().parse().ok()?;
            let if_metric: u32 = f[3].trim().parse().unwrap_or(0);
            Some(WinRoute {
                ifindex,
                alias: f[1].trim().to_string(),
                metric: route_metric + if_metric,
                route_metric,
                if_metric,
            })
        })
        .collect()
}

/// The 169.254/16 routes in `netstat -rn -f inet` output, as
/// (interface, interface-scoped). The unscoped one is what ordinary
/// connections use.
pub fn parse_mac_routes(out: &str) -> Vec<(String, bool)> {
    out.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 4 || !(f[0] == "169.254" || f[0] == "169.254/16") {
                return None;
            }
            Some((f[3].to_string(), f[2].contains('I')))
        })
        .collect()
}

/// Windows: the cable that has 169.254.0.0/16 (the one with the lowest
/// metric: what other programs send goes there, however many cables there
/// are) and the interfaces other than cables that tie or beat it. `None` if
/// no cable has a route.
pub fn win_route_rivals<'a>(rs: &'a [WinRoute], tb: &[Iface]) -> Option<(&'a WinRoute, String)> {
    let is_tb = |r: &WinRoute| {
        tb.iter()
            .any(|i| i.name == r.alias || (r.ifindex != 0 && i.index == r.ifindex))
    };
    let best = rs.iter().filter(|r| is_tb(r)).min_by_key(|r| r.metric)?;
    let rivals: Vec<String> = rs
        .iter()
        .filter(|r| !is_tb(r) && r.metric <= best.metric)
        .map(|r| format!("{} (metric {})", r.alias, r.metric))
        .collect();
    Some((best, rivals.join(", ")))
}

/// The admin PowerShell line that makes this cable win 169.254.0.0/16.
pub fn win_metric_fix(cable: &WinRoute) -> String {
    format!(
        "Set-NetIPInterface -InterfaceIndex {} -AddressFamily IPv4 -InterfaceMetric 1",
        cable.ifindex
    )
}

/// The same fix without knowing the interface index (for the other PC).
pub const WIN_METRIC_FIX_ANY: &str =
    "Get-NetAdapter | ? InterfaceDescription -match 'USB4|Thunderbolt' | \
    % { Set-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -InterfaceMetric 1 }";

/// Windows: the cables whose IPv4 metric `setup` should lower
/// because another interface claims 169.254.0.0/16 ahead of all of them.
pub fn win_metric_targets() -> Vec<u32> {
    if !cfg!(windows) {
        return Vec::new();
    }
    let tb: Vec<Iface> = netif::list()
        .unwrap_or_default()
        .into_iter()
        .filter(|i| i.kind != Kind::Other)
        .collect();
    let out = run_cmd(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", WIN_ROUTES_PS],
    );
    metric_targets(&parse_win_routes(&out), &tb)
}

/// The best cable, if another interface ties or beats it. Only that one: two
/// cables with the same metric would leave it to chance where a browser goes.
pub fn metric_targets(rs: &[WinRoute], tb: &[Iface]) -> Vec<u32> {
    match win_route_rivals(rs, tb) {
        Some((best, rivals)) if !rivals.is_empty() => vec![best.ifindex],
        _ => Vec::new(),
    }
}

/// `cablecopy web` on Windows: warn when another interface (Tailscale) would
/// take the replies to the browser, and print the fix.
pub fn web_route_hint() {
    if !cfg!(windows) {
        return;
    }
    let tb: Vec<Iface> = netif::list()
        .unwrap_or_default()
        .into_iter()
        .filter(|i| i.kind != Kind::Other)
        .collect();
    let out = run_cmd(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", WIN_ROUTES_PS],
    );
    if let Some((best, rivals)) = win_route_rivals(&parse_win_routes(&out), &tb) {
        if !rivals.is_empty() {
            println!(
                "warning: {rivals} claims 169.254.0.0/16 ahead of the cable link {} (metric {}); replies to the \
                 browser may go there.\n  fix: run `cablecopy setup` (or in an admin PowerShell: {})",
                best.alias,
                best.metric,
                win_metric_fix(best)
            );
        }
    }
}

const WIN_ROUTES_PS: &str = "Get-NetRoute -AddressFamily IPv4 -DestinationPrefix 169.254.0.0/16 \
    -ErrorAction SilentlyContinue | ForEach-Object { \
    $m = (Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4 \
    -ErrorAction SilentlyContinue).InterfaceMetric; \
    '{0}|{1}|{2}|{3}' -f $_.ifIndex, $_.InterfaceAlias, $_.RouteMetric, $m }";

/// Prints `rss|ifindex|enabled|queues` and `rsc|ifindex|v4|v6` per adapter;
/// "none" where the driver does not offer the feature at all.
fn win_offload_ps(indexes: &[u32]) -> String {
    let list: Vec<String> = indexes.iter().map(u32::to_string).collect();
    format!(
        "foreach ($i in @({})) {{ \
         $a = Get-NetAdapter -InterfaceIndex $i -ErrorAction SilentlyContinue; if (-not $a) {{ continue }}; \
         $r = $a | Get-NetAdapterRss -ErrorAction SilentlyContinue; \
         $c = $a | Get-NetAdapterRsc -ErrorAction SilentlyContinue; \
         if ($r) {{ 'rss|{{0}}|{{1}}|{{2}}' -f $i, $r.Enabled, $r.NumberOfReceiveQueues }} else {{ 'rss|{{0}}|none|' -f $i }}; \
         if ($c) {{ 'rsc|{{0}}|{{1}}|{{2}}' -f $i, $c.IPv4OperationalState, $c.IPv6OperationalState }} else {{ 'rsc|{{0}}|none|' -f $i }} }}",
        list.join(",")
    )
}

/// Receive offload state of one Windows adapter. `None`: not offered by
/// the driver.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WinOffload {
    pub ifindex: u32,
    pub rss: Option<bool>,
    pub rss_queues: u32,
    pub rsc_v4: Option<bool>,
    pub rsc_v6: Option<bool>,
}

pub fn parse_win_offloads(out: &str) -> Vec<WinOffload> {
    let flag = |s: &str| match s.trim().to_ascii_lowercase().as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    };
    let mut v: Vec<WinOffload> = Vec::new();
    for line in out.lines() {
        let f: Vec<&str> = line.trim().split('|').collect();
        if f.len() < 4 {
            continue;
        }
        let Ok(idx) = f[1].trim().parse::<u32>() else {
            continue;
        };
        let pos = match v.iter().position(|o| o.ifindex == idx) {
            Some(p) => p,
            None => {
                v.push(WinOffload {
                    ifindex: idx,
                    ..Default::default()
                });
                v.len() - 1
            }
        };
        let o = &mut v[pos];
        match f[0] {
            "rss" => {
                o.rss = flag(f[2]);
                o.rss_queues = f[3].trim().parse().unwrap_or(0);
            }
            "rsc" => {
                o.rsc_v4 = flag(f[2]);
                o.rsc_v6 = flag(f[3]);
            }
            _ => {}
        }
    }
    v
}

/// The USB4 P2P adapter (usb4p2pnetadapter.sys) has no RSS: every received
/// packet is handled on one CPU, which held Mac -> PC at ~10 Gb/s whatever
/// the stream count.
fn offloads(c: &mut Checker, tb: &[Iface]) {
    let idx: Vec<u32> = tb
        .iter()
        .filter(|i| i.index != 0 && i.up)
        .map(|i| i.index)
        .collect();
    if idx.is_empty() {
        return;
    }
    let out = run_cmd(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &win_offload_ps(&idx),
        ],
    );
    let os = parse_win_offloads(&out);
    if os.is_empty() {
        c.info("could not read RSS/RSC state (Get-NetAdapterRss / Get-NetAdapterRsc)".into());
        return;
    }
    const ONE_THREAD: &str =
        "receive on this PC is limited to one kernel thread (~10 Gb/s on this link)";
    for o in &os {
        let port = tb.iter().find(|i| i.index == o.ifindex);
        // An Ethernet port is too slow for one thread to matter.
        let fast = port.is_none_or(|i| i.kind == Kind::Thunderbolt);
        let name = port
            .map(|i| i.name.clone())
            .unwrap_or_else(|| format!("ifIndex {}", o.ifindex));
        match o.rss {
            Some(false) | None if !fast => {
                c.info(format!("{name}: no RSS (receive side scaling)"));
            }
            None => c.hmm(format!(
                "{name}: the driver has no RSS (receive side scaling): {ONE_THREAD}"
            )),
            Some(false) => c.hmm(format!(
                "{name}: RSS is off: {ONE_THREAD}. To turn it on (admin PowerShell): \
                 Enable-NetAdapterRss -Name '{name}'"
            )),
            Some(true) => c.ok(format!("{name}: RSS on, {} receive queue(s)", o.rss_queues)),
        }
        let st = |x: Option<bool>| match x {
            None => "not offered",
            Some(true) => "on",
            Some(false) => "off",
        };
        let line = format!(
            "{name}: RSC (receive coalescing) IPv4 {}, IPv6 {}",
            st(o.rsc_v4),
            st(o.rsc_v6)
        );
        if o.rsc_v4 == Some(true) || o.rsc_v6 == Some(true) {
            c.ok(line);
        } else {
            c.info(line);
        }
    }
}

/// Look for another interface that claims 169.254.0.0/16 ahead of the
/// Thunderbolt link (Tailscale on Windows, Wi-Fi on macOS).
fn routes(c: &mut Checker, tb: &[Iface]) {
    let is_tb = |name: &str, idx: u32| {
        tb.iter()
            .any(|i| i.name == name || (idx != 0 && i.index == idx))
    };
    if cfg!(windows) {
        let out = run_cmd(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", WIN_ROUTES_PS],
        );
        let rs = parse_win_routes(&out);
        if rs.is_empty() {
            c.info("could not read the 169.254.0.0/16 routes (Get-NetRoute)".into());
            return;
        }
        for r in &rs {
            c.info(format!(
                "169.254.0.0/16 via {} (ifIndex {}): metric {} (route {} + interface {})",
                r.alias, r.ifindex, r.metric, r.route_metric, r.if_metric
            ));
        }
        match win_route_rivals(&rs, tb) {
            None => c.hmm("no 169.254.0.0/16 route on a cable link".into()),
            Some((best, rivals)) if rivals.is_empty() => c.ok(format!(
                "the cable link {} has the best 169.254.0.0/16 route",
                best.alias
            )),
            Some((best, rivals)) => {
                c.hmm(format!(
                    "{rivals} claims 169.254.0.0/16 ahead of the cable link {} (metric {}): unpinned IPv4 to the \
                     peer goes there. cablecopy pins its sockets to the cable, so transfers still \
                     work, but a browser (cablecopy web) cannot pin and will not reach the peer",
                    best.alias, best.metric
                ));
                c.info(format!(
                    "to fix it for browsers and other programs: run `cablecopy setup` (it lowers the \
                     metric of the cable link; `setup --undo` restores it). By hand, in an admin PowerShell: {}",
                    win_metric_fix(best)
                ));
            }
        }
    } else if cfg!(target_os = "macos") {
        let rs = parse_mac_routes(&run_cmd("netstat", &["-rn", "-f", "inet"]));
        let Some((primary, _)) = rs.iter().find(|(_, scoped)| !scoped) else {
            c.info("no unscoped 169.254.0.0/16 route".into());
            return;
        };
        if is_tb(primary, 0) {
            c.ok(format!("169.254.0.0/16 goes to {primary} (Thunderbolt)"));
        } else {
            c.hmm(format!(
                "169.254.0.0/16 goes to {primary}, not the Thunderbolt bridge: unpinned IPv4 to the \
                 peer only works while its ARP entry lasts. cablecopy pins its sockets (IP_BOUND_IF), \
                 so transfers still work; a browser opening the peer's `cablecopy web` page may not"
            ));
        }
    }
}

/// One inbound rule from `netsh advfirewall firewall show rule ... verbose`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FwRule {
    pub name: String,
    pub enabled: bool,
    pub inbound: bool,
    pub allow: bool,
    pub protocol: String,
    pub local_port: String,
    pub program: String,
    pub profiles: String,
}

impl FwRule {
    /// The rule names this program, or no program at all.
    pub fn applies_to(&self, exe: &str) -> bool {
        self.program.is_empty()
            || self.program.eq_ignore_ascii_case("any")
            || (!exe.is_empty() && self.program.eq_ignore_ascii_case(exe))
    }

    /// An enabled inbound rule for `proto` port `port` that applies to `exe`.
    /// Windows' own per-program rules (made when you click Allow) have any
    /// port, and count.
    pub fn covers(&self, proto: &str, port: u16, exe: &str) -> bool {
        let proto_ok = self.protocol.eq_ignore_ascii_case(proto)
            || self.protocol.eq_ignore_ascii_case("any")
            || self.protocol.is_empty();
        self.enabled
            && self.inbound
            && proto_ok
            && port_matches(&self.local_port, port)
            && self.applies_to(exe)
    }

    fn label(&self) -> String {
        let what = if self.program.is_empty() || self.program.eq_ignore_ascii_case("any") {
            format!("port {}", self.local_port)
        } else {
            format!("program rule, port {}", self.local_port)
        };
        format!("\"{}\" ({what}, {})", self.name, self.profiles)
    }
}

/// `Any`, `46702`, `46700-46710`, or a comma list of those.
pub fn port_matches(spec: &str, port: u16) -> bool {
    let spec = spec.trim();
    if spec.is_empty() || spec.eq_ignore_ascii_case("any") {
        return true;
    }
    spec.split(',').any(|part| {
        let part = part.trim();
        match part.split_once('-') {
            Some((a, b)) => match (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                (Ok(a), Ok(b)) => (a..=b).contains(&port),
                _ => false,
            },
            None => part.parse::<u16>() == Ok(port),
        }
    })
}

/// Parse netsh's English `show rule ... verbose` output.
pub fn parse_netsh_rules(out: &str) -> Vec<FwRule> {
    let mut rules = Vec::new();
    let mut cur: Option<FwRule> = None;
    for line in out.lines() {
        // split_once keeps the drive colon of "Program: C:\x\cablecopy.exe".
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        if k == "Rule Name" {
            rules.extend(cur.take());
            cur = Some(FwRule {
                name: v.to_string(),
                ..Default::default()
            });
            continue;
        }
        let Some(r) = cur.as_mut() else { continue };
        match k {
            "Enabled" => r.enabled = v.eq_ignore_ascii_case("yes"),
            "Direction" => r.inbound = v.eq_ignore_ascii_case("in"),
            "Action" => r.allow = v.eq_ignore_ascii_case("allow"),
            "Protocol" => r.protocol = v.to_string(),
            "LocalPort" => r.local_port = v.to_string(),
            "Profiles" => r.profiles = v.to_string(),
            "Program" => r.program = v.to_string(),
            _ => {}
        }
    }
    rules.extend(cur);
    rules
}

/// Parse "26.2" / "27.0.1" and compare with (major, minor).
pub fn mac_at_least(v: &str, major: u32, minor: u32) -> bool {
    let mut it = v.trim().split('.');
    let Some(Ok(ma)) = it.next().map(str::parse::<u32>) else {
        return false;
    };
    let mi = it.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    ma > major || (ma == major && mi >= minor)
}

fn os_version(c: &mut Checker) {
    if cfg!(target_os = "macos") {
        let v = run_cmd("sw_vers", &["-productVersion"]);
        let b = run_cmd("sw_vers", &["-buildVersion"]);
        c.info(format!(
            "macOS {v} ({b}), {}",
            run_cmd("sysctl", &["-n", "hw.model"])
        ));
        if mac_at_least(&v, 26, 2) {
            c.hmm(
                "a user report says Mac->Windows IP over Thunderbolt broke on macOS 26.2; if the link stays down \
                 with a Windows peer, note the macOS version when reporting"
                    .into(),
            );
        }
    } else if cfg!(windows) {
        c.info(format!("Windows {}", run_cmd("cmd", &["/c", "ver"])));
    } else {
        c.info(format!(
            "{}/{}",
            std::env::consts::OS,
            std::env::consts::ARCH
        ));
    }
}

fn hint_no_interface() {
    println!(
        "         Ethernet: join the two computers with one Ethernet cable, with no router or"
    );
    println!("         switch on it, and wait about a minute for both to give themselves a");
    println!("         169.254.x.x address. A port on a home or office network is not used.");
    if cfg!(target_os = "macos") {
        println!("         macOS: System Settings > Network > Thunderbolt Bridge must exist and be active;");
        println!("         if missing: Network > ... > Add Service > Thunderbolt Bridge.");
    } else if cfg!(windows) {
        println!(
            "         Windows: plug the cable, then open ncpa.cpl and look for an adapter named"
        );
        println!(
            "         \"USB4 P2P Network Adapter\" / \"Thunderbolt Networking\". Device Manager >"
        );
        println!(
            "         Network adapters should list it; update the USB4/Thunderbolt driver if not."
        );
    }
}

fn firewall(c: &mut Checker, port: u16) {
    if cfg!(target_os = "macos") {
        let fw = "/usr/libexec/ApplicationFirewall/socketfilterfw";
        let state = run_cmd(fw, &["--getglobalstate"]);
        if state.is_empty() {
            c.info("could not query the application firewall".into());
            return;
        }
        c.info(state.clone());
        if state.to_lowercase().contains("enabled") {
            c.hmm("application firewall is on: run `cablecopy setup` (one password dialog) or allow cablecopy when macOS asks".into());
        }
        let stealth = run_cmd(fw, &["--getstealthmode"]);
        if !stealth.is_empty() {
            c.info(stealth);
        }
    } else if cfg!(windows) {
        let state = run_cmd("netsh", &["advfirewall", "show", "allprofiles", "state"]);
        let on = state.to_uppercase().matches(" ON").count();
        c.info(format!("Windows Defender Firewall profiles on: {on}"));
        let exe = std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let rules: Vec<FwRule> = parse_netsh_rules(&run_cmd(
            "netsh",
            &[
                "advfirewall",
                "firewall",
                "show",
                "rule",
                "name=all",
                "dir=in",
                "verbose",
            ],
        ))
        .into_iter()
        .filter(|r| ours(&r.name) || r.applies_to(&exe))
        .collect();
        for (proto_name, p) in [
            ("TCP", port),
            ("UDP", discovery::PORT),
            ("TCP", cablecopy::web::WEB_PORT),
            ("TCP", *cablecopy::web::WEB_PORTS.end()),
            ("TCP", cablecopy::web::SHORT_PORT),
        ] {
            let pick = |allow: bool| -> Vec<String> {
                rules
                    .iter()
                    .filter(|r| r.allow == allow && r.covers(proto_name, p, &exe))
                    // Rules with no program that are not ours (e.g. "allow
                    // all TCP") are not worth listing.
                    .filter(|r| ours(&r.name) || !r.program.is_empty())
                    .map(FwRule::label)
                    .collect()
            };
            let (allow, block) = (pick(true), pick(false));
            if !block.is_empty() {
                c.bad(format!(
                    "inbound {proto_name} {p} is BLOCKED by {} (block rules win over allow rules; `cablecopy setup` turns off those for this program)",
                    block.join(", ")
                ));
            }
            if !allow.is_empty() {
                c.ok(format!(
                    "inbound {proto_name} {p} allowed by {}",
                    allow.join(", ")
                ));
            } else if on > 0 && p == cablecopy::web::SHORT_PORT {
                c.info(format!(
                    "TCP {p} is not allowed for cablecopy, so share page addresses end in :{}; run `cablecopy setup` once for shorter ones",
                    cablecopy::web::WEB_PORT
                ));
            } else if on > 0 && p == *cablecopy::web::WEB_PORTS.end() {
                c.info(format!(
                    "TCP {p} is not allowed for cablecopy: when port {} is in use, the share page may not open on the next free one; run `cablecopy setup` again to allow them",
                    cablecopy::web::WEB_PORT
                ));
            } else if on > 0 {
                c.hmm(format!(
                    "no firewall rule allows inbound {proto_name} {p} for cablecopy (the USB4 link is usually classed as a Public network)"
                ));
                c.info("run `cablecopy setup`: one UAC prompt adds rules for the cable only and sets the link to Private".into());
            }
        }
    } else {
        c.info(format!(
            "check that TCP {port}, UDP {} and TCP {} (cablecopy web) are allowed inbound",
            discovery::PORT,
            crate::setup::web_ports()
        ));
    }
}

/// A firewall rule made by `setup`, under this name or the former one
/// (usb4xfer*, tbxfer*).
fn ours(name: &str) -> bool {
    let n = name.to_lowercase();
    n.contains("cablecopy") || n.contains("usb4xfer") || n.contains("tbxfer")
}

#[cfg(test)]
mod tests {
    use super::*;

    const NETSH: &str = r"
Rule Name:                            cablecopy
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
Profiles:                             Private,Public
Grouping:
LocalIP:                              Any
RemoteIP:                             Any
Protocol:                             TCP
LocalPort:                            Any
RemotePort:                           Any
Edge traversal:                       No
Program:                              C:\Tools\cablecopy\cablecopy.exe
InterfaceTypes:                       Any
Security:                             NotRequired
Rule source:                          Local Setting
Action:                               Allow

Rule Name:                            cablecopy
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
Profiles:                             Private,Public
Protocol:                             UDP
LocalPort:                            Any
Program:                              C:\Tools\cablecopy\cablecopy.exe
Action:                               Allow

Rule Name:                            cablecopy-discovery
----------------------------------------------------------------------
Enabled:                              No
Direction:                            In
Profiles:                             Domain,Private,Public
Protocol:                             UDP
LocalPort:                            46703
Action:                               Allow
Ok.
";

    #[test]
    fn windows_offloads() {
        let out = "rss|12|none|\r\nrsc|12|True|False\r\nrss|7|True|4\nrsc|7|none|\nWARNING: junk\n";
        let os = parse_win_offloads(out);
        assert_eq!(
            os,
            vec![
                WinOffload {
                    ifindex: 12,
                    rss: None,
                    rss_queues: 0,
                    rsc_v4: Some(true),
                    rsc_v6: Some(false),
                },
                WinOffload {
                    ifindex: 7,
                    rss: Some(true),
                    rss_queues: 4,
                    rsc_v4: None,
                    rsc_v6: None,
                },
            ]
        );
        assert!(win_offload_ps(&[12, 7]).contains("@(12,7)"));
    }

    #[test]
    fn windows_program_rules_count() {
        let rs = parse_netsh_rules(NETSH);
        assert_eq!(rs.len(), 3);
        assert_eq!(rs[0].program, r"C:\Tools\cablecopy\cablecopy.exe");
        let exe = r"c:\TOOLS\cablecopy\CABLECOPY.exe";
        assert!(rs[0].covers("TCP", 46702, exe));
        assert!(!rs[0].covers("UDP", 46703, exe));
        assert!(rs[1].covers("UDP", 46703, exe));
        // Another copy of the exe is not covered by a program rule.
        assert!(!rs[0].covers("TCP", 46702, r"D:\other\cablecopy.exe"));
        // Disabled rules do not count.
        assert!(!rs[2].covers("UDP", 46703, exe));
    }

    #[test]
    fn ports() {
        assert!(port_matches("Any", 46702));
        assert!(port_matches("46702", 46702));
        assert!(port_matches("80,46700-46710", 46702));
        assert!(!port_matches("46703", 46702));
    }

    #[test]
    fn windows_routes() {
        let rs = parse_win_routes("7|Ethernet 5|256|15\r\n12|Tailscale|0|5\r\ngarbage\r\n");
        assert_eq!(rs.len(), 2);
        assert_eq!((rs[0].ifindex, rs[0].metric), (7, 271));
        assert_eq!((rs[1].alias.as_str(), rs[1].metric), ("Tailscale", 5));
    }

    #[test]
    fn metric_targets_only_when_beaten() {
        let mut t = Iface::new("Ethernet 5");
        t.index = 7;
        let tb = vec![t];
        let beaten = parse_win_routes("7|Ethernet 5|256|15\n12|Tailscale|0|5\n");
        assert_eq!(metric_targets(&beaten, &tb), vec![7]);
        let fine = parse_win_routes("7|Ethernet 5|256|1\n12|Tailscale|256|5\n");
        assert!(metric_targets(&fine, &tb).is_empty());
        assert!(metric_targets(&parse_win_routes("12|Tailscale|0|5\n"), &tb).is_empty());
        // Of two cables only the better one counts.
        let mut e = Iface::new("Ethernet");
        e.index = 9;
        let two = vec![tb[0].clone(), e];
        let tie = parse_win_routes("7|Ethernet 5|256|15\n9|Ethernet|256|15\n");
        assert!(metric_targets(&tie, &two).is_empty());
        let one = parse_win_routes("9|Ethernet|256|25\n7|Ethernet 5|256|1\n12|Tailscale|256|5\n");
        assert!(metric_targets(&one, &two).is_empty());
        let none = parse_win_routes("9|Ethernet|256|25\n7|Ethernet 5|256|15\n12|Tailscale|256|5\n");
        assert_eq!(metric_targets(&none, &two), vec![7]);
        assert!(win_metric_fix(win_route_rivals(&none, &two).unwrap().0).contains("Index 7 "));
    }

    #[test]
    fn mac_routes() {
        let out = "\
Destination        Gateway            Flags               Netif Expire
default            172.16.0.1         UGScg                 en0
169.254            link#14            UCS                   en0      !
169.254            link#15            UCSI              bridge0      !
169.254.10.2    02:00:00:aa:00:04  UHLSW             bridge0    729
";
        assert_eq!(
            parse_mac_routes(out),
            vec![("en0".to_string(), false), ("bridge0".to_string(), true)]
        );
    }

    #[test]
    fn mac_versions() {
        assert!(mac_at_least("26.2", 26, 2));
        assert!(mac_at_least("27.0.1", 26, 2));
        assert!(!mac_at_least("26.1", 26, 2));
        assert!(!mac_at_least("15.7", 26, 2));
    }
}
