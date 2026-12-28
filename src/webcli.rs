// SPDX-License-Identifier: GPL-3.0-or-later
//! `cablecopy web`: start the browser server, print what to open on the other
//! computer, and show live transfer progress.

use crate::{default_dir, logln, start_listeners};
use anyhow::{bail, Context, Result};
use cablecopy::connect;
use cablecopy::neighbors::{self, Cable, Neighbors};
use cablecopy::netif::{self, Iface};
use cablecopy::util::{gbps, hostname, human_bytes};
use cablecopy::web::{self, WebConfig, WebServer};
use std::collections::{HashMap, HashSet};
use std::io::{IsTerminal, Write};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The address to type; port 80 is left out.
pub fn url(host: impl std::fmt::Display, port: u16) -> String {
    if port == web::SHORT_PORT {
        format!("http://{host}")
    } else {
        format!("http://{host}:{port}")
    }
}

/// The name other machines can use for this one over mDNS/Bonjour.
pub fn mdns_name() -> Option<String> {
    let base = if cfg!(target_os = "macos") {
        let o = std::process::Command::new("scutil")
            .args(["--get", "LocalHostName"])
            .output()
            .ok()?;
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    } else {
        hostname().split('.').next().unwrap_or("").to_string()
    };
    // Names are the same in any case; lower case is easier to type.
    (!base.is_empty()).then(|| format!("{}.local", base.to_lowercase()))
}

/// This machine's name, if it resolves to one of the addresses we show.
/// Waits a moment at most: a resolver may take long to give up.
fn mdns_here(ours: &[IpAddr]) -> Option<String> {
    let (tx, rx) = std::sync::mpsc::channel();
    let ours = ours.to_vec();
    std::thread::spawn(move || {
        let name = mdns_name().filter(|n| {
            (n.as_str(), 0)
                .to_socket_addrs()
                .is_ok_and(|mut it| it.any(|a| ours.contains(&a.ip())))
        });
        let _ = tx.send(name);
    });
    rx.recv_timeout(Duration::from_secs(3)).ok().flatten()
}

/// Whether any of these addresses asks for the key. With none yet, only the
/// settings count.
fn with_key_shown(srv: &WebServer, addrs: &[IpAddr]) -> bool {
    if addrs.is_empty() {
        return !srv.open_on_cable();
    }
    addrs.iter().any(|a| srv.asks_key_at(a))
}

/// The interface that has our address `ip`.
fn cable_of(ip: &IpAddr) -> Option<Iface> {
    netif::cables()
        .into_iter()
        .find(|i| i.addrs.iter().any(|a| a.ip == *ip))
}

/// On a cable with an address of --dhcp, that is the one to type. The
/// 169.254 one works as well, but would only raise the question which.
pub fn best_addrs(ifs: &[Iface], mut addrs: Vec<IpAddr>) -> Vec<IpAddr> {
    addrs.retain(|a| {
        !netif::is_link_local4(a)
            || !ifs
                .iter()
                .any(|i| i.cable_ip.is_some() && i.addrs.iter().any(|x| x.ip == *a))
    });
    addrs
}

/// Say who is on a cable when that becomes known or changes later.
fn tell_names(names: Arc<Neighbors>, mut told: Vec<Cable>) {
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(3));
        let now = neighbors::describe(&netif::cables(), &names);
        for c in &now {
            let named = names.on(c.ifindex).iter().any(|n| n.name.is_some());
            if named
                && !told
                    .iter()
                    .any(|t| t.ifindex == c.ifindex && t.who == c.who)
            {
                logln(format!("connected: {}", c.label()));
                told.retain(|t| t.ifindex != c.ifindex);
                told.push(c.clone());
            }
        }
    });
}

/// The port to share on: the one asked for, or the first free one.
fn choose_port(asked: Option<u16>, any: bool, bind: Option<&str>) -> Result<u16> {
    let ports: Vec<u16> = asked.map_or_else(|| web::WEB_PORTS.collect(), |p| vec![p]);
    let port = connect::free_port(&ports, |p| match bind {
        _ if any => vec![(SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, p)), 0)],
        Some(b) => netif::resolve(&netif::with_port(b, p))
            .unwrap_or_default()
            .into_iter()
            .map(|a| (a, 0))
            .collect(),
        None => netif::listen_addrs(&netif::candidates().unwrap_or_default(), p),
    })
    .map_err(anyhow::Error::msg)?;
    if port != ports[0] {
        logln(format!("port {} is in use; using {port}", ports[0]));
    }
    Ok(port)
}

pub struct WebArgs {
    pub paths: Vec<PathBuf>,
    /// None: the first free one of [`web::WEB_PORTS`].
    pub port: Option<u16>,
    pub upload_dir: Option<PathBuf>,
    pub no_upload: bool,
    pub on_exist: cablecopy::server::OnExist,
    pub with_key: bool,
    pub key: Option<String>,
    pub any: bool,
    pub bind: Option<String>,
    pub dhcp: Option<crate::dhcpcli::Wish>,
}

pub fn cmd_web(a: WebArgs) -> Result<()> {
    let WebArgs {
        paths,
        port: asked,
        upload_dir,
        no_upload,
        on_exist,
        with_key,
        key,
        any,
        bind,
        dhcp,
    } = a;
    let up = (!no_upload).then(|| upload_dir.unwrap_or_else(default_dir));
    let roots = if !paths.is_empty() {
        paths
    } else if let Some(d) = &up {
        std::fs::create_dir_all(d).with_context(|| format!("create {}", d.display()))?;
        vec![d.clone()]
    } else {
        bail!("nothing to offer: give files or folders to share, or leave uploads on");
    };
    let apps = std::env::current_exe()
        .map(|e| web::find_apps(&e))
        .unwrap_or_default();
    let tty = std::io::stderr().is_terminal();
    let srv = WebServer::new(WebConfig {
        roots: roots.clone(),
        upload_dir: up,
        // Only on the cable links cablecopy picks itself.
        open_on_cable: !with_key && key.is_none() && !any && bind.is_none(),
        key: match key {
            Some(k) => web::parse_key(&k).map_err(anyhow::Error::msg)?,
            None => web::new_key(),
        },
        apps,
        from_app: false,
        on_exist,
        log: Arc::new(move |s| {
            if tty {
                eprint!("\r\x1b[K");
            }
            logln(s)
        }),
    })?;
    let key = srv.key().to_string();

    let names = Neighbors::watch();
    // First, so that the address is there when the listeners start.
    let with_dhcp = match dhcp {
        Some(wish) => {
            let names = names.clone();
            crate::dhcpcli::start(wish, move |port, ip, name| {
                if let Some(i) = netif::name_to_index(port) {
                    names.learn(i, ip.into(), name, true);
                }
            })?
        }
        None => false,
    };

    // Remember the IPv4 addresses we listen on; once the instructions are
    // printed, announce links that come up later.
    let v4: Arc<Mutex<Vec<SocketAddr>>> = Arc::default();
    let shown = Arc::new(AtomicBool::new(false));
    let listen = |port: u16| {
        let (v4, shown) = (v4.clone(), shown.clone());
        let (s2, s3) = (srv.clone(), srv.clone());
        start_listeners(
            port,
            any,
            bind.as_deref(),
            move |ln| s2.serve(ln),
            Arc::new(move |a: &SocketAddr| {
                logln(format!("listening on {}", netif::dial_string(a)));
                if a.is_ipv4() {
                    v4.lock().unwrap().push(*a);
                    if shown.load(Ordering::Relaxed) {
                        let key = if s3.asks_key_at(&a.ip()) {
                            format!("   key: {}", s3.key())
                        } else {
                            String::new()
                        };
                        let at = cable_of(&a.ip()).map_or(String::new(), |i| {
                            format!(
                                " on {}",
                                neighbors::describe(&[i], &Neighbors::default())[0].port
                            )
                        });
                        logln(format!("now also at {}{at}{key}", url(a.ip(), port)));
                    }
                }
            }),
        )
    };
    let port = choose_port(asked, any, bind.as_deref())?;
    listen(port)?;
    // Port 80 as well, so there is no port to type. It may be taken or need
    // root; the addresses then keep their port.
    if asked.is_none_or(|p| p == web::WEB_PORT)
        && !any
        && bind.is_none()
        && (with_dhcp || crate::setup::short_port_allowed())
    {
        let _ = listen(web::SHORT_PORT);
    }

    println!();
    for r in &roots {
        println!("sharing   {}", cablecopy::util::show_path(r));
    }
    match srv.upload_dir() {
        Some(d) => println!("uploads   {}", cablecopy::util::show_path(&d)),
        None => println!("uploads   off"),
    }
    let (short, addrs): (Vec<SocketAddr>, Vec<SocketAddr>) = v4
        .lock()
        .unwrap()
        .iter()
        .partition(|a| a.port() == web::SHORT_PORT && port != web::SHORT_PORT);
    let addrs: Vec<IpAddr> = addrs.iter().map(|a| a.ip()).collect();
    let port_at = |ip: &IpAddr| match short.iter().any(|s| s.ip() == *ip) {
        true => web::SHORT_PORT,
        false => port,
    };
    let ifs = netif::list().unwrap_or_default();
    // With --any we listen on 0.0.0.0: list the link addresses instead.
    let shown_addrs: Vec<IpAddr> = if addrs.iter().any(|a| a.is_unspecified()) {
        let c = netif::candidates().unwrap_or_default();
        let v: Vec<IpAddr> = c.iter().filter_map(|i| i.ipv4()).map(IpAddr::V4).collect();
        if v.is_empty() {
            vec![IpAddr::from([127, 0, 0, 1])]
        } else {
            v
        }
    } else {
        best_addrs(&ifs, addrs)
    };
    // Who is at the other ends? Their answers take a moment.
    let cables = netif::cables();
    let until = Instant::now() + Duration::from_millis(2500);
    while !cables.is_empty()
        && Instant::now() < until
        && !cables
            .iter()
            .all(|c| names.on(c.index).iter().any(|n| n.name.is_some()))
    {
        std::thread::sleep(Duration::from_millis(100));
    }
    let labels = neighbors::describe(&cables, &names);
    let label_of = |ip: &IpAddr| {
        let i = ifs.iter().find(|i| i.addrs.iter().any(|a| a.ip == *ip))?;
        labels.iter().find(|c| c.ifindex == i.index)
    };
    println!();
    if shown_addrs.is_empty() {
        println!("  No cable link IPv4 address yet. Plug in the cable; the address will be");
        println!("  printed here when the link comes up (or use --any).");
    } else {
        if let [one] = &shown_addrs[..] {
            match label_of(one).filter(|c| !c.who.is_empty()) {
                Some(c) => println!(
                    "  On the other computer ({}), open this in a browser:",
                    c.label()
                ),
                None => println!("  On the other computer, open this in a browser:"),
            }
            println!();
            println!("      {}", url(one, port_at(one)));
        } else {
            println!("  Open this in a browser on the other computers. Each has its own address:");
            for a in &shown_addrs {
                println!();
                println!(
                    "    {}",
                    label_of(a).map_or("Other link".into(), |c| c.label())
                );
                println!("      {}", url(a, port_at(a)));
            }
            println!();
        }
        if let Some(n) = mdns_here(&shown_addrs) {
            println!(
                "      {}   (the same by name{})",
                url(n, port_at(&shown_addrs[0])),
                if shown_addrs.len() > 1 {
                    ", on any of them"
                } else {
                    ""
                }
            );
        }
        if !short.is_empty() {
            println!();
            println!("  If it does not load, add :{port} to the end of the address.");
        }
        // --dhcp has its own rule while it runs.
        if !with_dhcp && !shown_addrs.iter().all(|a| port_at(a) == web::SHORT_PORT) {
            if let Some(cmd) = crate::setup::port_needs_setup(port) {
                println!();
                println!("  The Windows firewall may block port {port}. If the address does not open, run this");
                println!("  once in PowerShell:  {cmd}");
            }
        }
        if with_dhcp && !shown_addrs.iter().any(netif::is_link_local4) {
            println!();
            println!(
                "  If the other computer has no connection after a few seconds, unplug the cable"
            );
            println!("  and plug it in again.");
        }
    }
    println!();
    if with_key_shown(&srv, &shown_addrs) {
        println!("  Key to type on the page: {key}");
    } else {
        println!("  No key is needed on a direct cable (--with-key asks for one).");
    }
    println!();
    // Only the 169.254 range has rivals: --dhcp picks a free one.
    if shown_addrs.iter().all(netif::is_link_local4) {
        println!(
            "  If the page does not load from a Windows PC running Tailscale (or another VPN),"
        );
        println!(
            "  the VPN is taking 169.254.x.x traffic. Fix: `cablecopy setup` on that PC, or in an"
        );
        println!("  admin PowerShell there:");
        println!("      {}", crate::doctor::WIN_METRIC_FIX_ANY);
        println!("  `cablecopy doctor` on either side checks the route and the firewall.");
        println!();
        crate::doctor::web_route_hint();
    }
    shown.store(true, Ordering::Relaxed);
    tell_names(names, labels);

    progress_loop(&srv, tty)
}

/// Live progress: an updating status line on a terminal, a line every five
/// seconds in a log.
fn progress_loop(srv: &WebServer, tty: bool) -> ! {
    let every = Duration::from_millis(if tty { 500 } else { 5000 });
    let mut last: HashMap<usize, (u64, Instant)> = HashMap::new();
    let mut drawn = false;
    loop {
        std::thread::sleep(every);
        let xs = srv.active();
        let live: HashSet<usize> = xs.iter().map(|x| Arc::as_ptr(x) as usize).collect();
        last.retain(|k, _| live.contains(k));
        // Small requests come and go between ticks; show what lasts.
        let xs: Vec<_> = xs
            .into_iter()
            .filter(|x| x.start.elapsed() > Duration::from_millis(300))
            .collect();
        if xs.is_empty() {
            if drawn {
                eprint!("\r\x1b[K");
                let _ = std::io::stderr().flush();
                drawn = false;
            }
            continue;
        }
        let now = Instant::now();
        let mut parts = Vec::new();
        for x in &xs {
            let d = x.done.load(Ordering::Relaxed);
            let (pd, pt) = last
                .insert(Arc::as_ptr(x) as usize, (d, now))
                .unwrap_or((0, x.start));
            let rate = gbps(d.saturating_sub(pd), (now - pt).as_secs_f64());
            let pct = if x.total > 0 {
                100.0 * d as f64 / x.total as f64
            } else {
                100.0
            };
            parts.push(format!(
                "{} {} {}/{} {pct:.0}% {rate:.2} Gb/s",
                if x.upload { "\u{2191}" } else { "\u{2193}" },
                x.name,
                human_bytes(d),
                human_bytes(x.total)
            ));
        }
        let shown = parts.len().min(2);
        let mut line = parts[..shown].join("  |  ");
        if parts.len() > shown {
            line.push_str(&format!("  (+{} more)", parts.len() - shown));
        }
        if tty {
            let width = 160;
            let line: String = line.chars().take(width).collect();
            eprint!("\r\x1b[K  {line}");
            drawn = true;
        } else {
            eprintln!("progress: {line}");
        }
        let _ = std::io::stderr().flush();
    }
}
