// SPDX-License-Identifier: GPL-3.0-or-later
//! `cablecopy web`: start the browser server, print what to open on the other
//! computer, and show live transfer progress.

use crate::{default_dir, logln, start_listeners};
use anyhow::{bail, Context, Result};
use cablecopy::util::{gbps, hostname, human_bytes};
use cablecopy::web::{self, WebConfig, WebServer};
use std::collections::{HashMap, HashSet};
use std::io::{IsTerminal, Write};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn url(ip: &IpAddr, port: u16, key: &str) -> String {
    format!("http://{ip}:{port}/?k={key}")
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
    (!base.is_empty()).then(|| format!("{base}.local"))
}

pub struct WebArgs {
    pub paths: Vec<PathBuf>,
    pub port: u16,
    pub upload_dir: Option<PathBuf>,
    pub no_upload: bool,
    pub on_exist: cablecopy::server::OnExist,
    pub key: Option<String>,
    pub any: bool,
    pub bind: Option<String>,
}

pub fn cmd_web(a: WebArgs) -> Result<()> {
    let WebArgs {
        paths,
        port,
        upload_dir,
        no_upload,
        on_exist,
        key,
        any,
        bind,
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

    // Remember the IPv4 addresses we listen on; once the instructions are
    // printed, announce links that come up later.
    let v4: Arc<Mutex<Vec<IpAddr>>> = Arc::default();
    let shown = Arc::new(AtomicBool::new(false));
    let (v4c, shownc, keyc) = (v4.clone(), shown.clone(), key.clone());
    let s2 = srv.clone();
    start_listeners(
        port,
        any,
        bind.as_deref(),
        move |ln| s2.serve(ln),
        Arc::new(move |a: &SocketAddr| {
            logln(format!("listening on {}", cablecopy::netif::dial_string(a)));
            if a.is_ipv4() {
                v4c.lock().unwrap().push(a.ip());
                if shownc.load(Ordering::Relaxed) {
                    logln(format!("now also at {}", url(&a.ip(), port, &keyc)));
                }
            }
        }),
    )?;

    println!();
    for r in &roots {
        println!("sharing   {}", cablecopy::util::show_path(r));
    }
    match srv.upload_dir() {
        Some(d) => println!("uploads   {}", cablecopy::util::show_path(d)),
        None => println!("uploads   off"),
    }
    let addrs: Vec<IpAddr> = v4.lock().unwrap().clone();
    // With --any we listen on 0.0.0.0: list the link addresses instead.
    let shown_addrs: Vec<IpAddr> = if addrs.iter().any(|a| a.is_unspecified()) {
        let c = cablecopy::netif::candidates().unwrap_or_default();
        let v: Vec<IpAddr> = c.iter().filter_map(|i| i.ipv4()).map(IpAddr::V4).collect();
        if v.is_empty() {
            vec![IpAddr::from([127, 0, 0, 1])]
        } else {
            v
        }
    } else {
        addrs
    };
    println!();
    if shown_addrs.is_empty() {
        println!("  No Thunderbolt/USB4 IPv4 address yet. Plug in the cable; the address will be");
        println!("  printed here when the link comes up (or use --any).");
    } else {
        println!("  On the other computer, open this in a browser:");
        println!();
        for a in &shown_addrs {
            println!("      {}", url(a, port, &key));
        }
    }
    println!();
    println!("  Access key: {key}   (asked for if the address is typed without ?k=)");
    println!("  If the page does not load from a Windows PC running Tailscale (or another VPN),");
    println!(
        "  the VPN is taking 169.254.x.x traffic. Fix: `cablecopy setup` on that PC, or in an"
    );
    println!("  admin PowerShell there:");
    println!("      {}", crate::doctor::WIN_METRIC_FIX_ANY);
    println!("  `cablecopy doctor` on either side checks the route and the firewall.");
    println!();
    crate::doctor::web_route_hint();
    shown.store(true, Ordering::Relaxed);

    // A friendlier name, if it resolves to one of the link addresses here.
    if let Some(name) = mdns_name() {
        let (key, ours) = (key.clone(), shown_addrs.clone());
        std::thread::spawn(move || {
            let hit = (name.as_str(), port)
                .to_socket_addrs()
                .map(|it| it.map(|a| a.ip()).any(|ip| ours.contains(&ip)))
                .unwrap_or(false);
            if hit {
                logln(format!(
                    "also by name (if the other computer resolves it to the cable link): http://{name}:{port}/?k={key}"
                ));
            }
        });
    }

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
