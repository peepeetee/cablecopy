// SPDX-License-Identifier: GPL-3.0-or-later
//! cablecopy command-line interface.

mod app;
mod dhcpcli;
mod doctor;
mod setup;
mod webcli;

use anyhow::{bail, Context, Result};
use cablecopy::auth::{self, Auth};
use cablecopy::client::Security;
use cablecopy::client::{self, SendOptions, DEFAULT_STREAMS};
use cablecopy::connect::{self as tconnect, Target};
use cablecopy::discovery::{self, Beacon, Peer};
use cablecopy::neighbors::Neighbors;
use cablecopy::netif::{self, Iface, Kind};
use cablecopy::server::{OnExist, SenderOnExist, Server, ServerConfig, APP_VERSION, LONG_VERSION};
use cablecopy::util::{gbps, hostname, human_bytes, parse_size, random_bytes};
use cablecopy::{proto, DEFAULT_PORT};
use clap::{Parser, Subcommand};
use std::collections::HashSet;
use std::io::{IsTerminal, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

#[derive(Parser)]
#[command(name = "cablecopy", version = LONG_VERSION, about = "Fast file transfer over a USB4 / Thunderbolt cable")]
struct Cli {
    /// Without a command, the app opens (as `cablecopy app`).
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Open the app: a window in the browser on this computer (peers,
    /// pairing, send, receive, doctor, share)
    #[command(alias = "gui")]
    App {
        /// Port for the page on 127.0.0.1 [default: a free one]
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Where received files go [default: ~/Downloads/cablecopy]
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Print the address instead of opening the browser
        #[arg(long)]
        no_browser: bool,
        /// Start receiving right away
        #[arg(long)]
        receive: bool,
        /// A network port for "Easy addresses" to use, by its name in
        /// `cablecopy interfaces`; may be repeated [default: every one with
        /// a cable and no network]
        #[arg(long, value_name = "NAME")]
        dhcp_port: Vec<String>,
    },
    /// List network interfaces, flag Thunderbolt/USB4 links
    #[command(alias = "ifaces")]
    Interfaces {
        /// Also show interfaces without addresses
        #[arg(long)]
        all: bool,
    },
    /// Receive files
    #[command(alias = "receive")]
    Serve {
        /// Destination directory [default: ~/Downloads/cablecopy]
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long, default_value_t = DEFAULT_PORT)]
        port: u16,
        /// Listen on all interfaces (not just Thunderbolt)
        #[arg(long)]
        any: bool,
        /// Listen on this address only (e.g. 127.0.0.1)
        #[arg(long)]
        bind: Option<String>,
        /// When the item sent is already here: rename (save the new one as
        /// "name (1)"), skip (leave identical files alone, merge folders) or
        /// overwrite
        #[arg(long, value_enum, default_value_t = OnExist::Rename)]
        on_exist: OnExist,
        /// Same as --on-exist overwrite
        #[arg(long, hide = true)]
        overwrite: bool,
        /// Do not announce on the network
        #[arg(long)]
        no_beacon: bool,
        /// Also accept senders that are not paired (no authentication)
        #[arg(long)]
        open: bool,
        /// Show a pairing code and accept one pairing (`cablecopy pair --to ...`
        /// on the other machine) while serving
        #[arg(long)]
        pair: bool,
        /// Which `send --on-exist` requests to take: safe (rename, skip;
        /// overwrite only if this receiver's --on-exist is overwrite), all,
        /// or never
        #[arg(long, value_enum, default_value_t = SenderOnExist::Safe)]
        sender_on_exist: SenderOnExist,
    },
    /// Pair with another machine, once: shows a code here; with --to, asks
    /// for the code shown on the other machine
    Pair {
        /// The machine showing the code: host[:port] or "auto"
        #[arg(long)]
        to: Option<String>,
        /// The code (otherwise asked for)
        #[arg(long)]
        code: Option<String>,
        #[arg(long, default_value_t = DEFAULT_PORT)]
        port: u16,
        /// Listen on all interfaces (not just Thunderbolt)
        #[arg(long)]
        any: bool,
        /// List this machine's key and paired machines
        #[arg(long)]
        list: bool,
        /// Forget a paired machine (name or key)
        #[arg(long)]
        forget: Option<String>,
    },
    /// Share files with a browser on the other computer (no app needed there)
    Web {
        /// Files and folders to offer [default: the upload folder]
        paths: Vec<PathBuf>,
        /// Use this port only [default: 46704, or the next free one up to
        /// 46713]
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
        port: Option<u16>,
        /// Where browser uploads go [default: ~/Downloads/cablecopy]
        #[arg(long)]
        upload_dir: Option<PathBuf>,
        /// Do not accept uploads from the browser
        #[arg(long)]
        no_upload: bool,
        /// When an uploaded item is already here: rename, skip (identical
        /// files) or overwrite
        #[arg(long, value_enum, default_value_t = OnExist::Rename)]
        on_exist: OnExist,
        /// Ask for a 4-digit key on a direct cable too (other networks
        /// always ask)
        #[arg(long)]
        with_key: bool,
        /// Ask for this key (4-20 letters or digits) everywhere, instead of
        /// a new random one
        #[arg(long)]
        key: Option<String>,
        /// Listen on all interfaces (not just Thunderbolt)
        #[arg(long)]
        any: bool,
        /// Listen on this address only (e.g. 127.0.0.1)
        #[arg(long)]
        bind: Option<String>,
        /// Give the other computer an address, so that the one to open is
        /// always the same: http://192.168.67.1, or the first free one of
        /// 172.16.67.1 and 10.67.67.1, or your own (--dhcp=ADDRESS). With
        /// several cables each gets its own. Only on cables with no network
        /// behind them; needs an administrator
        #[arg(long, value_name = "ADDRESS", num_args = 0..=1, require_equals = true,
              value_parser = cablecopy::dhcp::parse_host, conflicts_with_all = ["any", "bind"])]
        dhcp: Option<Option<std::net::Ipv4Addr>>,
        /// A network port for --dhcp to use, by its name in `cablecopy
        /// interfaces`; can be given more than once [default: every one with
        /// a cable and no network]
        #[arg(long, value_name = "NAME", requires = "dhcp")]
        dhcp_port: Vec<String>,
    },
    /// Internal: the part of `web --dhcp` that needs an administrator
    #[command(hide = true)]
    DhcpHelper(dhcpcli::HelperArgs),
    /// Find receivers on the Thunderbolt link
    Peers {
        /// Seconds to listen
        #[arg(long, default_value_t = 3.0)]
        wait: f64,
    },
    /// Send files and folders
    Send {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Receiver host[:port], or "auto" to discover
        #[arg(long, default_value = "auto")]
        to: String,
        /// Parallel TCP data connections
        #[arg(long, default_value_t = DEFAULT_STREAMS)]
        streams: usize,
        #[arg(long, default_value = "8MiB")]
        chunk: String,
        /// Encrypt (AES-256-GCM; needs a paired receiver)
        #[arg(long)]
        encrypt: bool,
        /// Ask the receiver to rename, skip (identical files) or overwrite
        /// when the item is already there [default: the receiver's
        /// setting]. Receivers allow rename and skip; overwrite only if
        /// they are set up for it
        #[arg(long, value_enum)]
        on_exist: Option<OnExist>,
    },
    /// Memory-to-memory throughput test (no disk)
    Bench {
        #[arg(long, default_value = "auto")]
        to: String,
        #[arg(long, default_value = "8GiB")]
        size: String,
        #[arg(long, default_value_t = DEFAULT_STREAMS)]
        streams: usize,
        #[arg(long, default_value = "8MiB")]
        chunk: String,
        /// The receiver sends and this machine receives (like iperf3 -R)
        #[arg(long, short = 'R')]
        reverse: bool,
        /// Encrypt (AES-256-GCM; needs a paired receiver)
        #[arg(long)]
        encrypt: bool,
    },
    /// Print the version and the git commit it was built from
    Version,
    /// Check the link, peer and firewall
    Doctor {
        /// Peer host[:port] to test (default: discover)
        #[arg(long)]
        to: Option<String>,
        #[arg(long, default_value_t = DEFAULT_PORT)]
        port: u16,
    },
    /// Allow cablecopy through the firewall and prepare the Thunderbolt network (one admin prompt)
    Setup {
        /// Remove what setup added
        #[arg(long)]
        undo: bool,
        /// Only print what would be changed
        #[arg(long)]
        dry_run: bool,
        #[arg(long, default_value_t = DEFAULT_PORT)]
        port: u16,
        /// macOS: Thunderbolt Bridge MTU to set (jumbo frames; --undo restores 1500)
        #[arg(long, default_value_t = 9000)]
        mtu: u32,
        /// macOS: leave the Thunderbolt Bridge MTU alone
        #[arg(long, conflicts_with = "mtu")]
        keep_mtu: bool,
        /// Windows: do not lower the USB4 adapter's interface metric when
        /// another interface (Tailscale, a VPN) claims 169.254.0.0/16
        #[arg(long)]
        keep_metric: bool,
        /// Internal: set when relaunched elevated on Windows
        #[arg(long, hide = true)]
        elevated_log: Option<String>,
    },
}

/// UDP port used for discovery beacons.
pub(crate) fn discovery_port(_tcp_port: u16) -> u16 {
    discovery::PORT
}

fn main() {
    let cli = Cli::parse();
    let cmd = cli.cmd.unwrap_or(Cmd::App {
        port: 0,
        dir: None,
        no_browser: false,
        receive: false,
        dhcp_port: vec![],
    });
    let r = match cmd {
        Cmd::App {
            port,
            dir,
            no_browser,
            receive,
            dhcp_port,
        } => app::cmd_app(app::AppArgs {
            port,
            dir,
            no_browser,
            receive,
            dhcp_ports: dhcp_port,
        }),
        Cmd::Interfaces { all } => cmd_interfaces(all),
        Cmd::Serve {
            dir,
            port,
            any,
            bind,
            on_exist,
            overwrite,
            no_beacon,
            open,
            pair,
            sender_on_exist,
        } => cmd_serve(Receiver {
            dir,
            port,
            any,
            bind,
            on_exist: if overwrite {
                OnExist::Overwrite
            } else {
                on_exist
            },
            no_beacon,
            open,
            pair,
            sender_on_exist,
        }),
        Cmd::Pair {
            to,
            code,
            port,
            any,
            list,
            forget,
        } => cmd_pair(to, code, port, any, list, forget),
        Cmd::Web {
            paths,
            port,
            upload_dir,
            no_upload,
            on_exist,
            with_key,
            key,
            any,
            bind,
            dhcp,
            dhcp_port,
        } => webcli::cmd_web(webcli::WebArgs {
            paths,
            port,
            upload_dir,
            no_upload,
            on_exist,
            with_key,
            key,
            any,
            bind,
            dhcp: dhcp.map(|address| dhcpcli::Wish {
                address,
                ports: dhcp_port,
            }),
        }),
        Cmd::DhcpHelper(a) => dhcpcli::run_helper(a),
        Cmd::Peers { wait } => cmd_peers(Duration::from_secs_f64(wait)),
        Cmd::Send {
            paths,
            to,
            streams,
            chunk,
            encrypt,
            on_exist,
        } => cmd_send(paths, &to, streams, &chunk, encrypt, on_exist),
        Cmd::Bench {
            to,
            size,
            streams,
            chunk,
            reverse,
            encrypt,
        } => cmd_bench(&to, &size, streams, &chunk, reverse, encrypt),
        Cmd::Version => {
            println!("cablecopy {LONG_VERSION}");
            Ok(())
        }
        Cmd::Doctor { to, port } => doctor::run(to, port),
        Cmd::Setup {
            undo,
            dry_run,
            port,
            mtu,
            keep_mtu,
            keep_metric,
            elevated_log,
        } => setup::run(setup::Opts {
            undo,
            dry_run,
            port,
            mtu: (!keep_mtu).then_some(mtu),
            elevated_log,
            keep_metric,
        }),
    };
    if let Err(e) = r {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn cmd_interfaces(all: bool) -> Result<()> {
    let names = Neighbors::once();
    for it in netif::list()? {
        if !all && it.kind == Kind::Other && it.addrs.is_empty() {
            continue;
        }
        let mark = match it.kind {
            Kind::Thunderbolt => "TB",
            Kind::Direct => "DC",
            Kind::Other => "  ",
        };
        let state = match (it.up, it.running) {
            (true, true) => "up",
            (true, false) => "up/no-link",
            _ => "down",
        };
        let desc = if it.description.is_empty() {
            String::new()
        } else {
            format!(" ({})", it.description)
        };
        println!("{mark} {:<10}{desc}  mtu {}  {state}", it.name, it.mtu);
        if !it.reason.is_empty() {
            println!("     why: {}", it.reason);
        }
        if !it.members.is_empty() {
            println!("     members: {}", it.members.join(" "));
        }
        for a in &it.addrs {
            println!("     {}/{}", a.ip, a.prefix);
        }
        for n in names.on(it.index) {
            let at: Vec<String> = n.ips.iter().map(|i| i.to_string()).collect();
            let name = n.name.as_deref().unwrap_or("a computer that gives no name");
            println!("     connected: {name} ({})", at.join(", "));
        }
    }
    println!("\nTB = Thunderbolt/USB4 link   DC = direct cable such as Ethernet (wired, no address of a network)");
    Ok(())
}

/// Interfaces to announce / listen on: the cable links, or
/// (fallback) every up, multicast-capable, non-virtual interface.
pub(crate) fn beacon_ifaces(fallback_all: bool) -> Vec<Iface> {
    let c = netif::candidates().unwrap_or_default();
    let c: Vec<Iface> = c
        .into_iter()
        .filter(|i| i.multicast || cfg!(windows))
        .collect();
    if !c.is_empty() || !fallback_all {
        return c;
    }
    let virt = netif::virtual_set();
    netif::list()
        .unwrap_or_default()
        .into_iter()
        .filter(|i| i.up && i.multicast && !virt.contains_key(&i.name) && !i.addrs.is_empty())
        .collect()
}

fn default_dir() -> PathBuf {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" });
    match home {
        Some(h) => PathBuf::from(h).join("Downloads").join("cablecopy"),
        None => PathBuf::from("cablecopy-received"),
    }
}

fn stamp() -> String {
    // Local wall-clock HH:MM:SS without a time-zone dependency: UTC.
    let s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{:02}:{:02}:{:02}Z", (s / 3600) % 24, (s / 60) % 60, s % 60)
}

fn logln(s: String) {
    println!("{}  {s}", stamp());
}

struct Receiver {
    dir: Option<PathBuf>,
    port: u16,
    any: bool,
    bind: Option<String>,
    on_exist: OnExist,
    no_beacon: bool,
    open: bool,
    pair: bool,
    sender_on_exist: SenderOnExist,
}

fn load_auth() -> Result<Arc<Auth>> {
    let d = auth::config_dir();
    Auth::load(&d)
        .map(Arc::new)
        .with_context(|| format!("identity in {}", d.display()))
}

/// The sender's identity; without one, only `--open` receivers work.
fn sender_security(encrypt: bool) -> Security {
    let auth = match load_auth() {
        Ok(a) => Some(a),
        Err(e) => {
            eprintln!("warning: {e:#}; sending without authentication");
            None
        }
    };
    Security { auth, encrypt }
}

/// Start the receiver: listeners and beacon.
fn start_receiver(r: &Receiver) -> Result<Arc<Server>> {
    let srv = Server::new(ServerConfig {
        dir: r.dir.clone().unwrap_or_else(default_dir),
        on_exist: r.on_exist,
        log: Arc::new(logln),
        auth: Some(load_auth()?),
        open: r.open,
        sender_on_exist: r.sender_on_exist,
    })
    .context("destination directory")?;
    let s2 = srv.clone();
    start_listeners(
        r.port,
        r.any,
        r.bind.as_deref(),
        move |ln| s2.serve(ln),
        Arc::new(|a| logln(format!("listening on {}", netif::dial_string(a)))),
    )?;
    logln(format!(
        "saving to {}",
        cablecopy::util::show_path(srv.dir())
    ));
    if !r.no_beacon {
        let id: [u8; 8] = random_bytes();
        let b = Beacon {
            app: discovery::BEACON_APP.into(),
            proto: proto::VERSION,
            ver: APP_VERSION.into(),
            host: hostname(),
            os: std::env::consts::OS.into(),
            port: r.port,
            id: id.iter().map(|x| format!("{x:02x}")).collect(),
            mtu: 0, // filled in per interface
        };
        let any = r.any;
        std::thread::spawn(move || {
            discovery::announce(
                &b,
                || beacon_ifaces(any),
                Duration::from_secs(1),
                Arc::new(AtomicBool::new(false)),
            )
        });
    }
    Ok(srv)
}

fn cmd_serve(r: Receiver) -> Result<()> {
    let srv = start_receiver(&r)?;
    let a = load_auth()?;
    let names = |a: &Auth| -> String {
        let peers = a.peers();
        if peers.is_empty() {
            "nobody yet".to_string()
        } else {
            peers
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    let mut shown = names(&a);
    logln(format!(
        "this machine's key: {}; paired with: {}{}",
        auth::fingerprint(&a.id()),
        shown,
        if r.open {
            " (--open: unpaired senders are accepted too)"
        } else {
            " (only paired senders are accepted; --open allows anyone on the link)"
        }
    ));
    if r.pair {
        let code = auth::new_code();
        // Open until one pairing succeeds or 3 wrong codes.
        let rx = srv.start_pairing(&code, Duration::from_secs(365 * 24 * 3600));
        logln(format!(
            "pairing code: {} {}  (on the other machine: cablecopy pair --to auto, then type it)",
            &code[..3],
            &code[3..]
        ));
        std::thread::spawn(move || match rx.recv() {
            Ok(Ok(p)) => logln(format!("paired with {}; pairing closed", p.name)),
            Ok(Err(e)) => logln(format!("pairing: {e}")),
            Err(_) => {}
        });
    }
    // Pairings made meanwhile (here, or by `cablecopy pair` in another
    // window) take effect at once: the receiver re-reads peers.json when
    // it changes. Say so in the log.
    loop {
        std::thread::sleep(Duration::from_secs(2));
        let now = names(&a);
        if now != shown {
            logln(format!("paired with: {now}"));
            shown = now;
        }
    }
}

fn cmd_pair(
    to: Option<String>,
    code: Option<String>,
    port: u16,
    any: bool,
    list: bool,
    forget: Option<String>,
) -> Result<()> {
    let a = load_auth()?;
    if list || forget.is_some() {
        if let Some(f) = forget {
            let gone = a.forget(&f)?;
            if gone.is_empty() {
                bail!("no paired machine matches {f:?}");
            }
            for g in gone {
                println!("forgot {} ({})", g.name, g.id);
            }
        }
        println!(
            "this machine: {} (key {})",
            hostname(),
            auth::fingerprint(&a.id())
        );
        let peers = a.peers();
        if peers.is_empty() {
            println!("paired with: nobody yet");
        }
        for p in peers {
            println!(
                "paired with: {} (key {})",
                p.name,
                auth::fingerprint(&p.id_bytes().unwrap_or_default())
            );
        }
        return Ok(());
    }
    if let Some(to) = to {
        let (addr, targets) = resolve_target(&to)?;
        let code = match code {
            Some(c) => c,
            None => {
                eprint!("code shown on the other machine: ");
                std::io::stderr().flush().ok();
                let mut line = String::new();
                std::io::stdin().read_line(&mut line)?;
                line
            }
        };
        let (rec, _) =
            client::pair(&targets, &a, &code).with_context(|| format!("pair with {addr}"))?;
        println!(
            "paired with {} (key {}). This machine is {} (key {}).",
            rec.name,
            auth::fingerprint(&rec.id_bytes().unwrap_or_default()),
            hostname(),
            auth::fingerprint(&a.id())
        );
        return Ok(());
    }
    // This side shows the code. The transfer port must be free.
    if !any {
        let c = netif::candidates().unwrap_or_default();
        for (addr, _) in netif::listen_addrs(&c, port) {
            if let Err(e) = TcpListener::bind(addr) {
                if e.kind() == std::io::ErrorKind::AddrInUse {
                    bail!(
                        "port {port} is in use: is `cablecopy serve` running? Stop it and run `cablecopy pair` again, \
                         or restart it as `cablecopy serve --pair` (it shows the code in its log)"
                    );
                }
            }
        }
    }
    let srv = start_receiver(&Receiver {
        dir: None,
        port,
        any,
        bind: None,
        on_exist: OnExist::Rename,
        no_beacon: false,
        open: false,
        pair: false,
        sender_on_exist: SenderOnExist::Safe,
    })?;
    let code = auth::new_code();
    let rx = srv.start_pairing(&code, Duration::from_secs(600));
    println!();
    println!("  pairing code:  {} {}", &code[..3], &code[3..]);
    println!();
    println!("  On the other machine run:  cablecopy pair --to auto   and type this code.");
    println!(
        "  This machine: {} (key {}). Waiting up to 10 minutes...",
        hostname(),
        auth::fingerprint(&a.id())
    );
    match rx.recv_timeout(Duration::from_secs(605)) {
        Ok(Ok(p)) => {
            println!(
                "paired with {} (key {})",
                p.name,
                auth::fingerprint(&p.id_bytes().unwrap_or_default())
            );
            Ok(())
        }
        Ok(Err(e)) => bail!("{e}"),
        Err(_) => bail!("nobody paired within 10 minutes"),
    }
}

type OnListen = Arc<dyn Fn(&std::net::SocketAddr) + Send + Sync>;

/// Listen on `--bind`, everywhere (`--any`), or on the Thunderbolt
/// addresses, re-scanning for links that appear later (Windows assigns
/// APIPA addresses after a delay). Each listener runs `serve` on a thread.
fn start_listeners<F>(
    port: u16,
    any: bool,
    bind: Option<&str>,
    serve: F,
    on_listen: OnListen,
) -> Result<()>
where
    F: Fn(TcpListener) -> std::io::Result<()> + Send + Sync + 'static,
{
    let serve = Arc::new(serve);
    let listening: Arc<Mutex<HashSet<String>>> = Arc::default();
    let listen = move |addr: std::net::SocketAddr, ifindex: u32| -> Result<()> {
        let key = netif::dial_string(&addr);
        if listening.lock().unwrap().contains(&key) {
            return Ok(());
        }
        let lns = tconnect::listen(addr, ifindex).with_context(|| format!("listen on {key}"))?;
        listening.lock().unwrap().insert(key.clone());
        on_listen(&addr);
        for ln in lns {
            let (serve, listening, key) = (serve.clone(), listening.clone(), key.clone());
            std::thread::spawn(move || {
                if let Err(e) = serve(ln) {
                    logln(format!("listener {key}: {e}"));
                }
                listening.lock().unwrap().remove(&key);
            });
        }
        Ok(())
    };
    if let Some(b) = bind {
        for a in netif::resolve(&netif::with_port(b, port))? {
            listen(a, 0)?;
        }
    } else if any {
        // Dual-stack where the OS allows; fall back to IPv4 only.
        let v6 = std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port));
        if listen(v6, 0).is_err() {
            listen((std::net::Ipv4Addr::UNSPECIFIED, port).into(), 0)?;
        }
    } else {
        let scan = move || -> usize {
            let c = netif::candidates().unwrap_or_default();
            netif::listen_addrs(&c, port)
                .into_iter()
                .filter(|(a, i)| listen(*a, *i).is_ok())
                .count()
        };
        // The share page's extra port 80 is often not available.
        if scan() == 0 && port != cablecopy::web::SHORT_PORT {
            logln("no cable link (Thunderbolt/USB4 or direct Ethernet) with an address yet; waiting (use --any to listen everywhere)".into());
        }
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(3));
            scan();
        });
    }
    Ok(())
}

pub(crate) fn find_peers(wait: Duration) -> Result<Vec<Peer>> {
    Ok(discovery::listen(&beacon_ifaces(true), wait)?)
}

/// Discovery that returns shortly after another machine's beacon arrives.
fn find_other_peer(wait: Duration) -> Result<Vec<Peer>> {
    Ok(discovery::listen_until(
        &beacon_ifaces(true),
        wait,
        Some(discovery::local_ips()),
    )?)
}

/// Local MTU of the interface a peer was heard on.
pub(crate) fn local_mtu(iface: &str) -> u32 {
    netif::list()
        .unwrap_or_default()
        .into_iter()
        .find(|i| i.name == iface)
        .map_or(0, |i| i.mtu)
}

/// "mtu 9000" / "mtu ?" for an older peer that does not report it.
fn mtu_label(m: u32) -> String {
    if m == 0 {
        "mtu ?".into()
    } else {
        format!("mtu {m}")
    }
}

fn cmd_peers(wait: Duration) -> Result<()> {
    let peers = find_peers(wait)?;
    if peers.is_empty() {
        println!("no cablecopy receivers found (is `cablecopy serve` running on the other machine? try `cablecopy doctor`)");
        return Ok(());
    }
    let (me, local) = (hostname(), discovery::local_ips());
    for p in peers {
        let b = &p.beacon;
        let is_me = p.is_self(&me, &local);
        let me_tag = if is_me { "  (this machine)" } else { "" };
        println!(
            "{:<20} {:<8} v{:<10} port {} via {} {}{me_tag}",
            b.host,
            b.os,
            b.ver,
            b.port,
            p.iface,
            mtu_label(b.mtu)
        );
        for t in &p.targets {
            println!("    {}", t.describe());
        }
        if !is_me {
            let lm = local_mtu(&p.iface);
            if let Some(w) = discovery::mtu_mismatch(lm, b.mtu) {
                println!("    warning: {w}");
            }
        }
    }
    Ok(())
}

/// "auto": discover, and pick the one receiver on another machine.
pub(crate) fn auto_peer(wait: Duration) -> Result<Peer> {
    let peers = find_other_peer(wait)?;
    match discovery::pick_other(peers, &hostname(), &discovery::local_ips()) {
        discovery::Pick::One(p) => Ok(p),
        discovery::Pick::None => {
            bail!("no receiver found; run `cablecopy serve` on the other machine or pass --to HOST")
        }
        discovery::Pick::OnlySelf(_) => bail!(
            "only this machine's own receiver answered; run `cablecopy serve` on the other machine \
             (or pass --to 127.0.0.1 to test locally)"
        ),
        discovery::Pick::Many(mut others) => {
            let ifs = netif::list().unwrap_or_default();
            let names: Vec<String> = others
                .iter()
                .map(|p| {
                    let on = ifs.iter().find(|i| i.name == p.iface).map_or("", port_kind);
                    // The IPv4 address: easier to type.
                    let v4 = p.targets.iter().find(|t| t.addr.is_ipv4());
                    let at = v4.map(|t| t.addr.ip().to_string()).or(p.dial());
                    format!("{} on {on}: {}", p.beacon.host, at.unwrap_or_default())
                })
                .collect();
            use std::io::IsTerminal;
            if std::io::stdin().is_terminal() && std::io::stderr().is_terminal() {
                return Ok(others.swap_remove(ask_which(&names)?));
            }
            bail!(
                "several receivers found, pick one with --to:\n  {}",
                names.join("\n  ")
            )
        }
    }
}

/// "Thunderbolt" or "Ethernet".
fn port_kind(i: &Iface) -> &'static str {
    match i.kind {
        Kind::Thunderbolt => "Thunderbolt",
        Kind::Direct => "Ethernet",
        Kind::Other => "the network",
    }
}

/// Which of several computers? The number typed, from 0.
fn ask_which(names: &[String]) -> Result<usize> {
    eprintln!("several computers are connected:");
    for (i, n) in names.iter().enumerate() {
        eprintln!("  {}  {n}", i + 1);
    }
    loop {
        eprint!("which one? [1-{}] ", names.len());
        let mut s = String::new();
        if std::io::stdin().read_line(&mut s)? == 0 {
            bail!("no computer chosen");
        }
        match s.trim().parse::<usize>() {
            Ok(n) if (1..=names.len()).contains(&n) => return Ok(n - 1),
            _ => {}
        }
    }
}

/// --to was left out or says "auto".
pub(crate) fn is_auto(to: &str) -> bool {
    let t = to.trim();
    t.is_empty() || t.eq_ignore_ascii_case("auto")
}

/// Turn --to into a display name and the addresses to try, running
/// discovery for "auto". Every address the peer's beacons came from is kept,
/// each pinned to the interface it arrived on.
fn resolve_target(to: &str) -> Result<(String, Vec<Target>)> {
    if !is_auto(to) {
        let addr = netif::with_port(to, DEFAULT_PORT);
        let ts = tconnect::targets_for(&addr).with_context(|| format!("resolve {addr}"))?;
        return Ok((addr, ts));
    }
    let p = auto_peer(Duration::from_secs(3))?;
    let d = p.dial().context("peer has no address")?;
    let all: Vec<String> = p.targets.iter().map(Target::describe).collect();
    eprintln!(
        "found {} ({}, {}) at {}",
        p.beacon.host,
        p.beacon.os,
        mtu_label(p.beacon.mtu),
        all.join(", ")
    );
    if let Some(w) = discovery::mtu_mismatch(local_mtu(&p.iface), p.beacon.mtu) {
        eprintln!("warning: {w}");
    }
    Ok((d, p.targets))
}

/// Status display: an updating line on a terminal, a plain line every few
/// seconds otherwise (logs, pipes), nothing after [`Progress::finish`].
struct Progress {
    stop: Arc<(Mutex<bool>, Condvar)>,
    h: std::thread::JoinHandle<()>,
}

impl Progress {
    /// `reused`: bytes the receiver already had (counted as done, not in
    /// the rate).
    /// `finalizing`: set once all data is sent and the receiver is moving
    /// files into place.
    fn start(
        sent: Arc<AtomicU64>,
        reused: Arc<AtomicU64>,
        finalizing: Arc<AtomicBool>,
        total: u64,
    ) -> Progress {
        let tty = std::io::stderr().is_terminal();
        Self::start_to(
            sent,
            reused,
            finalizing,
            total,
            tty,
            Box::new(std::io::stderr()),
        )
    }

    /// [`Self::start`] writing to `out`, as a terminal or not.
    fn start_to(
        sent: Arc<AtomicU64>,
        reused: Arc<AtomicU64>,
        finalizing: Arc<AtomicBool>,
        total: u64,
        tty: bool,
        mut out: Box<dyn Write + Send>,
    ) -> Progress {
        let stop: Arc<(Mutex<bool>, Condvar)> = Arc::default();
        let st = stop.clone();
        // A terminal line is redrawn every 0.5 s; plain lines go out every
        // 5 s, but the switch to finalizing is printed at once (checked
        // every 0.2 s), so a log shows it even when it is short.
        let tick = Duration::from_millis(if tty { 500 } else { 200 });
        let every = Duration::from_millis(if tty { 500 } else { 5000 });
        let h = std::thread::spawn(move || {
            let (lock, cv) = &*st;
            let (mut last, mut last_t) = (0u64, Instant::now());
            let mut printed = Instant::now();
            let mut drawn = false;
            let mut fin_since: Option<Instant> = None;
            let mut stopped = lock.lock().unwrap();
            loop {
                stopped = cv.wait_timeout(stopped, tick).unwrap().0;
                if *stopped {
                    break;
                }
                if finalizing.load(Ordering::Relaxed) {
                    // All data is out; the receiver is checking files and
                    // moving them into place (slow on Windows with many
                    // small files: the virus scanner looks at each one).
                    let first = fin_since.is_none();
                    let t = *fin_since.get_or_insert_with(Instant::now);
                    if !tty && !first && printed.elapsed() < every {
                        continue;
                    }
                    printed = Instant::now();
                    let line = format!(
                        "all data sent; finalizing on receiver... {:.0}s",
                        t.elapsed().as_secs_f64()
                    );
                    if tty {
                        let _ = write!(out, "\r\x1b[K  {line}");
                        drawn = true;
                    } else {
                        let _ = writeln!(out, "progress: {line}");
                    }
                    let _ = out.flush();
                    continue;
                }
                if !tty && printed.elapsed() < every {
                    continue;
                }
                printed = Instant::now();
                let s = sent.load(Ordering::Relaxed);
                let now = Instant::now();
                let rate = gbps(s.saturating_sub(last), (now - last_t).as_secs_f64());
                (last, last_t) = (s, now);
                let n = s + reused.load(Ordering::Relaxed);
                let pct = if total > 0 {
                    100.0 * n as f64 / total as f64
                } else {
                    100.0
                };
                let line = format!(
                    "{} / {}  {pct:5.1}%  {rate:6.2} Gb/s",
                    human_bytes(n),
                    human_bytes(total)
                );
                if tty {
                    let _ = write!(out, "\r\x1b[K  {line}");
                    drawn = true;
                } else {
                    let _ = writeln!(out, "progress: {line}");
                }
                let _ = out.flush();
            }
            if drawn {
                let _ = write!(out, "\r\x1b[K");
                let _ = out.flush();
            }
        });
        Progress { stop, h }
    }

    /// Stop at once (no waiting for the next tick) and clear the line.
    fn finish(self) {
        *self.stop.0.lock().unwrap() = true;
        self.stop.1.notify_all();
        let _ = self.h.join();
    }
}

fn cmd_send(
    paths: Vec<PathBuf>,
    to: &str,
    streams: usize,
    chunk: &str,
    encrypt: bool,
    on_exist: Option<OnExist>,
) -> Result<()> {
    let cs = parse_size(chunk).map_err(anyhow::Error::msg)?;
    let c = client::collect(&paths)?;
    for s in &c.skipped {
        eprintln!("skipping {} (not a regular file or directory)", s.display());
    }
    let total: u64 = c.entries.iter().map(|e| e.size).sum();
    let nfiles = c.entries.iter().filter(|e| !e.dir).count();
    let (addr, targets) = resolve_target(to)?;
    eprintln!(
        "sending {nfiles} files, {} to {addr} with {streams} streams",
        human_bytes(total)
    );
    let opts = SendOptions {
        addr,
        targets,
        streams,
        chunk_size: cs,
        sent: Arc::default(),
        reused: Arc::default(),
        sec: sender_security(encrypt),
        on_exist,
        finalizing: Arc::default(),
    };
    let p = Progress::start(
        opts.sent.clone(),
        opts.reused.clone(),
        opts.finalizing.clone(),
        total,
    );
    let r = client::send_collected(&opts, c);
    p.finish();
    let st = r?;
    print!("{}", send_report(&st));
    Ok(())
}

/// The summary printed after a send.
fn send_report(st: &client::Stats) -> String {
    let mut out: Vec<String> = Vec::new();
    // Windows receivers report \\?\C:\...; show C:\...
    let dest = st.dest_dir.strip_prefix(r"\\?\").unwrap_or(&st.dest_dir);
    if st.bytes == 0 && st.files == 0 && st.unchanged > 0 && st.result.renamed.is_empty() {
        // `--on-exist skip` and everything is already there.
        out.push(format!(
            "nothing to send: {} identical file(s) already on {} ({}); compared in {:.2}s",
            st.unchanged,
            st.peer.hostname,
            dest,
            st.elapsed.as_secs_f64() + st.setup.as_secs_f64()
        ));
        out.push(security_line(st));
        out.push(
            "integrity: the existing files match the sender's (xxh3 of every chunk, read on both sides)".into(),
        );
        return out.join("\n") + "\n";
    }
    out.push(format!(
        "sent {} files, {} to {} ({}) via {} in {:.2}s: {:.2} Gb/s (receiver: {:.2} Gb/s; setup {:.2}s)",
        st.files,
        human_bytes(st.bytes),
        st.peer.hostname,
        dest,
        st.via.map(|t| t.describe()).unwrap_or_default(),
        st.elapsed.as_secs_f64(),
        st.gbps(),
        gbps(st.result.bytes, st.result.seconds),
        st.setup.as_secs_f64()
    ));
    if st.result.finish_seconds >= 1.0 {
        out.push(format!(
            "the receiver took {:.1}s after the data to check and move the files into place",
            st.result.finish_seconds
        ));
    }
    if st.unchanged > 0 {
        out.push(format!(
            "{} file(s) already on the receiver, identical: not sent",
            st.unchanged
        ));
    }
    if st.reused > 0 {
        out.push(format!(
            "{} already on the receiver (identical files or an interrupted transfer): not sent again",
            human_bytes(st.reused)
        ));
    }
    if st.retries > 0 {
        out.push(format!(
            "this computer ran out of network buffers on the way: started again and resumed {} time(s)",
            st.retries
        ));
    }
    for r in &st.result.renamed {
        out.push(format!(
            "{} already existed there: saved as {}",
            r.from, r.to
        ));
    }
    out.push(security_line(st));
    out.push("integrity: all files verified (xxh3 per chunk + per-file digest)".into());
    out.join("\n") + "\n"
}

/// "receiver authenticated as ... , encrypted" etc.
fn security_line(st: &client::Stats) -> String {
    match &st.paired {
        Some(p) => format!(
            "security: {} authenticated as a paired machine{}",
            p.name,
            if st.encrypted {
                ", everything encrypted (AES-256-GCM)"
            } else {
                "; not encrypted (--encrypt to encrypt)"
            }
        ),
        None if st.peer.auth.is_some() => format!(
            "security: not authenticated ({} accepts unpaired senders); run `cablecopy pair` to pair",
            st.peer.hostname
        ),
        None => format!(
            "security: none ({} runs a cablecopy from before pairing)",
            st.peer.hostname
        ),
    }
}

fn cmd_bench(
    to: &str,
    size: &str,
    streams: usize,
    chunk: &str,
    reverse: bool,
    encrypt: bool,
) -> Result<()> {
    let cs = parse_size(chunk).map_err(anyhow::Error::msg)?;
    let size = parse_size(size).map_err(anyhow::Error::msg)?;
    let (addr, targets) = resolve_target(to)?;
    eprintln!(
        "bench: {} memory-to-memory {} {addr}, {streams} streams, {} chunks",
        human_bytes(size),
        if reverse { "from" } else { "to" },
        human_bytes(cs)
    );
    let opts = SendOptions {
        addr,
        targets,
        streams,
        chunk_size: cs,
        sent: Arc::default(),
        reused: Arc::default(),
        sec: sender_security(encrypt),
        on_exist: None,
        finalizing: Arc::default(),
    };
    let p = Progress::start(
        opts.sent.clone(),
        opts.reused.clone(),
        opts.finalizing.clone(),
        size,
    );
    let r = if reverse {
        client::bench_reverse(&opts, size)
    } else {
        client::bench(&opts, size)
    };
    p.finish();
    let st = r?;
    if reverse {
        println!(
            "bench --reverse: {} in {:.2}s = {:.2} Gb/s (receiver, this machine), {:.2} Gb/s (sender) from {} ({}) via {}",
            human_bytes(st.bytes),
            st.elapsed.as_secs_f64(),
            st.gbps(),
            gbps(st.result.bytes, st.result.seconds),
            st.peer.hostname,
            st.peer.os,
            st.via.map(|t| t.describe()).unwrap_or_default()
        );
        println!("{}", security_line(&st));
        return Ok(());
    }
    println!(
        "bench: {} in {:.2}s = {:.2} Gb/s (sender), {:.2} Gb/s (receiver) to {} ({}) via {}",
        human_bytes(st.bytes),
        st.elapsed.as_secs_f64(),
        st.gbps(),
        gbps(st.result.bytes, st.result.seconds),
        st.peer.hostname,
        st.peer.os,
        st.via.map(|t| t.describe()).unwrap_or_default()
    );
    println!("{}", security_line(&st));
    Ok(())
}

#[cfg(test)]
mod progress_tests {
    use super::*;

    /// Collects what the progress thread writes.
    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);
    impl Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn finalizing_is_printed_at_once_without_a_terminal() {
        let buf = Buf::default();
        let fin = Arc::new(AtomicBool::new(false));
        let p = Progress::start_to(
            Arc::default(),
            Arc::default(),
            fin.clone(),
            100,
            false,
            Box::new(buf.clone()),
        );
        std::thread::sleep(Duration::from_millis(300));
        // Plain progress lines come every 5 s: none yet.
        assert!(buf.0.lock().unwrap().is_empty());
        fin.store(true, Ordering::Relaxed);
        std::thread::sleep(Duration::from_millis(600));
        p.finish();
        let out = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert_eq!(
            out,
            "progress: all data sent; finalizing on receiver... 0s\n"
        );
    }

    #[test]
    fn skip_with_nothing_sent_says_so() {
        let mut st = client::Stats {
            unchanged: 2000,
            dest_dir: r"\\?\C:\recv".into(),
            ..Default::default()
        };
        st.peer.hostname = "PC".into();
        let r = send_report(&st);
        assert!(
            r.starts_with("nothing to send: 2000 identical file(s) already on PC (C:\\recv)"),
            "{r}"
        );
        assert!(!r.contains("all files verified"), "{r}");
        st.files = 1;
        st.bytes = 10;
        let r = send_report(&st);
        assert!(r.starts_with("sent 1 files"), "{r}");
        assert!(
            r.contains("2000 file(s) already on the receiver, identical"),
            "{r}"
        );
        assert!(r.contains("all files verified"), "{r}");
    }
}
