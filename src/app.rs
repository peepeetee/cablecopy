// SPDX-License-Identifier: GPL-3.0-or-later
//! `cablecopy app`: a desktop-style window in the default browser, served on
//! 127.0.0.1 only.
//!
//! The page is one HTML file with no outside assets. It talks to a small
//! JSON API under `/api/`, which needs the random token from the address
//! the app opened (`#t=...`, sent back as the `X-Token` header) and a
//! `Host` of 127.0.0.1/localhost on this port (against DNS rebinding).
//!
//! A browser cannot hand native file paths to a page, so "Choose files"
//! asks the app to open the OS file dialog (osascript on macOS, WinForms
//! through PowerShell on Windows, zenity or kdialog on Linux) and gets the
//! paths back. Drag and drop works too, without a copy: while the page is
//! open, the app asks it for the parts of the files as it needs them (see
//! [`cablecopy::dropped`]).

use anyhow::{bail, Context, Result};
use cablecopy::auth::{self, Auth, PeerRec};
use cablecopy::cabledhcp::Status;
use cablecopy::client::{self, Security, SendOptions, DEFAULT_STREAMS};
use cablecopy::connect::{self, Target};
use cablecopy::discovery::{self, Beacon};
use cablecopy::dropped::{DroppedFile, Hub};
use cablecopy::neighbors::{self, Cable, Neighbor, Neighbors};
use cablecopy::netif;
use cablecopy::plan::DEFAULT_CHUNK_SIZE;
use cablecopy::proto;
use cablecopy::server::{OnExist, SenderOnExist, Server, ServerConfig, APP_VERSION};
use cablecopy::util::{hostname, random_bytes, show_path};
use cablecopy::web::{self, read_request, Req, Settings, Share, WebConfig, WebServer};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

const PAGE: &str = include_str!("app.html");
/// Log lines kept for the receive panel.
const LOG_LINES: usize = 200;
/// Finished send jobs kept in the list.
const JOBS_KEPT: usize = 30;
/// A peer not heard from for this long leaves the list.
const PEER_TTL: Duration = Duration::from_secs(12);
/// Largest list of dropped files (about a million of them).
const DROP_MAX: u64 = 256 << 20;
/// How long the page waits for work when it has nothing else to do, and
/// after it has just delivered something.
const DROP_IDLE: Duration = Duration::from_secs(20);
const DROP_NEXT: Duration = Duration::from_millis(300);
/// A file dialog left open this long is closed.
pub const PICK_TIMEOUT: Duration = Duration::from_secs(300);

pub struct AppConfig {
    /// Port of the page; 0 picks a free one.
    pub port: u16,
    /// Where received files go.
    pub dir: PathBuf,
    /// Transfer port when receiving.
    pub recv_port: u16,
    /// Listen for transfers / browsers here only (tests: 127.0.0.1);
    /// `None`: the Thunderbolt addresses.
    pub bind: Option<String>,
    /// Port of "Share via browser".
    pub web_ports: Vec<u16>,
    pub auth: Arc<Auth>,
    /// Look for peers and announce this receiver (off in tests).
    pub discovery: bool,
    /// Command for the doctor panel; empty turns it off.
    pub doctor_cmd: Vec<String>,
    /// cablecopy binaries offered by "Share via browser", as (name, file).
    pub apps: Vec<(String, PathBuf)>,
    /// File dialog command (tests); empty: the OS dialog.
    pub pick_cmd: Vec<String>,
    /// A file dialog is closed after this long.
    pub pick_timeout: Duration,
    /// Starts the part of "Easy addresses" that needs an administrator.
    pub easy: EasyStart,
    /// Where choices are kept between starts, if they are.
    pub saved: Option<PathBuf>,
}

/// Returns when the user has answered the prompt; see
/// [`crate::dhcpcli::connect`].
type EasyStart = Arc<dyn Fn() -> Result<BufReader<TcpStream>> + Send + Sync>;

/// Choices in the app that outlive it.
#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct Saved {
    easy_addresses: bool,
}

impl Saved {
    fn load(from: Option<&Path>) -> Saved {
        from.and_then(|p| fs::read(p).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn store(&self, to: &Path) -> io::Result<()> {
        if let Some(d) = to.parent() {
            fs::create_dir_all(d)?;
        }
        fs::write(to, serde_json::to_vec_pretty(self)?)
    }
}

/// A receiver heard on the network.
struct Seen {
    beacon: Beacon,
    targets: Vec<Target>,
    iface: String,
    last: Instant,
    /// The receiver's identity, from a hello (None until probed / old peer).
    id: Option<[u8; 32]>,
    probed: bool,
}

/// Where a send reads its files.
enum Src {
    Disk(client::Collected),
    Dropped(Arc<cablecopy::dropped::DropTree>),
}

/// Listeners that can be stopped (std's accept cannot be interrupted, so
/// they poll).
struct Listeners {
    stop: Arc<AtomicBool>,
    threads: Arc<Mutex<Vec<std::thread::JoinHandle<()>>>>,
    addrs: Arc<Mutex<Vec<SocketAddr>>>,
}

impl Listeners {
    fn addrs(&self) -> Vec<SocketAddr> {
        self.addrs.lock().unwrap().clone()
    }
}

impl Drop for Listeners {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // So that the port is free when this returns.
        let threads = std::mem::take(&mut *self.threads.lock().unwrap());
        for t in threads {
            let _ = t.join();
        }
    }
}

/// Whether the share page is on port 80 as well: not if another port was
/// asked for.
fn short_too(port: Option<u16>) -> bool {
    port.is_none_or(|p| p == web::WEB_PORT)
}

/// The same address on the same interface, whatever the port.
fn same_place(a: &SocketAddr, b: &SocketAddr) -> bool {
    let zone = |x: &SocketAddr| match x {
        SocketAddr::V6(v) => v.scope_id(),
        _ => 0,
    };
    a.ip() == b.ip() && zone(a) == zone(b)
}

type Handler = Arc<dyn Fn(TcpStream) + Send + Sync>;

/// Listen on `bind`, or on the Thunderbolt addresses (re-scanned every 3 s
/// for links that come up later). Fails if nothing can be bound because
/// the port is taken.
fn listen(port: u16, bind: Option<&str>, handler: Handler) -> Result<Listeners> {
    let stop = Arc::new(AtomicBool::new(false));
    let addrs: Arc<Mutex<Vec<SocketAddr>>> = Arc::default();
    let threads: Arc<Mutex<Vec<_>>> = Arc::default();
    // Addresses this computer no longer has.
    let gone: Arc<Mutex<HashSet<SocketAddr>>> = Arc::default();
    let start = {
        let (stop, addrs, handler) = (stop.clone(), addrs.clone(), handler.clone());
        let (threads, gone) = (threads.clone(), gone.clone());
        move |a: SocketAddr, ifindex: u32| -> io::Result<()> {
            let lns = connect::listen(a, ifindex)?;
            addrs.lock().unwrap().push(lns[0].local_addr()?);
            for ln in lns {
                ln.set_nonblocking(true)?;
                let (stop, handler, addrs) = (stop.clone(), handler.clone(), addrs.clone());
                let gone = gone.clone();
                let t = std::thread::spawn(move || {
                    let me = ln.local_addr().ok();
                    let left = || me.is_some_and(|a| gone.lock().unwrap().contains(&a));
                    while !stop.load(Ordering::SeqCst) && !left() {
                        match ln.accept() {
                            Ok((s, _)) => {
                                // Accepted sockets inherit non-blocking on BSDs.
                                let _ = s.set_nonblocking(false);
                                let h = handler.clone();
                                std::thread::spawn(move || h(s));
                            }
                            Err(_) => std::thread::sleep(Duration::from_millis(50)),
                        }
                    }
                    addrs.lock().unwrap().retain(|x| Some(*x) != me);
                });
                threads.lock().unwrap().push(t);
            }
            Ok(())
        }
    };
    if let Some(b) = bind {
        for a in netif::resolve(&netif::with_port(b, port))? {
            start(a, 0).with_context(|| format!("listen on {}", netif::dial_string(&a)))?;
        }
        return Ok(Listeners {
            stop,
            threads,
            addrs,
        });
    }
    let mut in_use = None;
    for (a, i) in netif::listen_addrs(&netif::candidates().unwrap_or_default(), port) {
        if let Err(e) = start(a, i) {
            if e.kind() == io::ErrorKind::AddrInUse {
                in_use = Some(a);
            }
        }
    }
    if addrs.lock().unwrap().is_empty() {
        if let Some(a) = in_use {
            bail!(
                "port {port} is in use on {} (is `cablecopy serve` or another cablecopy app running?)",
                netif::host_string(&a)
            );
        }
    }
    let (stop2, addrs2) = (stop.clone(), addrs.clone());
    std::thread::spawn(move || {
        while !stop2.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_secs(3));
            if stop2.load(Ordering::SeqCst) {
                break;
            }
            let have = addrs2.lock().unwrap().clone();
            // A listener does not survive its address on every system, so it
            // is closed; if the address comes back, there is a new one.
            if let Ok(all) = netif::list_raw() {
                let here: HashSet<IpAddr> =
                    all.iter().flat_map(|i| &i.addrs).map(|a| a.ip).collect();
                let mut gone = gone.lock().unwrap();
                gone.clear();
                gone.extend(have.iter().filter(|a| !here.contains(&a.ip())));
            }
            for (a, i) in netif::listen_addrs(&netif::candidates().unwrap_or_default(), port) {
                if !have.iter().any(|h| same_place(h, &a)) {
                    let _ = start(a, i);
                }
            }
        }
    });
    Ok(Listeners {
        stop,
        threads,
        addrs,
    })
}

struct Receiving {
    srv: Arc<Server>,
    ls: Listeners,
    beacon_stop: Option<Arc<AtomicBool>>,
    open: bool,
    since: Instant,
}

struct Sharing {
    web: Arc<WebServer>,
    ls: Listeners,
    port: u16,
    /// What to run if the Windows firewall may block the port.
    setup_cmd: Option<String>,
    /// The same on port 80, if that could be bound.
    short: Option<Listeners>,
    /// The firewall lets browsers in on port 80 without [`Easy`] too.
    short_allowed: bool,
    easy: Option<Easy>,
    /// This machine's mDNS name, once it is known to resolve to a link
    /// address here.
    mdns: Arc<Mutex<Option<String>>>,
}

/// What "Share via browser" shares and how, also while it is off.
#[derive(Clone)]
struct ShareSet {
    /// With a number the page knows them by. Empty: the receive folder.
    items: Vec<(u64, Share)>,
    uploads: bool,
    /// Ask for a key on a direct cable too.
    with_key: bool,
    on_exist: OnExist,
    /// None: the first free one of [`web::WEB_PORTS`].
    port: Option<u16>,
    /// "Easy addresses": give each cable its own, as `web --dhcp` does.
    easy: bool,
}

/// "Easy addresses" while sharing. They go away when this is dropped.
struct Easy {
    now: Arc<Mutex<EasyNow>>,
}

struct EasyNow {
    /// To the helper; it ends when this is closed.
    conn: Option<TcpStream>,
    dropped: bool,
    /// The prompt has been answered.
    asked: bool,
    /// Since when we wait for the helper's first words.
    since: Instant,
    heard: bool,
    /// Why the usual addresses are used after all.
    error: Option<String>,
    /// What it last said about each port.
    ports: BTreeMap<String, (Instant, Status)>,
}

impl Easy {
    fn start(start: EasyStart, names: Arc<Neighbors>) -> Easy {
        let now = Arc::new(Mutex::new(EasyNow {
            conn: None,
            dropped: false,
            asked: false,
            since: Instant::now(),
            heard: false,
            error: None,
            ports: BTreeMap::new(),
        }));
        let n = now.clone();
        std::thread::spawn(move || {
            // The user may take a while to answer the prompt.
            let got = start().and_then(|r| Ok((r.get_ref().try_clone()?, r)));
            let mut r = {
                let mut n = n.lock().unwrap();
                (n.asked, n.since) = (true, Instant::now());
                match got {
                    // Turned off in the meantime: closing it ends the helper.
                    Ok(_) if n.dropped => return,
                    Ok((c, r)) => {
                        n.conn = Some(c);
                        r
                    }
                    Err(e) => {
                        n.error = Some(format!("{e:#}"));
                        return;
                    }
                }
            };
            let mut line = String::new();
            while r.read_line(&mut line).is_ok_and(|n| n > 0) {
                if let Ok(s) = serde_json::from_str::<Status>(&line) {
                    n.lock().unwrap().heard(s, &names);
                }
                line.clear();
            }
            let mut n = n.lock().unwrap();
            n.ports.clear();
            if !n.dropped && n.error.is_none() {
                n.error = Some("it stopped unexpectedly".into());
            }
        });
        Easy { now }
    }

    fn json(&self, have: &[SocketAddr]) -> Value {
        self.now.lock().unwrap().json(have)
    }

    /// Our address on each port that has one from here.
    fn given(&self) -> Vec<(IpAddr, String)> {
        let n = self.now.lock().unwrap();
        let given = n.ports.iter().filter_map(|(port, (_, s))| match s {
            Status::Host { ip, .. } | Status::Client { ip, .. } => Some(((*ip).into(), port)),
            _ => None,
        });
        given.map(|(ip, port)| (ip, port.clone())).collect()
    }
}

impl Drop for Easy {
    fn drop(&mut self) {
        let mut n = self.now.lock().unwrap();
        n.dropped = true;
        if let Some(c) = n.conn.take() {
            let _ = c.shutdown(std::net::Shutdown::Both);
        }
    }
}

impl EasyNow {
    fn heard(&mut self, s: Status, names: &Neighbors) {
        self.heard = true;
        let port = match &s {
            Status::Looking { ports } => {
                for p in ports {
                    let one = Status::Looking { ports: vec![] };
                    self.ports.insert(p.clone(), (Instant::now(), one));
                }
                return;
            }
            Status::Leased { ip, port, name } => {
                if let Some(i) = netif::name_to_index(port) {
                    names.learn(i, (*ip).into(), name.as_deref(), true);
                }
                return;
            }
            Status::NoLink => return self.ports.clear(),
            Status::Failed { why } => {
                self.error = Some(why.clone());
                return;
            }
            Status::Host { port, .. }
            | Status::Client { port, .. }
            | Status::Network { port, .. }
            | Status::NoAddress { port, .. }
            | Status::PortFailed { port, .. } => port.clone(),
        };
        self.ports.insert(port, (Instant::now(), s));
    }

    /// `have`: where browsers can connect now.
    fn json(&self, have: &[SocketAddr]) -> Value {
        let within = |t: &Instant, s| t.elapsed() < Duration::from_secs(s);
        let (mut ready, mut soon) = (false, !self.heard && within(&self.since, 40));
        let mut problems = Vec::new();
        for (port, (at, s)) in &self.ports {
            match s {
                Status::Looking { .. } => soon |= within(at, 40),
                // We listen there a few seconds later.
                Status::Host { ip, .. } | Status::Client { ip, .. } => {
                    match have.iter().any(|a| a.ip() == *ip) {
                        true => ready = true,
                        false => soon |= within(at, 10),
                    }
                }
                Status::Network { why, .. } => {
                    problems.push(json!({"port": port, "state": "network", "why": why}))
                }
                Status::NoAddress { .. } => problems.push(json!({"port": port, "state": "taken"})),
                Status::PortFailed { why, .. } => {
                    problems.push(json!({"port": port, "state": "failed", "why": why}))
                }
                _ => {}
            }
        }
        let phase = match () {
            () if self.error.is_some() => "failed",
            () if !self.asked => "asking",
            () if soon && !ready => "looking",
            () => "on",
        };
        json!({"phase": phase, "error": self.error, "problems": problems})
    }
}

/// A pairing code shown here, waiting for the other machine.
struct PairShow {
    code: String,
    rx: mpsc::Receiver<Result<PeerRec, String>>,
    status: String,
    done: bool,
}

#[derive(Default)]
struct Doctor {
    running: bool,
    output: String,
    ran_at: Option<Instant>,
}

/// One send.
struct Job {
    id: u64,
    label: String,
    to: String,
    total: u64,
    files: usize,
    encrypt: bool,
    sent: Arc<AtomicU64>,
    reused: Arc<AtomicU64>,
    finalizing: Arc<AtomicBool>,
    start: Instant,
    /// None while running; Ok(summary) / Err(message) at the end.
    end: Mutex<Option<(Instant, Result<String, String>)>>,
    /// Recent (time, bytes sent) samples for the current speed.
    samples: Mutex<VecDeque<(Instant, u64)>>,
}

impl Job {
    /// Bits per second over the last ~2 s.
    fn rate(&self) -> f64 {
        let now = Instant::now();
        let sent = self.sent.load(Ordering::Relaxed);
        let mut q = self.samples.lock().unwrap();
        if q.back().is_some_and(|&(_, b)| b > sent) {
            q.clear(); // the transfer was started again
        }
        q.push_back((now, sent));
        while q.len() > 2 && now - q[1].0 > Duration::from_secs(2) {
            q.pop_front();
        }
        let (t0, b0) = q[0];
        let dt = (now - t0).as_secs_f64();
        if dt < 0.2 {
            // No recent sample yet: the average so far.
            let t = self.start.elapsed().as_secs_f64();
            return if t > 0.0 { sent as f64 * 8.0 / t } else { 0.0 };
        }
        (sent - b0) as f64 * 8.0 / dt
    }

    fn json(&self) -> Value {
        let end = self.end.lock().unwrap();
        let secs = end
            .as_ref()
            .map_or(self.start.elapsed(), |(t, _)| *t - self.start)
            .as_secs_f64();
        // Finished: the average over the whole send; running: the current speed.
        let rate = if end.is_some() {
            if secs > 0.0 {
                self.sent.load(Ordering::Relaxed) as f64 * 8.0 / secs
            } else {
                0.0
            }
        } else {
            self.rate()
        };
        let (state, msg) = match &*end {
            None if self.finalizing.load(Ordering::Relaxed) => ("finalizing", String::new()),
            None => ("running", String::new()),
            Some((_, Ok(s))) => ("done", s.clone()),
            Some((_, Err(e))) => ("failed", e.clone()),
        };
        json!({
            "id": self.id, "label": self.label, "to": self.to, "total": self.total,
            "files": self.files, "encrypt": self.encrypt,
            "sent": self.sent.load(Ordering::Relaxed),
            "reused": self.reused.load(Ordering::Relaxed),
            "secs": secs, "state": state, "message": msg, "bps": rate,
        })
    }
}

pub struct App {
    cfg: AppConfig,
    token: String,
    port: Mutex<u16>,
    peers: Mutex<Vec<Seen>>,
    /// Who is at the other ends of the cables, with or without cablecopy.
    names: Arc<Neighbors>,
    receive: Mutex<Option<Receiving>>,
    recv_dir: Mutex<PathBuf>,
    recv_error: Mutex<String>,
    log: Arc<Mutex<VecDeque<String>>>,
    jobs: Mutex<Vec<Arc<Job>>>,
    next_job: AtomicU64,
    doctor: Mutex<Doctor>,
    share: Mutex<Option<Sharing>>,
    /// Locked before `share` where both are.
    share_set: Mutex<ShareSet>,
    next_share: AtomicU64,
    drops: Hub,
    pairing: Mutex<Option<PairShow>>,
    /// A file dialog is open (one at a time).
    picking: AtomicBool,
    quit: AtomicBool,
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |x, (p, q)| x | (p ^ q)) == 0
}

fn now_hms() -> String {
    let s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{:02}:{:02}:{:02}Z", (s / 3600) % 24, (s / 60) % 60, s % 60)
}

/// Body of a POST: JSON, at most 1 MiB.
fn read_json_body<T: for<'a> Deserialize<'a>>(req: &Req, r: &mut impl Read) -> Result<T, String> {
    read_json_upto(1 << 20, req, r)
}

fn read_json_upto<T: for<'a> Deserialize<'a>>(
    max: u64,
    req: &Req,
    r: &mut impl Read,
) -> Result<T, String> {
    let n = req.content_length().unwrap_or(0);
    if n > max {
        return Err("request too large".into());
    }
    let mut b = Vec::new();
    r.take(n).read_to_end(&mut b).map_err(|e| e.to_string())?;
    if b.len() as u64 != n {
        return Err("request cut short".into());
    }
    if b.is_empty() {
        b = b"{}".to_vec();
    }
    serde_json::from_slice(&b).map_err(|e| format!("bad request: {e}"))
}

fn respond(w: &mut impl Write, code: u16, ctype: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {code} {}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:\r\n\
         Connection: close\r\n\r\n",
        web::reason(code),
        body.len()
    );
    let _ = w.write_all(head.as_bytes());
    let _ = w.write_all(body);
    let _ = w.flush();
}

fn respond_json(w: &mut impl Write, code: u16, v: &Value) {
    respond(w, code, "application/json", v.to_string().as_bytes());
}

#[derive(Deserialize)]
struct ReceiveReq {
    on: bool,
    #[serde(default)]
    dir: Option<String>,
    #[serde(default)]
    open: Option<bool>,
}

#[derive(Deserialize)]
struct SendReq {
    to: String,
    #[serde(default)]
    paths: Vec<String>,
    /// Dropped files, by the number `/api/drop` gave.
    #[serde(default)]
    drop: Option<u64>,
    #[serde(default)]
    encrypt: bool,
    #[serde(default)]
    on_exist: String,
}

#[derive(Deserialize)]
struct PairReq {
    to: String,
    code: String,
}

#[derive(Deserialize)]
struct PickReq {
    #[serde(default)]
    folder: bool,
    /// The language the page is shown in.
    #[serde(default)]
    lang: String,
}

/// Changes to "Share via browser"; what is left out stays as it is.
#[derive(Deserialize, Default)]
#[serde(default)]
struct ShareReq {
    on: Option<bool>,
    /// Files and folders to add.
    add: Vec<String>,
    /// Dropped files to add, by the number `/api/drop` gave.
    drop: Option<u64>,
    /// Number of an item to take off the list.
    remove: Option<u64>,
    uploads: Option<bool>,
    with_key: Option<bool>,
    on_exist: Option<String>,
    /// 0: automatic.
    port: Option<i64>,
    easy: Option<bool>,
}

#[derive(Deserialize)]
struct DropReq {
    page: String,
    #[serde(default)]
    files: Vec<DroppedFile>,
    #[serde(default)]
    dirs: Vec<String>,
}

#[derive(Deserialize)]
struct DropFailReq {
    page: String,
    id: u64,
    error: String,
}

#[derive(Deserialize)]
struct PageReq {
    page: String,
}

impl App {
    pub fn new(cfg: AppConfig) -> Arc<App> {
        let token = random_bytes::<16>()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let dir = cfg.dir.clone();
        let names = match cfg.discovery {
            true => Neighbors::watch(),
            false => Arc::default(),
        };
        let saved = Saved::load(cfg.saved.as_deref());
        Arc::new(App {
            names,
            cfg,
            token,
            port: Mutex::new(0),
            peers: Mutex::default(),
            receive: Mutex::default(),
            recv_dir: Mutex::new(dir),
            recv_error: Mutex::default(),
            log: Arc::default(),
            jobs: Mutex::default(),
            next_job: AtomicU64::new(1),
            doctor: Mutex::default(),
            share: Mutex::default(),
            share_set: Mutex::new(ShareSet {
                items: vec![],
                uploads: true,
                with_key: false,
                on_exist: OnExist::Rename,
                port: None,
                easy: saved.easy_addresses,
            }),
            next_share: AtomicU64::new(1),
            drops: Hub::default(),
            pairing: Mutex::default(),
            picking: AtomicBool::new(false),
            quit: AtomicBool::new(false),
        })
    }

    #[cfg(test)]
    fn token(&self) -> &str {
        &self.token
    }

    /// Bind 127.0.0.1 and serve the page; returns the address to open.
    pub fn start(self: &Arc<Self>) -> Result<String> {
        let ln = TcpListener::bind(("127.0.0.1", self.cfg.port))
            .with_context(|| format!("listen on 127.0.0.1:{}", self.cfg.port))?;
        let port = ln.local_addr()?.port();
        *self.port.lock().unwrap() = port;
        let me = self.clone();
        std::thread::spawn(move || {
            for c in ln.incoming().flatten() {
                let me = me.clone();
                std::thread::spawn(move || me.handle(c));
            }
        });
        if self.cfg.discovery {
            let me = self.clone();
            std::thread::spawn(move || me.discover_loop());
        }
        Ok(format!("http://127.0.0.1:{port}/#t={}", self.token))
    }

    pub fn quitting(&self) -> bool {
        self.quit.load(Ordering::SeqCst)
    }

    fn logln(&self, s: String) {
        let mut l = self.log.lock().unwrap();
        l.push_back(format!("{}  {s}", now_hms()));
        while l.len() > LOG_LINES {
            l.pop_front();
        }
    }

    fn logger(self: &Arc<Self>) -> cablecopy::server::Logger {
        let log = self.log.clone();
        Arc::new(move |s: String| {
            let mut l = log.lock().unwrap();
            l.push_back(format!("{}  {s}", now_hms()));
            while l.len() > LOG_LINES {
                l.pop_front();
            }
        })
    }

    // ---- discovery ------------------------------------------------------

    fn discover_loop(self: Arc<Self>) {
        let (me, local) = (hostname(), discovery::local_ips());
        loop {
            let found = discovery::listen(&crate::beacon_ifaces(true), Duration::from_secs(2))
                .unwrap_or_default();
            let mut probe = Vec::new();
            {
                let mut ps = self.peers.lock().unwrap();
                for p in found {
                    if p.is_self(&me, &local) {
                        continue;
                    }
                    for t in p.targets.iter().filter(|t| t.ifindex != 0) {
                        self.names
                            .learn(t.ifindex, t.addr.ip(), Some(&p.beacon.host), true);
                    }
                    match ps.iter_mut().find(|s| s.beacon.id == p.beacon.id) {
                        Some(s) => {
                            s.last = Instant::now();
                            s.targets = sorted_targets(p.targets);
                            s.iface = p.iface;
                            s.beacon = p.beacon;
                        }
                        None => ps.push(Seen {
                            beacon: p.beacon,
                            targets: sorted_targets(p.targets),
                            iface: p.iface,
                            last: Instant::now(),
                            id: None,
                            probed: false,
                        }),
                    }
                }
                ps.retain(|s| s.last.elapsed() < PEER_TTL);
                for s in ps.iter_mut().filter(|s| !s.probed) {
                    s.probed = true;
                    probe.push((s.beacon.id.clone(), s.targets.clone()));
                }
            }
            // Ask each new receiver who it is (its key), once.
            for (bid, ts) in probe {
                let me = self.clone();
                std::thread::spawn(move || {
                    let id = ts.iter().find_map(hello_id);
                    if let Some(s) = me
                        .peers
                        .lock()
                        .unwrap()
                        .iter_mut()
                        .find(|s| s.beacon.id == bid)
                    {
                        s.id = id;
                    }
                });
            }
        }
    }

    fn peers_json(&self) -> Vec<Value> {
        let ps = self.peers.lock().unwrap();
        let cables = neighbors::describe(&self.names.cables(), &self.names);
        ps.iter()
            .map(|s| {
                let on = |c: &&Cable| s.targets.iter().any(|t| t.ifindex == c.ifindex);
                let cable = cables.iter().find(on).map(|c| c.port.as_str());
                let paired = s.id.and_then(|id| self.cfg.auth.peer(&id));
                let lm = crate::local_mtu(&s.iface);
                json!({
                    "name": s.beacon.host,
                    "os": s.beacon.os,
                    "version": s.beacon.ver,
                    "addr": s.targets.first().map(Target::dial_string).unwrap_or_default(),
                    // Shorter to read: the IPv4 address, if there is one.
                    "show": s.targets.iter().find(|t| t.addr.is_ipv4()).or(s.targets.first())
                        .map(Target::dial_string).unwrap_or_default(),
                    "addrs": s.targets.iter().map(Target::describe).collect::<Vec<_>>(),
                    "iface": s.iface,
                    "cable": cable.unwrap_or_default(),
                    "mtu": s.beacon.mtu,
                    "local_mtu": lm,
                    "mtu_warning": discovery::mtu_mismatch(lm, s.beacon.mtu).unwrap_or_default(),
                    "key": s.id.map(|i| auth::fingerprint(&i)).unwrap_or_default(),
                    "paired": paired.is_some(),
                    "seen": s.last.elapsed().as_secs_f64(),
                })
            })
            .collect()
    }

    /// Computers on the cables that are not in [`Self::peers_json`]: they do
    /// not run cablecopy, or do not receive.
    fn others_json(&self) -> Vec<Value> {
        let ps = self.peers.lock().unwrap();
        let known = |n: &Neighbor| {
            ps.iter()
                .flat_map(|s| &s.targets)
                .any(|t| t.ifindex == n.ifindex && n.ips.contains(&t.addr.ip()))
        };
        let cables = neighbors::describe(&self.names.cables(), &self.names);
        cables
            .iter()
            .flat_map(|c| {
                let v = self.names.on(c.ifindex).into_iter();
                v.filter(|n| !known(n)).map(|n| {
                    json!({
                        "name": n.name,
                        "addr": n.ip().map(|i| i.to_string()),
                        "cable": c.port,
                    })
                })
            })
            .collect()
    }

    /// Where to send for a `to` from the page: a listed peer's addresses
    /// (pinned to their interfaces), or a typed host[:port].
    fn targets(&self, to: &str) -> Result<(String, Vec<Target>), String> {
        let to = to.trim();
        if to.is_empty() {
            return Err("pick a machine first".into());
        }
        // A listed peer, by any of its addresses (with or without the
        // port): its name, and its addresses with the chosen one first.
        let ip = netif::with_port(to, cablecopy::DEFAULT_PORT)
            .parse::<SocketAddr>()
            .ok()
            .map(|a| a.ip());
        if let Some(s) = self.peers.lock().unwrap().iter().find(|s| {
            s.targets
                .iter()
                .any(|t| t.dial_string() == to || Some(t.addr.ip()) == ip)
        }) {
            let mut ts = s.targets.clone();
            ts.sort_by_key(|t| !(t.dial_string() == to || Some(t.addr.ip()) == ip));
            return Ok((s.beacon.host.clone(), ts));
        }
        let addr = netif::with_port(to, cablecopy::DEFAULT_PORT);
        let ts = connect::targets_for(&addr).map_err(|e| format!("{addr}: {e}"))?;
        Ok((addr, ts))
    }

    // ---- receiving ------------------------------------------------------

    fn start_receive(self: &Arc<Self>, open: bool) -> Result<(), String> {
        let mut rcv = self.receive.lock().unwrap();
        if rcv.is_some() {
            self.recv_error.lock().unwrap().clear();
            return Ok(());
        }
        let dir = self.recv_dir.lock().unwrap().clone();
        let r = (|| -> Result<Receiving> {
            let srv = Server::new(ServerConfig {
                dir: dir.clone(),
                on_exist: OnExist::Rename,
                log: self.logger(),
                auth: Some(self.cfg.auth.clone()),
                open,
                sender_on_exist: SenderOnExist::Safe,
            })
            .with_context(|| format!("folder {}", dir.display()))?;
            let s2 = srv.clone();
            let ls = listen(
                self.cfg.recv_port,
                self.cfg.bind.as_deref(),
                Arc::new(move |c| s2.clone().handle_conn(c)),
            )?;
            let beacon_stop = self.cfg.discovery.then(|| {
                let stop = Arc::new(AtomicBool::new(false));
                let id: [u8; 8] = random_bytes();
                let b = Beacon {
                    app: discovery::BEACON_APP.into(),
                    proto: proto::VERSION,
                    ver: APP_VERSION.into(),
                    host: hostname(),
                    os: std::env::consts::OS.into(),
                    port: self.cfg.recv_port,
                    id: id.iter().map(|x| format!("{x:02x}")).collect(),
                    mtu: 0,
                };
                let st = stop.clone();
                std::thread::spawn(move || {
                    discovery::announce(
                        &b,
                        || crate::beacon_ifaces(false),
                        Duration::from_secs(1),
                        st,
                    )
                });
                stop
            });
            Ok(Receiving {
                srv,
                ls,
                beacon_stop,
                open,
                since: Instant::now(),
            })
        })();
        match r {
            Ok(r) => {
                self.logln(format!(
                    "receiving into {}{}",
                    show_path(r.srv.dir()),
                    if open {
                        " (unpaired senders accepted)"
                    } else {
                        " (paired senders only)"
                    }
                ));
                *rcv = Some(r);
                self.recv_error.lock().unwrap().clear();
                Ok(())
            }
            Err(e) => {
                let m = format!("{e:#}");
                *self.recv_error.lock().unwrap() = m.clone();
                Err(m)
            }
        }
    }

    fn stop_receive(&self) {
        if let Some(r) = self.receive.lock().unwrap().take() {
            if let Some(b) = &r.beacon_stop {
                b.store(true, Ordering::SeqCst);
            }
            drop(r);
            self.logln("stopped receiving".into());
        }
    }

    fn receive_json(&self) -> Value {
        let rcv = self.receive.lock().unwrap();
        let log: Vec<String> = self.log.lock().unwrap().iter().cloned().collect();
        // Finished and failed receives, newest first.
        let recent: Vec<&String> = log
            .iter()
            .rev()
            .filter(|l| l.contains(": ok: ") || l.contains("failed") || l.contains(" error"))
            .take(20)
            .collect();
        json!({
            "on": rcv.is_some(),
            "dir": show_path(&rcv.as_ref().map(|r| r.srv.dir().to_path_buf())
                .unwrap_or_else(|| self.recv_dir.lock().unwrap().clone())),
            "open": rcv.as_ref().is_some_and(|r| r.open),
            "addrs": rcv.as_ref().map(|r| r.ls.addrs().iter().map(netif::dial_string).collect::<Vec<_>>())
                .unwrap_or_default(),
            "port": rcv.as_ref().and_then(|r| r.ls.addrs().first().map(|a| a.port())),
            "since": rcv.as_ref().map(|r| r.since.elapsed().as_secs()),
            "error": self.recv_error.lock().unwrap().clone(),
            "recent": recent,
            "log": log.iter().rev().take(60).collect::<Vec<_>>(),
        })
    }

    // ---- pairing --------------------------------------------------------

    fn pair_show(self: &Arc<Self>) -> Result<String, String> {
        let open = self
            .receive
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|r| r.open);
        self.start_receive(open)?;
        let code = auth::new_code();
        let rx = {
            let r = self.receive.lock().unwrap();
            let r = r.as_ref().ok_or("not receiving")?;
            r.srv.start_pairing(&code, Duration::from_secs(600))
        };
        self.logln("pairing code shown; waiting up to 10 minutes".into());
        *self.pairing.lock().unwrap() = Some(PairShow {
            code: code.clone(),
            rx,
            status: "waiting for the other machine".into(),
            done: false,
        });
        Ok(code)
    }

    fn pairing_json(&self) -> Value {
        let mut p = self.pairing.lock().unwrap();
        let Some(ps) = p.as_mut() else {
            return Value::Null;
        };
        if !ps.done {
            match ps.rx.try_recv() {
                Ok(Ok(rec)) => {
                    ps.status = format!("paired with {}", rec.name);
                    ps.done = true;
                }
                Ok(Err(e)) => {
                    ps.status = e;
                    ps.done = true;
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => {
                    ps.status = "pairing closed".into();
                    ps.done = true;
                }
            }
        }
        json!({"code": format!("{} {}", &ps.code[..3], &ps.code[3..]), "status": ps.status, "done": ps.done})
    }

    fn pair_enter(&self, to: &str, code: &str) -> Result<Value, String> {
        let (name, ts) = self.targets(to)?;
        let (rec, _) = client::pair(&ts, &self.cfg.auth, code).map_err(|e| format!("{e:#}"))?;
        // The peer list shows "paired" from the key the receiver presents.
        if let Some(id) = rec.id_bytes() {
            for s in self.peers.lock().unwrap().iter_mut() {
                if s.beacon.host == rec.name && s.id.is_none() {
                    s.id = Some(id);
                }
            }
        }
        self.logln(format!("paired with {} ({name})", rec.name));
        Ok(json!({
            "name": rec.name,
            "key": rec.id_bytes().map(|i| auth::fingerprint(&i)).unwrap_or_default(),
        }))
    }

    // ---- sending --------------------------------------------------------

    fn send(self: &Arc<Self>, r: SendReq) -> Result<u64, String> {
        let (name, targets) = self.targets(&r.to)?;
        let on_exist = match r.on_exist.as_str() {
            "" | "receiver" => None,
            s => Some(OnExist::parse(s).ok_or_else(|| format!("unknown on-exist {s:?}"))?),
        };
        let (entries, names, src): (Vec<proto::Entry>, Vec<String>, Src) = match r.drop {
            Some(id) => {
                let t = self.drops.take(id)?;
                let names = t.tops().map(|n| n.entry.path.clone()).collect();
                (t.entries(), names, Src::Dropped(t))
            }
            None => {
                let paths: Vec<PathBuf> = r.paths.iter().map(PathBuf::from).collect();
                if paths.is_empty() {
                    return Err("nothing to send: choose files or folders first".into());
                }
                let mut c = client::collect(&paths).map_err(|e| format!("{e:#}"))?;
                let names = paths
                    .iter()
                    .map(|p| {
                        p.file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| p.display().to_string())
                    })
                    .collect();
                (std::mem::take(&mut c.entries), names, Src::Disk(c))
            }
        };
        let total: u64 = entries.iter().map(|e| e.size).sum();
        let files = entries.iter().filter(|e| !e.dir).count();
        let label = match &names[..] {
            [one] => one.clone(),
            _ => format!("{} items", names.len()),
        };
        let opts = SendOptions {
            addr: targets
                .first()
                .map(Target::dial_string)
                .unwrap_or_else(|| r.to.clone()),
            targets,
            streams: DEFAULT_STREAMS,
            chunk_size: DEFAULT_CHUNK_SIZE,
            sent: Arc::default(),
            reused: Arc::default(),
            sec: Security {
                auth: Some(self.cfg.auth.clone()),
                encrypt: r.encrypt,
            },
            on_exist,
            finalizing: Arc::default(),
        };
        let job = Arc::new(Job {
            id: self.next_job.fetch_add(1, Ordering::Relaxed),
            label,
            to: name,
            total,
            files,
            encrypt: r.encrypt,
            sent: opts.sent.clone(),
            reused: opts.reused.clone(),
            finalizing: opts.finalizing.clone(),
            start: Instant::now(),
            end: Mutex::default(),
            samples: Mutex::default(),
        });
        {
            let mut jobs = self.jobs.lock().unwrap();
            jobs.push(job.clone());
            // Keep running jobs and the newest finished ones.
            while jobs.len() > JOBS_KEPT {
                match jobs.iter().position(|j| j.end.lock().unwrap().is_some()) {
                    Some(i) => {
                        jobs.remove(i);
                    }
                    None => break,
                }
            }
        }
        let id = job.id;
        std::thread::spawn(move || {
            let res = match src {
                Src::Disk(c) => client::send_collected(&opts, client::Collected { entries, ..c }),
                Src::Dropped(t) => client::send_from(&opts, entries, t),
            };
            let res = res
                .map(|st| crate::send_report(&st).trim_end().to_string())
                .map_err(|e| format!("{e:#}"));
            *job.end.lock().unwrap() = Some((Instant::now(), res));
        });
        Ok(id)
    }

    // ---- file dialog ----------------------------------------------------

    /// POST /api/pick: one OS file dialog at a time, closed after
    /// `pick_timeout` or when the page that asked goes away.
    fn pick(&self, folder: bool, zh: bool, client: &TcpStream) -> (u16, Value) {
        if self.picking.swap(true, Ordering::SeqCst) {
            return (409, json!({"error": "a file dialog is already open"}));
        }
        struct Done<'a>(&'a AtomicBool);
        impl Drop for Done<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::SeqCst);
            }
        }
        let _done = Done(&self.picking);
        let cmds = if self.cfg.pick_cmd.is_empty() {
            dialog_cmds(folder, zh)
        } else {
            vec![self.cfg.pick_cmd.clone()]
        };
        let gone = || client_gone(client);
        let mut why = String::new();
        for c in &cmds {
            match run_dialog(c, self.cfg.pick_timeout, &gone) {
                Ok(out) => {
                    let ps = out.map(|s| parse_paths(&s)).unwrap_or_default();
                    return (200, json!({ "paths": ps }));
                }
                Err(DialogEnd::NoSpawn(e)) => why = e,
                Err(DialogEnd::Failed(e)) => return (400, json!({ "error": e })),
            }
        }
        if cfg!(any(target_os = "macos", windows)) || !self.cfg.pick_cmd.is_empty() {
            (400, json!({ "error": why }))
        } else {
            (
                400,
                json!({"error": "no file dialog found (install zenity or kdialog), or drop files on the page"}),
            )
        }
    }

    // ---- doctor ---------------------------------------------------------

    fn run_doctor(self: &Arc<Self>) -> Result<(), String> {
        if self.cfg.doctor_cmd.is_empty() {
            return Err("doctor is not available here".into());
        }
        {
            let mut d = self.doctor.lock().unwrap();
            if d.running {
                return Ok(());
            }
            d.running = true;
            d.output.clear();
        }
        let me = self.clone();
        std::thread::spawn(move || {
            let cmd = &me.cfg.doctor_cmd;
            let out = std::process::Command::new(&cmd[0])
                .args(&cmd[1..])
                .stdin(std::process::Stdio::null())
                .output();
            let text = match out {
                Ok(o) => {
                    let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
                    let e = String::from_utf8_lossy(&o.stderr);
                    if !e.trim().is_empty() {
                        s.push_str(&e);
                    }
                    s
                }
                Err(e) => format!("  [FAIL] could not run doctor: {e}\n"),
            };
            let mut d = me.doctor.lock().unwrap();
            d.running = false;
            d.output = text;
            d.ran_at = Some(Instant::now());
        });
        Ok(())
    }

    fn doctor_json(&self) -> Value {
        let d = self.doctor.lock().unwrap();
        let checks: Vec<Value> = d.output.lines().map(doctor_line).collect();
        json!({
            "available": !self.cfg.doctor_cmd.is_empty(),
            "running": d.running,
            "ago": d.ran_at.map(|t| t.elapsed().as_secs()),
            "checks": checks,
        })
    }

    // ---- share via browser ----------------------------------------------

    fn share_settings(&self, set: &ShareSet) -> Result<Settings, String> {
        let dir = self.recv_dir.lock().unwrap().clone();
        let mut shares: Vec<Share> = set.items.iter().map(|(_, s)| s.clone()).collect();
        if shares.is_empty() {
            fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            shares.push(Share::Path(dir.clone()));
        }
        Ok(Settings {
            shares,
            upload_dir: set.uploads.then_some(dir),
            open_on_cable: self.cfg.bind.is_none() && !set.with_key,
            on_exist: set.on_exist,
        })
    }

    /// Change what is shared, or how, or turn sharing on or off. A change
    /// applies at once when sharing is on. After an error nothing has
    /// changed.
    fn share(self: &Arc<Self>, q: ShareReq) -> Result<(), String> {
        let mut cur = self.share_set.lock().unwrap();
        let mut set = cur.clone();
        for p in q.add {
            let path = PathBuf::from(p.trim());
            fs::metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let there = |s: &Share| matches!(s, Share::Path(have) if *have == path);
            if !set.items.iter().any(|(_, s)| there(s)) {
                let id = self.next_share.fetch_add(1, Ordering::Relaxed);
                set.items.push((id, Share::Path(path)));
            }
        }
        if let Some(d) = q.drop {
            let t = self.drops.take(d)?;
            for n in t.tops() {
                let id = self.next_share.fetch_add(1, Ordering::Relaxed);
                set.items
                    .push((id, Share::Dropped(t.clone(), n.entry.path.clone())));
            }
        }
        if let Some(id) = q.remove {
            set.items.retain(|(i, _)| *i != id);
        }
        set.uploads = q.uploads.unwrap_or(set.uploads);
        set.with_key = q.with_key.unwrap_or(set.with_key);
        if let Some(e) = q.on_exist {
            set.on_exist = OnExist::parse(&e).ok_or_else(|| format!("unknown on-exist {e:?}"))?;
        }
        if let Some(p) = q.port {
            let p = u16::try_from(p).map_err(|_| "the port must be a number from 1 to 65535")?;
            set.port = (p != 0).then_some(p);
        }
        set.easy = q.easy.unwrap_or(set.easy);
        if q.on == Some(false) {
            if self.share.lock().unwrap().take().is_some() {
                self.logln("stopped sharing via browser".into());
            }
        } else {
            self.share_apply(&set, q.on == Some(true))?;
        }
        if let Some(p) = self.cfg.saved.as_ref().filter(|_| set.easy != cur.easy) {
            let saved = Saved {
                easy_addresses: set.easy,
            };
            if let Err(e) = saved.store(p) {
                self.logln(format!("could not save the settings: {e}"));
            }
        }
        *cur = set;
        Ok(())
    }

    /// Use `set` if sharing is on, or turn it on with it.
    fn share_apply(self: &Arc<Self>, set: &ShareSet, start: bool) -> Result<(), String> {
        let mut sh = self.share.lock().unwrap();
        if let Some(s) = sh.as_mut() {
            let new = self.share_settings(set)?;
            // On to the new port first: that can fail. Transfers go on.
            let stay = match set.port {
                Some(p) => p == s.port,
                None => self.cfg.web_ports.contains(&s.port),
            };
            let moved = match stay {
                true => None,
                false => Some(self.share_listen(&s.web, set.port)?),
            };
            s.web.set(new).map_err(|e| e.to_string())?;
            if let Some((port, ls)) = moved {
                s.setup_cmd = crate::setup::port_needs_setup(port);
                (s.port, s.ls) = (port, ls);
                self.logln(format!("sharing on port {port} now"));
            }
            if set.easy != s.easy.is_some() {
                s.easy = set.easy.then(|| self.easy_start());
            }
            if !short_too(set.port) || !(s.short_allowed || set.easy) {
                s.short = None;
            } else if s.short.is_none() {
                s.short = self.share_listen_short(&s.web);
            }
            return Ok(());
        }
        if !start {
            return Ok(());
        }
        let first = self.share_settings(set)?;
        let w = WebServer::new(WebConfig {
            roots: vec![],
            upload_dir: None,
            key: web::new_key(),
            open_on_cable: first.open_on_cable,
            apps: self.cfg.apps.clone(),
            from_app: true,
            on_exist: first.on_exist,
            log: self.logger(),
        })
        .map_err(|e| e.to_string())?;
        w.set(first).map_err(|e| e.to_string())?;
        let (port, ls) = self.share_listen(&w, set.port)?;
        let easy = set.easy.then(|| self.easy_start());
        let short_allowed = crate::setup::short_port_allowed();
        // The helper opens the firewall for every port.
        let short = match short_too(set.port) && (short_allowed || set.easy) {
            true => self.share_listen_short(&w),
            false => None,
        };
        self.logln(format!("sharing via browser on port {port}"));
        // The mDNS name, if it resolves to one of the IPv4 addresses here
        // (IPv6 link-local addresses need a zone, which browsers refuse).
        let mdns: Arc<Mutex<Option<String>>> = Arc::default();
        if self.cfg.discovery {
            let ours: Vec<std::net::IpAddr> = ls
                .addrs()
                .iter()
                .filter(|a| a.is_ipv4())
                .map(|a| a.ip())
                .collect();
            let m = mdns.clone();
            std::thread::spawn(move || {
                use std::net::ToSocketAddrs;
                let Some(name) = crate::webcli::mdns_name() else {
                    return;
                };
                let hit = (name.as_str(), 0)
                    .to_socket_addrs()
                    .map(|mut it| it.any(|a| ours.contains(&a.ip())))
                    .unwrap_or(false);
                if hit {
                    *m.lock().unwrap() = Some(name);
                }
            });
        }
        *sh = Some(Sharing {
            web: w,
            ls,
            port,
            setup_cmd: crate::setup::port_needs_setup(port),
            short,
            short_allowed,
            easy,
            mdns,
        });
        Ok(())
    }

    fn easy_start(&self) -> Easy {
        Easy::start(self.cfg.easy.clone(), self.names.clone())
    }

    /// Listen for browsers on `port`, or on the first free one.
    fn share_listen(
        &self,
        w: &Arc<WebServer>,
        port: Option<u16>,
    ) -> Result<(u16, Listeners), String> {
        let ports = port.map_or_else(|| self.cfg.web_ports.clone(), |p| vec![p]);
        let bind = self.cfg.bind.as_deref();
        let port = connect::free_port(&ports, |p| match bind {
            Some(b) => netif::resolve(&netif::with_port(b, p))
                .unwrap_or_default()
                .into_iter()
                .map(|a| (a, 0))
                .collect(),
            None => netif::listen_addrs(&netif::candidates().unwrap_or_default(), p),
        })?;
        let w = w.clone();
        let ls = listen(port, bind, Arc::new(move |c| w.clone().handle_conn(c)))
            .map_err(|e| format!("{e:#}"))?;
        Ok((port, ls))
    }

    /// Port 80 too, for an address without a port, where it is free.
    fn share_listen_short(&self, w: &Arc<WebServer>) -> Option<Listeners> {
        if self.cfg.bind.is_some() {
            return None;
        }
        let w = w.clone();
        let handler = Arc::new(move |c| w.clone().handle_conn(c));
        listen(web::SHORT_PORT, None, handler).ok()
    }

    fn share_json(&self) -> Value {
        let set = self.share_set.lock().unwrap();
        let dir = show_path(&self.recv_dir.lock().unwrap());
        let items: Vec<Value> = set
            .items
            .iter()
            .map(|(id, s)| match s {
                Share::Path(p) => json!({"id": id, "name": show_path(p)}),
                Share::Dropped(t, name) => {
                    let n = t.find(name).map(|i| &t.nodes[i]);
                    json!({
                        "id": id, "name": name, "dropped": true, "gone": t.gone(),
                        "files": n.map(|n| n.files), "bytes": n.map(|n| n.bytes),
                    })
                }
            })
            .collect();
        let mut out = json!({
            "on": false, "items": items, "dir": dir, "uploads": set.uploads,
            "with_key": set.with_key, "on_exist": set.on_exist.as_str(),
            "port": set.port.unwrap_or(0), "easy": set.easy,
        });
        let sh = self.share.lock().unwrap();
        let Some(s) = sh.as_ref() else {
            return out;
        };
        let key = s.web.key().to_string();
        // IPv4 only: a browser cannot use an IPv6 link-local address (no
        // zone in URLs). Plus the mDNS name where it resolves to the link.
        let cables = self.names.cables();
        let v4: Vec<SocketAddr> = s.ls.addrs().into_iter().filter(|a| a.is_ipv4()).collect();
        let best = crate::webcli::best_addrs(&cables, v4.iter().map(|a| a.ip()).collect());
        // `cables` is a few seconds old and may not have those of the helper.
        let mut given = s.easy.as_ref().map(Easy::given).unwrap_or_default();
        given.retain(|(ip, _)| v4.iter().any(|a| a.ip() == *ip));
        let port_of = |ip: IpAddr| {
            let by_addr = |c: &&netif::Iface| c.addrs.iter().any(|x| x.ip == ip);
            let named = given.iter().find(|g| g.0 == ip).map(|g| &g.1);
            cables
                .iter()
                .find(|c| named.map_or_else(|| by_addr(c), |n| c.name == *n))
        };
        let replaced = |ip: IpAddr| {
            netif::is_link_local4(&ip)
                && port_of(ip).is_some_and(|c| given.iter().any(|g| g.1 == c.name))
        };
        let v4: Vec<SocketAddr> = v4
            .into_iter()
            .filter(|a| best.contains(&a.ip()) && !replaced(a.ip()))
            .collect();
        let short = s.short.as_ref().map(|l| l.addrs()).unwrap_or_default();
        // Without the rule of `setup`, only the cables of the helper are open.
        let open = |a: &SocketAddr| s.easy.is_some() && !netif::is_link_local4(&a.ip());
        let on_short =
            |a: &SocketAddr| (s.short_allowed || open(a)) && short.iter().any(|x| x.ip() == a.ip());
        let port_at = |a: &SocketAddr| match on_short(a) {
            true => web::SHORT_PORT,
            false => a.port(),
        };
        let mut name_url = None;
        let mut urls: Vec<String> = v4
            .iter()
            .map(|a| crate::webcli::url(a.ip(), port_at(a)))
            .collect();
        // For the QR code: nothing to type, so the key is in it.
        let qr = |a: &SocketAddr| {
            let u = crate::webcli::url(a.ip(), port_at(a));
            web::qr_svg(&match s.web.asks_key_at(&a.ip()) {
                true => format!("{u}/?k={key}"),
                false => u,
            })
        };
        // One address for each cable, and who is on it.
        let labels = neighbors::describe(&cables, &self.names);
        let links: Vec<Value> = v4
            .iter()
            .map(|a| {
                let on = port_of(a.ip()).and_then(|c| labels.iter().find(|l| l.ifindex == c.index));
                json!({
                    "label": on.map(Cable::label),
                    "url": crate::webcli::url(a.ip(), port_at(a)),
                    "qr": qr(a),
                })
            })
            .collect();
        let asks = v4.iter().any(|a| s.web.asks_key_at(&a.ip()));
        if let (Some(n), Some(a)) = (s.mdns.lock().unwrap().as_ref(), v4.first()) {
            let u = crate::webcli::url(n, port_at(a));
            urls.push(u.clone());
            name_url = Some(u);
        }
        let active: Vec<Value> = s
            .web
            .active()
            .iter()
            .map(|x| {
                json!({"name": x.name, "upload": x.upload, "total": x.total,
                       "done": x.done.load(Ordering::Relaxed), "peer": x.peer})
            })
            .collect();
        let recent: Vec<Value> = s
            .web
            .recent()
            .iter()
            .map(|f| {
                json!({"name": f.name, "upload": f.upload, "bytes": f.bytes,
                       "secs": f.secs, "error": f.error, "peer": f.peer})
            })
            .collect();
        // Nothing to say while port 80 serves every cable.
        let blocked = v4.iter().any(|a| port_at(a) == s.port && !open(a));
        out["on"] = true.into();
        out["easy_now"] = json!(s.easy.as_ref().map(|e| e.json(&v4)));
        out["using"] = json!(s.port);
        out["setup"] = json!(s.setup_cmd.as_ref().filter(|_| blocked));
        out["key"] = json!(asks.then_some(key));
        out["urls"] = json!(urls);
        out["links"] = json!(links);
        out["name_url"] = json!(name_url);
        out["active"] = json!(active);
        out["recent"] = json!(recent);
        out
    }

    // ---- HTTP -----------------------------------------------------------

    fn state(&self) -> Value {
        let jobs: Vec<Value> = self
            .jobs
            .lock()
            .unwrap()
            .iter()
            .rev()
            .map(|j| j.json())
            .collect();
        json!({
            "host": hostname(),
            "os": std::env::consts::OS,
            "version": APP_VERSION,
            "key": auth::fingerprint(&self.cfg.auth.id()),
            "paired": self.cfg.auth.peers().iter().map(|p| json!({
                "name": p.name,
                "key": p.id_bytes().map(|i| auth::fingerprint(&i)).unwrap_or_default(),
            })).collect::<Vec<_>>(),
            "peers": self.peers_json(),
            "others": self.others_json(),
            "discovery": self.cfg.discovery,
            "receive": self.receive_json(),
            "pairing": self.pairing_json(),
            "jobs": jobs,
            "doctor": self.doctor_json(),
            "share": self.share_json(),
        })
    }

    /// Host must be this app's own address (DNS rebinding), and an Origin,
    /// if sent, the same.
    fn host_ok(&self, req: &Req) -> bool {
        let port = *self.port.lock().unwrap();
        let ok = |h: &str| h == format!("127.0.0.1:{port}") || h == format!("localhost:{port}");
        let host = req.header("host").unwrap_or("");
        let origin_ok = match req.header("origin") {
            None => true,
            Some(o) => o
                .strip_prefix("http://")
                .is_some_and(|h| ok(h.trim_end_matches('/'))),
        };
        ok(host) && origin_ok
    }

    fn handle(self: Arc<Self>, s: TcpStream) {
        connect::keep_from_children(&s);
        let _end = connect::SayEnd::of(&s);
        let _ = s.set_read_timeout(Some(Duration::from_secs(120)));
        let Ok(mut w) = s.try_clone() else { return };
        let mut r = BufReader::new(s);
        let Ok(Some(req)) = read_request(&mut r) else {
            return;
        };
        if !self.host_ok(&req) {
            return respond(&mut w, 403, "text/plain", b"forbidden");
        }
        if req.method == "GET" && req.path == "/" {
            let page = PAGE.replace("{{LANG}}", &web::lang_js());
            return respond(&mut w, 200, "text/html; charset=utf-8", page.as_bytes());
        }
        if !req.path.starts_with("/api/") {
            return respond(&mut w, 404, "text/plain", b"not found");
        }
        if !ct_eq(req.header("x-token").unwrap_or(""), &self.token) {
            return respond(&mut w, 401, "text/plain", b"bad token");
        }
        let page = req.q("page").unwrap_or("");
        let res: Result<Value, String> = match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/api/state") => {
                self.drops.alive(page);
                let mut v = self.state();
                v["drops"] = json!(self.drops.in_use(page));
                Ok(v)
            }
            ("POST", "/api/receive") => read_json_body::<ReceiveReq>(&req, &mut r).and_then(|q| {
                let cur_open = self.receive.lock().unwrap().as_ref().map(|x| x.open);
                let open = q.open.or(cur_open).unwrap_or(false);
                let dir_change = q
                    .dir
                    .as_ref()
                    .filter(|d| !d.trim().is_empty())
                    .map(PathBuf::from);
                let restart = dir_change.is_some() || cur_open.is_some_and(|o| o != open);
                if !q.on || restart {
                    self.stop_receive();
                    self.recv_error.lock().unwrap().clear();
                }
                if let Some(d) = dir_change {
                    *self.recv_dir.lock().unwrap() = d;
                    // Uploads go there too.
                    let set = self.share_set.lock().unwrap();
                    self.share_apply(&set, false)?;
                }
                if q.on {
                    self.start_receive(open)?;
                }
                Ok(self.receive_json())
            }),
            ("POST", "/api/pair/show") => self.pair_show().map(|c| json!({"code": c})),
            ("POST", "/api/pair/enter") => read_json_body::<PairReq>(&req, &mut r)
                .and_then(|q| self.pair_enter(&q.to, &q.code)),
            ("POST", "/api/pick") => match read_json_body::<PickReq>(&req, &mut r) {
                Ok(q) => {
                    let (code, v) = self.pick(q.folder, q.lang == "zh-Hant", &w);
                    return respond_json(&mut w, code, &v);
                }
                Err(e) => Err(e),
            },
            ("POST", "/api/send") => read_json_body::<SendReq>(&req, &mut r)
                .and_then(|q| self.send(q).map(|id| json!({ "job": id }))),
            ("POST", "/api/drop") => {
                read_json_upto::<DropReq>(DROP_MAX, &req, &mut r).and_then(|q| {
                    self.drops
                        .add(&q.page, q.files, q.dirs)
                        .map(|id| json!({ "drop": id }))
                        .map_err(|e| format!("{e:#}"))
                })
            }
            ("GET", "/api/drop/next") => {
                let wait = if req.q("idle").is_some() {
                    DROP_IDLE
                } else {
                    DROP_NEXT
                };
                Ok(self.drops.next(page, wait, &|| client_gone(&w)))
            }
            ("PUT", "/api/drop/data") => {
                let id = req.q("id").and_then(|i| i.parse().ok()).unwrap_or(0);
                let n = req.content_length().unwrap_or(0);
                self.drops
                    .deliver(page, id, n, &mut r)
                    .map(|()| self.drops.next(page, DROP_NEXT, &|| client_gone(&w)))
            }
            ("POST", "/api/drop/fail") => read_json_body::<DropFailReq>(&req, &mut r).map(|q| {
                self.drops.fail(&q.page, q.id, &q.error);
                json!({})
            }),
            ("POST", "/api/drop/close") => read_json_body::<PageReq>(&req, &mut r).map(|q| {
                self.drops.close(&q.page);
                json!({})
            }),
            ("POST", "/api/doctor") => self.run_doctor().map(|()| json!({})),
            ("POST", "/api/share") => read_json_body::<ShareReq>(&req, &mut r).and_then(|q| {
                self.share(q)?;
                Ok(self.share_json())
            }),
            ("POST", "/api/jobs/clear") => {
                self.jobs
                    .lock()
                    .unwrap()
                    .retain(|j| j.end.lock().unwrap().is_none());
                Ok(json!({}))
            }
            ("POST", "/api/quit") => {
                self.quit.store(true, Ordering::SeqCst);
                Ok(json!({}))
            }
            _ => return respond(&mut w, 404, "text/plain", b"not found"),
        };
        match res {
            Ok(v) => respond_json(&mut w, 200, &v),
            Err(e) => respond_json(&mut w, 400, &json!({ "error": e })),
        }
    }
}

/// "  [ok]   text" -> {level, text}.
fn doctor_line(l: &str) -> Value {
    let t = l.trim_start();
    for (tag, level) in [
        ("[ok]", "ok"),
        ("[info]", "info"),
        ("[warn]", "warn"),
        ("[FAIL]", "fail"),
    ] {
        if let Some(rest) = t.strip_prefix(tag) {
            return json!({"level": level, "text": rest.trim()});
        }
    }
    json!({"level": "text", "text": l.trim_end()})
}

/// Paths printed one per line by a file dialog.
fn parse_paths(out: &str) -> Vec<String> {
    out.lines()
        .map(|l| l.trim_end_matches(['\r', '\n']))
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            // osascript gives folders with a trailing slash.
            if l.len() > 1 && (l.ends_with('/') || l.ends_with('\\')) && !l.ends_with(":\\") {
                l[..l.len() - 1].to_string()
            } else {
                l.to_string()
            }
        })
        .collect()
}

/// File dialog commands to try in order (the next one only if the previous
/// cannot be started). `zh`: the title in Chinese.
fn dialog_cmds(folder: bool, zh: bool) -> Vec<Vec<String>> {
    let title = match (folder, zh) {
        (true, false) => "Choose folders to send",
        (false, false) => "Choose files to send",
        (true, true) => "選擇資料夾",
        (false, true) => "選擇檔案",
    };
    let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<String>>();
    if cfg!(target_os = "macos") {
        let script = if folder {
            "set fs to choose folder with prompt \"TITLE\" with multiple selections allowed"
        } else {
            "set fs to choose file with prompt \"TITLE\" with multiple selections allowed"
        };
        vec![v(&[
            "osascript",
            "-e",
            "activate",
            "-e",
            &script.replace("TITLE", title),
            "-e",
            "set out to \"\"",
            "-e",
            "repeat with f in fs",
            "-e",
            "set out to out & POSIX path of f & linefeed",
            "-e",
            "end repeat",
            "-e",
            "return out",
        ])]
    } else if cfg!(windows) {
        let ps = if folder {
            "Add-Type -AssemblyName System.Windows.Forms;\
             [Console]::OutputEncoding=[Text.Encoding]::UTF8;\
             $o=New-Object System.Windows.Forms.Form -Property @{TopMost=$true};\
             $d=New-Object System.Windows.Forms.FolderBrowserDialog;\
             $d.Description='TITLE';\
             if($d.ShowDialog($o) -eq 'OK'){$d.SelectedPath}"
        } else {
            "Add-Type -AssemblyName System.Windows.Forms;\
             [Console]::OutputEncoding=[Text.Encoding]::UTF8;\
             $o=New-Object System.Windows.Forms.Form -Property @{TopMost=$true};\
             $d=New-Object System.Windows.Forms.OpenFileDialog;\
             $d.Multiselect=$true;$d.Title='TITLE';\
             if($d.ShowDialog($o) -eq 'OK'){$d.FileNames}"
        };
        vec![v(&[
            "powershell",
            "-NoProfile",
            "-STA",
            "-NonInteractive",
            "-Command",
            &ps.replace("TITLE", title),
        ])]
    } else if folder {
        vec![
            v(&[
                "zenity",
                "--file-selection",
                "--directory",
                "--multiple",
                "--separator=\n",
            ]),
            v(&["kdialog", "--getexistingdirectory"]),
        ]
    } else {
        vec![
            v(&["zenity", "--file-selection", "--multiple", "--separator=\n"]),
            v(&[
                "kdialog",
                "--getopenfilename",
                "--multiple",
                "--separate-output",
            ]),
        ]
    }
}

/// How a file dialog ended other than with an answer.
enum DialogEnd {
    /// The program could not be started.
    NoSpawn(String),
    Failed(String),
}

/// Whether the client on `s` has closed its side (the page went away).
fn client_gone(s: &TcpStream) -> bool {
    if s.set_nonblocking(true).is_err() {
        return false;
    }
    let mut b = [0u8; 1];
    let r = s.peek(&mut b);
    let _ = s.set_nonblocking(false);
    match r {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => e.kind() != io::ErrorKind::WouldBlock,
    }
}

/// Run a file dialog: its output if something was chosen, `None` if it was
/// cancelled. It is killed after `timeout`, or when `gone()` says nobody
/// waits for the answer any more.
fn run_dialog(
    cmd: &[String],
    timeout: Duration,
    gone: &dyn Fn() -> bool,
) -> Result<Option<String>, DialogEnd> {
    use std::process::{Command, Stdio};
    let mut child = Command::new(&cmd[0])
        .args(&cmd[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| DialogEnd::NoSpawn(format!("{}: {e}", cmd[0])))?;
    let mut out = child.stdout.take().expect("piped stdout");
    let reader = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = out.read_to_end(&mut v);
        v
    });
    let start = Instant::now();
    let stop = |child: &mut std::process::Child, why: String| {
        let _ = child.kill();
        let _ = child.wait();
        Err(DialogEnd::Failed(why))
    };
    loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                let o = reader.join().unwrap_or_default();
                return Ok(st
                    .success()
                    .then(|| String::from_utf8_lossy(&o).into_owned()));
            }
            Ok(None) => {}
            Err(e) => return stop(&mut child, format!("file dialog: {e}")),
        }
        if start.elapsed() >= timeout {
            let t = timeout.as_secs();
            let t = if t >= 60 && t.is_multiple_of(60) {
                format!("{} minutes", t / 60)
            } else {
                format!("{} seconds", t.max(1))
            };
            return stop(
                &mut child,
                format!("the file dialog was closed after {t} with nothing chosen"),
            );
        }
        if gone() {
            return stop(&mut child, "the page went away; file dialog closed".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A peer's addresses in a steady order (IPv4 first), whichever beacon
/// arrived first, so the address the page selected stays the first one.
fn sorted_targets(mut ts: Vec<Target>) -> Vec<Target> {
    ts.sort_by_key(|t| (!t.addr.is_ipv4(), t.addr));
    ts
}

/// The receiver's key from a hello on `t`, or `None`.
fn hello_id(t: &Target) -> Option<[u8; 32]> {
    let mut s = TcpStream::connect_timeout(&t.addr, Duration::from_secs(2)).ok()?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
    proto::write_hello(
        &mut s,
        &proto::Hello {
            version: proto::VERSION,
            role: proto::ROLE_CONTROL,
            session: [0; 16],
        },
    )
    .ok()?;
    let ack: proto::HelloAck = proto::read_json(&mut s, proto::FRAME_HELLO_ACK).ok()?;
    let id = auth::unhex(&ack.auth?.id)?;
    <[u8; 32]>::try_from(id).ok()
}

/// Open `url` in the default browser.
fn open_browser(url: &str) {
    let r = if cfg!(target_os = "macos") {
        std::process::Command::new("open").arg(url).spawn()
    } else if cfg!(windows) {
        // `start` would split the URL at '&'; the URL handler does not.
        std::process::Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", url])
            .spawn()
    } else {
        std::process::Command::new("xdg-open").arg(url).spawn()
    };
    if let Err(e) = r {
        eprintln!("could not open a browser ({e}); open the address above yourself");
    }
}

pub struct AppArgs {
    pub port: u16,
    pub dir: Option<PathBuf>,
    pub no_browser: bool,
    pub receive: bool,
    /// For "Easy addresses"; empty: every cable.
    pub dhcp_ports: Vec<String>,
}

pub fn cmd_app(a: AppArgs) -> Result<()> {
    let wish = crate::dhcpcli::Wish {
        address: None,
        ports: a.dhcp_ports,
    };
    let exe = std::env::current_exe().ok();
    let app = App::new(AppConfig {
        port: a.port,
        dir: a.dir.unwrap_or_else(crate::default_dir),
        recv_port: cablecopy::DEFAULT_PORT,
        bind: None,
        web_ports: web::WEB_PORTS.collect(),
        auth: crate::load_auth()?,
        discovery: true,
        doctor_cmd: exe
            .as_ref()
            .map(|e| vec![e.display().to_string(), "doctor".into()])
            .unwrap_or_default(),
        apps: exe.as_ref().map(|e| web::find_apps(e)).unwrap_or_default(),
        pick_cmd: vec![],
        pick_timeout: PICK_TIMEOUT,
        easy: Arc::new(move || crate::dhcpcli::connect(&wish, true)),
        saved: Some(auth::config_dir().join("app.json")),
    });
    let url = app.start()?;
    if a.receive {
        if let Err(e) = app.start_receive(false) {
            eprintln!("receive: {e}");
        }
    }
    println!("cablecopy app: {url}");
    println!("(only this computer can open it; keep this window open, Ctrl-C or Quit in the page to stop)");
    if !a.no_browser {
        open_browser(&url);
    }
    while !app.quitting() {
        std::thread::sleep(Duration::from_millis(200));
    }
    app.stop_receive();
    println!("bye");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead;
    use tempfile::TempDir;

    struct T {
        app: Arc<App>,
        port: u16,
        _tmp: TempDir,
    }

    fn app() -> T {
        app_with(|_| {})
    }

    fn app_with(f: impl FnOnce(&mut AppConfig)) -> T {
        let tmp = TempDir::new().unwrap();
        let doctor_cmd = if cfg!(unix) {
            vec![
                "sh".into(),
                "-c".into(),
                "echo '  [ok]   link up'; echo '  [FAIL] no peer'; echo 'plain'".into(),
            ]
        } else {
            vec![]
        };
        let mut cfg = AppConfig {
            port: 0,
            dir: tmp.path().join("rx"),
            recv_port: 0,
            bind: Some("127.0.0.1".into()),
            web_ports: vec![0],
            auth: Arc::new(Auth::ephemeral()),
            discovery: false,
            doctor_cmd,
            apps: vec![],
            pick_cmd: vec![],
            pick_timeout: PICK_TIMEOUT,
            easy: Arc::new(|| bail!("no helper in tests")),
            saved: None,
        };
        f(&mut cfg);
        let a = App::new(cfg);
        a.start().unwrap();
        let port = *a.port.lock().unwrap();
        T {
            app: a,
            port,
            _tmp: tmp,
        }
    }

    /// One request; (status, body).
    fn http(
        port: u16,
        method: &str,
        path: &str,
        hdrs: &[(&str, &str)],
        body: &[u8],
    ) -> (u16, String) {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nContent-Length: {}\r\n",
            body.len()
        );
        if !hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
            head.push_str(&format!("Host: 127.0.0.1:{port}\r\n"));
        }
        for (k, v) in hdrs {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("Connection: close\r\n\r\n");
        s.write_all(head.as_bytes()).unwrap();
        s.write_all(body).unwrap();
        let mut r = BufReader::new(s);
        let mut status = String::new();
        r.read_line(&mut status).unwrap();
        let code = status.split_whitespace().nth(1).unwrap().parse().unwrap();
        let mut rest = String::new();
        r.read_to_string(&mut rest).unwrap();
        let body = rest
            .split_once("\r\n\r\n")
            .map(|x| x.1)
            .unwrap_or("")
            .to_string();
        (code, body)
    }

    impl T {
        fn api(&self, method: &str, path: &str, body: Value) -> (u16, Value) {
            let b = if body.is_null() {
                Vec::new()
            } else {
                body.to_string().into_bytes()
            };
            let (c, s) = http(
                self.port,
                method,
                path,
                &[("X-Token", self.app.token())],
                &b,
            );
            (c, serde_json::from_str(&s).unwrap_or(Value::Null))
        }
        fn ok(&self, method: &str, path: &str, body: Value) -> Value {
            let (c, v) = self.api(method, path, body);
            assert_eq!(c, 200, "{path}: {v}");
            v
        }
        fn state(&self) -> Value {
            self.ok("GET", "/api/state", Value::Null)
        }
        /// Turn receiving on; the transfer address.
        fn receive(&self, open: bool) -> String {
            let v = self.ok("POST", "/api/receive", json!({"on": true, "open": open}));
            assert_eq!(v["on"], true, "{v}");
            format!("127.0.0.1:{}", v["port"])
        }
        fn wait_job(&self, id: u64) -> Value {
            for _ in 0..400 {
                let s = self.state();
                let j = s["jobs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|j| j["id"] == id)
                    .cloned()
                    .unwrap();
                if j["state"] == "done" || j["state"] == "failed" {
                    return j;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            panic!("job {id} did not finish");
        }
    }

    fn tree(root: &std::path::Path) {
        for i in 0..12 {
            let p = root.join(format!("d{}", i % 3)).join(format!("f{i}.txt"));
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, format!("file {i} ").repeat(100 + i)).unwrap();
        }
        fs::write(root.join("big.bin"), vec![7u8; 9 << 20]).unwrap();
    }

    fn same_tree(a: &std::path::Path, b: &std::path::Path) {
        for e in fs::read_dir(a).unwrap().flatten() {
            let (pa, pb) = (e.path(), b.join(e.file_name()));
            if pa.is_dir() {
                same_tree(&pa, &pb);
            } else {
                assert_eq!(
                    fs::read(&pa).unwrap(),
                    fs::read(&pb).unwrap(),
                    "{}",
                    pb.display()
                );
            }
        }
    }

    #[test]
    fn page_and_api_need_token_and_local_host() {
        let t = app();
        let (c, body) = http(t.port, "GET", "/", &[], b"");
        assert_eq!(c, 200);
        assert!(body.contains("<title>cablecopy</title>"));
        assert!(!body.contains("{{"), "a placeholder is left");
        assert!(
            !body.contains(t.app.token()),
            "the page must not carry the token"
        );
        assert_eq!(http(t.port, "GET", "/api/state", &[], b"").0, 401);
        assert_eq!(
            http(t.port, "GET", "/api/state", &[("X-Token", "00")], b"").0,
            401
        );
        let tok = t.app.token().to_string();
        // DNS rebinding: another name for 127.0.0.1.
        let evil = format!("evil.example:{}", t.port);
        assert_eq!(
            http(
                t.port,
                "GET",
                "/api/state",
                &[("X-Token", &tok), ("Host", &evil)],
                b""
            )
            .0,
            403
        );
        assert_eq!(
            http(
                t.port,
                "GET",
                "/api/state",
                &[("X-Token", &tok), ("Origin", "http://evil.example")],
                b""
            )
            .0,
            403
        );
        let s = t.state();
        assert_eq!(s["receive"]["on"], false);
        assert_eq!(s["peers"], json!([]));
        assert_eq!(t.api("GET", "/api/nope", Value::Null).0, 404);
    }

    #[test]
    fn send_between_two_apps() {
        let (a, b) = (app(), app());
        let to = a.receive(true);
        let src = TempDir::new().unwrap();
        let root = src.path().join("tree");
        tree(&root);
        let v = b.ok(
            "POST",
            "/api/send",
            json!({"to": to, "paths": [root], "on_exist": "rename"}),
        );
        let j = b.wait_job(v["job"].as_u64().unwrap());
        assert_eq!(j["state"], "done", "{j}");
        assert_eq!(j["files"], 13);
        // A finished job reports its average speed, and it stays put.
        let avg = j["bps"].as_f64().unwrap();
        let secs = j["secs"].as_f64().unwrap();
        let want = j["sent"].as_f64().unwrap() * 8.0 / secs;
        assert!((avg - want).abs() <= want * 1e-6, "{j}");
        std::thread::sleep(Duration::from_millis(300));
        let again = b.wait_job(v["job"].as_u64().unwrap());
        assert_eq!(again["bps"], j["bps"], "{again}");
        assert!(
            j["message"]
                .as_str()
                .unwrap()
                .contains("all files verified"),
            "{j}"
        );
        let rx = a.app.recv_dir.lock().unwrap().join("tree");
        same_tree(&root, &rx);
        let s = a.state();
        let recent = s["receive"]["recent"].as_array().unwrap();
        assert!(
            recent
                .iter()
                .any(|l| l.as_str().unwrap().contains(": ok: 13 files")),
            "{s}"
        );
        // Errors come back as JSON.
        let (c, v) = b.api("POST", "/api/send", json!({"to": to, "paths": []}));
        assert_eq!(c, 400);
        assert!(v["error"].as_str().unwrap().contains("nothing to send"));
        // Receiving off: the port is closed.
        a.ok("POST", "/api/receive", json!({"on": false}));
        assert_eq!(a.state()["receive"]["on"], false);
        // The listener notices within its 50 ms poll.
        let mut closed = false;
        for _ in 0..40 {
            if TcpStream::connect(&to).is_err() {
                closed = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(closed, "still listening on {to}");
    }

    #[test]
    fn pair_then_send_encrypted() {
        let (a, b) = (app(), app());
        let to = a.receive(false);
        // Not paired: a receiver for paired machines only refuses.
        let src = TempDir::new().unwrap();
        fs::write(src.path().join("x.txt"), b"hello").unwrap();
        let x = src.path().join("x.txt");
        let v = b.ok("POST", "/api/send", json!({"to": to, "paths": [x]}));
        assert_eq!(b.wait_job(v["job"].as_u64().unwrap())["state"], "failed");

        let code = a.ok("POST", "/api/pair/show", Value::Null)["code"]
            .as_str()
            .unwrap()
            .to_string();
        let (c, v) = b.api(
            "POST",
            "/api/pair/enter",
            json!({"to": to, "code": "000000"}),
        );
        assert_eq!(c, 400, "{v}");
        let v = b.ok("POST", "/api/pair/enter", json!({"to": to, "code": code}));
        // Names are cut to 64 characters when paired.
        let name = v["name"].as_str().unwrap();
        assert!(!name.is_empty() && hostname().starts_with(name), "{v}");
        // The receiver stores the pairing just after it answers.
        let until = Instant::now() + Duration::from_secs(10);
        while a.app.cfg.auth.peers().is_empty() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(a.app.cfg.auth.peers().len(), 1);
        assert_eq!(b.app.cfg.auth.peers().len(), 1);
        let p = a.state()["pairing"].clone();
        assert!(
            p["status"].as_str().unwrap().starts_with("paired with"),
            "{p}"
        );

        let v = b.ok(
            "POST",
            "/api/send",
            json!({"to": to, "paths": [x], "encrypt": true}),
        );
        let j = b.wait_job(v["job"].as_u64().unwrap());
        assert_eq!(j["state"], "done", "{j}");
        assert!(
            j["message"]
                .as_str()
                .unwrap()
                .contains("encrypted (AES-256-GCM)"),
            "{j}"
        );
        assert_eq!(
            fs::read(a.app.recv_dir.lock().unwrap().join("x.txt")).unwrap(),
            b"hello"
        );
    }

    /// Files on a page: (path, contents).
    type PageFiles = Vec<(&'static str, Vec<u8>)>;

    /// Drop `files` on a page of `t`, and answer the app as that page would
    /// until nothing needs the files any more.
    fn drop_on(t: &T, page: &'static str, files: PageFiles) -> (u64, std::thread::JoinHandle<()>) {
        let list: Vec<Value> = files
            .iter()
            .map(|(p, b)| json!({"path": p, "size": b.len(), "mtime": 1_700_000_000_000u64}))
            .collect();
        let v = t.ok(
            "POST",
            "/api/drop",
            json!({"page": page, "files": list, "dirs": ["drop/empty"]}),
        );
        let (port, tok) = (t.port, t.app.token().to_string());
        let h = std::thread::spawn(move || {
            let call = |m: &str, path: String, b: &[u8]| -> Value {
                let (c, s) = http(port, m, &path, &[("X-Token", &tok)], b);
                assert_eq!(c, 200, "{path}: {s}");
                serde_json::from_str(&s).unwrap()
            };
            let next = format!("/api/drop/next?page={page}&idle=1");
            let mut v = call("GET", next.clone(), b"");
            while v["end"] != true {
                let Some(id) = v["id"].as_u64() else {
                    v = call("GET", next.clone(), b"");
                    continue;
                };
                let mut b = Vec::new();
                for p in v["pieces"].as_array().unwrap() {
                    let n = |i: usize| p[i].as_u64().unwrap() as usize;
                    b.extend_from_slice(&files[n(0)].1[n(1)..n(1) + n(2)]);
                }
                v = call("PUT", format!("/api/drop/data?page={page}&id={id}"), &b);
            }
        });
        (v["drop"].as_u64().unwrap(), h)
    }

    fn some_files() -> PageFiles {
        let big: Vec<u8> = (0..20u32 << 20).map(|i| (i ^ (i >> 9)) as u8).collect();
        vec![
            ("drop/sub/b.txt", b"bb".to_vec()),
            ("drop/a.txt", b"aaa".to_vec()),
            ("drop/big.bin", big),
            ("drop/zero", vec![]),
        ]
    }

    #[test]
    fn dropped_files_are_sent_without_a_copy() {
        let (a, b) = (app(), app());
        let to = a.receive(true);
        let files = some_files();
        let (id, page) = drop_on(&b, "pageAAAA", files.clone());
        let v = b.ok("POST", "/api/send", json!({"to": to, "drop": id}));
        let j = b.wait_job(v["job"].as_u64().unwrap());
        assert_eq!(j["state"], "done", "{j}");
        assert_eq!((&j["label"], &j["files"]), (&json!("drop"), &json!(4)));
        page.join().unwrap();
        let rx = a.app.recv_dir.lock().unwrap().clone();
        for (p, want) in &files {
            assert!(fs::read(rx.join(p)).unwrap() == *want, "{p}");
        }
        assert!(rx.join("drop/empty").is_dir());
        let mt = fs::metadata(rx.join("drop/a.txt")).unwrap().modified();
        assert_eq!(
            mt.unwrap(),
            std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000)
        );
        // A drop is used once.
        let (c, _) = b.api("POST", "/api/send", json!({"to": to, "drop": id}));
        assert_eq!(c, 400);
        // Dropped again: compared with what is there, and not sent.
        let (id, page) = drop_on(&b, "pageAAAA", files);
        let v = b.ok(
            "POST",
            "/api/send",
            json!({"to": to, "drop": id, "on_exist": "skip"}),
        );
        let j = b.wait_job(v["job"].as_u64().unwrap());
        assert_eq!(
            (&j["state"], &j["sent"]),
            (&json!("done"), &json!(0)),
            "{j}"
        );
        page.join().unwrap();
    }

    #[test]
    fn a_closed_page_fails_the_send() {
        let (a, b) = (app(), app());
        let to = a.receive(true);
        let v = b.ok(
            "POST",
            "/api/drop",
            json!({"page": "pageBBBB", "files": [{"path": "x", "size": 5}]}),
        );
        let v = b.ok("POST", "/api/send", json!({"to": to, "drop": v["drop"]}));
        std::thread::sleep(Duration::from_millis(100));
        b.ok("POST", "/api/drop/close", json!({"page": "pageBBBB"}));
        let j = b.wait_job(v["job"].as_u64().unwrap());
        assert_eq!(j["state"], "failed", "{j}");
        let m = j["message"].as_str().unwrap();
        assert!(m.contains("closed or reloaded"), "{m}");
        assert!(!a.app.recv_dir.lock().unwrap().join("x").exists());
    }

    #[cfg(unix)]
    #[test]
    fn doctor_panel() {
        let t = app();
        t.ok("POST", "/api/doctor", Value::Null);
        let mut d = Value::Null;
        for _ in 0..200 {
            d = t.state()["doctor"].clone();
            if d["running"] == false && d["ago"].is_u64() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            d["checks"],
            json!([
                {"level": "ok", "text": "link up"},
                {"level": "fail", "text": "no peer"},
                {"level": "text", "text": "plain"},
            ])
        );
    }

    #[test]
    fn share_via_browser() {
        let t = app();
        fs::create_dir_all(t.app.recv_dir.lock().unwrap().as_path()).unwrap();
        fs::write(t.app.recv_dir.lock().unwrap().join("hello.txt"), b"hi").unwrap();
        let s = t.ok("POST", "/api/share", json!({"on": true}));
        assert_eq!(s["on"], true);
        let key = s["key"].as_str().unwrap().to_string();
        let url = s["urls"][0].as_str().unwrap().to_string();
        assert!(!url.contains("k="), "{url}");
        let port: u16 = url
            .split(':')
            .nth(2)
            .unwrap()
            .split('/')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        // The browser page answers with the key, and lists the folder.
        let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(
            c,
            "GET /?k={key} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).unwrap();
        assert!(
            out.starts_with("HTTP/1.1 303") || out.contains("hello.txt"),
            "{out}"
        );
        // Without the key: the key page points at this app window.
        let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(c, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).unwrap();
        assert!(out.contains("cablecopy app window"), "{out}");
        let s = t.ok("POST", "/api/share", json!({"on": false}));
        assert_eq!(s["on"], false);
    }

    #[test]
    fn share_port_fallback_and_choice() {
        let held = TcpListener::bind("127.0.0.1:0").unwrap();
        let taken = held.local_addr().unwrap().port();
        let free = || {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let (next, mine) = (free(), free());
        let t = app_with(|c| c.web_ports = vec![taken, next]);
        let url = |p: u16| json!(format!("http://127.0.0.1:{p}"));
        let set = |v: Value| t.ok("POST", "/api/share", v);

        // The first is taken: the next one, also when started again at once.
        for _ in 0..3 {
            let s = set(json!({"on": true}));
            assert_eq!((&s["urls"][0], &s["port"]), (&url(next), &json!(0)));
            assert!(share_get(&s, "/", "").0.starts_with("HTTP/1.1 303"));
            set(json!({"on": false}));
        }
        // One that is chosen is used, or refused; never replaced.
        let (c, e) = t.api("POST", "/api/share", json!({"on": true, "port": taken}));
        let e = e.to_string();
        assert!(
            c == 400 && e.contains(&format!("port {taken} is in use")),
            "{c} {e}"
        );
        assert_eq!(t.state()["share"]["on"], false);
        for bad in [-1, 65536] {
            assert_eq!(t.api("POST", "/api/share", json!({"port": bad})).0, 400);
        }
        // Changed while sharing: the old port is closed.
        set(json!({"on": true}));
        let s = set(json!({"port": mine}));
        assert_eq!((&s["urls"][0], &s["port"]), (&url(mine), &json!(mine)));
        assert!(share_get(&s, "/", "").0.starts_with("HTTP/1.1 303"));
        assert!(TcpStream::connect(("127.0.0.1", next)).is_err());
        // A refused change changes nothing.
        assert_eq!(t.api("POST", "/api/share", json!({"port": taken})).0, 400);
        assert_eq!(t.state()["share"]["urls"][0], url(mine));
        assert_eq!(set(json!({"port": 0}))["urls"][0], url(next));
    }

    /// The app's end and the end of a helper that the test plays.
    type Helper = Arc<Mutex<mpsc::Receiver<Result<BufReader<TcpStream>>>>>;

    #[test]
    fn easy_addresses() {
        let (answer, prompts) = mpsc::channel();
        let prompts: Helper = Arc::new(Mutex::new(prompts));
        let tmp = TempDir::new().unwrap();
        let saved = tmp.path().join("cfg").join("app.json");
        let (p, s) = (prompts.clone(), saved.clone());
        let t = app_with(move |c| {
            c.easy = Arc::new(move || p.lock().unwrap().recv()?);
            c.saved = Some(s);
        });
        let set = |v: Value| t.ok("POST", "/api/share", v);
        let wait = |what: &str, ok: &dyn Fn(&Value) -> bool| {
            let until = Instant::now() + Duration::from_secs(10);
            loop {
                let e = t.state()["share"]["easy_now"].clone();
                if ok(&e) {
                    return e;
                }
                assert!(Instant::now() < until, "{what}: {e}");
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        let phase = |p: &'static str| wait(p, &move |e| e["phase"] == p);
        // The user says yes; returns the helper's end.
        let approve = || {
            let ln = TcpListener::bind("127.0.0.1:0").unwrap();
            let ours = TcpStream::connect(ln.local_addr().unwrap()).unwrap();
            answer.send(Ok(BufReader::new(ours))).unwrap();
            let h = ln.accept().unwrap().0;
            h.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            h
        };
        let say = |mut h: &TcpStream, s: Status| {
            let line = serde_json::to_string(&s).unwrap() + "\n";
            h.write_all(line.as_bytes()).unwrap();
        };
        // The helper ends when its connection does.
        let ended = |mut h: TcpStream| matches!(h.read(&mut [0; 8]), Ok(0));
        let port = || "Ethernet 2".to_string();

        // Off at first: sharing asks for nothing.
        let s = set(json!({"on": true}));
        assert_eq!((&s["easy"], &s["easy_now"]), (&json!(false), &Value::Null));
        assert!(!saved.exists());

        // On while sharing: the page stays up while the prompt is open.
        set(json!({"easy": true}));
        phase("asking");
        let h = approve();
        phase("looking");
        say(
            &h,
            Status::Looking {
                ports: vec![port()],
            },
        );
        let ip = "127.0.0.1".parse().unwrap();
        say(&h, Status::Host { ip, port: port() });
        phase("on");
        // Listed under its own address, once.
        assert_eq!(t.state()["share"]["links"].as_array().unwrap().len(), 1);
        let why = "a DHCP server (10.9.0.1) is already there".to_string();
        say(&h, Status::Network { port: port(), why });
        let e = wait("network", &|e| e["problems"][0]["state"] == "network");
        assert_eq!(e["problems"][0]["port"], "Ethernet 2");
        // Another setting does not ask again.
        set(json!({"with_key": true}));
        phase("on");

        // Stopping ends the helper, and so does the switch.
        set(json!({"on": false}));
        assert!(ended(h));
        assert_eq!(set(json!({"on": true}))["easy"], true);
        let h = approve();
        phase("looking");
        assert_eq!(set(json!({"easy": false}))["easy_now"], Value::Null);
        assert!(ended(h));

        // Approved only after it was turned off again.
        set(json!({"easy": true}));
        phase("asking");
        set(json!({"easy": false}));
        assert!(ended(approve()));

        // Declined: sharing goes on, and the choice stays.
        set(json!({"easy": true}));
        answer.send(Err(anyhow::anyhow!("declined"))).unwrap();
        assert_eq!(phase("failed")["error"], "declined");
        let s = t.state()["share"].clone();
        assert_eq!((&s["on"], &s["easy"]), (&json!(true), &json!(true)));
        assert!(share_get(&s, "/", "").0.starts_with("HTTP/1.1 303"));

        // A helper that dies is told.
        set(json!({"easy": false}));
        set(json!({"easy": true}));
        drop(approve());
        assert!(phase("failed")["error"]
            .as_str()
            .unwrap()
            .contains("unexpectedly"));

        // The next start of the app remembers.
        let easy = |f: &Path| {
            let f = f.to_path_buf();
            app_with(|c| c.saved = Some(f)).state()["share"]["easy"].clone()
        };
        assert_eq!(easy(&saved), true);
        set(json!({"easy": false}));
        assert_eq!(easy(&saved), false);
        fs::write(&saved, "not json").unwrap();
        assert_eq!(easy(&saved), false);
    }

    /// GET from the share page, with its key; (head, body).
    fn share_get(s: &Value, path: &str, hdr: &str) -> (String, Vec<u8>) {
        let host = s["urls"][0].as_str().unwrap().trim_start_matches("http://");
        let mut c = TcpStream::connect(host).unwrap();
        let sep = if path.contains('?') { '&' } else { '?' };
        write!(
            c,
            "GET {path}{sep}k={} HTTP/1.1\r\nHost: x\r\n{hdr}Connection: close\r\n\r\n",
            s["key"].as_str().unwrap()
        )
        .unwrap();
        let mut out = Vec::new();
        c.read_to_end(&mut out).unwrap();
        let at = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        (
            String::from_utf8(out[..at].to_vec()).unwrap(),
            out[at + 4..].to_vec(),
        )
    }

    #[test]
    fn share_chosen_and_dropped_items() {
        let t = app();
        let src = TempDir::new().unwrap();
        fs::create_dir(src.path().join("pics")).unwrap();
        fs::write(src.path().join("pics/p.txt"), b"pic").unwrap();
        let pics = src.path().join("pics");
        // Chosen before it starts; a path that is not there changes nothing.
        let s = t.ok("POST", "/api/share", json!({"add": [pics, pics]}));
        assert_eq!(
            (&s["on"], s["items"].as_array().unwrap().len()),
            (&json!(false), 1)
        );
        let (c, _) = t.api(
            "POST",
            "/api/share",
            json!({"add": [src.path().join("no")]}),
        );
        assert_eq!(c, 400);
        let s = t.ok("POST", "/api/share", json!({"on": true}));
        let names = |s: &Value| -> Vec<String> {
            let (_, b) = share_get(s, "/api/ls", "");
            let v: Value = serde_json::from_slice(&b).unwrap();
            let it = v["items"].as_array().unwrap();
            it.iter().map(|i| i["n"].as_str().unwrap().into()).collect()
        };
        assert_eq!(names(&s), ["pics"]); // and not the receive folder

        // Dropped while it runs.
        let files = some_files();
        let big = files[2].1.clone();
        let (id, page) = drop_on(&t, "pageCCCC", files);
        let s = t.ok("POST", "/api/share", json!({"drop": id}));
        assert_eq!(s["items"][1]["files"], 4, "{s}");
        assert_eq!(names(&s), ["pics", "drop"]);
        assert!(share_get(&s, "/f/drop/big.bin", "").1 == big);
        let (h, b) = share_get(&s, "/f/drop/big.bin", "Range: bytes=9000000-9000099\r\n");
        assert!(h.starts_with("HTTP/1.1 206"), "{h}");
        assert!(b == big[9_000_000..9_000_100]);
        let (h, b) = share_get(&s, "/z/drop", "");
        assert!(h.starts_with("HTTP/1.1 200"), "{h}");
        let mut z = zip::ZipArchive::new(io::Cursor::new(b)).unwrap();
        let mut got = Vec::new();
        z.by_name("drop/big.bin")
            .unwrap()
            .read_to_end(&mut got)
            .unwrap();
        assert!(got == big);
        assert!(z.by_name("drop/sub/b.txt").is_ok() && z.by_name("drop/empty/").is_ok());
        assert!(share_get(&s, "/f/drop/nope", "")
            .0
            .starts_with("HTTP/1.1 404"));
        let s = t.ok("POST", "/api/share", json!({}));
        assert_eq!(s["recent"][0]["name"], "drop.zip (4 files)", "{s}");

        // The page closes: its items are no longer offered, the rest is.
        t.ok("POST", "/api/drop/close", json!({"page": "pageCCCC"}));
        page.join().unwrap();
        let s = t.ok("POST", "/api/share", json!({}));
        assert_eq!(s["items"][1]["gone"], true);
        assert_eq!(names(&s), ["pics"]);
        assert!(share_get(&s, "/f/drop/a.txt", "")
            .0
            .starts_with("HTTP/1.1 404"));

        // Settings change while it runs.
        let s = t.ok(
            "POST",
            "/api/share",
            json!({"remove": s["items"][1]["id"], "uploads": false, "on_exist": "skip"}),
        );
        assert_eq!(
            (&s["uploads"], &s["on_exist"]),
            (&json!(false), &json!("skip"))
        );
        let (_, b) = share_get(&s, "/api/ls", "");
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["upload"], Value::Null);
        let s = t.ok("POST", "/api/share", json!({"uploads": true}));
        let (_, b) = share_get(&s, "/api/ls", "");
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["upload"]["onExist"], "skip");
    }

    /// The file dialog: one at a time, closed after the timeout or when
    /// the page that asked goes away.
    #[cfg(unix)]
    #[test]
    fn one_file_dialog_at_a_time() {
        let t = app_with(|c| {
            c.pick_cmd = vec!["sh".into(), "-c".into(), "sleep 30".into()];
            c.pick_timeout = Duration::from_secs(2);
        });
        // A dialog that stays open; its page goes away after a while.
        let mut a = TcpStream::connect(("127.0.0.1", t.port)).unwrap();
        let body = r#"{"folder":false}"#;
        write!(
            a,
            "POST /api/pick HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Token: {}\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            t.port,
            t.app.token(),
            body.len()
        )
        .unwrap();
        let t0 = Instant::now();
        while !t.app.picking.load(Ordering::SeqCst) {
            assert!(t0.elapsed() < Duration::from_secs(5), "dialog not started");
            std::thread::sleep(Duration::from_millis(20));
        }
        let (c, v) = t.api("POST", "/api/pick", json!({"folder": true}));
        assert_eq!(c, 409, "{v}");
        assert!(v["error"].as_str().unwrap().contains("already open"), "{v}");
        // The page goes away: the dialog is closed well before its timeout.
        drop(a);
        let t1 = Instant::now();
        while t.app.picking.load(Ordering::SeqCst) {
            assert!(
                t1.elapsed() < Duration::from_millis(1500),
                "dialog not closed when the page went away"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        // Nobody answers: closed after the timeout, with a message.
        let t2 = Instant::now();
        let (c, v) = t.api("POST", "/api/pick", json!({}));
        assert_eq!(c, 400, "{v}");
        assert!(
            v["error"]
                .as_str()
                .unwrap()
                .contains("closed after 2 seconds"),
            "{v}"
        );
        assert!(t2.elapsed() < Duration::from_secs(10));
        assert!(!t.app.picking.load(Ordering::SeqCst));
    }

    #[cfg(unix)]
    #[test]
    fn file_dialog_answer() {
        let t = app_with(|c| {
            c.pick_cmd = vec!["sh".into(), "-c".into(), "printf '/a/b c\\n/d/\\n'".into()];
        });
        let v = t.ok("POST", "/api/pick", json!({"folder": false}));
        assert_eq!(v["paths"], json!(["/a/b c", "/d"]));
        let t = app_with(|c| {
            c.pick_cmd = vec!["sh".into(), "-c".into(), "exit 1".into()];
        });
        let v = t.ok("POST", "/api/pick", json!({}));
        assert_eq!(v["paths"], json!([]));
    }

    /// A listed peer is found by any of its addresses, so a send to its
    /// IPv4 address shows its name too; its addresses keep one order.
    #[test]
    fn peer_by_any_address() {
        let t = app();
        let tg = |a: &str| Target {
            addr: a.parse().unwrap(),
            ifindex: 0,
            local: None,
        };
        let ts = sorted_targets(vec![tg("[fe80::1%1]:46702"), tg("169.254.10.2:46702")]);
        assert!(ts[0].addr.is_ipv4());
        t.app.peers.lock().unwrap().push(Seen {
            beacon: Beacon {
                app: discovery::BEACON_APP.into(),
                proto: proto::VERSION,
                ver: "x".into(),
                host: "PC".into(),
                os: "windows".into(),
                port: 46702,
                id: "b1".into(),
                mtu: 0,
            },
            targets: ts,
            iface: "en5".into(),
            last: Instant::now(),
            id: None,
            probed: true,
        });
        for to in ["169.254.10.2", "169.254.10.2:46702", "[fe80::1%1]:46702"] {
            let (name, ts) = t.app.targets(to).unwrap();
            assert_eq!(name, "PC", "{to}");
            assert_eq!(ts.len(), 2);
            assert!(to.contains(&ts[0].addr.ip().to_string()), "{to}");
        }
        let (name, _) = t.app.targets("127.0.0.1:9").unwrap();
        assert_eq!(name, "127.0.0.1:9");
    }

    #[test]
    fn dialog_output_and_doctor_lines() {
        assert_eq!(
            parse_paths("/Users/a/x.txt\n/Users/a/Folder/\n\n"),
            ["/Users/a/x.txt", "/Users/a/Folder"]
        );
        assert_eq!(
            parse_paths("C:\\a b\\c.txt\r\nD:\\\r\n"),
            ["C:\\a b\\c.txt", "D:\\"]
        );
        assert_eq!(
            doctor_line("  [warn] mtu 1500"),
            json!({"level": "warn", "text": "mtu 1500"})
        );
    }
}
