// SPDX-License-Identifier: GPL-3.0-or-later
//! `cablecopy web`: a small HTTP server so a computer without cablecopy can
//! download and upload files with a browser over the Thunderbolt link.
//!
//! HTTP/1.1 with keep-alive, one thread per connection, std only. A browser
//! at the other end of a direct cable needs no key (see
//! [`WebConfig::open_on_cable`]); every other request needs the access key
//! (as `?k=` once, then an HttpOnly cookie).
//! Downloads stream from disk with Content-Length and single byte ranges
//! (so browsers can resume); folders stream as stored ZIP files; uploads
//! stream to a temp file and are moved into place (see [`OnExist`]).

use crate::dropped::DropTree;
use crate::pace::Paced;
use crate::sanitize::{is_child_name, safe_join, storable};
use crate::server::{claim_dir, is_partial_dir, same_contents, unique_path, Logger, OnExist};
use crate::tarstream::{tar_len, write_tar};
use crate::util::{free_space, gbps, hostname, human_bytes, random_bytes, show_path, tune_stream};
use crate::zipstream::{civil, unix_secs, write_zip, zip_len, FileSource, ZipEntry};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, UNIX_EPOCH};

/// Default TCP port for `cablecopy web`.
pub const WEB_PORT: u16 = 46704;
/// Tried in turn when no port is asked for.
pub const WEB_PORTS: std::ops::RangeInclusive<u16> = WEB_PORT..=46713;
/// Also tried by `cablecopy web`, so the address needs no port.
pub const SHORT_PORT: u16 = 80;
/// Digits in a generated access key: short enough to type from another
/// screen, because wrong tries are limited (see [`KEY_TRIES`]).
pub const KEY_LEN: usize = 4;
/// Different wrong keys accepted before a short key stops working.
const KEY_TRIES: usize = 10;
/// Keys at least this long are not worth guessing and have no limit, so
/// nobody on the network can lock the page by typing wrong ones.
const LONG_KEY: usize = 6;
/// Entries examined when sizing the folders on one page.
const SIZE_BUDGET: usize = 50_000;
const IO_BUF: usize = 1 << 20;
/// Finished transfers remembered for [`WebServer::recent`].
const RECENT: usize = 20;
/// Largest form body accepted (the multi-select zip request).
const FORM_MAX: u64 = 4 << 20;

pub struct WebConfig {
    /// Files and folders offered for download.
    pub roots: Vec<PathBuf>,
    /// Where uploads go; `None` turns uploads off.
    pub upload_dir: Option<PathBuf>,
    pub key: String,
    /// Ask for no key when the browser is at the other end of a direct
    /// cable. Connections over anything else still need it.
    pub open_on_cable: bool,
    /// cablecopy binaries offered under "Get cablecopy", as (name, file).
    pub apps: Vec<(String, PathBuf)>,
    /// Started by `cablecopy app` (where the access key is shown).
    pub from_app: bool,
    pub on_exist: OnExist,
    pub log: Logger,
}

/// One download or upload in flight.
pub struct Xfer {
    /// Chosen by the script that downloads, to ask how far it is.
    id: String,
    /// For a .tar: the file being sent, its size, and where it starts in it.
    file: Mutex<Option<(String, u64, u64)>>,
    pub name: String,
    pub peer: String,
    pub upload: bool,
    pub total: u64,
    pub done: AtomicU64,
    pub start: Instant,
}

/// A transfer that ended.
#[derive(Clone)]
pub struct Finished {
    pub name: String,
    pub peer: String,
    pub upload: bool,
    pub bytes: u64,
    pub secs: f64,
    /// Why it stopped early.
    pub error: Option<String>,
}

/// How a folder is sent as one stream.
#[derive(Clone, Copy)]
enum Archive {
    Zip,
    /// For `curl ... | tar -xf -`.
    Tar,
}

/// Something offered for download.
#[derive(Clone)]
pub enum Share {
    Path(PathBuf),
    /// An item of a drop, by its name there.
    Dropped(Arc<DropTree>, String),
}

/// A shared file or folder.
#[derive(Clone)]
enum Node {
    Disk(PathBuf),
    /// Number `.1` in the drop.
    Dropped(Arc<DropTree>, usize),
}

impl Node {
    fn is_dir(&self) -> bool {
        match self {
            Node::Disk(p) => p.is_dir(),
            Node::Dropped(t, i) => t.nodes[*i].entry.dir,
        }
    }

    fn is_file(&self) -> bool {
        match self {
            Node::Disk(p) => p.is_file(),
            Node::Dropped(t, i) => !t.nodes[*i].entry.dir,
        }
    }
}

struct Root {
    name: String,
    node: Node,
}

/// What can be changed while the server runs.
pub struct Settings {
    pub shares: Vec<Share>,
    /// See [`WebConfig`] for these.
    pub upload_dir: Option<PathBuf>,
    pub open_on_cable: bool,
    pub on_exist: OnExist,
}

/// [`Settings`], checked.
struct Live {
    roots: Vec<Root>,
    upload_dir: Option<PathBuf>,
    open_on_cable: bool,
    on_exist: OnExist,
}

impl Live {
    fn new(cfg: Settings) -> io::Result<Live> {
        let mut roots: Vec<Root> = Vec::new();
        for s in cfg.shares {
            let (base, node) = match s {
                Share::Path(p) => {
                    let path = fs::canonicalize(&p)
                        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", p.display())))?;
                    let base = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "files".into());
                    (base, Node::Disk(path))
                }
                Share::Dropped(t, name) => {
                    let i = t
                        .find(&name)
                        .ok_or_else(|| io::Error::other(format!("{name} was not dropped")))?;
                    (name, Node::Dropped(t, i))
                }
            };
            let mut name = base.clone();
            let mut i = 2;
            while roots.iter().any(|r| r.name.eq_ignore_ascii_case(&name)) {
                name = format!("{base} ({i})");
                i += 1;
            }
            roots.push(Root { name, node });
        }
        let upload_dir = match cfg.upload_dir {
            Some(d) => {
                fs::create_dir_all(&d)?;
                Some(fs::canonicalize(&d)?)
            }
            None => None,
        };
        Ok(Live {
            roots,
            upload_dir,
            open_on_cable: cfg.open_on_cable,
            on_exist: cfg.on_exist,
        })
    }

    /// The shares that can be read: not those dropped on a page that has
    /// been closed since.
    fn roots(&self) -> impl Iterator<Item = &Root> {
        self.roots.iter().filter(|r| match &r.node {
            Node::Disk(_) => true,
            Node::Dropped(t, _) => !t.gone(),
        })
    }
}

pub struct WebServer {
    live: RwLock<Arc<Live>>,
    key: String,
    token: String,
    apps: Vec<(String, PathBuf)>,
    from_app: bool,
    log: Logger,
    host: String,
    xfers: Mutex<Vec<Arc<Xfer>>>,
    /// The last transfers that ended, newest first.
    recent: Mutex<VecDeque<Finished>>,
    rename_lock: Mutex<()>,
    /// Different wrong keys tried so far. One lock covers the check and the
    /// count, so parallel connections get no extra tries.
    bad_keys: Mutex<HashSet<String>>,
    /// (upload batch, top-level folder) -> folder name used, for
    /// `--on-exist rename`: one dropped folder lands in one new folder.
    batches: Mutex<HashMap<(String, String), (String, Instant)>>,
    /// Chunked uploads in progress: id -> when the first chunk came.
    chunked: Mutex<HashMap<String, Instant>>,
    /// Interfaces, refreshed at most every 30 s (listing them may run
    /// system tools).
    ifaces: Mutex<Option<(Instant, Vec<crate::netif::Iface>)>>,
    /// Speed of the last large transfer per peer, in Gb/s.
    speeds: Mutex<HashMap<String, f64>>,
}

/// What the key page says.
#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyTry {
    Ask,
    Wrong,
    /// Too many wrong keys: the right one no longer works either.
    Locked,
}

/// A fresh access key, e.g. "4071".
pub fn new_key() -> String {
    let mut out = String::new();
    while out.len() < KEY_LEN {
        for b in random_bytes::<16>() {
            // Rejection sampling keeps every digit equally likely.
            if b < 250 && out.len() < KEY_LEN {
                out.push((b'0' + b % 10) as char);
            }
        }
    }
    out
}

/// Check a key chosen with `cablecopy web --key`: 4 to 20 letters or digits
/// (case, spaces and dashes ignored). Returns it normalised.
pub fn parse_key(k: &str) -> Result<String, String> {
    let n = norm_key(k);
    if !(4..=20).contains(&n.len()) || !n.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err("the key must be 4 to 20 letters or digits".into());
    }
    Ok(n)
}

fn norm_key(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .flat_map(|c| c.to_lowercase())
        .collect()
}

/// Whether `given` is the key: case, spaces and dashes are ignored, and the
/// comparison takes the same time wherever the first difference is.
pub fn key_matches(given: &str, key: &str) -> bool {
    let (g, k) = (norm_key(given).into_bytes(), norm_key(key).into_bytes());
    if k.is_empty() || g.len() != k.len() {
        return false;
    }
    g.iter().zip(&k).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

/// Outcome of a `Range` header against a resource of a given size.
#[derive(Debug, PartialEq, Eq)]
pub enum Range {
    /// Send everything (no header, or one we ignore: multiple ranges,
    /// another unit, bad syntax).
    Full,
    /// Inclusive first and last byte.
    Part(u64, u64),
    /// 416.
    Unsatisfiable,
}

/// Parse a single `bytes=` range (RFC 9110 14.1.2).
pub fn parse_range(h: Option<&str>, size: u64) -> Range {
    let Some(h) = h else { return Range::Full };
    let Some(spec) = h.trim().strip_prefix("bytes=") else {
        return Range::Full;
    };
    if spec.contains(',') {
        return Range::Full;
    }
    let Some((a, b)) = spec.trim().split_once('-') else {
        return Range::Full;
    };
    let (a, b) = (a.trim(), b.trim());
    let num = |s: &str| -> Option<u64> {
        if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
            None
        } else {
            s.parse().ok()
        }
    };
    if a.is_empty() {
        // Suffix: the last n bytes.
        return match num(b) {
            Some(0) => Range::Unsatisfiable,
            Some(_) if size == 0 => Range::Unsatisfiable,
            Some(n) => Range::Part(size.saturating_sub(n), size - 1),
            None => Range::Full,
        };
    }
    let Some(first) = num(a) else {
        return Range::Full;
    };
    let last = if b.is_empty() {
        None
    } else {
        match num(b) {
            Some(l) if l >= first => Some(l),
            _ => return Range::Full,
        }
    };
    if first >= size {
        return Range::Unsatisfiable;
    }
    Range::Part(first, last.map_or(size - 1, |l| l.min(size - 1)))
}

/// Percent-encode everything but RFC 3986 unreserved characters.
///
/// Dots at the end are encoded too: Windows PowerShell 5.1 drops them from
/// each part of an address, and would ask for `Inc` instead of `Inc.`.
pub fn pct_encode(s: &str) -> String {
    let kept = s.trim_end_matches('.').len();
    let mut o = String::with_capacity(s.len());
    for (i, b) in s.bytes().enumerate() {
        if i < kept && (b.is_ascii_alphanumeric() || b"-._~".contains(&b)) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

/// Decode %XX (and '+' as space when `plus`); `None` for bad escapes or
/// invalid UTF-8.
pub fn pct_decode(s: &str, plus: bool) -> Option<String> {
    let b = s.as_bytes();
    let mut o = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let h = s.get(i + 1..i + 3)?;
                o.push(u8::from_str_radix(h, 16).ok()?);
                i += 3;
            }
            b'+' if plus => {
                o.push(b' ');
                i += 1;
            }
            c => {
                o.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(o).ok()
}

/// `attachment` with an ASCII fallback name and the exact UTF-8 name
/// (RFC 6266 / RFC 5987), which every current browser uses.
pub fn content_disposition(name: &str) -> String {
    let ascii: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() && !"\"\\%;".contains(c) || c == ' ' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let mut ext = String::new();
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || b"!#$&+-.^_`|~".contains(&b) {
            ext.push(b as char);
        } else {
            ext.push_str(&format!("%{b:02X}"));
        }
    }
    format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{ext}")
}

/// IMF-fixdate, as in `Last-Modified`.
pub fn http_date(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let (y, m, d) = civil(days);
    let wd = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][(days % 7) as usize];
    let mon = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][m as usize - 1];
    let r = secs % 86400;
    format!(
        "{wd}, {d:02} {mon} {y} {:02}:{:02}:{:02} GMT",
        r / 3600,
        (r / 60) % 60,
        r % 60
    )
}

fn html_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

/// Names we never list or serve: our own partial files.
fn hidden(name: &str) -> bool {
    name.contains(".cablecopy-part-")
        || name.contains(".usb4xfer-part-")
        || name.contains(".tbxfer-part-")
        || is_partial_dir(name)
}

/// `--on-exist skip`: `dest` is a file with the same size, the same time
/// (if the browser sent one) and the same contents as the upload in `tmp`.
fn same_file(dest: &Path, tmp: &Path, mtime: Option<std::time::SystemTime>) -> bool {
    let (Ok(a), Ok(b)) = (fs::symlink_metadata(dest), fs::metadata(tmp)) else {
        return false;
    };
    if !a.is_file() || a.len() != b.len() {
        return false;
    }
    if let (Some(t), Ok(have)) = (mtime, a.modified()) {
        let d = match have.duration_since(t) {
            Ok(d) => d,
            Err(e) => e.duration(),
        };
        if d > Duration::from_secs(2) {
            return false;
        }
    }
    same_contents(dest, tmp).unwrap_or(false)
}

/// "macOS (Apple silicon)" etc. for a release file name.
fn app_label(name: &str) -> String {
    let n = name.to_lowercase();
    let arch = if n.contains("arm64") || n.contains("aarch64") {
        "arm64"
    } else {
        "x64"
    };
    if n.contains("windows") || n.ends_with(".exe") {
        format!("Windows ({arch})")
    } else if n.contains("darwin") || n.contains("macos") {
        if arch == "arm64" {
            "macOS (Apple silicon)".into()
        } else {
            "macOS (Intel)".into()
        }
    } else if n.contains("linux") {
        format!("Linux ({arch})")
    } else {
        "this computer's build".into()
    }
}

/// Release file names that "Get cablecopy" may offer from a `dist` folder.
const APP_NAMES: &[&str] = &[
    "cablecopy-darwin-arm64",
    "cablecopy-darwin-amd64",
    "cablecopy-windows-amd64.exe",
    "cablecopy-windows-arm64.exe",
    "cablecopy-linux-amd64",
    "cablecopy-linux-arm64",
];

/// The release name of this build, e.g. `cablecopy-windows-amd64.exe`.
pub fn own_app_name() -> String {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        o => o,
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        a => a,
    };
    format!(
        "cablecopy-{os}-{arch}{}",
        if cfg!(windows) { ".exe" } else { "" }
    )
}

/// cablecopy binaries to offer, as (download name, file): the running
/// executable under this build's release name, then release builds with
/// the exact names in [`APP_NAMES`] from a `dist` folder next to or above
/// it. Nothing else (no backups, no partial files) is ever offered.
pub fn find_apps(exe: &Path) -> Vec<(String, PathBuf)> {
    let mut out: Vec<(String, PathBuf)> = Vec::new();
    if exe.is_file() {
        out.push((own_app_name(), exe.to_path_buf()));
    }
    let Some(dir) = exe.parent() else {
        return out;
    };
    let mut dirs = vec![dir.to_path_buf(), dir.join("dist")];
    for up in dir.ancestors().skip(1).take(2) {
        dirs.push(up.join("dist"));
    }
    for name in APP_NAMES {
        if out.iter().any(|(n, _)| n == name) {
            continue;
        }
        if let Some(p) = dirs.iter().map(|d| d.join(name)).find(|p| p.is_file()) {
            out.push((name.to_string(), p));
        }
    }
    out
}

/// One HTTP request head.
pub struct Req {
    pub method: String,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub keep_alive: bool,
}

impl Req {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    pub fn q(&self, k: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(a, _)| a == k)
            .map(|(_, v)| v.as_str())
    }
    pub fn content_length(&self) -> Option<u64> {
        self.header("content-length")?.trim().parse().ok()
    }
    fn cookie(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("cookie"))
            .flat_map(|(_, v)| v.split(';'))
            .filter_map(|c| c.trim().split_once('='))
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v)
    }
}

/// Read one request head; `Ok(None)` when the client closed the connection.
pub fn read_request(r: &mut impl BufRead) -> io::Result<Option<Req>> {
    let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_string());
    let mut lines = Vec::new();
    let mut total = 0usize;
    loop {
        let mut line = Vec::new();
        let n = r.by_ref().take(16 << 10).read_until(b'\n', &mut line)?;
        if n == 0 {
            if lines.is_empty() {
                return Ok(None);
            }
            return Err(bad("truncated request"));
        }
        total += n;
        if total > 64 << 10 || lines.len() > 200 {
            return Err(bad("request head too large"));
        }
        let s = String::from_utf8_lossy(&line)
            .trim_end_matches(['\r', '\n'])
            .to_string();
        if s.is_empty() {
            if lines.is_empty() {
                continue; // stray CRLF between requests
            }
            break;
        }
        lines.push(s);
    }
    let mut it = lines[0].split_whitespace();
    let (Some(method), Some(target), Some(ver)) = (it.next(), it.next(), it.next()) else {
        return Err(bad("bad request line"));
    };
    let headers: Vec<(String, String)> = lines[1..]
        .iter()
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    let (path, qs) = target.split_once('?').unwrap_or((target, ""));
    let query = qs
        .split('&')
        .filter(|p| !p.is_empty())
        .filter_map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            Some((pct_decode(k, true)?, pct_decode(v, true)?))
        })
        .collect();
    let conn = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("connection"))
        .map(|(_, v)| v.to_lowercase())
        .unwrap_or_default();
    let keep_alive = if ver == "HTTP/1.0" {
        conn.contains("keep-alive")
    } else {
        !conn.contains("close")
    };
    Ok(Some(Req {
        method: method.to_string(),
        path: path.to_string(),
        query,
        headers,
        keep_alive,
    }))
}

pub fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        206 => "Partial Content",
        303 => "See Other",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        416 => "Range Not Satisfiable",
        500 => "Internal Server Error",
        507 => "Insufficient Storage",
        _ => "Error",
    }
}

/// Per-request state for writing the response.
struct Ctx<'a> {
    peer: &'a str,
    set_cookie: Option<String>,
    head_only: bool,
    keep: bool,
    /// Our address on this connection (which interface the browser used).
    local: Option<IpAddr>,
    /// Over a direct cable that asks for no key.
    open: bool,
}

/// One entry of a folder listing.
struct Item {
    name: String,
    dir: bool,
    size: u64,
    mtime: u64,
    files: u64,
    /// Folder size is a lower bound (the size budget ran out).
    partial: bool,
}

fn tree_size(dir: &Path, budget: &mut usize) -> (u64, u64, bool) {
    let (mut bytes, mut files) = (0u64, 0u64);
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            if *budget == 0 {
                return (bytes, files, true);
            }
            *budget -= 1;
            let Ok(t) = e.file_type() else { continue };
            if t.is_dir() {
                stack.push(e.path());
            } else if t.is_file() && !hidden(&e.file_name().to_string_lossy()) {
                files += 1;
                bytes += e.metadata().map_or(0, |m| m.len());
            }
        }
    }
    (bytes, files, false)
}

fn item(path: &Path, name: String, budget: &mut usize) -> Option<Item> {
    let md = fs::symlink_metadata(path).ok()?;
    let mtime = unix_secs(md.modified());
    if md.is_dir() {
        let (size, files, partial) = tree_size(path, budget);
        Some(Item {
            name,
            dir: true,
            size,
            mtime,
            files,
            partial,
        })
    } else if md.is_file() {
        Some(Item {
            name,
            dir: false,
            size: md.len(),
            mtime,
            files: 1,
            partial: false,
        })
    } else {
        None // symlinks, devices, sockets
    }
}

fn dropped_item(t: &DropTree, i: usize, name: String) -> Item {
    let n = &t.nodes[i];
    Item {
        name,
        dir: n.entry.dir,
        size: n.bytes,
        mtime: n.mtime,
        files: n.files,
        partial: false,
    }
}

fn node_item(node: &Node, name: String, budget: &mut usize) -> Option<Item> {
    match node {
        Node::Disk(p) => item(p, name, budget),
        Node::Dropped(t, i) => Some(dropped_item(t, *i, name)),
    }
}

fn node_items(node: &Node) -> Vec<Item> {
    let mut v = match node {
        Node::Disk(p) => dir_items(p),
        Node::Dropped(t, i) => t.nodes[*i]
            .kids
            .iter()
            .filter(|&&k| !left_out(t.nodes[k].name()))
            .map(|&k| dropped_item(t, k, t.nodes[k].name().to_string()))
            .collect(),
    };
    v.sort_by(|a, b| {
        b.dir
            .cmp(&a.dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    v
}

/// Not listed or put in a .zip.
fn left_out(name: &str) -> bool {
    hidden(name) || name == ".DS_Store"
}

fn dir_items(dir: &Path) -> Vec<Item> {
    let mut budget = SIZE_BUDGET;
    fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| {
                    let name = e.file_name().into_string().ok()?;
                    if left_out(&name) {
                        return None;
                    }
                    item(&e.path(), name, &mut budget)
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Archive entries for a file or folder; see [`zip_entries`].
fn node_zip_entries(node: &Node, prefix: &str, out: &mut Vec<ZipEntry>) -> io::Result<()> {
    let (t, i) = match node {
        Node::Disk(p) => return zip_entries(p, prefix, out),
        Node::Dropped(t, i) => (t, *i),
    };
    let n = &t.nodes[i];
    out.push(ZipEntry {
        name: format!("{prefix}{}", if n.entry.dir { "/" } else { "" }),
        src: (!n.entry.dir).then(|| FileSource::Dropped(t.clone(), i)),
        size: n.entry.size,
        mtime: n.mtime,
    });
    for &k in &n.kids {
        let name = t.nodes[k].name();
        if !left_out(name) {
            node_zip_entries(
                &Node::Dropped(t.clone(), k),
                &format!("{prefix}/{name}"),
                out,
            )?;
        }
    }
    Ok(())
}

/// Archive entries for `path` (a file or a folder, recursively) under
/// `prefix`. Symlinks and our partial files are left out.
fn zip_entries(path: &Path, prefix: &str, out: &mut Vec<ZipEntry>) -> io::Result<()> {
    let md = fs::symlink_metadata(path)?;
    let mtime = unix_secs(md.modified());
    if md.is_file() {
        out.push(ZipEntry {
            name: prefix.to_string(),
            src: Some(FileSource::Disk(path.to_path_buf())),
            size: md.len(),
            mtime,
        });
    } else if md.is_dir() {
        out.push(ZipEntry {
            name: format!("{prefix}/"),
            src: None,
            size: 0,
            mtime,
        });
        let mut kids: Vec<(String, PathBuf)> = fs::read_dir(path)?
            .flatten()
            .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
            .filter(|(n, _)| !left_out(n))
            .collect();
        kids.sort();
        for (n, p) in kids {
            zip_entries(&p, &format!("{prefix}/{n}"), out)?;
        }
    }
    Ok(())
}

/// Whether the browser says that it runs on Windows.
fn on_windows(req: &Req) -> bool {
    req.header("user-agent")
        .is_some_and(|a| a.contains("Windows"))
}

/// Names Windows can store, for an archive or a list that is unpacked there.
/// One name it refuses can make an unpacker give up on the whole archive.
/// Folders must come before what is in them.
fn windows_names(entries: &mut [ZipEntry]) {
    let mut folders: HashMap<String, String> = HashMap::new();
    // Windows does not tell `A` from `a`.
    let mut used: HashSet<String> = HashSet::with_capacity(entries.len());
    for e in entries {
        let path = e.name.trim_end_matches('/');
        let (up, leaf) = match path.rsplit_once('/') {
            Some((up, leaf)) => (
                match folders.get(up) {
                    Some(to) => format!("{to}/"),
                    None => up.split('/').map(|c| storable(c, true) + "/").collect(),
                },
                leaf,
            ),
            None => (String::new(), path),
        };
        let name = storable(leaf, true);
        let (stem, ext) = match name.rsplit_once('.') {
            Some((s, x)) if e.src.is_some() && !s.is_empty() => (s, format!(".{x}")),
            _ => (name.as_str(), String::new()),
        };
        let mut to = format!("{up}{name}");
        let mut n = 0;
        while !used.insert(to.to_lowercase()) {
            n += 1;
            to = format!("{up}{stem} ({n}){ext}");
        }
        if e.src.is_none() {
            folders.insert(path.to_string(), to.clone());
            to.push('/');
        }
        e.name = to;
    }
}

struct Counting<'a, W: Write> {
    w: W,
    n: &'a AtomicU64,
}

impl<W: Write> Write for Counting<'_, W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let k = self.w.write(b)?;
        self.n.fetch_add(k as u64, Ordering::Relaxed);
        Ok(k)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.w.flush()
    }
}

/// Removes a transfer from the active list when it ends, however it ends.
struct Tracked<'a> {
    srv: &'a WebServer,
    x: Arc<Xfer>,
}

impl Drop for Tracked<'_> {
    fn drop(&mut self) {
        self.srv
            .xfers
            .lock()
            .unwrap()
            .retain(|o| !Arc::ptr_eq(o, &self.x));
    }
}

impl WebServer {
    pub fn new(cfg: WebConfig) -> io::Result<Arc<WebServer>> {
        let live = Live::new(Settings {
            shares: cfg.roots.into_iter().map(Share::Path).collect(),
            upload_dir: cfg.upload_dir,
            open_on_cable: cfg.open_on_cable,
            on_exist: cfg.on_exist,
        })?;
        let token: String = random_bytes::<16>()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        Ok(Arc::new(WebServer {
            live: RwLock::new(Arc::new(live)),
            key: cfg.key,
            token,
            apps: cfg.apps.clone(),
            from_app: cfg.from_app,
            log: cfg.log,
            host: hostname(),
            xfers: Mutex::default(),
            recent: Mutex::default(),
            rename_lock: Mutex::default(),
            bad_keys: Mutex::default(),
            batches: Mutex::default(),
            chunked: Mutex::default(),
            ifaces: Mutex::default(),
            speeds: Mutex::default(),
        }))
    }

    fn live(&self) -> Arc<Live> {
        self.live.read().unwrap().clone()
    }

    /// Change what is shared and how. Transfers in flight go on. After an
    /// error nothing has changed.
    pub fn set(&self, s: Settings) -> io::Result<()> {
        let l = Arc::new(Live::new(s)?);
        *self.live.write().unwrap() = l;
        Ok(())
    }

    /// The last transfers that ended, newest first.
    pub fn recent(&self) -> Vec<Finished> {
        self.recent.lock().unwrap().iter().cloned().collect()
    }

    fn remember(&self, f: Finished) {
        let mut r = self.recent.lock().unwrap();
        r.push_front(f);
        r.truncate(RECENT);
    }

    pub fn key(&self) -> &str {
        &self.key
    }

    pub fn open_on_cable(&self) -> bool {
        self.live().open_on_cable
    }

    /// Whether a browser that opens our address `ip` is asked for the key.
    pub fn asks_key_at(&self, ip: &IpAddr) -> bool {
        !(self.open_on_cable() && self.with_ifaces(3, |v| crate::netif::is_cable_ip(v, ip)))
    }

    /// The interfaces, listed again if the last list is older than `secs`.
    fn with_ifaces<T>(&self, secs: u64, f: impl FnOnce(&[crate::netif::Iface]) -> T) -> T {
        let mut g = self.ifaces.lock().unwrap();
        if g.as_ref()
            .is_none_or(|(t, _)| t.elapsed() > Duration::from_secs(secs))
        {
            *g = None;
        }
        let (_, v) =
            g.get_or_insert_with(|| (Instant::now(), crate::netif::list().unwrap_or_default()));
        f(v)
    }

    /// No key needed: both ends are on a direct cable, and the page was
    /// asked for by address or local name. The last part stops a web site
    /// that points its own name at this machine (DNS rebinding) from
    /// reading the files through the browser on the other computer.
    fn open_to(&self, req: &Req, peer: &str, local: Option<IpAddr>) -> bool {
        self.open_on_cable()
            && local_host(req.header("host").unwrap_or(""))
            && local
                .zip(peer.parse().ok())
                .is_some_and(|(l, p)| crate::netif::is_cable_peer(&l, &p) && !self.asks_key_at(&l))
    }

    /// Check a typed key, counting different wrong ones.
    fn try_key(&self, given: &str) -> Result<(), KeyTry> {
        let short = norm_key(&self.key).len() < LONG_KEY;
        let mut bad = self.bad_keys.lock().unwrap();
        if short && bad.len() >= KEY_TRIES {
            return Err(KeyTry::Locked);
        }
        if key_matches(given, &self.key) {
            return Ok(());
        }
        // Trying the same wrong key again (a reload), or one of another
        // length (an old link), tells a guesser nothing: not counted.
        let g = norm_key(given);
        if short && g.len() == norm_key(&self.key).len() {
            bad.insert(g);
            if bad.len() >= KEY_TRIES {
                return Err(KeyTry::Locked);
            }
        }
        Err(KeyTry::Wrong)
    }

    pub fn upload_dir(&self) -> Option<PathBuf> {
        self.live().upload_dir.clone()
    }

    /// Transfers in flight.
    pub fn active(&self) -> Vec<Arc<Xfer>> {
        self.xfers.lock().unwrap().clone()
    }

    fn log(&self, s: String) {
        (self.log)(s)
    }

    /// Accept connections until the listener fails.
    pub fn serve(self: &Arc<Self>, ln: TcpListener) -> io::Result<()> {
        for c in ln.incoming() {
            match c {
                Ok(c) => {
                    let me = Arc::clone(self);
                    std::thread::spawn(move || me.handle_conn(c));
                }
                Err(e)
                    if e.kind() == io::ErrorKind::Interrupted
                        || e.kind() == io::ErrorKind::ConnectionAborted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Serve one connection (requests until it closes).
    pub fn handle_conn(self: Arc<Self>, s: TcpStream) {
        crate::connect::keep_from_children(&s);
        let _end = crate::connect::SayEnd::of(&s);
        let peer = s
            .peer_addr()
            .map(|a| a.ip().to_string())
            .unwrap_or_default();
        tune_stream(&s);
        let _ = s.set_read_timeout(Some(Duration::from_secs(300)));
        let _ = s.set_write_timeout(Some(Duration::from_secs(300)));
        let local = s.local_addr().ok().map(|a| a.ip());
        let Ok(mut w) = s.try_clone() else { return };
        let mut r = BufReader::with_capacity(256 << 10, s);
        loop {
            let req = match read_request(&mut r) {
                Ok(Some(q)) => q,
                _ => return,
            };
            match self.handle(&req, &mut r, &mut w, &peer, local) {
                Ok(true) if req.keep_alive => {}
                _ => return,
            }
        }
    }

    fn authed(&self, req: &Req) -> bool {
        req.cookie(&session_cookie(req))
            .is_some_and(|c| key_matches(c, &self.token))
    }

    /// Handle one request; `Ok(true)` if the connection can serve another.
    fn handle(
        &self,
        req: &Req,
        r: &mut BufReader<TcpStream>,
        w: &mut TcpStream,
        peer: &str,
        local: Option<IpAddr>,
    ) -> io::Result<bool> {
        let segs: Option<Vec<String>> = req
            .path
            .split('/')
            .filter(|s| !s.is_empty())
            .map(|s| pct_decode(s, false))
            .collect();
        let mut ctx = Ctx {
            peer,
            set_cookie: None,
            head_only: req.method == "HEAD",
            keep: true,
            local,
            open: self.open_to(req, peer, local),
        };
        // Any request body we do not read would be taken as the next
        // request, so close instead.
        if !matches!(req.method.as_str(), "PUT" | "POST") && req.content_length().unwrap_or(0) > 0 {
            ctx.keep = false;
        }
        let Some(segs) = segs else {
            return self.text(w, &ctx, 400, "bad path");
        };
        let first = segs.first().map(String::as_str).unwrap_or("");
        if first == "favicon.ico" {
            return self.respond(w, &ctx, 204, "text/plain", b"", &[]);
        }
        let page = matches!(first, "" | "b");
        if !self.authed(req) && !ctx.open {
            match req.q("k").map(|k| self.try_key(k)) {
                Some(Ok(())) => {
                    // Not for each file the copy-paste command asks for.
                    if page {
                        self.log(format!("browser at {peer} entered the key"));
                    }
                    ctx.set_cookie = Some(format!(
                        "{}={}; Path=/; HttpOnly; SameSite=Strict",
                        session_cookie(req),
                        self.token
                    ));
                    if page && req.method == "GET" {
                        // Drop ?k= from the address bar and history.
                        let loc = if req.path.is_empty() { "/" } else { &req.path };
                        return self.respond(
                            w,
                            &ctx,
                            303,
                            "text/plain",
                            b"",
                            &[("Location", loc.to_string())],
                        );
                    }
                }
                Some(Err(why)) => {
                    self.log(match why {
                        KeyTry::Locked => format!(
                            "key from {peer} refused: too many wrong keys, start sharing again for a new one"
                        ),
                        _ => format!("wrong key from {peer}"),
                    });
                    std::thread::sleep(Duration::from_secs(1));
                    ctx.keep = false;
                    return self.key_page(w, &ctx, why);
                }
                None => return self.key_page(w, &ctx, KeyTry::Ask),
            }
        }
        // State-changing requests must come from this page: a browser
        // always sends Origin on them, and it must name the host it asked.
        if matches!(req.method.as_str(), "PUT" | "POST") && !same_origin(req) {
            self.log(format!("refused a cross-site {} from {peer}", req.method));
            ctx.keep = false;
            return self.text(w, &ctx, 403, "cross-site request refused");
        }
        match (req.method.as_str(), first) {
            ("GET" | "HEAD", "") => self.listing(w, &ctx, None),
            ("GET" | "HEAD", "b") => self.listing(w, &ctx, Some(&segs[1..])),
            ("GET" | "HEAD", "f") => match self.resolve(&segs[1..]) {
                Ok((n, name)) if n.is_file() => self.send_file(req, w, &ctx, &n, &name, None),
                _ => self.text(w, &ctx, 404, "not found"),
            },
            ("GET" | "HEAD", "v") => match self.resolve(&segs[1..]) {
                Ok((n, name)) if n.is_file() => match preview_type(&name) {
                    Some(t) => self.send_file(req, w, &ctx, &n, &name, Some(t)),
                    None => self.text(w, &ctx, 415, "no preview for this type"),
                },
                _ => self.text(w, &ctx, 404, "not found"),
            },
            ("GET" | "HEAD", "api") => match segs.get(1).map(String::as_str) {
                Some("ls") => {
                    let rest = &segs[2..];
                    self.api_ls(w, &ctx, (!rest.is_empty()).then_some(rest))
                }
                Some("files") => self.api_files(req, w, &ctx, &segs[2..]),
                Some("progress") => self.progress(req, w, &ctx),
                Some("upload") => self.upload_status(req, w, &ctx),
                _ => self.text(w, &ctx, 404, "not found"),
            },
            ("GET" | "HEAD", "qr.svg") => self.qr(req, w, &ctx),
            ("POST", "zip") => self.zip_selection(req, r, w, &mut ctx),
            ("GET" | "HEAD", "z") => {
                self.send_archive(req, w, &ctx, Some(&segs[1..]), Archive::Zip)
            }
            ("GET" | "HEAD", "all.zip") => self.send_archive(req, w, &ctx, None, Archive::Zip),
            ("GET" | "HEAD", "ps") => self.script(req, w, &ctx, &segs[1..], PS1),
            ("GET" | "HEAD", "sh") => self.script(req, w, &ctx, &segs[1..], SH),
            ("GET" | "HEAD", "t") => {
                self.send_archive(req, w, &ctx, Some(&segs[1..]), Archive::Tar)
            }
            ("GET" | "HEAD", "all.tar") => self.send_archive(req, w, &ctx, None, Archive::Tar),
            ("GET" | "HEAD", "get") => {
                let want = segs.get(1).map(String::as_str).unwrap_or("");
                match self.apps.iter().find(|(n, _)| n == want) {
                    Some((n, p)) => self.send_file(req, w, &ctx, &Node::Disk(p.clone()), n, None),
                    None => self.text(w, &ctx, 404, "not found"),
                }
            }
            ("PUT", "upload") => self.upload(req, r, w, &mut ctx),
            _ => {
                ctx.keep = !matches!(req.method.as_str(), "PUT" | "POST") && ctx.keep;
                self.text(w, &ctx, 405, "method not allowed")
            }
        }
    }

    fn write_head(
        &self,
        w: &mut TcpStream,
        ctx: &Ctx,
        code: u16,
        ctype: &str,
        len: u64,
        extra: &[(&str, String)],
    ) -> io::Result<()> {
        let mut h = format!(
            "HTTP/1.1 {code} {}\r\nContent-Type: {ctype}\r\nContent-Length: {len}\r\n\
             X-Content-Type-Options: nosniff\r\nReferrer-Policy: same-origin\r\n\
             Server: cablecopy\r\nConnection: {}\r\n",
            reason(code),
            if ctx.keep { "keep-alive" } else { "close" }
        );
        if ctype.starts_with("text/html") {
            h.push_str("Cache-Control: no-store\r\nX-Frame-Options: DENY\r\n");
        }
        if let Some(c) = &ctx.set_cookie {
            h.push_str(&format!("Set-Cookie: {c}\r\n"));
        }
        for (k, v) in extra {
            h.push_str(&format!("{k}: {v}\r\n"));
        }
        h.push_str("\r\n");
        w.write_all(h.as_bytes())
    }

    fn respond(
        &self,
        w: &mut TcpStream,
        ctx: &Ctx,
        code: u16,
        ctype: &str,
        body: &[u8],
        extra: &[(&str, String)],
    ) -> io::Result<bool> {
        self.write_head(w, ctx, code, ctype, body.len() as u64, extra)?;
        if !ctx.head_only {
            w.write_all(body)?;
        }
        w.flush()?;
        Ok(ctx.keep)
    }

    fn text(&self, w: &mut TcpStream, ctx: &Ctx, code: u16, msg: &str) -> io::Result<bool> {
        self.respond(
            w,
            ctx,
            code,
            "text/plain; charset=utf-8",
            format!("{msg}\n").as_bytes(),
            &[],
        )
    }

    /// Resolve `[root, rel...]` to a file or folder inside a shared root, refusing
    /// unsafe components, symlinks and our partial files.
    fn resolve(&self, segs: &[String]) -> Result<(Node, String), ()> {
        let (rootname, rest) = segs.split_first().ok_or(())?;
        let live = self.live();
        let root = live.roots().find(|r| &r.name == rootname).ok_or(())?;
        if rest.is_empty() {
            return Ok((root.node.clone(), root.name.clone()));
        }
        let rel = rest.join("/");
        if !rest.iter().all(|c| is_child_name(c, cfg!(windows))) {
            return Err(());
        }
        if !root.node.is_dir() {
            return Err(());
        }
        let mut p = match &root.node {
            Node::Disk(p) => p.clone(),
            Node::Dropped(t, i) => {
                if rest.iter().any(|c| hidden(c)) {
                    return Err(());
                }
                let path = format!("{}/{rel}", t.nodes[*i].entry.path);
                let k = t.find(&path).ok_or(())?;
                return Ok((Node::Dropped(t.clone(), k), rest[rest.len() - 1].clone()));
            }
        };
        for c in rest {
            if hidden(c) {
                return Err(());
            }
            p.push(c);
            let md = fs::symlink_metadata(&p).map_err(|_| ())?;
            if md.file_type().is_symlink() {
                return Err(());
            }
        }
        Ok((Node::Disk(p), rest.last().cloned().unwrap_or_default()))
    }

    fn send_file(
        &self,
        req: &Req,
        w: &mut TcpStream,
        ctx: &Ctx,
        node: &Node,
        name: &str,
        inline: Option<Preview>,
    ) -> io::Result<bool> {
        let (file, size, mnanos) = match node {
            Node::Disk(p) => {
                let Ok(f) = File::open(p) else {
                    return self.text(w, ctx, 404, "not found");
                };
                let md = f.metadata()?;
                let mnanos = md
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_nanos());
                (Some(f), md.len(), mnanos)
            }
            Node::Dropped(t, i) => {
                let e = &t.nodes[*i].entry;
                (None, e.size, e.mtime.max(0) as u128)
            }
        };
        let mtime = (mnanos / 1_000_000_000) as u64;
        let etag = format!("\"{size:x}-{mnanos:x}\"");
        let lm = http_date(mtime);
        let range = match req.header("if-range") {
            Some(v) if v.trim() != etag && v.trim() != lm => Range::Full,
            _ => parse_range(req.header("range"), size),
        };
        let mut extra = vec![
            ("Accept-Ranges", "bytes".to_string()),
            ("ETag", etag),
            ("Last-Modified", lm),
        ];
        let ctype = match inline {
            None => {
                extra.push(("Content-Disposition", content_disposition(name)));
                "application/octet-stream"
            }
            Some(pv) => {
                extra.push((
                    "Content-Disposition",
                    content_disposition(name).replacen("attachment", "inline", 1),
                ));
                extra.push(("Cache-Control", "private, max-age=300".into()));
                if pv.sandbox {
                    // Shown in the browser, so never as an active document.
                    extra.push((
                        "Content-Security-Policy",
                        "sandbox; default-src 'none'; img-src 'self'; media-src 'self'; \
                         style-src 'unsafe-inline'"
                            .into(),
                    ));
                }
                pv.ctype
            }
        };
        let (code, first, len) = match range {
            Range::Unsatisfiable => {
                extra.push(("Content-Range", format!("bytes */{size}")));
                return self.respond(w, ctx, 416, "text/plain", b"", &extra);
            }
            Range::Full => (200, 0, size),
            Range::Part(a, b) => {
                extra.push(("Content-Range", format!("bytes {a}-{b}/{size}")));
                (206, a, b - a + 1)
            }
        };
        self.write_head(w, ctx, code, ctype, len, &extra)?;
        if ctx.head_only {
            w.flush()?;
            return Ok(ctx.keep);
        }
        let mut f: Box<dyn Read> = match (file, node) {
            (Some(mut f), _) => {
                f.seek(SeekFrom::Start(first))?;
                Box::new(f)
            }
            (None, Node::Dropped(t, i)) => Box::new(t.reader(*i, first, len)),
            (None, Node::Disk(_)) => unreachable!("opened above"),
        };
        if inline.is_some() {
            // Previews and thumbnails: not shown as transfers.
            let mut rd = f.take(len);
            let n = io::copy(&mut rd, &mut Paced::new(w))?;
            if n != len {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "file shrank while being sent",
                ));
            }
            w.flush()?;
            return Ok(ctx.keep);
        }
        let label = if code == 206 {
            format!("{name} [bytes {first}-{}]", first + len - 1)
        } else {
            name.to_string()
        };
        let t = self.track("", label, ctx.peer, false, len);
        let mut buf = vec![0u8; IO_BUF];
        let mut left = len;
        let mut w = Paced::new(w);
        let r = (|| -> io::Result<()> {
            while left > 0 {
                let want = left.min(IO_BUF as u64) as usize;
                let n = f.read(&mut buf[..want])?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "file shrank while being sent",
                    ));
                }
                w.write_all(&buf[..n])?;
                t.x.done.fetch_add(n as u64, Ordering::Relaxed);
                left -= n as u64;
            }
            w.flush()
        })();
        self.finish(&t.x, &r);
        r.map(|_| ctx.keep)
    }

    fn track(&self, id: &str, name: String, peer: &str, upload: bool, total: u64) -> Tracked<'_> {
        let x = Arc::new(Xfer {
            id: id.to_string(),
            file: Mutex::new(None),
            name,
            peer: peer.to_string(),
            upload,
            total,
            done: AtomicU64::new(0),
            start: Instant::now(),
        });
        self.xfers.lock().unwrap().push(x.clone());
        Tracked { srv: self, x }
    }

    fn finish<T>(&self, x: &Xfer, r: &io::Result<T>) {
        let secs = x.start.elapsed().as_secs_f64();
        let done = x.done.load(Ordering::Relaxed);
        let (arrow, dir) = if x.upload {
            ("\u{2191}", "from")
        } else {
            ("\u{2193}", "to")
        };
        if r.is_ok() && done >= 32 << 20 {
            self.speeds
                .lock()
                .unwrap()
                .insert(x.peer.clone(), gbps(done, secs));
        }
        self.remember(Finished {
            name: x.name.clone(),
            peer: x.peer.clone(),
            upload: x.upload,
            bytes: done,
            secs,
            error: r.as_ref().err().map(|e| e.to_string()),
        });
        match r {
            Ok(_) => self.log(format!(
                "{arrow} {} ({}) {dir} {} in {secs:.2}s: {:.2} Gb/s ({:.0} MB/s)",
                x.name,
                human_bytes(x.total),
                x.peer,
                gbps(done, secs),
                done as f64 / secs.max(1e-9) / 1e6
            )),
            Err(e) => self.log(format!(
                "{arrow} {} {dir} {} stopped after {} of {}: {e}",
                x.name,
                x.peer,
                human_bytes(done),
                human_bytes(x.total)
            )),
        }
    }

    /// Archive entries of a shared file or folder, or of all shares, and
    /// a name for it. With `?n=NAME`, once or more: only these in it.
    fn entries(
        &self,
        req: &Req,
        segs: Option<&[String]>,
    ) -> Option<io::Result<(Vec<ZipEntry>, String)>> {
        let names: Vec<String> = req
            .query
            .iter()
            .filter(|(k, _)| k == "n")
            .map(|(_, v)| v.clone())
            .collect();
        if !names.is_empty() {
            return self.picked(segs.unwrap_or(&[]), names);
        }
        let mut out = Vec::new();
        let (r, name) = match segs {
            Some(s) => {
                let (n, name) = self.resolve(s).ok()?;
                (node_zip_entries(&n, &name, &mut out), name)
            }
            None => (
                self.live()
                    .roots()
                    .try_for_each(|r| node_zip_entries(&r.node, &r.name, &mut out)),
                format!("{}-cablecopy", self.host),
            ),
        };
        Some(r.map(|()| (out, name)))
    }

    /// The same for some of what is in a folder (or of the shares).
    fn picked(
        &self,
        base: &[String],
        mut names: Vec<String>,
    ) -> Option<io::Result<(Vec<ZipEntry>, String)>> {
        names.sort();
        names.dedup();
        let mut out = Vec::new();
        for n in &names {
            if n.contains('/') {
                return None;
            }
            let segs = [base, std::slice::from_ref(n)].concat();
            let (node, _) = self.resolve(&segs).ok()?;
            if let Err(e) = node_zip_entries(&node, n, &mut out) {
                return Some(Err(e));
            }
        }
        let name = match &names[..] {
            [n] => n.clone(),
            _ => {
                let from = base.last().unwrap_or(&self.host);
                format!("{from} ({} items)", names.len())
            }
        };
        Some(Ok((out, name)))
    }

    /// `GET /api/files/ROOT/SUB...`: everything in a folder, however deep,
    /// a folder before what is in it: its name from this folder on, and
    /// for files the address, size and time. `win`: with names for Windows.
    fn api_files(
        &self,
        req: &Req,
        w: &mut TcpStream,
        ctx: &Ctx,
        segs: &[String],
    ) -> io::Result<bool> {
        let some = req.query.iter().any(|(k, _)| k == "n");
        let up = match segs.split_last() {
            Some(_) if some => segs.iter().map(|s| format!("{s}/")).collect::<String>(),
            Some((_, up)) => up.iter().map(|s| format!("{s}/")).collect::<String>(),
            None => String::new(),
        };
        let list = match self.entries(req, (!segs.is_empty()).then_some(segs)) {
            None => return self.text(w, ctx, 404, "not found"),
            Some(Err(e)) => return self.text(w, ctx, 500, &format!("cannot read folder: {e}")),
            Some(Ok((es, _))) => es,
        };
        let mut names = list.clone();
        // `win`: the script for Windows saves them under names it can store.
        if req.q("win").is_some() {
            windows_names(&mut names);
        }
        let v: Vec<serde_json::Value> = list
            .iter()
            .zip(&names)
            .map(|(e, to)| {
                if e.src.is_none() {
                    return serde_json::json!({ "n": to.name.trim_end_matches('/'), "d": true });
                }
                let path: Vec<String> = format!("{up}{}", e.name)
                    .split('/')
                    .map(pct_encode)
                    .collect();
                serde_json::json!({
                    "n": to.name, "u": format!("/f/{}", path.join("/")),
                    "s": e.size, "m": e.mtime,
                })
            })
            .collect();
        self.respond(
            w,
            ctx,
            200,
            "application/json; charset=utf-8",
            serde_json::json!({ "files": v }).to_string().as_bytes(),
            &[("Cache-Control", "no-store".into())],
        )
    }

    /// `GET /ps/ROOT/SUB...` and `/sh/...`, for `irm URL | iex` and
    /// `curl URL | sh`: a script that downloads that folder. `n=` as for
    /// archives; `here`: do not ask for the folder to save to.
    fn script(
        &self,
        req: &Req,
        w: &mut TcpStream,
        ctx: &Ctx,
        segs: &[String],
        tpl: &str,
    ) -> io::Result<bool> {
        let ps = tpl == PS1;
        // It ends up in the script, so nothing but a host and a port.
        let host = req.header("host").unwrap_or("");
        let plain = |c: char| c.is_ascii_alphanumeric() || ".-:[]".contains(c);
        if host.is_empty() || !host.chars().all(plain) {
            return self.text(w, ctx, 400, "bad host");
        }
        match self.entries(req, (!segs.is_empty()).then_some(segs)) {
            None => return self.text(w, ctx, 404, "not found"),
            Some(Err(e)) => return self.text(w, ctx, 500, &format!("cannot read folder: {e}")),
            Some(Ok(_)) => {}
        }
        let get = |k: &'static str| req.query.iter().filter(move |(q, _)| q == k);
        let key = get("k").next().map(|(_, v)| format!("k={}", pct_encode(v)));
        let mut q: Vec<String> = get("n")
            .map(|(_, v)| format!("n={}", pct_encode(v)))
            .collect();
        q.extend(key.clone());
        let q = q.join("&");
        let path: String = segs.iter().map(|s| format!("/{}", pct_encode(s))).collect();
        let origin = format!("http://{host}");
        let tar = if segs.is_empty() {
            "/all.tar".into()
        } else {
            format!("/t{path}")
        };
        let key = key.unwrap_or_default();
        let ask = get("here").next().is_none();
        // A program built from files with Windows line endings: sh cannot
        // read them.
        let tpl = tpl.replace('\r', "");
        let body = fill(
            &tpl,
            &[
                (
                    "ASK",
                    if ps { ["$false", "$true"] } else { ["0", "1"] }[ask as usize],
                ),
                ("LIST", &format!("{origin}/api/files{path}?win=1&{q}")),
                ("TAR", &format!("{origin}{tar}?{q}&id=")),
                ("PROGRESS", &format!("{origin}/api/progress?{key}&id=")),
                ("ORIGIN", &origin),
                (
                    "KEY",
                    &if key.is_empty() {
                        key.clone()
                    } else {
                        format!("?{key}")
                    },
                ),
            ],
        );
        let no_store = [("Cache-Control", "no-store".into())];
        self.respond(
            w,
            ctx,
            200,
            "text/plain; charset=utf-8",
            body.as_bytes(),
            &no_store,
        )
    }

    /// `GET /api/progress?id=ID&w=COLUMNS`: two lines for the terminal, about
    /// that download (`id=` on `/t/`) and about the file it is at. Empty when
    /// it is not running.
    fn progress(&self, req: &Req, w: &mut TcpStream, ctx: &Ctx) -> io::Result<bool> {
        let id = req.query.iter().find(|(k, _)| k == "id");
        let id = id.map_or("", |(_, v)| v.as_str());
        let mut x = self.active().into_iter();
        let x = x.rfind(|x| !id.is_empty() && x.id == id);
        let line = x.map_or(String::new(), |x| {
            let done = x.done.load(Ordering::Relaxed);
            let w = req.q("w").and_then(|w| w.parse().ok());
            // A line that wraps could not be drawn over.
            let w = w.filter(|w| *w > 0).unwrap_or(80usize).max(20) - 1;
            let all = progress_line(done, x.total, x.start.elapsed().as_secs_f64());
            let file = x.file.lock().unwrap().clone();
            let file = file.map_or(String::new(), |(name, size, at)| {
                file_line(done.saturating_sub(at).min(size), size, &name)
            });
            format!("{}\n{}", fit(&all, w), fit(&file, w))
        });
        let no_store = [("Cache-Control", "no-store".into())];
        self.respond(
            w,
            ctx,
            200,
            "text/plain; charset=utf-8",
            line.as_bytes(),
            &no_store,
        )
    }

    fn send_archive(
        &self,
        req: &Req,
        w: &mut TcpStream,
        ctx: &Ctx,
        segs: Option<&[String]>,
        kind: Archive,
    ) -> io::Result<bool> {
        match self.entries(req, segs) {
            None => self.text(w, ctx, 404, "not found"),
            Some(Err(e)) => self.text(w, ctx, 500, &format!("cannot read folder: {e}")),
            Some(Ok((mut es, name))) => {
                if matches!(kind, Archive::Zip) && on_windows(req) {
                    windows_names(&mut es);
                }
                let id = req.query.iter().find(|(k, _)| k == "id");
                let id = id.map_or("", |(_, v)| v.as_str());
                self.stream_archive(w, ctx, &es, &name, kind, id)
            }
        }
    }

    fn stream_archive(
        &self,
        w: &mut TcpStream,
        ctx: &Ctx,
        entries: &[ZipEntry],
        name: &str,
        kind: Archive,
        id: &str,
    ) -> io::Result<bool> {
        let (len, ctype, ext) = match kind {
            Archive::Zip => (zip_len(entries), "application/zip", ".zip"),
            Archive::Tar => (tar_len(entries), "application/x-tar", ".tar"),
        };
        let extra = [(
            "Content-Disposition",
            content_disposition(&format!("{name}{ext}")),
        )];
        self.write_head(w, ctx, 200, ctype, len, &extra)?;
        if ctx.head_only {
            w.flush()?;
            return Ok(ctx.keep);
        }
        let files = entries.iter().filter(|e| e.src.is_some()).count();
        // A .tar is unpacked on the way: no file of that name exists.
        let shown = match kind {
            Archive::Zip => format!("{name}.zip"),
            Archive::Tar => name.to_string(),
        };
        let t = self.track(id, format!("{shown} ({files} files)"), ctx.peer, false, len);
        let r = {
            let mut out = BufWriter::with_capacity(
                IO_BUF,
                Counting {
                    w: Paced::new(w),
                    n: &t.x.done,
                },
            );
            match kind {
                Archive::Zip => write_zip(entries, &mut out),
                Archive::Tar => write_tar(entries, &mut out, |e, at| {
                    *t.x.file.lock().unwrap() = Some((e.name.clone(), e.size, at));
                }),
            }
        };
        self.finish(&t.x, &r);
        // A failed archive cannot be continued on this connection.
        r.map(|_| ctx.keep)
    }

    /// `PUT /upload?path=REL[&batch=B][&mtime=MS]`: the body is the file.
    /// With `Content-Range: bytes A-B/TOTAL` and `&id=ID` it is one chunk of
    /// a resumable upload: chunks go to `NAME.cablecopy-part-ID` (kept if the
    /// connection drops; `GET /api/upload` says how much is there) and the
    /// last one moves the file into place.
    fn upload(
        &self,
        req: &Req,
        r: &mut BufReader<TcpStream>,
        w: &mut TcpStream,
        ctx: &mut Ctx,
    ) -> io::Result<bool> {
        // Until the body has been read, an error reply must close.
        ctx.keep = false;
        let live = self.live();
        let Some(dir) = &live.upload_dir else {
            return self.text(w, ctx, 403, "uploads are turned off on the other computer");
        };
        let Some(len) = req.content_length() else {
            return self.text(w, ctx, 411, "Content-Length required");
        };
        let chunk = match req.header("content-range") {
            None => None,
            Some(h) => match (parse_content_range(h), req.q("id").filter(|i| valid_id(i))) {
                (Some((a, b, total)), Some(id)) if b - a + 1 == len => Some((a, b, total, id)),
                _ => return self.text(w, ctx, 400, "bad Content-Range or id"),
            },
        };
        let (rel_in, dest) = match self.upload_dest(dir, req, true) {
            Ok(x) => x,
            Err((code, msg)) => return self.text(w, ctx, code, &msg),
        };
        let rel = rel_in.mapped.as_str();
        let need = chunk.map_or(len, |(a, _, total, _)| total - a);
        if let Some(free) = free_space(dir) {
            if need > free {
                return self.text(
                    w,
                    ctx,
                    507,
                    &format!(
                        "not enough space: {} needed, {} free",
                        human_bytes(need),
                        human_bytes(free)
                    ),
                );
            }
        }
        let parent = dest.parent().unwrap_or(dir).to_path_buf();
        if let Err(e) = fs::create_dir_all(&parent) {
            return self.text(w, ctx, 500, &format!("cannot create folder: {e}"));
        }
        let fname = dest
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let (tmp, file) = match chunk {
            Some((a, _, _, id)) => {
                let tmp = parent.join(format!("{fname}.cablecopy-part-{id}"));
                let f = match fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .open(&tmp)
                {
                    Ok(f) => f,
                    Err(e) => return self.text(w, ctx, 500, &format!("cannot create file: {e}")),
                };
                let have = f.metadata()?.len();
                if a > have {
                    // A chunk is missing: the browser asks where to resume.
                    let body = serde_json::json!({ "have": have }).to_string();
                    return self.respond(w, ctx, 409, "application/json", body.as_bytes(), &[]);
                }
                let mut f = f;
                f.set_len(a)?;
                f.seek(SeekFrom::Start(a))?;
                let mut c = self.chunked.lock().unwrap();
                c.retain(|_, t| t.elapsed() < Duration::from_secs(48 * 3600));
                c.entry(id.to_string()).or_insert_with(Instant::now);
                (tmp, f)
            }
            None => {
                let suffix: String = random_bytes::<6>()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                let tmp = parent.join(format!("{fname}.cablecopy-part-{suffix}"));
                match fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp)
                {
                    Ok(f) => (tmp, f),
                    Err(e) => return self.text(w, ctx, 500, &format!("cannot create file: {e}")),
                }
            }
        };
        if req
            .header("expect")
            .is_some_and(|e| e.eq_ignore_ascii_case("100-continue"))
        {
            w.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        }
        let total = chunk.map_or(len, |c| c.2);
        let t = self.track("", rel.to_string(), ctx.peer, true, total);
        if let Some((a, ..)) = chunk {
            t.x.done.store(a, Ordering::Relaxed);
        }
        let last = chunk.is_none_or(|(_, b, total, _)| b + 1 == total);
        let res = (|| -> io::Result<Option<(PathBuf, bool)>> {
            let mut out = BufWriter::with_capacity(4 << 20, file);
            let mut buf = vec![0u8; IO_BUF];
            let mut left = len;
            while left > 0 {
                let want = left.min(IO_BUF as u64) as usize;
                let n = r.read(&mut buf[..want])?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "browser stopped sending",
                    ));
                }
                out.write_all(&buf[..n])?;
                t.x.done.fetch_add(n as u64, Ordering::Relaxed);
                left -= n as u64;
            }
            let f = out.into_inner().map_err(|e| e.into_error())?;
            if !last {
                return Ok(None);
            }
            if f.metadata()?.len() != total {
                return Err(io::Error::other("the file is incomplete"));
            }
            let mtime = req
                .q("mtime")
                .and_then(|m| m.parse::<u64>().ok())
                .map(|ms| UNIX_EPOCH + Duration::from_millis(ms));
            if let Some(t) = mtime {
                let _ = f.set_modified(t);
            }
            drop(f);
            let _g = self.rename_lock.lock().unwrap();
            let fin = match live.on_exist {
                OnExist::Overwrite => dest.clone(),
                OnExist::Skip if same_file(&dest, &tmp, mtime) => {
                    fs::remove_file(&tmp)?;
                    return Ok(Some((dest.clone(), true)));
                }
                _ => unique_path(&dest, &HashSet::new()),
            };
            fs::rename(&tmp, &fin)?;
            Ok(Some((fin, false)))
        })();
        let started = match chunk {
            Some((.., id)) if last || res.is_err() => {
                let s = self.chunked.lock().unwrap().get(id).copied();
                if last {
                    self.chunked.lock().unwrap().remove(id);
                }
                s
            }
            _ => None,
        };
        match &res {
            Ok(None) => {}
            // A chunked upload is logged once, for the whole file.
            Ok(Some(_)) if chunk.is_some() => {
                let secs = started.map_or(0.0, |s| s.elapsed().as_secs_f64());
                self.remember(Finished {
                    name: rel.to_string(),
                    peer: ctx.peer.to_string(),
                    upload: true,
                    bytes: total,
                    secs,
                    error: None,
                });
                self.log(format!(
                    "\u{2191} {rel} ({}) from {} in {secs:.2}s: {:.2} Gb/s (resumable upload)",
                    human_bytes(total),
                    ctx.peer,
                    gbps(total, secs),
                ));
            }
            _ => self.finish(&t.x, &res),
        }
        match res {
            Ok(None) => {
                ctx.keep = true;
                let have = chunk.map_or(len, |c| c.1 + 1);
                let body = serde_json::json!({ "have": have }).to_string();
                self.respond(w, ctx, 200, "application/json", body.as_bytes(), &[])
            }
            Ok(Some((fin, unchanged))) => {
                let saved = fin
                    .strip_prefix(dir)
                    .map(|p| {
                        p.components()
                            .map(|c| c.as_os_str().to_string_lossy().into_owned())
                            .collect::<Vec<_>>()
                            .join("/")
                    })
                    .unwrap_or_else(|_| rel.to_string());
                if unchanged {
                    self.log(format!(
                        "  {saved} was already here, identical: left as it was"
                    ));
                } else if rel_in.fixed {
                    self.log(format!(
                        "  saved as {saved} ({:?} cannot be a name here)",
                        rel_in.asked
                    ));
                } else if saved != rel_in.asked {
                    self.log(format!(
                        "  saved as {saved} ({} already exists)",
                        rel_in.asked
                    ));
                }
                ctx.keep = true;
                let body = serde_json::json!({
                    "saved": saved,
                    "bytes": total,
                    "unchanged": unchanged,
                    "renamed": !unchanged && saved != rel_in.asked,
                    "fixed": rel_in.fixed,
                })
                .to_string();
                self.respond(w, ctx, 201, "application/json", body.as_bytes(), &[])
            }
            Err(e) => {
                // A plain upload is gone; a chunked one is kept to resume.
                if chunk.is_none() {
                    let _ = fs::remove_file(&tmp);
                }
                // The body was not fully read; reply if we can, then close.
                let _ = self.text(w, ctx, 500, &format!("upload failed: {e}"));
                Ok(false)
            }
        }
    }

    /// Check an upload's `path` (and `batch`, `into`) and return where it
    /// goes.
    /// `claim` creates the batch's top folder if needed (status queries
    /// only look).
    fn upload_dest(
        &self,
        dir: &Path,
        req: &Req,
        claim: bool,
    ) -> Result<(UpRel, PathBuf), (u16, String)> {
        let rel_in = req.q("path").unwrap_or("");
        // A name that cannot be stored here is changed, not refused.
        let fixed = rel_in
            .split('/')
            .map(|c| storable(c, cfg!(windows)))
            .collect::<Vec<_>>()
            .join("/");
        let asked = rel_in;
        let rel_in = fixed.as_str();
        match safe_join(dir, rel_in) {
            Ok(_) if !rel_in.split('/').any(hidden) => {}
            Ok(_) => return Err((400, "reserved name".into())),
            Err(e) => return Err((400, e)),
        }
        // `into`: an existing folder inside the upload folder (the one the
        // page is showing); `path` is relative to it.
        let into = req.q("into").unwrap_or("").trim_matches('/');
        let base = if into.is_empty() {
            dir.to_path_buf()
        } else {
            let mut p = dir.to_path_buf();
            for c in into.split('/') {
                if hidden(c) {
                    return Err((400, "reserved name".into()));
                }
                if !is_child_name(c, cfg!(windows)) {
                    return Err((400, format!("unsafe path {into:?}")));
                }
                p.push(c);
                if !fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir()) {
                    return Err((404, format!("folder {into} is not there")));
                }
            }
            p
        };
        let under = |r: String| {
            if into.is_empty() {
                r
            } else {
                format!("{into}/{r}")
            }
        };
        // A folder upload that already exists here goes into "name (n)".
        let inner = if claim {
            self.batch_folder(&base, req.q("batch"), rel_in)
                .map_err(|e| (500, format!("cannot create folder: {e}")))?
        } else {
            self.batch_lookup(req.q("batch"), rel_in)
        };
        let dest = safe_join(&base, &inner).map_err(|e| (400, e))?;
        let mapped = under(inner);
        // Do not follow a symlink inside the upload folder out of it.
        let mut p = dir.to_path_buf();
        let parts: Vec<&str> = mapped.split('/').collect();
        for c in &parts[..parts.len() - 1] {
            p.push(c);
            if let Ok(md) = fs::symlink_metadata(&p) {
                if !md.is_dir() {
                    return Err((409, format!("{} is not a folder", p.display())));
                }
            }
        }
        Ok((
            UpRel {
                asked: under(asked.to_string()),
                fixed: rel_in != asked,
                mapped,
            },
            dest,
        ))
    }

    /// `GET /api/upload?path=REL&batch=B&id=ID`: bytes of a resumable
    /// upload already here, as `{"have": N}`.
    fn upload_status(&self, req: &Req, w: &mut TcpStream, ctx: &Ctx) -> io::Result<bool> {
        let live = self.live();
        let Some(dir) = &live.upload_dir else {
            return self.text(w, ctx, 403, "uploads are turned off on the other computer");
        };
        let Some(id) = req.q("id").filter(|i| valid_id(i)) else {
            return self.text(w, ctx, 400, "bad id");
        };
        let dest = match self.upload_dest(dir, req, false) {
            Ok((_, d)) => d,
            Err((code, msg)) => return self.text(w, ctx, code, &msg),
        };
        let fname = dest
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let tmp = dest.with_file_name(format!("{fname}.cablecopy-part-{id}"));
        let have = fs::symlink_metadata(&tmp)
            .ok()
            .filter(|m| m.is_file())
            .map_or(0, |m| m.len());
        let body = serde_json::json!({ "have": have }).to_string();
        self.respond(w, ctx, 200, "application/json", body.as_bytes(), &[])
    }

    /// The folder name [`Self::batch_folder`] chose for this batch, without
    /// claiming one.
    fn batch_lookup(&self, batch: Option<&str>, rel: &str) -> String {
        let (Some(batch), Some((top, rest))) = (batch, rel.split_once('/')) else {
            return rel.to_string();
        };
        match self
            .batches
            .lock()
            .unwrap()
            .get(&(batch.to_string(), top.to_string()))
        {
            Some((to, _)) => format!("{to}/{rest}"),
            None => rel.to_string(),
        }
    }

    /// With `--on-exist rename`, map the top folder of an upload in `batch`
    /// (one drop or pick in the browser) to a folder name that was free when
    /// the batch began, so a folder that is already here is saved as
    /// "name (1)" instead of merging into it. Single files, uploads without
    /// a batch, and other modes keep `rel`.
    fn batch_folder(&self, dir: &Path, batch: Option<&str>, rel: &str) -> io::Result<String> {
        let Some(batch) = batch.filter(|b| !b.is_empty() && b.len() <= 64) else {
            return Ok(rel.to_string());
        };
        let Some((top, rest)) = rel.split_once('/') else {
            return Ok(rel.to_string());
        };
        if self.live().on_exist != OnExist::Rename {
            return Ok(rel.to_string());
        }
        let mut b = self.batches.lock().unwrap();
        b.retain(|_, (_, t)| t.elapsed() < Duration::from_secs(6 * 3600));
        let key = (batch.to_string(), top.to_string());
        let to = match b.get(&key) {
            Some((to, _)) => to.clone(),
            None => {
                let to = claim_dir(dir, top)?;
                if to != top {
                    self.log(format!(
                        "  folder {top} already exists: saving this upload as {to}"
                    ));
                }
                b.insert(key, (to.clone(), Instant::now()));
                to
            }
        };
        Ok(format!("{to}/{rest}"))
    }

    /// Where the access key is shown, as HTML.
    fn key_place(&self) -> &'static str {
        if self.from_app {
            "in the cablecopy app window on the other computer (Share via browser)"
        } else {
            "in the terminal where <code>cablecopy web</code> is running"
        }
    }

    fn key_page(&self, w: &mut TcpStream, ctx: &Ctx, state: KeyTry) -> io::Result<bool> {
        // Always "/": the request path may be a file (or /upload), where a
        // key in the query would start a download instead of logging in.
        let msg = match state {
            KeyTry::Ask => "",
            KeyTry::Wrong => "<p class=err role=alert id=kerr>That key is not right. Check it on the other computer.</p>",
            KeyTry::Locked => "<p class=err role=alert id=kerr>Too many wrong keys. Stop sharing on the other computer and start it again.</p>",
        };
        let invalid = if state == KeyTry::Ask {
            ""
        } else {
            " aria-invalid=true aria-describedby=kerr"
        };
        // Digits only: a phone shows its number pad.
        let digits = self.key.len() == KEY_LEN && self.key.bytes().all(|b| b.is_ascii_digit());
        let (mode, sample, hint) = if digits {
            ("numeric", "0000", "Four digits.")
        } else {
            (
                "text",
                "",
                "Letters and digits; case and dashes do not matter.",
            )
        };
        let lang = lang_js();
        let body = fill(
            KEY_HTML,
            &[
                ("CSS", CSS),
                ("LANG", &lang),
                ("ICONS", ICONS),
                ("HOST", &html_escape(&self.host)),
                ("PLACE", self.key_place()),
                ("MSG", msg),
                ("INVALID", invalid),
                ("MODE", mode),
                ("SAMPLE", sample),
                ("HINT", hint),
            ],
        );
        self.respond(
            w,
            ctx,
            401,
            "text/html; charset=utf-8",
            body.as_bytes(),
            &[],
        )
    }

    /// The folder a listing shows: `None` is "/", the list of shares. Returns (path, items) or `None`
    /// if it is not a folder we share.
    fn ls(&self, segs: Option<&[String]>) -> Option<(Vec<String>, Vec<Item>)> {
        let live = self.live();
        let segs: Vec<String> = match segs {
            Some(s) => s.to_vec(),
            None => vec![],
        };
        if segs.is_empty() {
            let mut budget = SIZE_BUDGET;
            let items = live
                .roots()
                .filter_map(|r| node_item(&r.node, r.name.clone(), &mut budget))
                .collect();
            return Some((segs, items));
        }
        let (n, _) = self.resolve(&segs).ok()?;
        if !n.is_dir() {
            return None;
        }
        Some((segs, node_items(&n)))
    }

    fn ls_json(&self, ctx: &Ctx, path: &[String], items: &[Item]) -> serde_json::Value {
        let items: Vec<serde_json::Value> = items
            .iter()
            .map(|i| {
                serde_json::json!({
                    "n": i.name, "d": i.dir, "s": i.size, "m": i.mtime,
                    "f": i.files, "p": i.partial,
                })
            })
            .collect();
        // This folder relative to the upload folder, when it is inside it:
        // uploads from this page go here.
        let live = self.live();
        let up = live.upload_dir.as_ref().and_then(|d| {
            if path.is_empty() {
                return None;
            }
            let Ok((Node::Disk(p), _)) = self.resolve(path) else {
                return None;
            };
            let rel = p.strip_prefix(d).ok()?;
            let parts: Vec<String> = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect();
            Some(parts.join("/"))
        });
        let upload = live.upload_dir.as_ref().map(|d| {
            serde_json::json!({
                "dir": show_path(d),
                "onExist": match live.on_exist {
                    OnExist::Rename => "rename",
                    OnExist::Skip => "skip",
                    OnExist::Overwrite => "overwrite",
                },
            })
        });
        serde_json::json!({
            "path": path,
            "up": up,
            "upload": upload,
            "items": items,
            "link": self.link(ctx),
        })
    }

    /// `GET /api/ls/ROOT/SUB...`: a folder as JSON (the page polls it).
    fn api_ls(&self, w: &mut TcpStream, ctx: &Ctx, segs: Option<&[String]>) -> io::Result<bool> {
        let Some((path, items)) = self.ls(segs) else {
            return self.text(w, ctx, 404, "not found");
        };
        let body = self.ls_json(ctx, &path, &items).to_string();
        self.respond(
            w,
            ctx,
            200,
            "application/json",
            body.as_bytes(),
            &[("Cache-Control", "no-store".into())],
        )
    }

    /// Which interface this browser reached us on, and the last speed seen.
    fn link(&self, ctx: &Ctx) -> serde_json::Value {
        let gbps = self.speeds.lock().unwrap().get(ctx.peer).copied();
        let Some(ip) = ctx.local.map(|i| i.to_canonical()) else {
            return serde_json::json!({ "kind": "unknown", "gbps": gbps });
        };
        if ip.is_loopback() {
            return serde_json::json!({ "kind": "loopback", "ip": ip.to_string(), "gbps": gbps });
        }
        let found = self.with_ifaces(30, |v| {
            v.iter()
                .find(|i| i.addrs.iter().any(|a| a.ip == ip))
                .cloned()
        });
        match found {
            Some(i) => {
                use crate::netif::Kind;
                let kind = match i.kind {
                    Kind::Thunderbolt => "usb4",
                    Kind::Direct => "cable",
                    Kind::Other if i.wifi => "wifi",
                    Kind::Other => "other",
                };
                serde_json::json!({
                    "kind": kind, "iface": i.name, "desc": i.description,
                    "ip": ip.to_string(), "gbps": gbps,
                })
            }
            None => serde_json::json!({ "kind": "other", "ip": ip.to_string(), "gbps": gbps }),
        }
    }

    /// The key to put in links made on the page. `None` when the page is
    /// open over a cable: the same address needs no key there.
    fn key_for_page(&self, ctx: &Ctx) -> Option<&str> {
        (!ctx.open).then_some(self.key.as_str())
    }

    /// `GET /qr.svg`: a QR code of this page's address with the key, for
    /// another device on the same link.
    fn qr(&self, req: &Req, w: &mut TcpStream, ctx: &Ctx) -> io::Result<bool> {
        let host = req.header("host").unwrap_or("");
        if host.is_empty()
            || host.len() > 100
            || !host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || ".:-[]%_".contains(c))
        {
            return self.text(w, ctx, 400, "bad Host");
        }
        let svg = qr_svg(&match self.key_for_page(ctx) {
            Some(k) => format!("http://{host}/?k={k}"),
            None => format!("http://{host}/"),
        });
        self.respond(
            w,
            ctx,
            200,
            "image/svg+xml",
            svg.as_bytes(),
            &[("Cache-Control", "no-store".into())],
        )
    }

    fn listing(&self, w: &mut TcpStream, ctx: &Ctx, segs: Option<&[String]>) -> io::Result<bool> {
        let Some((path, items)) = self.ls(segs) else {
            return self.text(w, ctx, 404, "not found");
        };
        // Without JavaScript: plain links (the script draws the real list).
        let href_of = |kind: &str, name: &str| {
            let mut h = format!("/{kind}");
            for s in path.iter().map(String::as_str).chain([name]) {
                h.push('/');
                h.push_str(&pct_encode(s));
            }
            html_escape(&h)
        };
        let mut plain = String::new();
        for it in &items {
            if it.dir {
                plain.push_str(&format!(
                    "<li><a href=\"{}\">{}/</a> ({}) <a href=\"{}\">.zip</a></li>",
                    href_of("b", &it.name),
                    html_escape(&it.name),
                    human_bytes(it.size),
                    href_of("z", &it.name),
                ));
            } else {
                plain.push_str(&format!(
                    "<li><a href=\"{}\" download>{}</a> ({})</li>",
                    href_of("f", &it.name),
                    html_escape(&it.name),
                    human_bytes(it.size),
                ));
            }
        }
        let apps: Vec<serde_json::Value> = self
            .apps
            .iter()
            .map(|(n, p)| {
                serde_json::json!({
                    "name": n,
                    "label": app_label(n),
                    "size": fs::metadata(p).map(|m| m.len()).unwrap_or(0),
                    "run": app_run(n),
                })
            })
            .collect();
        let boot = serde_json::json!({
            "host": self.host,
            "key": self.key_for_page(ctx),
            "ls": self.ls_json(ctx, &path, &items),
            "apps": apps,
        });
        // Safe inside <script>: no "<" at all (JSON allows < in strings).
        let boot = boot.to_string().replace('<', "\\u003c");
        let title = path
            .last()
            .cloned()
            .unwrap_or_else(|| "shared files".into());
        let lang = lang_js();
        let body = fill(
            SHARE_HTML,
            &[
                ("CSS", CSS),
                ("LANG", &lang),
                ("ICONS", ICONS),
                ("TITLE", &html_escape(&title)),
                ("HOST", &html_escape(&self.host)),
                ("PLAIN", &plain),
                ("BOOT", &boot),
                ("JS", JS),
            ],
        );
        self.respond(
            w,
            ctx,
            200,
            "text/html; charset=utf-8",
            body.as_bytes(),
            &[],
        )
    }

    /// `POST /zip` with a form of `b=` (the folder, one per path segment)
    /// and `n=` (selected names in it): one .zip of the selection.
    fn zip_selection(
        &self,
        req: &Req,
        r: &mut BufReader<TcpStream>,
        w: &mut TcpStream,
        ctx: &mut Ctx,
    ) -> io::Result<bool> {
        ctx.keep = false;
        let Some(len) = req.content_length() else {
            return self.text(w, ctx, 411, "Content-Length required");
        };
        if len > FORM_MAX {
            return self.text(w, ctx, 413, "selection too large");
        }
        let mut body = vec![0u8; len as usize];
        r.read_exact(&mut body)?;
        ctx.keep = true;
        let body = String::from_utf8_lossy(&body);
        let (mut base, mut names) = (Vec::new(), Vec::new());
        for p in body.split('&').filter(|p| !p.is_empty()) {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            let Some(v) = pct_decode(v, true) else {
                return self.text(w, ctx, 400, "bad form");
            };
            match k {
                "b" => base.push(v),
                "n" => names.push(v),
                _ => {}
            }
        }
        if names.is_empty() {
            return self.text(w, ctx, 400, "nothing selected");
        }
        match self.picked(&base, names) {
            None => self.text(w, ctx, 404, "not found"),
            Some(Err(e)) => self.text(w, ctx, 500, &format!("cannot read folder: {e}")),
            Some(Ok((mut es, name))) => {
                if on_windows(req) {
                    windows_names(&mut es);
                }
                self.stream_archive(w, ctx, &es, &name, Archive::Zip, "")
            }
        }
    }
}

/// How a file is shown in the browser (`/v/`).
#[derive(Clone, Copy)]
struct Preview {
    ctype: &'static str,
    /// Send `Content-Security-Policy: sandbox` (all but PDF, which the
    /// browser's viewer would refuse to show).
    sandbox: bool,
}

const TEXT_EXTS: &[&str] = &[
    "txt", "md", "markdown", "log", "csv", "tsv", "json", "jsonl", "xml", "yaml", "yml", "toml",
    "ini", "cfg", "conf", "rs", "py", "js", "mjs", "ts", "tsx", "jsx", "c", "h", "cc", "cpp",
    "hpp", "go", "java", "kt", "swift", "sh", "bash", "zsh", "ps1", "bat", "cmd", "sql", "html",
    "htm", "css", "scss", "rb", "php", "lua", "r", "tex", "srt", "vtt", "diff", "patch",
];

/// Types shown inline; everything else only downloads. Text of any kind
/// (HTML and SVG included) is sent as `text/plain`, never as a page.
fn preview_type(name: &str) -> Option<Preview> {
    let ext = name.rsplit_once('.')?.1.to_ascii_lowercase();
    let ctype = match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "bmp" => "image/bmp",
        "ico" => "image/x-icon",
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        "mp3" => "audio/mpeg",
        "m4a" | "aac" => "audio/mp4",
        "wav" => "audio/wav",
        "ogg" | "oga" | "opus" => "audio/ogg",
        "flac" => "audio/flac",
        "pdf" => {
            return Some(Preview {
                ctype: "application/pdf",
                sandbox: false,
            })
        }
        e if TEXT_EXTS.contains(&e) => "text/plain; charset=utf-8",
        _ => return None,
    };
    Some(Preview {
        ctype,
        sandbox: true,
    })
}

/// Whether a `Host` header is an IP address or a name that only resolves on
/// the local link: no public web site can have it.
fn local_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    if h.parse::<IpAddr>().is_ok() || h.parse::<std::net::SocketAddr>().is_ok() {
        return true;
    }
    let name = h.split(':').next().unwrap_or("");
    let name = name.strip_suffix('.').unwrap_or(name);
    name.strip_suffix(".local")
        .is_some_and(|n| !n.is_empty() && !n.contains('.'))
}

/// The name of the session cookie. Browsers keep one set of cookies for all
/// ports of a host, and two share pages may run there: the port is in the
/// name, unless it is a usual one.
fn session_cookie(req: &Req) -> String {
    let port = req
        .header("host")
        .and_then(|h| h.trim().rsplit_once(':'))
        .and_then(|(_, p)| p.parse::<u16>().ok());
    match port {
        Some(p) if p != WEB_PORT && p != SHORT_PORT => format!("cablecopy_session_{p}"),
        _ => "cablecopy_session".into(),
    }
}

/// A PUT or POST from this page, not from another site: no cross-site
/// `Sec-Fetch-Site`, and an `Origin` (if any) naming the host asked for
/// (or `null` with `Sec-Fetch-Site: same-origin`).
/// Tools such as curl send neither and still need the key.
fn same_origin(req: &Req) -> bool {
    let site = req.header("sec-fetch-site");
    if let Some(s) = site {
        if !s.eq_ignore_ascii_case("same-origin") && !s.eq_ignore_ascii_case("none") {
            return false;
        }
    }
    match req.header("origin") {
        None => true,
        // Chrome sends "Origin: null" on a form POST from a page with
        // `Referrer-Policy: no-referrer` (older builds of this page); its
        // Sec-Fetch-Site still says where the request came from.
        Some("null") => site.is_some_and(|s| s.eq_ignore_ascii_case("same-origin")),
        Some(o) => {
            let host = req.header("host").unwrap_or("");
            !host.is_empty()
                && o.strip_prefix("http://")
                    .is_some_and(|h| h.eq_ignore_ascii_case(host))
        }
    }
}

/// `bytes A-B/TOTAL` (all known, B < TOTAL).
pub fn parse_content_range(h: &str) -> Option<(u64, u64, u64)> {
    let s = h.trim().strip_prefix("bytes ")?;
    let (r, total) = s.split_once('/')?;
    let (a, b) = r.split_once('-')?;
    let num = |s: &str| -> Option<u64> {
        let s = s.trim();
        if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    };
    let (a, b, total) = (num(a)?, num(b)?, num(total)?);
    (a <= b && b < total).then_some((a, b, total))
}

/// An upload id from the page: 8 to 40 lowercase letters and digits.
fn valid_id(id: &str) -> bool {
    (8..=40).contains(&id.len())
        && id
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

/// An upload's path as the browser sent it, and after a batch's folder
/// renaming.
struct UpRel {
    asked: String,
    /// The name cannot be stored here, so another one is used.
    fixed: bool,
    mapped: String,
}

/// A QR code (error correction M) as a small SVG.
pub fn qr_svg(text: &str) -> String {
    use qrcodegen::{QrCode, QrCodeEcc};
    let Ok(q) = QrCode::encode_text(text, QrCodeEcc::Medium) else {
        return String::new();
    };
    let border = 2;
    let size = q.size() + 2 * border;
    let mut d = String::new();
    for y in 0..q.size() {
        for x in 0..q.size() {
            if q.get_module(x, y) {
                d.push_str(&format!("M{},{}h1v1h-1z", x + border, y + border));
            }
        }
    }
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {size} {size}\" \
         shape-rendering=\"crispEdges\"><rect width=\"{size}\" height=\"{size}\" fill=\"#fff\"/>\
         <path d=\"{d}\" fill=\"#000\"/></svg>"
    )
}

/// The one line that starts a downloaded binary (it opens the app).
fn app_run(name: &str) -> String {
    if name.ends_with(".exe") {
        format!("cd ~\\Downloads; .\\{name}")
    } else if name.contains("darwin") {
        format!("cd ~/Downloads && chmod +x {name} && xattr -c {name} && ./{name}")
    } else {
        format!("cd ~/Downloads && chmod +x {name} && ./{name}")
    }
}

/// `[#####-----]  45%  17.5 of 39.0 GiB`; the script for Windows draws the
/// same lines.
fn bar(done: u64, total: u64) -> String {
    let share = if total == 0 {
        1.0
    } else {
        (done as f64 / total as f64).min(1.0)
    };
    let (unit, div) = if total >= 1 << 30 {
        ("GiB", 1u64 << 30)
    } else {
        ("MiB", 1 << 20)
    };
    let full = (24.0 * share) as usize;
    format!(
        "[{}{}] {:3}%  {:.1} of {:.1} {unit}",
        "#".repeat(full),
        "-".repeat(24 - full),
        (100.0 * share) as u32,
        done as f64 / div as f64,
        total as f64 / div as f64,
    )
}

/// The whole download: its bar, `9.80 Gb/s  2 min left`.
fn progress_line(done: u64, total: u64, secs: f64) -> String {
    let mut s = format!("{}  {:.2} Gb/s", bar(done, total), gbps(done, secs));
    if done > 0 {
        let left = (total.saturating_sub(done)) as f64 * secs / done as f64;
        let (h, m) = ((left / 3600.0) as u64, (left % 3600.0 / 60.0) as u64);
        s += &match left {
            l if l >= 3600.0 => format!("  {h} h {m} min left"),
            l if l >= 60.0 => format!("  {} min left", (l / 60.0).ceil()),
            l => format!("  {} s left", l.ceil()),
        };
    }
    s
}

/// One file: its bar and its name.
fn file_line(done: u64, size: u64, path: &str) -> String {
    let name = path.rsplit('/').next().unwrap_or(path);
    // A name must not be able to control the terminal.
    let name = name.replace(|c: char| c.is_control(), "?");
    format!("{}  {name}", bar(done, size))
}

/// Cut to `cols` columns; Chinese and the like take two each.
fn fit(s: &str, cols: usize) -> String {
    let mut used = 0;
    let wide = |c: char| if c as u32 >= 0x1100 { 2 } else { 1 };
    s.chars()
        .take_while(|c| {
            used += wide(*c);
            used <= cols
        })
        .collect()
}

/// Replace `{{NAME}}` in a template in one pass (values are never
/// scanned again, so a file named `{{BOOT}}` stays a file name).
fn fill(tpl: &str, vals: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(tpl.len() + vals.iter().map(|v| v.1.len()).sum::<usize>());
    let mut rest = tpl;
    while let Some(i) = rest.find("{{") {
        out.push_str(&rest[..i]);
        let after = &rest[i + 2..];
        match after.find("}}").and_then(|j| {
            vals.iter()
                .find(|(k, _)| *k == &after[..j])
                .map(|v| (j, v.1))
        }) {
            Some((j, v)) => {
                out.push_str(v);
                rest = &after[j + 2..];
            }
            None => {
                out.push_str("{{");
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

const SHARE_HTML: &str = include_str!("web/share.html");
const KEY_HTML: &str = include_str!("web/key.html");
const CSS: &str = include_str!("web/share.css");
const JS: &str = include_str!("web/share.js");
const ICONS: &str = include_str!("web/icons.svg");
/// What the copy-paste command runs, on Windows and elsewhere.
const PS1: &str = include_str!("web/get.ps1");
const SH: &str = include_str!("web/get.sh");
const LANG_JS: &str = include_str!("web/lang.js");
/// Chinese for the pages here and the app's: "ui" has the texts
/// in the HTML and scripts, "msg" those made in Rust ({0}: any text).
const ZH: &str = include_str!("web/zh.json");

/// The script that puts a page in the browser's language.
pub fn lang_js() -> String {
    // Safe inside <script>, like BOOT.
    LANG_JS.replace("{{ZH}}", &ZH.replace('<', "\\u003c"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn names_for_windows() {
        let e = |name: &str| ZipEntry {
            name: name.into(),
            src: (!name.ends_with('/')).then(|| FileSource::Disk(name.into())),
            size: 0,
            mtime: 0,
        };
        let mut es = [
            "d/",
            "d/a:b.txt",
            "d/a_b.txt",
            "d/a?b.txt",
            "d/x:/",
            "d/x:/CON",
            "d/x_/",
            "d/x_/CON",
            "d/Same",
            "d/same",
            "d/測試.txt",
        ]
        .map(e);
        windows_names(&mut es);
        assert_eq!(
            es.map(|e| e.name),
            [
                "d/",
                "d/a_b.txt",
                "d/a_b (1).txt",
                "d/a_b (2).txt",
                "d/x_/",
                "d/x_/_CON",
                "d/x_ (1)/",
                "d/x_ (1)/_CON",
                "d/Same",
                "d/same (1)",
                "d/測試.txt",
            ]
        );
    }

    /// The English texts of a script: the first argument of every `L('...')`.
    fn script_texts(js: &str) -> BTreeSet<String> {
        js.split("L(")
            .skip(1)
            .zip(js.split("L("))
            .filter(|(_, before)| !before.ends_with(|c: char| c.is_ascii_alphanumeric()))
            .filter_map(|(s, _)| s.strip_prefix('\'')?.split_once('\''))
            .map(|(t, _)| t.to_string())
            .collect()
    }

    /// The texts and tooltips in a page's HTML, without its scripts.
    fn html_texts(html: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let mut skip = None;
        for part in html.split('<').skip(1) {
            let (tag, text) = part.split_once('>').unwrap_or((part, ""));
            let name = tag.split_whitespace().next().unwrap_or("");
            if let Some(end) = skip {
                if name != end {
                    continue;
                }
                skip = None;
            }
            match name {
                "script" => skip = Some("/script"),
                "style" => skip = Some("/style"),
                "noscript" => skip = Some("/noscript"),
                _ => {}
            }
            for a in ["title=\"", "placeholder=\"", "aria-label=\"", "alt=\""] {
                if let Some((_, v)) = tag.split_once(a) {
                    out.insert(v.split('"').next().unwrap().to_string());
                }
            }
            // A page with a value in the text is matched as a message.
            let t = text.split_whitespace().collect::<Vec<_>>().join(" ");
            if skip.is_none() && !t.contains("{{") {
                out.insert(t);
            }
        }
        out.retain(|t| {
            t != "cablecopy" && t.contains(|c: char| c.is_alphabetic()) && !t.contains("{{")
        });
        out
    }

    /// Every text of the pages has a Chinese one, and nothing in
    /// the list is left over from a text that has changed.
    #[test]
    fn chinese_is_complete() {
        let app = include_str!("app.html");
        let zh: serde_json::Value = serde_json::from_str(ZH).unwrap();
        let sec = |n: &str| zh[n].as_object().unwrap().clone();
        let (ui, msg) = (sec("ui"), sec("msg"));

        let mut used = script_texts(app);
        used.extend(script_texts(JS));
        for h in [app, SHARE_HTML, KEY_HTML] {
            used.extend(html_texts(h));
        }
        let missing: Vec<_> = used.iter().filter(|k| !ui.contains_key(*k)).collect();
        assert!(
            missing.is_empty(),
            "add to \"ui\" in src/web/zh.json: {missing:#?}"
        );
        let stale: Vec<_> = ui.keys().filter(|k| !used.contains(*k)).collect();
        assert!(
            stale.is_empty(),
            "not used any more, remove from \"ui\": {stale:#?}"
        );

        // Messages: each fixed part must still be somewhere in the program.
        let mut src = String::new();
        for s in [
            include_str!("app.rs"),
            include_str!("auth.rs"),
            include_str!("cabledhcp.rs"),
            include_str!("client.rs"),
            include_str!("connect.rs"),
            include_str!("dhcp.rs"),
            include_str!("dhcpcli.rs"),
            include_str!("discovery.rs"),
            include_str!("doctor.rs"),
            include_str!("dropped.rs"),
            include_str!("main.rs"),
            include_str!("netif/mod.rs"),
            include_str!("server.rs"),
            include_str!("web.rs"),
            SHARE_HTML,
            KEY_HTML,
        ] {
            // "a \<newline>   b" is "a b" in Rust.
            let mut lines = s.lines().peekable();
            while let Some(l) = lines.next() {
                match l.strip_suffix('\\') {
                    Some(l) => {
                        src.push_str(l);
                        if let Some(n) = lines.peek_mut() {
                            *n = n.trim_start();
                        }
                    }
                    None => {
                        src.push_str(l);
                        src.push('\n');
                    }
                }
            }
        }
        let src = src
            .replace("\\\"", "\"")
            .replace("<code>", "")
            .replace("</code>", "");
        let holes = |s: &str| {
            (0..10)
                .filter(|i| s.contains(&format!("{{{i}}}")))
                .collect::<Vec<u32>>()
        };
        let parts = |s: &str| {
            let mut s = s.to_string();
            for i in 0..10 {
                s = s.replace(&format!("{{{i}}}"), "\0");
            }
            s.split('\0').map(String::from).collect::<Vec<_>>()
        };
        let mut stale = Vec::new();
        for k in msg.keys() {
            assert!(parts(k).concat().len() > 1, "{k:?} matches anything");
            stale.extend(
                parts(k)
                    .into_iter()
                    .filter(|p| !src.contains(p))
                    .map(|p| (k, p)),
            );
        }
        assert!(
            stale.is_empty(),
            "\"msg\" texts not in the program any more: {stale:#?}"
        );
        for (k, v) in ui.iter().chain(&msg) {
            let v = v.as_str().unwrap();
            // A message may leave a value out (a name said twice, say).
            assert!(holes(v).iter().all(|h| holes(k).contains(h)), "{k:?}");
            assert!(msg.contains_key(k) || holes(k) == holes(v), "{k:?}");
            assert!(!v.trim().is_empty(), "{k:?}");
        }
        // The app's page puts these into HTML as they are.
        for v in ui.values() {
            assert!(!v.as_str().unwrap().contains(['<', '>', '&', '"']), "{v}");
        }
    }

    #[test]
    fn ranges() {
        use Range::*;
        let p = |h: &str| parse_range(Some(h), 1000);
        assert_eq!(parse_range(None, 1000), Full);
        assert_eq!(p("bytes=0-499"), Part(0, 499));
        assert_eq!(p("bytes=500-"), Part(500, 999));
        assert_eq!(p("bytes=-200"), Part(800, 999));
        assert_eq!(p("bytes=-5000"), Part(0, 999));
        assert_eq!(p("bytes=900-5000"), Part(900, 999));
        assert_eq!(p("bytes=999-999"), Part(999, 999));
        assert_eq!(p("bytes = 1-2"), Full); // no space allowed before '='
        assert_eq!(p("bytes=1000-"), Unsatisfiable);
        assert_eq!(p("bytes=1000-1001"), Unsatisfiable);
        assert_eq!(p("bytes=-0"), Unsatisfiable);
        assert_eq!(p("bytes=5-1"), Full); // invalid: ignored
        assert_eq!(p("bytes=0-1,5-6"), Full); // multiple: whole file
        assert_eq!(p("items=0-1"), Full);
        assert_eq!(p("bytes=a-b"), Full);
        assert_eq!(p("bytes=+1-2"), Full);
        assert_eq!(p("bytes=-"), Full);
        assert_eq!(parse_range(Some("bytes=0-"), 0), Unsatisfiable);
        assert_eq!(parse_range(Some("bytes=-1"), 0), Unsatisfiable);
    }

    #[test]
    fn progress_lines() {
        let l = progress_line(5 << 30, 20 << 30, 10.0);
        assert_eq!(
            l,
            "[######------------------]  25%  5.0 of 20.0 GiB  4.29 Gb/s  30 s left"
        );
        let l = progress_line(1 << 30, 400 << 30, 30.0);
        assert!(l.ends_with("  3 h 19 min left"), "{l}");
        assert!(progress_line(0, 0, 0.0).contains("100%"));
        assert!(progress_line(0, 5, 1.0).contains("]   0%  0.0 of 0.0 MiB"));
        assert_eq!(
            file_line(1 << 20, 4 << 20, "a/b\x1b[2J.txt"),
            "[######------------------]  25%  1.0 of 4.0 MiB  b?[2J.txt"
        );
        assert_eq!(fit("ab檔案", 5), "ab檔");
    }

    #[test]
    fn templates_and_ranges() {
        assert_eq!(
            fill("<{{A}}|{{B}}|{{C}}|{{", &[("A", "{{B}}"), ("B", "b")]),
            "<{{B}}|b|{{C}}|{{"
        );
        assert_eq!(parse_content_range("bytes 0-9/10"), Some((0, 9, 10)));
        assert_eq!(parse_content_range("bytes 5-5/6"), Some((5, 5, 6)));
        assert_eq!(parse_content_range("bytes 0-10/10"), None);
        assert_eq!(parse_content_range("bytes 3-2/10"), None);
        assert_eq!(parse_content_range("bytes */10"), None);
        assert_eq!(parse_content_range("bytes 0-1/*"), None);
        assert!(valid_id("abcdefgh12") && !valid_id("abc") && !valid_id("abcdefgh1/"));
        assert!(qr_svg("http://169.254.1.2:46704/?k=k7m2qp").starts_with("<svg"));
        assert!(preview_type("a.HTML").is_some_and(|p| p.ctype.starts_with("text/plain")));
        assert!(preview_type("a.svg").is_none() && preview_type("README").is_none());
    }

    #[test]
    fn chosen_keys() {
        assert_eq!(parse_key("Night-Owl 42").as_deref(), Ok("nightowl42"));
        assert_eq!(parse_key("2468").as_deref(), Ok("2468"));
        assert!(parse_key("abc").is_err());
        assert!(parse_key("no/slashes").is_err());
        assert!(parse_key("x".repeat(21).as_str()).is_err());
    }

    /// Over a cable no key is asked, by IPv4 or by IPv6 (a `.local` name
    /// may resolve to either).
    #[test]
    fn cable_needs_no_key() {
        use crate::netif::{IfAddr, Iface, Kind};
        let srv = WebServer::new(WebConfig {
            roots: vec![],
            upload_dir: None,
            key: "4071".into(),
            open_on_cable: true,
            apps: vec![],
            from_app: false,
            on_exist: OnExist::Rename,
            log: Arc::new(|_| {}),
        })
        .unwrap();
        let mut i = Iface::new("cable");
        i.kind = Kind::Direct;
        i.addrs = ["169.254.1.2", "fe80::1"]
            .iter()
            .map(|a| IfAddr {
                ip: a.parse().unwrap(),
                prefix: 16,
            })
            .collect();
        *srv.ifaces.lock().unwrap() = Some((Instant::now(), vec![i]));
        let open = |host: &str, peer: &str, local: &str| {
            let raw = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
            let req = read_request(&mut raw.as_bytes()).unwrap().unwrap();
            srv.open_to(&req, peer, Some(local.parse().unwrap()))
        };
        assert!(open("pc.local", "169.254.9.9", "169.254.1.2"));
        assert!(open("pc.local", "fe80::9", "fe80::1"));
        assert!(!open("evil.com", "fe80::9", "fe80::1"));
        assert!(!open("pc.local", "fd00::9", "fe80::1"));
        assert!(!open("pc.local", "10.0.0.9", "169.254.1.2"));
        // An address of `web --dhcp`: only if confirmed, and only for the
        // computer at the other end.
        for confirmed in [false, true] {
            let mut g = srv.ifaces.lock().unwrap();
            let i = &mut g.as_mut().unwrap().1[0];
            let ip: std::net::Ipv4Addr = "192.168.67.1".parse().unwrap();
            i.addrs = vec![IfAddr {
                ip: ip.into(),
                prefix: 30,
            }];
            i.cable_ip = confirmed.then_some(ip);
            drop(g);
            let ours = "192.168.67.1";
            assert_eq!(open(ours, "192.168.67.2", ours), confirmed);
            assert!(!open(ours, "192.168.1.9", ours));
            assert!(!open("evil.com", "192.168.67.2", ours));
        }
    }

    #[test]
    fn hosts_that_need_no_key() {
        for h in [
            "169.254.1.2",
            "169.254.1.2:46704",
            "Laptop.local",
            "laptop.local.:46704",
        ] {
            assert!(local_host(h), "{h}");
        }
        for h in [
            "",
            "evil.com",
            "evil.com:80",
            "a.b.local",
            ".local",
            "1.2.3.4.evil.com",
        ] {
            assert!(!local_host(h), "{h}");
        }
    }

    #[test]
    fn keys() {
        for _ in 0..200 {
            let k = new_key();
            assert_eq!(k.len(), KEY_LEN);
            assert!(k.bytes().all(|c| c.is_ascii_digit()), "{k}");
            assert!(key_matches(&k, &k));
            assert!(key_matches(&k.to_uppercase(), &k));
            assert!(key_matches(&format!(" {}-{} ", &k[..2], &k[2..]), &k));
        }
        assert!(!key_matches("k7m2qq", "k7m2qp"));
        assert!(!key_matches("k7m2q", "k7m2qp"));
        assert!(!key_matches("k7m2qpp", "k7m2qp"));
        assert!(!key_matches("", "k7m2qp"));
        assert!(!key_matches("", ""));
        let ks: HashSet<String> = (0..50).map(|_| new_key()).collect();
        assert!(ks.len() > 45, "keys should differ");
    }

    #[test]
    fn encodings() {
        assert_eq!(pct_encode("a b/ü.txt"), "a%20b%2F%C3%BC.txt");
        assert_eq!(
            pct_decode("a%20b%2F%C3%BC.txt", false).unwrap(),
            "a b/ü.txt"
        );
        assert_eq!(pct_decode("a+b", true).unwrap(), "a b");
        assert_eq!(pct_decode("a+b", false).unwrap(), "a+b");
        assert!(pct_decode("%zz", false).is_none());
        assert!(pct_decode("%C3", false).is_none());
        assert!(pct_decode("%4", false).is_none());
        assert_eq!(
            content_disposition("résumé \"v2\".pdf"),
            "attachment; filename=\"r_sum_ _v2_.pdf\"; filename*=UTF-8''r%C3%A9sum%C3%A9%20%22v2%22.pdf"
        );
        assert_eq!(http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(http_date(1_797_417_042), "Wed, 16 Dec 2026 10:30:42 GMT");
        assert_eq!(
            html_escape("<a href=\"x\">&'"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;"
        );
    }

    #[test]
    fn requests() {
        let raw = b"\r\nGET /b/My%20Files/x?k=ab+c&z HTTP/1.1\r\nHost: h\r\nCookie: a=1; cablecopy_session=tok\r\n\r\nPUT /upload HTTP/1.0\r\n\r\n";
        let mut r = io::BufReader::new(&raw[..]);
        let q = read_request(&mut r).unwrap().unwrap();
        assert_eq!(
            (q.method.as_str(), q.path.as_str()),
            ("GET", "/b/My%20Files/x")
        );
        assert_eq!(q.q("k"), Some("ab c"));
        assert_eq!(q.q("z"), Some(""));
        assert_eq!(q.cookie("cablecopy_session"), Some("tok"));
        assert_eq!(q.header("HOST"), Some("h"));
        assert!(q.keep_alive);
        let q2 = read_request(&mut r).unwrap().unwrap();
        assert!(!q2.keep_alive);
        assert!(read_request(&mut r).unwrap().is_none());
    }

    #[test]
    fn app_names() {
        assert_eq!(app_label("cablecopy-windows-amd64.exe"), "Windows (x64)");
        assert_eq!(app_label("cablecopy-darwin-arm64"), "macOS (Apple silicon)");
        let d = tempfile::TempDir::new().unwrap();
        let bin = d.path().join("bin");
        fs::create_dir_all(bin.join("dist")).unwrap();
        fs::write(bin.join("cablecopy"), b"x").unwrap();
        for n in [
            "cablecopy-prev-20261216.exe",
            "cablecopy-prev-1",
            "dist/cablecopy-windows-amd64.exe.cablecopy-part-1",
            "dist/cablecopy-windows-amd64-old.exe",
            "dist/notes.txt",
            "dist/cablecopy-windows-amd64.exe",
            "dist/cablecopy-linux-arm64",
        ] {
            fs::write(bin.join(n), b"x").unwrap();
        }
        let own = own_app_name();
        // Pretend our own release name is also in dist: the running
        // executable wins.
        fs::write(bin.join("dist").join(&own), b"dist copy").unwrap();
        let apps = find_apps(&bin.join("cablecopy"));
        let names: Vec<&str> = apps.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(apps[0], (own.clone(), bin.join("cablecopy")));
        assert!(names.contains(&"cablecopy-windows-amd64.exe"), "{names:?}");
        assert!(names.contains(&"cablecopy-linux-arm64"), "{names:?}");
        assert!(
            names.iter().all(|n| APP_NAMES.contains(n)),
            "unexpected names: {names:?}"
        );
        let mut uniq = names.clone();
        uniq.sort();
        uniq.dedup();
        assert_eq!(uniq.len(), names.len(), "{names:?}");
        assert_eq!(
            app_run("cablecopy-windows-amd64.exe"),
            r"cd ~\Downloads; .\cablecopy-windows-amd64.exe"
        );
        assert!(app_run("cablecopy-darwin-arm64").ends_with("&& ./cablecopy-darwin-arm64"));
    }
}
