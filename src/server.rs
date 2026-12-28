// SPDX-License-Identifier: GPL-3.0-or-later
//! The receiver.
//!
//! Incoming files are written to temp files in a staging folder
//! (`<dir>/.cablecopy-partial`) and moved into place once verified, so an
//! interrupted transfer leaves nothing half-written in the destination tree.
//!
//! Resume: a temp file is named after its manifest entry (path, size,
//! mtime, chunk size). When a transfer is cut off, each partly received
//! file keeps its temp file plus a sidecar (`<name>.json`) listing the
//! chunks written and their hashes. Sending the same thing again finds
//! them; the receiver lists those chunks in `Accept::have`, and the sender
//! checks them against its own data and sends only what is missing or
//! differs. Partial files expire after [`PARTIAL_TTL`].

use crate::auth::{pair_server, Auth, Conn, PeerRec, ServerHandshake};
use crate::plan::{chunk_len, file_digest, num_chunks, plan, WorkItem};
use crate::proto::{self, *};
use crate::sanitize::safe_join;
use crate::util::{
    free_space, gbps, hide_path, hostname, human_bytes, keepalive, par_for, random_bytes,
    read_full_at, size_file, tune_stream, write_all_at,
};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use xxhash_rust::xxh3::{xxh3_128, xxh3_64};

/// Threads creating / renaming / hashing files in parallel.
const FILE_OP_THREADS: usize = 8;
/// Threads looking up and moving finished files. Moving into place can
/// wait on the virus scanner (Windows), so this is more than the CPUs.
const FINALIZE_THREADS: usize = if cfg!(windows) { 32 } else { 16 };
/// File writers behind each data connection.
const WRITERS_PER_CONN: usize = 4;

/// Reported in hellos and beacons.
pub const APP_VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "-poc");
/// The git commit this build is from (`-dirty` with uncommitted changes).
pub const GIT_COMMIT: &str = env!("CABLECOPY_COMMIT");
/// `cablecopy --version`: the version and the commit.
pub const LONG_VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    "-poc (commit ",
    env!("CABLECOPY_COMMIT"),
    ")"
);

/// Staging folder for incoming files, inside the destination directory.
pub const PARTIAL_DIR: &str = ".cablecopy-partial";
/// The staging folders of the former names: their partial files are moved
/// into [`PARTIAL_DIR`] so they resume.
pub const OLD_PARTIAL_DIRS: [&str; 2] = [".usb4xfer-partial", ".tbxfer-partial"];

/// Whether a top-level name in a receive folder is a staging folder.
pub fn is_partial_dir(name: &str) -> bool {
    name.eq_ignore_ascii_case(PARTIAL_DIR)
        || OLD_PARTIAL_DIRS
            .iter()
            .any(|o| name.eq_ignore_ascii_case(o))
}

/// Move the partial files of the staging folders of former names in `dir`
/// into `stage` (unless a file of the same name is there already) and
/// remove each old folder that this empties. Returns how many files were
/// moved.
fn adopt_old_partials(dir: &Path, stage: &Path) -> usize {
    let mut n = 0;
    for name in OLD_PARTIAL_DIRS {
        let old = dir.join(name);
        let Ok(rd) = fs::read_dir(&old) else {
            continue;
        };
        if !stage.exists() && fs::rename(&old, stage).is_ok() {
            n += fs::read_dir(stage).map_or(0, |r| r.count());
            continue;
        }
        let _ = fs::create_dir_all(stage);
        for e in rd.flatten() {
            let to = stage.join(e.file_name());
            if !to.exists() && fs::rename(e.path(), &to).is_ok() {
                n += 1;
            }
        }
        let _ = fs::remove_dir(&old); // only if empty
    }
    n
}
/// Partial files of interrupted transfers are deleted after this long.
pub const PARTIAL_TTL: Duration = Duration::from_secs(24 * 3600);
/// How long a new session waits for an older one holding the same files
/// (the same sender retrying after a cut) to stop.
const TAKEOVER_WAIT: Duration = Duration::from_secs(10);
/// How often a running transfer saves its resume sidecars.
const CHECKPOINT_EVERY: Duration = Duration::from_secs(5);

pub type Logger = Arc<dyn Fn(String) + Send + Sync>;

/// What to do when something with the same name is already at the destination.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum OnExist {
    /// Keep both: a folder that exists is saved as "name (1)", a file as
    /// "name (1).ext". Only the top-level item is renamed.
    #[default]
    Rename,
    /// Leave files that are identical (same size, time and content) alone;
    /// merge folders; save files that differ as "name (1).ext".
    Skip,
    /// Merge folders and replace files.
    Overwrite,
}

impl OnExist {
    pub fn as_str(self) -> &'static str {
        match self {
            OnExist::Rename => "rename",
            OnExist::Skip => "skip",
            OnExist::Overwrite => "overwrite",
        }
    }

    pub fn parse(s: &str) -> Option<OnExist> {
        match s {
            "rename" => Some(OnExist::Rename),
            "skip" => Some(OnExist::Skip),
            "overwrite" => Some(OnExist::Overwrite),
            _ => None,
        }
    }
}

impl std::fmt::Display for OnExist {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which `send --on-exist` requests a receiver takes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum SenderOnExist {
    /// rename and skip (they never replace a file); overwrite only if this
    /// receiver's own setting is overwrite
    #[default]
    Safe,
    /// Any, overwrite included
    All,
    /// None: every transfer uses this receiver's setting
    Never,
}

pub struct ServerConfig {
    /// Destination directory.
    pub dir: PathBuf,
    pub on_exist: OnExist,
    pub log: Logger,
    /// This machine's identity and paired peers. `None`: no authentication
    /// at all (as before pairing existed).
    pub auth: Option<Arc<Auth>>,
    /// Also accept senders that do not authenticate (`serve --open`).
    pub open: bool,
    /// Which `--on-exist` requests from senders to take.
    pub sender_on_exist: SenderOnExist,
}

impl ServerConfig {
    /// No authentication, rename on collisions.
    pub fn new(dir: impl Into<PathBuf>, log: Logger) -> ServerConfig {
        ServerConfig {
            dir: dir.into(),
            on_exist: OnExist::Rename,
            log,
            auth: None,
            open: true,
            sender_on_exist: SenderOnExist::Safe,
        }
    }
}

/// An open pairing window (`cablecopy pair` / `serve --pair`).
struct PairWindow {
    code: String,
    until: Instant,
    fails: u32,
    done: mpsc::Sender<Result<PeerRec, String>>,
}

/// Wrong codes before a pairing window closes.
const PAIR_MAX_FAILS: u32 = 3;

pub struct Server {
    dir: PathBuf,
    stage: PathBuf,
    on_exist: OnExist,
    sender_on_exist: SenderOnExist,
    log: Logger,
    hostname: String,
    sessions: Mutex<HashMap<SessionId, Arc<Session>>>,
    /// Staging names in use by running sessions, and which session.
    active: Mutex<HashMap<String, SessionId>>,
    /// Last expiry sweep of the staging folder.
    last_sweep: Mutex<Option<Instant>>,
    auth: Option<Arc<Auth>>,
    open: bool,
    pairing: Mutex<Option<PairWindow>>,
}

/// What an interrupted transfer leaves next to a partial temp file.
#[derive(serde::Serialize, serde::Deserialize)]
struct Sidecar {
    path: String,
    size: u64,
    mtime: i64,
    chunk_size: u64,
    /// Chunks written, and the xxh3-64 of each.
    chunks: Vec<u32>,
    hashes: Vec<u64>,
}

/// Receiver-side state of one manifest entry.
struct RxFile {
    entry: Entry,
    n_chunks: usize,
    /// The temp file has this entry's own name and can be resumed.
    resumable: bool,
    st: Mutex<RxState>,
}

struct RxState {
    /// Open while chunks are being written; shared so writers do not hold
    /// the state lock during the write itself.
    file: Option<Arc<File>>,
    /// Chunks received in this session (written or being written).
    got: Vec<bool>,
    /// Chunks already in the temp file when the session started (resume).
    /// The sender may send them again if its copy differs.
    have: Vec<bool>,
    /// Chunks whose data is in the temp file (resumed or written now).
    written: Vec<bool>,
    hashes: Vec<u64>,
    /// Chunks neither in `have` nor written yet.
    missing: usize,
    /// Chunks received in this session.
    received: usize,
    /// Chunk writes in progress.
    inflight: usize,
    write_err: Option<String>,
    /// Temp file that exists and is ours; `None` before it is created,
    /// once renamed, and for directories / bench.
    tmp: Option<PathBuf>,
    /// Where the temp file goes. Files without a preallocated temp file are
    /// created there when their first chunk arrives.
    tmp_name: PathBuf,
    /// Destination as named in the manifest (before any renaming).
    final_path: PathBuf,
    /// `--on-exist skip`: an existing file of the same size and time, whose
    /// chunk hashes are in `hashes`. If the sender sends nothing for it, it
    /// is identical and stays as it is.
    existing: Option<PathBuf>,
    /// The session was cleaned up: no more files may be created.
    closed: bool,
    /// Mode and times were set through the open handle.
    meta_done: bool,
}

struct SyncState {
    ended: usize,
    last_end: Option<Instant>,
    first_err: Option<String>,
}

struct Session {
    m: Manifest,
    /// What to do with names already at the destination (the receiver's
    /// setting, or what the sender asked for).
    on_exist: OnExist,
    files: Vec<RxFile>,
    /// Top-level folder -> the name it is saved under (with --on-exist
    /// rename, "photos" -> "photos (1)" if "photos" exists). Claimed when
    /// the transfer starts.
    tops: HashMap<String, String>,
    /// Folders this session created, parents first; the empty ones are
    /// removed again if the transfer fails.
    made_dirs: Mutex<Vec<PathBuf>>,
    /// The transfer finished and its files are in place.
    succeeded: AtomicBool,
    /// [`Session::abort`] was called. On Windows, shutting a socket down
    /// does not wake a thread blocked reading it, so the control
    /// connection also polls this.
    aborted: AtomicBool,
    /// Staging names this session holds in [`Server::active`].
    names: Vec<String>,
    /// Interrupted before the sender's Done: keep partial files to resume.
    keep_partials: AtomicBool,
    /// Control and data sockets, to stop the session from outside.
    socks: Mutex<Vec<TcpStream>>,
    /// Who opened the session (hex id) and whether it is encrypted; data
    /// connections must match.
    peer_id: Mutex<Option<String>>,
    encrypted: AtomicBool,
    /// Reverse bench: work items the data connections send, the next one
    /// to take, and the payload.
    rev_items: Vec<WorkItem>,
    rev_next: AtomicUsize,
    rev_payload: Vec<u8>,
    bytes: AtomicU64,
    started: Mutex<Option<Instant>>,
    sync: Mutex<SyncState>,
    cond: Condvar,
}

impl Session {
    /// Remove temp files that were not moved into place, or, if the
    /// transfer was cut off, keep them with a sidecar for resuming.
    fn cleanup(&self, srv: &Server) {
        let keep = self.keep_partials.load(Ordering::SeqCst) && !self.m.bench;
        let (mut kept, mut kept_bytes) = (0usize, 0u64);
        for f in &self.files {
            let mut st = f.st.lock().unwrap();
            st.closed = true;
            st.file = None;
            let Some(t) = st.tmp.take() else { continue };
            if keep && f.resumable {
                if let Some(b) = self.save_sidecar(f, &st, &t) {
                    kept += 1;
                    kept_bytes += b;
                    continue;
                }
            }
            let _ = fs::remove_file(&t);
            let _ = fs::remove_file(t.with_extension("json"));
        }
        if kept > 0 {
            srv.log(format!(
                "  kept {kept} partly received file(s), {}, to resume (send the same again within 24 h)",
                human_bytes(kept_bytes)
            ));
        }
        if !self.succeeded.load(Ordering::SeqCst) {
            for d in self.made_dirs.lock().unwrap().iter().rev() {
                let _ = fs::remove_dir(d); // only if empty
            }
        }
        let mut active = srv.active.lock().unwrap();
        for n in &self.names {
            active.remove(n);
        }
        if active.is_empty() {
            // Leave no empty `.cablecopy-partial` behind (only if empty: kept
            // partial files stay). New sessions claim names, under this
            // lock, before they create the folder again.
            let _ = fs::remove_dir(&srv.stage);
        }
    }

    /// Write the sidecar of a partly received file. Returns the bytes it
    /// lists, or `None` if nothing was written yet (or saving failed).
    fn save_sidecar(&self, f: &RxFile, st: &RxState, tmp: &Path) -> Option<u64> {
        let chunks: Vec<u32> = (0..f.n_chunks as u32)
            .filter(|&c| st.written[c as usize])
            .collect();
        if chunks.is_empty() {
            return None;
        }
        let sc = Sidecar {
            path: f.entry.path.clone(),
            size: f.entry.size,
            mtime: f.entry.mtime,
            chunk_size: self.m.chunk_size,
            hashes: chunks.iter().map(|&c| st.hashes[c as usize]).collect(),
            chunks,
        };
        // Write and rename, so a crash never leaves half a sidecar.
        let side = tmp.with_extension("json");
        let new = tmp.with_extension("json-new");
        fs::write(&new, serde_json::to_vec(&sc).ok()?).ok()?;
        fs::rename(&new, &side).ok()?;
        Some(
            sc.chunks
                .iter()
                .map(|&c| chunk_len(sc.size, sc.chunk_size, c as usize))
                .sum(),
        )
    }

    /// While receiving: save sidecars of files in progress, so even a
    /// receiver that is killed (Ctrl-C, crash) can resume. Resuming
    /// re-hashes the listed chunks, so a sidecar slightly ahead of or behind
    /// the data is harmless.
    fn checkpoint(&self) {
        for f in self.files.iter().filter(|f| f.resumable) {
            let st = f.st.lock().unwrap();
            if st.closed || st.missing == 0 {
                continue;
            }
            if let Some(t) = st.tmp.clone() {
                self.save_sidecar(f, &st, &t);
            }
        }
    }

    /// Stop the session: its connections fail and it cleans up.
    fn abort(&self) {
        self.aborted.store(true, Ordering::SeqCst);
        for s in self.socks.lock().unwrap().iter() {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    }
}

/// Load the sidecar of a partial temp file if it matches `e`.
fn load_partial(tmp: &Path, e: &Entry, cs: u64) -> Option<Sidecar> {
    let side = tmp.with_extension("json");
    let sc: Sidecar = serde_json::from_slice(&fs::read(&side).ok()?).ok()?;
    let n = num_chunks(e.size, cs);
    let ok = sc.path == e.path
        && sc.size == e.size
        && sc.mtime == e.mtime
        && sc.chunk_size == cs
        && sc.chunks.len() == sc.hashes.len()
        && sc.chunks.iter().all(|&c| (c as usize) < n)
        && fs::metadata(tmp).is_ok_and(|m| m.is_file() && m.len() == e.size);
    ok.then_some(sc)
}

/// Staging name of a manifest entry: the same entry (path, size, time) sent
/// with the same chunk size always gets the same name.
fn stage_name(e: &Entry, chunk_size: u64) -> String {
    let k = format!("{}\0{}\0{}\0{}", e.path, e.size, e.mtime, chunk_size);
    format!("{:032x}", xxh3_128(k.as_bytes()))
}

/// First path segment of a manifest path.
fn top_of(path: &str) -> &str {
    path.split('/').next().unwrap_or(path)
}

/// Hash `path` chunk by chunk, as the sender does.
fn chunk_hashes(path: &Path, size: u64, cs: u64) -> io::Result<Vec<u64>> {
    let f = File::open(path)?;
    let n = num_chunks(size, cs);
    let mut buf = vec![0u8; cs.min(size) as usize];
    let mut out = Vec::with_capacity(n);
    for c in 0..n {
        let len = chunk_len(size, cs, c) as usize;
        let got = read_full_at(&f, &mut buf[..len], c as u64 * cs)?;
        if got != len {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        out.push(xxh3_64(&buf[..len]));
    }
    Ok(out)
}

fn mtime_nanos(md: &fs::Metadata) -> Option<i64> {
    let t = md.modified().ok()?;
    Some(match t.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i64,
        Err(e) => -(e.duration().as_nanos() as i64),
    })
}

/// Same size and modification time (within 2 s: FAT keeps 2 s, NTFS 100 ns).
fn same_size_time(md: &fs::Metadata, e: &Entry) -> bool {
    md.is_file()
        && md.len() == e.size
        && mtime_nanos(md).is_some_and(|t| (t - e.mtime).abs() <= 2_000_000_000)
}

/// `a` and `b` have the same contents.
pub fn same_contents(a: &Path, b: &Path) -> io::Result<bool> {
    let (fa, fb) = (File::open(a)?, File::open(b)?);
    let (la, lb) = (fa.metadata()?.len(), fb.metadata()?.len());
    if la != lb {
        return Ok(false);
    }
    let mut ba = vec![0u8; 4 << 20];
    let mut bb = vec![0u8; 4 << 20];
    let mut off = 0u64;
    while off < la {
        let n = ((la - off) as usize).min(ba.len());
        if read_full_at(&fa, &mut ba[..n], off)? != n || read_full_at(&fb, &mut bb[..n], off)? != n
        {
            return Ok(false);
        }
        if xxh3_64(&ba[..n]) != xxh3_64(&bb[..n]) {
            return Ok(false);
        }
        off += n as u64;
    }
    Ok(true)
}

/// Create `dir/name`, or `dir/name (1)`, `dir/name (2)`, ... if taken.
/// Wait until `c` has something to read (or is closed), checking `stop`
/// twice a second.
fn wait_readable(c: &Conn, stop: &AtomicBool) -> io::Result<()> {
    if c.buffered() {
        return Ok(());
    }
    let mut b = [0u8; 1];
    let r = loop {
        if stop.load(Ordering::SeqCst) {
            break Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "stopped: the same sender started again",
            ));
        }
        let _ = c.tcp.set_read_timeout(Some(Duration::from_millis(500)));
        match c.tcp.peek(&mut b) {
            Ok(_) => break Ok(()), // data, or closed: the read says which
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(e) => break Err(e),
        }
    };
    let _ = c.tcp.set_read_timeout(None);
    r
}

/// Close a connection we just sent an error on, after the peer has read it.
/// The peer may still be sending (its first message, a manifest): closing
/// a socket with unread data makes Windows (and Linux) send a reset, and
/// the peer then sees "connection aborted" instead of our message. So stop
/// sending, and read and drop what comes until the peer closes too (or a
/// second passes).
fn close_after_error(c: TcpStream) {
    let _ = c.shutdown(std::net::Shutdown::Write);
    let _ = c.set_read_timeout(Some(Duration::from_secs(1)));
    let mut buf = [0u8; 16 << 10];
    let mut total = 0usize;
    let mut r = &c;
    while total < 4 << 20 {
        match io::Read::read(&mut r, &mut buf) {
            Ok(n) if n > 0 => total += n,
            _ => break,
        }
    }
}

/// Create `p` and any missing parents, recording the folders created
/// (parents first).
fn make_dirs(p: &Path, made: &mut Vec<PathBuf>) -> io::Result<()> {
    let mut missing = Vec::new();
    let mut cur = Some(p);
    while let Some(d) = cur {
        if fs::symlink_metadata(d).is_ok() {
            break;
        }
        missing.push(d.to_path_buf());
        cur = d.parent();
    }
    for d in missing.into_iter().rev() {
        match fs::create_dir(&d) {
            Ok(()) => made.push(d),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Creating the folder claims the name, so two transfers never share one.
pub fn claim_dir(dir: &Path, name: &str) -> io::Result<String> {
    for i in 0u32.. {
        let n = if i == 0 {
            name.to_string()
        } else {
            format!("{name} ({i})")
        };
        match fs::create_dir(dir.join(&n)) {
            Ok(()) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

impl Server {
    pub fn new(cfg: ServerConfig) -> io::Result<Arc<Server>> {
        fs::create_dir_all(&cfg.dir)?;
        let dir = fs::canonicalize(&cfg.dir)?;
        // canonicalize gives \\?\C:\... on Windows; that is fine for file ops.
        let stage = dir.join(PARTIAL_DIR);
        let adopted = adopt_old_partials(&dir, &stage);
        if adopted > 0 {
            hide_path(&stage);
            (cfg.log)(format!(
                "moved {adopted} partly received file(s) of a former version to {PARTIAL_DIR}"
            ));
        }
        Ok(Arc::new(Server {
            dir,
            stage,
            on_exist: cfg.on_exist,
            sender_on_exist: cfg.sender_on_exist,
            log: cfg.log,
            hostname: hostname(),
            sessions: Mutex::new(HashMap::new()),
            active: Mutex::new(HashMap::new()),
            last_sweep: Mutex::new(None),
            auth: cfg.auth,
            open: cfg.open,
            pairing: Mutex::new(None),
        }))
    }

    /// Delete partial files (and sidecars) in the staging folder not
    /// touched for `ttl`, except those of running sessions. Returns how many
    /// files were removed.
    pub fn expire_partials(&self, ttl: Duration) -> usize {
        let Ok(rd) = fs::read_dir(&self.stage) else {
            return 0;
        };
        let active: HashSet<String> = self.active.lock().unwrap().keys().cloned().collect();
        let mut n = 0;
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let stem = name.split('.').next().unwrap_or("");
            if active.contains(stem) {
                continue;
            }
            let old = e
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age >= ttl);
            if old && fs::remove_file(e.path()).is_ok() {
                n += 1;
            }
        }
        n
    }

    /// [`Self::expire_partials`] with [`PARTIAL_TTL`], at most every 10 minutes.
    fn sweep(&self) {
        {
            let mut last = self.last_sweep.lock().unwrap();
            if last.is_some_and(|t| t.elapsed() < Duration::from_secs(600)) {
                return;
            }
            *last = Some(Instant::now());
        }
        let n = self.expire_partials(PARTIAL_TTL);
        if n > 0 {
            self.log(format!("removed {n} partial file(s) older than 24 h"));
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Accept one pairing with `code` for `window`. The receiver gets the
    /// new peer, or an error once the window closes (time, wrong codes).
    pub fn start_pairing(
        &self,
        code: &str,
        window: Duration,
    ) -> mpsc::Receiver<Result<PeerRec, String>> {
        let (tx, rx) = mpsc::channel();
        *self.pairing.lock().unwrap() = Some(PairWindow {
            code: code.to_string(),
            until: Instant::now() + window,
            fails: 0,
            done: tx,
        });
        rx
    }

    fn handle_pair(&self, mut c: TcpStream, peer: &str) {
        let Some(auth) = &self.auth else {
            send_error(&mut c, "this receiver does not support pairing");
            return close_after_error(c);
        };
        let code = {
            let mut p = self.pairing.lock().unwrap();
            match &*p {
                Some(w) if w.until > Instant::now() => w.code.clone(),
                Some(w) => {
                    let _ = w.done.send(Err("pairing timed out".into()));
                    *p = None;
                    String::new()
                }
                None => String::new(),
            }
        };
        let not_waiting = || {
            format!(
                "{} is not waiting to pair: run `cablecopy pair` there first (it shows the code to type here)",
                self.hostname
            )
        };
        if code.is_empty() {
            send_error(&mut c, &not_waiting());
            return close_after_error(c);
        }
        // The window is checked again, under its lock, when a guess is
        // judged: other connections may have used up the guesses, or paired,
        // since this one started. A right guess takes the window.
        let mut won = None;
        let r = pair_server(&mut c, auth, &code, &self.hostname, |ok| {
            let mut p = self.pairing.lock().unwrap();
            let Some(mut w) = p.take_if(|w| w.code == code && w.until > Instant::now()) else {
                return Err(not_waiting());
            };
            if ok {
                won = Some(w);
                return Ok(());
            }
            w.fails += 1;
            if w.fails >= PAIR_MAX_FAILS {
                let _ = w.done.send(Err(format!(
                    "{PAIR_MAX_FAILS} wrong codes: pairing stopped (run it again for a new code)"
                )));
            } else {
                *p = Some(w);
            }
            Ok(())
        });
        match r {
            Ok(rec) => {
                self.log(format!(
                    "{peer}: paired with {} (key {})",
                    rec.name,
                    crate::auth::fingerprint(&rec.id_bytes().unwrap_or_default())
                ));
                if let Some(w) = won {
                    let _ = w.done.send(Ok(rec));
                }
            }
            Err(msg) => {
                self.log(format!("{peer}: {msg}"));
                // The right code, but the connection broke: let it try again.
                if let Some(w) = won {
                    self.pairing.lock().unwrap().get_or_insert(w);
                }
            }
        }
    }

    /// After the HelloAck: run the sender's side of the handshake, or let
    /// an unauthenticated sender through if we are open.
    fn authenticate(
        &self,
        mut c: TcpStream,
        h: &Hello,
        hs: Option<ServerHandshake>,
        peer: &str,
    ) -> Option<Conn> {
        let (Some(auth), Some(hs)) = (&self.auth, hs) else {
            return Some(Conn::plain(c));
        };
        let refuse = |mut c: TcpStream, why: &str| {
            send_error(&mut c, why);
            self.log(format!("{peer}: refused: {why}"));
            close_after_error(c);
        };
        let mut t = [0u8; 1];
        let typ = match c.peek(&mut t) {
            Ok(1) => t[0],
            _ => return None,
        };
        match typ {
            FRAME_AUTH => {
                let m: crate::auth::AuthMsg = match read_json_max(&mut c, FRAME_AUTH, MAX_AUTH_LEN)
                {
                    Ok(m) => m,
                    Err(e) => {
                        self.log(format!("{peer}: handshake: {e}"));
                        return None;
                    }
                };
                match hs.finish(auth, h, &m) {
                    Ok((p, ok, keys)) => {
                        write_json(&mut c, FRAME_AUTH_OK, &ok).ok()?;
                        Some(Conn::new(c, keys, Some(p)))
                    }
                    Err(e) => {
                        refuse(c, &e);
                        None
                    }
                }
            }
            FRAME_NOAUTH => {
                proto::read_frame(&mut c, 0).ok()?;
                if self.open {
                    Some(Conn::plain(c))
                } else {
                    refuse(
                        c,
                        &format!(
                            "{} only accepts paired senders: run `cablecopy pair` there and `cablecopy pair --to ...` here",
                            self.hostname
                        ),
                    );
                    None
                }
            }
            _ if self.open => Some(Conn::plain(c)), // a sender from before pairing
            _ => {
                refuse(
                    c,
                    &format!(
                        "{} only accepts paired senders: update cablecopy on this machine, then run `cablecopy pair` there and `cablecopy pair --to ...` here",
                        self.hostname
                    ),
                );
                None
            }
        }
    }

    /// Bytes the running transfers have written to disk so far.
    #[cfg(test)]
    pub(crate) fn written(&self) -> u64 {
        let ss = self.sessions.lock().unwrap();
        ss.values().map(|s| s.bytes.load(Ordering::Relaxed)).sum()
    }

    /// Transfers being received.
    pub fn running(&self) -> usize {
        self.sessions.lock().unwrap().len()
    }

    /// The staging folder for incoming files.
    pub fn stage_dir(&self) -> &Path {
        &self.stage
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

    /// Serve one connection.
    pub fn handle_conn(self: Arc<Self>, mut c: TcpStream) {
        crate::connect::keep_from_children(&c);
        let peer = c.peer_addr().map(|a| a.to_string()).unwrap_or_default();
        tune_stream(&c);
        let _ = c.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = c.set_write_timeout(Some(Duration::from_secs(15)));
        let h = match read_hello(&mut c) {
            Ok(h) => h,
            Err(e) => {
                self.log(format!("{peer}: bad hello: {e}"));
                return;
            }
        };
        if h.version != VERSION {
            send_error(
                &mut c,
                &format!(
                    "protocol version {} not supported (want {VERSION})",
                    h.version
                ),
            );
            return;
        }
        let hs = self
            .auth
            .as_ref()
            .map(|a| ServerHandshake::new(a, self.open));
        let mut features = vec![
            FEATURE_REVERSE.into(),
            FEATURE_HAVE.into(),
            FEATURE_ON_EXIST.into(),
        ];
        if self.auth.is_some() {
            features.push(FEATURE_PAIR.into());
        }
        let ack = HelloAck {
            version: VERSION,
            hostname: self.hostname.clone(),
            os: std::env::consts::OS.into(),
            app: APP_VERSION.into(),
            features,
            auth: hs.as_ref().map(|(_, o)| o.clone()),
        };
        if write_json(&mut c, FRAME_HELLO_ACK, &ack).is_err() {
            return;
        }
        if h.role == ROLE_PAIR {
            let _ = c.set_read_timeout(Some(Duration::from_secs(60)));
            return self.handle_pair(c, &peer);
        }
        if h.role != ROLE_CONTROL && h.role != ROLE_DATA {
            return send_error(&mut c, "unknown role");
        }
        let Some(c) = self.authenticate(c, &h, hs.map(|(s, _)| s), &peer) else {
            return;
        };
        match h.role {
            ROLE_CONTROL => self.handle_control(c, &peer, h.session),
            _ => {
                let _ = c.tcp.set_read_timeout(None);
                let _ = c.tcp.set_write_timeout(None);
                self.handle_data(c, h.session)
            }
        }
    }

    fn handle_control(&self, mut c: Conn, peer: &str, id: SessionId) {
        let m: Manifest = match read_json(&mut c, FRAME_MANIFEST) {
            Ok(m) => m,
            Err(e) => {
                self.log(format!("{peer}: manifest: {e}"));
                return;
            }
        };
        if m.chunk_size < 64 << 10 || m.chunk_size > MAX_CHUNK_LEN {
            send_error(&mut c, &format!("chunk size {} out of range", m.chunk_size));
            return;
        }
        let t_prep = Instant::now();
        let (ss, have) = match self.prepare(m, id) {
            Ok((s, h)) => (Arc::new(s), h),
            Err(e) => {
                self.log(format!("{peer}: refused transfer: {e}"));
                let _ = write_json(
                    &mut c,
                    FRAME_ACCEPT,
                    &Accept {
                        ok: false,
                        reason: e,
                        ..Default::default()
                    },
                );
                return;
            }
        };
        {
            let mut sessions = self.sessions.lock().unwrap();
            if sessions.contains_key(&id) {
                drop(sessions);
                ss.cleanup(self);
                send_error(&mut c, "duplicate session id");
                return;
            }
            sessions.insert(id, Arc::clone(&ss));
        }
        if let Ok(s) = c.tcp.try_clone() {
            ss.socks.lock().unwrap().push(s);
        }
        keepalive(&c.tcp);
        *ss.peer_id.lock().unwrap() = c.peer.as_ref().map(|p| p.id.clone());
        ss.encrypted.store(c.encrypted(), Ordering::SeqCst);
        let who = match &c.peer {
            Some(p) if c.encrypted() => format!(" from {} (paired, encrypted)", p.name),
            Some(p) => format!(" from {} (paired)", p.name),
            None if self.auth.is_some() => " (not authenticated: --open)".to_string(),
            None => String::new(),
        };
        // Remove the session and any temp files that were not renamed, however
        // this function returns.
        struct Guard<'a>(&'a Server, SessionId, Arc<Session>);
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                self.0.sessions.lock().unwrap().remove(&self.1);
                self.2.cleanup(self.0);
            }
        }
        let _guard = Guard(self, id, Arc::clone(&ss));

        let total: u64 = ss.m.entries.iter().map(|e| e.size).sum();
        if ss.m.bench {
            self.log(format!(
                "{peer}: {}bench session {}, {}{who}",
                if ss.m.reverse { "reverse " } else { "" },
                &session_hex(&id)[..8],
                human_bytes(total)
            ));
        } else {
            let mut extra = String::new();
            let (whole, part) =
                have.iter().fold(
                    (0, 0),
                    |(w, p), h| {
                        if h.whole {
                            (w + 1, p)
                        } else {
                            (w, p + 1)
                        }
                    },
                );
            if whole > 0 {
                extra.push_str(&format!(", {whole} already here to compare"));
            }
            if part > 0 {
                extra.push_str(&format!(", {part} partly received before"));
            }
            self.log(format!(
                "{peer}: receiving {} entries, {}{who} (prepared in {:.2}s{extra})",
                ss.m.entries.len(),
                human_bytes(total),
                t_prep.elapsed().as_secs_f64()
            ));
        }
        let acc = Accept {
            ok: true,
            reason: String::new(),
            dir: self.dir.display().to_string(),
            have,
            on_exist: if ss.m.bench {
                String::new()
            } else {
                ss.on_exist.as_str().into()
            },
        };
        if write_json(&mut c, FRAME_ACCEPT, &acc).is_err() {
            return;
        }
        // The transfer may take a long time; only the control socket closing
        // or a Done frame ends this wait.
        let _ = c.tcp.set_read_timeout(None);
        let waiting = AtomicBool::new(true);
        let done = std::thread::scope(|sc| {
            if !ss.m.bench {
                sc.spawn(|| {
                    let mut last = Instant::now();
                    while waiting.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(100));
                        if last.elapsed() >= CHECKPOINT_EVERY && waiting.load(Ordering::SeqCst) {
                            ss.checkpoint();
                            last = Instant::now();
                        }
                    }
                });
            }
            let r = wait_readable(&c, &ss.aborted)
                .map_err(ProtoError::from)
                .and_then(|()| read_json::<Done>(&mut c, FRAME_DONE));
            waiting.store(false, Ordering::SeqCst);
            r
        });
        let done: Done = match done {
            Ok(d) => d,
            Err(e) => {
                self.log(format!("{peer}: transfer aborted: {e}"));
                return;
            }
        };
        let t_fin = Instant::now();
        // From here on, failures are not resumable: discard partial files.
        ss.keep_partials.store(false, Ordering::SeqCst);
        let mut res = self.finish(&ss, &done);
        res.finish_seconds = t_fin.elapsed().as_secs_f64();
        ss.succeeded.store(res.ok, Ordering::SeqCst);
        if res.ok {
            let mut extra = String::new();
            if res.unchanged > 0 {
                extra.push_str(&format!(", {} unchanged", res.unchanged));
            }
            for r in &res.renamed {
                extra.push_str(&format!(", {} saved as {}", r.from, r.to));
            }
            self.log(format!(
                "{peer}: ok: {} files, {} in {:.2}s ({:.2} Gb/s), finished in {:.2}s{}{extra}",
                res.files,
                human_bytes(res.bytes),
                res.seconds,
                gbps(res.bytes, res.seconds),
                res.finish_seconds,
                if res.finish_seconds >= 0.5 {
                    format!(
                        " (checks {:.2}s, moving into place {:.2}s)",
                        res.check_seconds,
                        res.finish_seconds - res.check_seconds
                    )
                } else {
                    String::new()
                }
            ));
        } else {
            let errs: Vec<String> = res
                .errors
                .iter()
                .map(|e| format!("{}: {}", e.path, e.error))
                .collect();
            self.log(format!(
                "{peer}: FAILED: {} {}",
                res.message,
                errs.join("; ")
            ));
        }
        let _ = write_json(&mut c, FRAME_RESULT, &res);
    }

    /// The `--on-exist` policy for a transfer whose sender asked for
    /// `asked` (empty: nothing asked).
    fn on_exist_for(&self, asked: &str) -> Result<OnExist, String> {
        if asked.is_empty() {
            return Ok(self.on_exist);
        }
        let want = OnExist::parse(asked).ok_or_else(|| format!("unknown --on-exist {asked:?}"))?;
        if want == self.on_exist {
            return Ok(want);
        }
        match (self.sender_on_exist, want) {
            (SenderOnExist::All, _) => Ok(want),
            (SenderOnExist::Safe, OnExist::Rename | OnExist::Skip) => Ok(want),
            (SenderOnExist::Safe, OnExist::Overwrite) => Err(format!(
                "{} does not let senders overwrite its files (it uses --on-exist {}); \
                 to allow it, start it with `serve --on-exist overwrite` or `--sender-on-exist all`",
                self.hostname, self.on_exist
            )),
            (SenderOnExist::Never, _) => Err(format!(
                "{} does not take --on-exist from senders (it uses --on-exist {}); \
                 send without --on-exist",
                self.hostname, self.on_exist
            )),
        }
    }

    /// Validate the manifest, find what is already here, and create the
    /// preallocated temp files.
    fn prepare(&self, m: Manifest, id: SessionId) -> Result<(Session, Vec<Have>), String> {
        let mk = |entry: Entry, n: usize, tmp_name: PathBuf, final_path: PathBuf| RxFile {
            entry,
            n_chunks: n,
            resumable: false,
            st: Mutex::new(RxState {
                file: None,
                got: vec![false; n],
                have: vec![false; n],
                written: vec![false; n],
                hashes: vec![0; n],
                missing: n,
                received: 0,
                inflight: 0,
                write_err: None,
                tmp: None,
                tmp_name,
                final_path,
                existing: None,
                closed: false,
                meta_done: false,
            }),
        };
        let new_session = |m: Manifest, files: Vec<RxFile>| Session {
            m,
            on_exist: self.on_exist,
            files,
            tops: HashMap::new(),
            made_dirs: Mutex::new(Vec::new()),
            succeeded: AtomicBool::new(false),
            aborted: AtomicBool::new(false),
            names: Vec::new(),
            keep_partials: AtomicBool::new(true),
            socks: Mutex::new(Vec::new()),
            peer_id: Mutex::new(None),
            encrypted: AtomicBool::new(false),
            rev_items: Vec::new(),
            rev_next: AtomicUsize::new(0),
            rev_payload: Vec::new(),
            bytes: AtomicU64::new(0),
            started: Mutex::new(None),
            sync: Mutex::new(SyncState {
                ended: 0,
                last_end: None,
                first_err: None,
            }),
            cond: Condvar::new(),
        };
        if m.bench {
            if m.entries.len() != 1 {
                return Err("bad bench manifest".into());
            }
            let e = m.entries[0].clone();
            let n = num_chunks(e.size, m.chunk_size);
            let files = vec![mk(e, n, PathBuf::new(), PathBuf::new())];
            let reverse = m.reverse;
            let mut ss = new_session(m, files);
            if reverse {
                ss.rev_items = plan(&ss.m.entries, ss.m.chunk_size);
                ss.rev_payload = vec![0u8; ss.m.chunk_size as usize];
                getrandom::fill(&mut ss.rev_payload).ok();
            }
            return Ok((ss, Vec::new()));
        }
        if m.reverse {
            return Err("reverse is only for bench".into());
        }
        let on_exist = self.on_exist_for(&m.on_exist)?;
        self.sweep();
        let cs = m.chunk_size;
        // Claim the names first: a session that ends removes the staging
        // folder when it is empty and no other session holds names.
        let names = self.claim_names(&m, id);
        let mut seen = HashSet::new();
        // Build into a Session early so cleanup() removes partial work on error.
        let mut ss = new_session(m.clone(), Vec::with_capacity(m.entries.len()));
        ss.on_exist = on_exist;
        ss.names = names
            .iter()
            .filter(|(n, _)| !n.is_empty())
            .map(|(n, _)| n.clone())
            .collect();
        let fail = |ss: &Session, e: String| {
            ss.cleanup(self);
            Err(e)
        };
        if let Err(e) = fs::create_dir_all(&self.stage) {
            return fail(&ss, format!("{}: {e}", self.stage.display()));
        }
        hide_path(&self.stage);
        // Pass 1 (sequential): validate paths, pick staging names, and look
        // for existing files.
        for (i, e) in m.entries.iter().enumerate() {
            let r = (|| -> Result<RxFile, String> {
                let full = safe_join(&self.dir, &e.path)?;
                if is_partial_dir(top_of(&e.path)) {
                    return Err(format!("reserved name {:?}", e.path));
                }
                // Case-insensitive file systems (APFS, NTFS by default).
                if !seen.insert(full.to_string_lossy().to_lowercase()) {
                    return Err(format!("duplicate path {:?}", e.path));
                }
                if e.dir {
                    return Ok(mk(e.clone(), 0, PathBuf::new(), full));
                }
                let (name, resumable) = names[i].clone();
                let tmp = self.stage.join(format!("{name}.part"));
                let mut rf = mk(e.clone(), num_chunks(e.size, cs), tmp.clone(), full.clone());
                rf.resumable = resumable;
                {
                    let mut st = rf.st.lock().unwrap();
                    if on_exist == OnExist::Skip {
                        if let Ok(md) = fs::symlink_metadata(&full) {
                            if same_size_time(&md, e) {
                                st.existing = Some(full);
                            }
                        }
                    }
                    let partial = (resumable && st.existing.is_none())
                        .then(|| load_partial(&tmp, e, cs))
                        .flatten();
                    match partial {
                        Some(sc) => {
                            for (&c, &h) in sc.chunks.iter().zip(&sc.hashes) {
                                let c = c as usize;
                                if !st.have[c] {
                                    st.have[c] = true;
                                    st.written[c] = true;
                                    st.hashes[c] = h;
                                    st.missing -= 1;
                                }
                            }
                            st.tmp = Some(tmp.clone());
                            // Rewritten if this session is cut off too.
                            let _ = fs::remove_file(tmp.with_extension("json"));
                        }
                        None => {
                            // A leftover that cannot be resumed.
                            let _ = fs::remove_file(&tmp);
                            let _ = fs::remove_file(tmp.with_extension("json"));
                        }
                    }
                }
                Ok(rf)
            })();
            match r {
                Ok(rf) => ss.files.push(rf),
                Err(err) => return fail(&ss, err),
            }
        }
        let have_bytes: u64 = ss
            .files
            .iter()
            .map(|f| {
                let st = f.st.lock().unwrap();
                (0..f.n_chunks)
                    .filter(|&c| st.have[c])
                    .map(|c| chunk_len(f.entry.size, cs, c))
                    .sum::<u64>()
            })
            .sum();
        let total: u64 = m.entries.iter().map(|e| e.size).sum::<u64>() - have_bytes;
        if let Some(avail) = free_space(&self.dir) {
            // Leave a little room so the disk is not filled to the last block.
            if total.saturating_add(64 << 20) > avail {
                return fail(
                    &ss,
                    format!(
                        "not enough disk space: need {}, {} free",
                        human_bytes(total),
                        human_bytes(avail)
                    ),
                );
            }
        }
        // Top-level folders: with --on-exist rename, one that exists is
        // saved as "name (n)" (creating the folder claims the name);
        // otherwise folders are merged.
        for e in &m.entries {
            let top = top_of(&e.path);
            let is_folder = e.dir || e.path.len() > top.len();
            if !is_folder || ss.tops.contains_key(top) {
                continue;
            }
            let to = if on_exist == OnExist::Rename {
                match claim_dir(&self.dir, top) {
                    Ok(to) => {
                        ss.made_dirs.lock().unwrap().push(self.dir.join(&to));
                        to
                    }
                    Err(err) => return fail(&ss, format!("create folder {top:?}: {err}")),
                }
            } else {
                top.to_string()
            };
            ss.tops.insert(top.to_string(), to);
        }
        // Destinations under renamed folders, their parent folders, and
        // where small files are written: next to their destination, under
        // a temp name. (Moving a file into another folder at the end can
        // cost ~10 ms per file on Windows, the virus scanner looking at it
        // again; renaming within the folder does not. Large files go to
        // the staging folder, where they can be resumed.)
        let session_tag = &session_hex(&id)[..8];
        let mut parents: HashSet<PathBuf> = HashSet::new();
        let mut dir_err = None;
        for rf in ss.files.iter_mut() {
            let st = rf.st.get_mut().unwrap();
            let top = top_of(&rf.entry.path);
            if let Some(to) = ss.tops.get(top).filter(|to| *to != top) {
                let mut p = self.dir.join(to);
                for part in rf.entry.path[top.len()..]
                    .split('/')
                    .filter(|s| !s.is_empty())
                {
                    p.push(part);
                }
                st.final_path = p;
            }
            if rf.entry.dir {
                continue;
            }
            if let Some(parent) = st.final_path.parent() {
                if parents.insert(parent.to_path_buf()) {
                    if let Err(err) = make_dirs(parent, &mut ss.made_dirs.lock().unwrap()) {
                        dir_err = Some(format!("create folder for {:?}: {err}", rf.entry.path));
                        break;
                    }
                }
            }
            if rf.n_chunks <= 1 && st.tmp.is_none() {
                let name = st
                    .final_path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                st.tmp_name = st
                    .final_path
                    .with_file_name(format!("{name}.cablecopy-part-{session_tag}"));
                rf.resumable = false;
            }
        }
        if let Some(err) = dir_err {
            return fail(&ss, err);
        }
        // Pass 2 (parallel): hash existing files we may skip, and create the
        // sized temp files of empty and multi-chunk files. A temp file is
        // recorded in its state only once created, so cleanup never removes
        // a file it did not make.
        let first_err: Mutex<Option<String>> = Mutex::new(None);
        par_for(ss.files.len(), FILE_OP_THREADS, |i| {
            let rf = &ss.files[i];
            if rf.entry.dir || first_err.lock().unwrap().is_some() {
                return;
            }
            let (existing, tmp_name, resumed) = {
                let st = rf.st.lock().unwrap();
                (st.existing.clone(), st.tmp_name.clone(), st.tmp.is_some())
            };
            if resumed {
                // Trust the data on disk, not the sidecar: re-hash every
                // chunk it lists and forget those that do not match (a
                // write cut short, or a damaged file).
                let mut st = rf.st.lock().unwrap();
                let Ok(f) = File::open(&tmp_name) else { return };
                let mut buf = Vec::new();
                for c in 0..rf.n_chunks {
                    if !st.have[c] {
                        continue;
                    }
                    let len = chunk_len(rf.entry.size, cs, c) as usize;
                    buf.resize(len, 0);
                    let ok = read_full_at(&f, &mut buf, c as u64 * cs).ok() == Some(len)
                        && xxh3_64(&buf) == st.hashes[c];
                    if !ok {
                        st.have[c] = false;
                        st.written[c] = false;
                        st.missing += 1;
                    }
                }
                return;
            }
            if let Some(p) = existing {
                let mut st = rf.st.lock().unwrap();
                match chunk_hashes(&p, rf.entry.size, cs) {
                    Ok(h) => st.hashes = h,
                    Err(_) => st.existing = None,
                }
                return; // temp file only if the sender sends data
            }
            if rf.n_chunks == 1 {
                return; // created when its chunk arrives
            }
            let r = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_name)
                .map_err(|err| format!("{}: {err}", rf.entry.path))
                .and_then(|f| {
                    rf.st.lock().unwrap().tmp = Some(tmp_name.clone());
                    size_file(&f, rf.entry.size)
                        .map_err(|err| format!("size {:?}: {err}", rf.entry.path))
                });
            if let Err(e) = r {
                first_err.lock().unwrap().get_or_insert(e);
            }
        });
        if let Some(err) = first_err.into_inner().unwrap() {
            return fail(&ss, err);
        }
        let mut have = Vec::new();
        for (i, rf) in ss.files.iter().enumerate() {
            let st = rf.st.lock().unwrap();
            if st.existing.is_some() {
                have.push(Have {
                    file: i as u32,
                    whole: true,
                    chunks: (0..rf.n_chunks as u32).collect(),
                    hashes: st.hashes.clone(),
                });
            } else if st.have.iter().any(|&h| h) {
                let chunks: Vec<u32> = (0..rf.n_chunks as u32)
                    .filter(|&c| st.have[c as usize])
                    .collect();
                have.push(Have {
                    file: i as u32,
                    whole: false,
                    hashes: chunks.iter().map(|&c| st.hashes[c as usize]).collect(),
                    chunks,
                });
            }
        }
        ss.m = m;
        Ok((ss, have))
    }

    /// Pick the staging name of every file of `m` and mark it in use. A
    /// name held by another session usually means the same sender retrying
    /// after a cut the old session has not noticed yet (a pulled cable can
    /// take a while to show up): that session is stopped, which keeps its
    /// partial files for us. If it does not let go in time, the file gets a
    /// one-off name (no resume). Returns (name, resumable) per entry.
    fn claim_names(&self, m: &Manifest, id: SessionId) -> Vec<(String, bool)> {
        let want: Vec<Option<String>> = m
            .entries
            .iter()
            .map(|e| (!e.dir).then(|| stage_name(e, m.chunk_size)))
            .collect();
        let deadline = Instant::now() + TAKEOVER_WAIT;
        let mut stopped = HashSet::new();
        loop {
            let mut active = self.active.lock().unwrap();
            let owners: HashSet<SessionId> = want
                .iter()
                .flatten()
                .filter_map(|n| active.get(n).copied())
                .collect();
            if owners.is_empty() || Instant::now() >= deadline {
                return want
                    .into_iter()
                    .map(|n| match n {
                        None => (String::new(), false),
                        Some(n) if active.contains_key(&n) => {
                            let r = random_bytes::<16>();
                            let n = format!("{n}-{}", &session_hex(&r)[..8]);
                            active.insert(n.clone(), id);
                            (n, false)
                        }
                        Some(n) => {
                            active.insert(n.clone(), id);
                            (n, true)
                        }
                    })
                    .collect();
            }
            drop(active);
            for o in owners {
                if stopped.insert(o) {
                    if let Some(s) = self.sessions.lock().unwrap().get(&o) {
                        self.log(format!(
                            "  session {} holds the same files; stopping it so this one can resume",
                            &session_hex(&o)[..8]
                        ));
                        s.abort();
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn handle_data(&self, mut c: Conn, id: SessionId) {
        let ss = self.sessions.lock().unwrap().get(&id).cloned();
        let Some(ss) = ss else {
            send_error(&mut c, "unknown session");
            return;
        };
        // A data connection joins a session only as the same peer, with
        // the same protection.
        if *ss.peer_id.lock().unwrap() != c.peer.as_ref().map(|p| p.id.clone())
            || ss.encrypted.load(Ordering::SeqCst) != c.encrypted()
        {
            send_error(&mut c, "data connection does not match its session");
            return;
        }
        ss.started.lock().unwrap().get_or_insert_with(Instant::now);
        if let Ok(s) = c.tcp.try_clone() {
            ss.socks.lock().unwrap().push(s);
        }
        keepalive(&c.tcp);
        let r = if ss.m.reverse {
            send_reverse(&ss, &mut c)
        } else {
            receive(&ss, &mut c)
        };
        let mut s = ss.sync.lock().unwrap();
        if let Err(e) = r {
            s.first_err.get_or_insert(e);
        }
        s.ended += 1;
        s.last_end = Some(Instant::now());
        ss.cond.notify_all();
    }

    /// Wait for the data connections, then verify files and move them into
    /// place.
    fn finish(&self, ss: &Session, done: &Done) -> ResultMsg {
        let mut res = ResultMsg::default();
        let mut t_fin = Instant::now();
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut s = ss.sync.lock().unwrap();
        while s.ended < done.data_conns {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            s = ss.cond.wait_timeout(s, deadline - now).unwrap().0;
        }
        let (ended, first_err, last_end) = (s.ended, s.first_err.clone(), s.last_end);
        drop(s);
        t_fin = t_fin.max(Instant::now()); // checks start once the data is in

        if let (Some(st), Some(le)) = (*ss.started.lock().unwrap(), last_end) {
            res.seconds = le.duration_since(st).as_secs_f64();
        }
        res.bytes = ss.bytes.load(Ordering::Relaxed);
        if ended < done.data_conns {
            res.message = format!(
                "only {ended} of {} data connections finished",
                done.data_conns
            );
            return res;
        }
        if let Some(e) = first_err {
            res.message = e;
            return res;
        }
        if done.digests.len() != ss.files.len() {
            res.message = "digest count does not match manifest".into();
            return res;
        }
        if ss.m.reverse {
            let want = ss.files[0].entry.size;
            if res.bytes == want {
                res.ok = true;
            } else {
                res.message = format!("bench --reverse: sent {} of {want} bytes", res.bytes);
            }
            return res;
        }
        if ss.m.bench {
            let missing = ss.files[0].st.lock().unwrap().missing;
            if missing != 0 {
                res.message = format!("bench: {missing} chunks missing");
            } else {
                res.ok = true;
            }
            return res;
        }

        // Top-level folders renamed when the transfer started.
        let mut tops: Vec<(&String, &String)> =
            ss.tops.iter().filter(|(from, to)| from != to).collect();
        tops.sort();
        for (from, to) in tops {
            res.renamed.push(Renamed {
                from: from.clone(),
                to: to.clone(),
            });
        }
        let dest_of = |_: &Entry, p: &Path| -> Result<PathBuf, String> { Ok(p.to_path_buf()) };

        // Verify every file and work out where it goes (no file system
        // work per file here except folders).
        let mut made_dirs: HashSet<PathBuf> = HashSet::new();
        // Ok(None): nothing to move (folder, unchanged file).
        let mut plan: Vec<Result<Option<(PathBuf, PathBuf)>, String>> =
            Vec::with_capacity(ss.files.len());
        for (i, rf) in ss.files.iter().enumerate() {
            let r = (|| -> Result<Option<(PathBuf, PathBuf)>, String> {
                let mut st = rf.st.lock().unwrap();
                let dst = dest_of(&rf.entry, &st.final_path)?;
                if rf.entry.dir {
                    fs::create_dir_all(&dst).map_err(|err| format!("create folder: {err}"))?;
                    made_dirs.insert(dst.clone());
                    st.final_path = dst;
                    return Ok(None);
                }
                if let Some(e) = &st.write_err {
                    return Err(e.clone());
                }
                if st.existing.is_some() && st.received == 0 {
                    // Nothing sent: the sender found the existing file identical.
                    if rf.n_chunks > 0 && file_digest(&st.hashes) != done.digests[i] {
                        return Err("sender skipped a file that differs".into());
                    }
                    res.unchanged += 1;
                    return Ok(None);
                }
                if st.missing != 0 {
                    return Err(format!("{} of {} chunks missing", st.missing, rf.n_chunks));
                }
                if rf.n_chunks > 0 {
                    let got = file_digest(&st.hashes);
                    if got != done.digests[i] {
                        return Err(format!(
                            "integrity check failed: digest {got:016x}, sender {:016x}",
                            done.digests[i]
                        ));
                    }
                }
                st.file = None;
                let tmp = st.tmp.clone().ok_or("temp file missing")?;
                Ok(Some((tmp, dst)))
            })();
            plan.push(r);
        }
        // Parent folders (few), then, in parallel, whether each destination
        // is taken: one lookup per file, which is slow on Windows.
        for p in plan.iter_mut() {
            let Ok(Some((_, dst))) = p else { continue };
            if let Some(parent) = dst.parent() {
                if !made_dirs.contains(parent) {
                    if let Err(err) = fs::create_dir_all(parent) {
                        *p = Err(format!("create folder: {err}"));
                        continue;
                    }
                    made_dirs.insert(parent.to_path_buf());
                }
            }
        }
        let rename = ss.on_exist != OnExist::Overwrite;
        let taken: Vec<AtomicBool> = (0..plan.len()).map(|_| AtomicBool::new(false)).collect();
        if rename {
            par_for(plan.len(), FINALIZE_THREADS, |i| {
                if let Ok(Some((_, dst))) = &plan[i] {
                    taken[i].store(fs::symlink_metadata(dst).is_ok(), Ordering::Relaxed);
                }
            });
        }
        let t_checked = Instant::now();
        // Pick names in manifest order so "name (1).ext" numbering does not
        // depend on thread timing; names picked are reserved against later
        // entries.
        let mut reserved: HashSet<String> = HashSet::new();
        let mut file_renames = Vec::new();
        for (i, rf) in ss.files.iter().enumerate() {
            let Ok(Some((_, dst))) = &mut plan[i] else {
                continue;
            };
            if rename {
                let key = dst.to_string_lossy().to_lowercase();
                if taken[i].load(Ordering::Relaxed) || reserved.contains(&key) {
                    let u = unique_path(dst, &reserved);
                    if u != *dst && !rf.entry.path.contains('/') {
                        file_renames.push(Renamed {
                            from: rf.entry.path.clone(),
                            to: u
                                .file_name()
                                .unwrap_or_default()
                                .to_string_lossy()
                                .into_owned(),
                        });
                    }
                    *dst = u;
                }
            }
            reserved.insert(dst.to_string_lossy().to_lowercase());
        }
        res.renamed.extend(file_renames);
        // Move into place in parallel. On Windows each move can wait for the
        // virus scanner to finish with the file, so use many threads.
        let outcome: Vec<Mutex<Option<String>>> =
            (0..ss.files.len()).map(|_| Mutex::new(None)).collect();
        par_for(ss.files.len(), FINALIZE_THREADS, |i| {
            let Ok(Some((tmp, dst))) = &plan[i] else {
                return;
            };
            let rf = &ss.files[i];
            match fs::rename(tmp, dst) {
                Ok(()) => {
                    // Only multi-chunk files can have a resume sidecar.
                    if rf.n_chunks > 1 {
                        let _ = fs::remove_file(tmp.with_extension("json"));
                    }
                    let meta_done = {
                        let mut st = rf.st.lock().unwrap();
                        st.tmp = None; // renamed; cleanup must not remove it
                        st.final_path = dst.clone();
                        st.meta_done
                    };
                    if !meta_done {
                        apply_meta(dst, &rf.entry); // empty files
                    }
                }
                Err(e) => *outcome[i].lock().unwrap() = Some(format!("rename: {e}")),
            }
        });
        res.check_seconds = t_checked.duration_since(t_fin).as_secs_f64();
        for (i, rf) in ss.files.iter().enumerate() {
            let err = match &plan[i] {
                Ok(None) => continue,
                Err(e) => Some(e.clone()),
                Ok(Some(_)) => outcome[i].lock().unwrap().take(),
            };
            match err {
                None => res.files += 1,
                Some(error) => res.errors.push(FileError {
                    path: rf.entry.path.clone(),
                    error,
                }),
            }
        }
        // Directory metadata last, deepest first, since writing files bumps mtimes.
        for (i, rf) in ss.files.iter().enumerate().rev() {
            if rf.entry.dir && plan[i].is_ok() {
                apply_meta(&rf.st.lock().unwrap().final_path, &rf.entry);
            }
        }
        res.ok = res.errors.is_empty();
        if !res.ok {
            res.message = format!("{} file(s) failed", res.errors.len());
        }
        res
    }
}

/// Reverse bench: send work items from the shared queue, then End.
fn send_reverse(ss: &Session, c: &mut Conn) -> Result<(), String> {
    loop {
        let i = ss.rev_next.fetch_add(1, Ordering::Relaxed);
        let Some(item) = ss.rev_items.get(i) else {
            break;
        };
        for p in &item.pieces {
            let ch = ChunkHeader {
                file: p.file as u32,
                offset: p.offset,
                hash: 0,
            };
            write_chunk(c, &ch, &ss.rev_payload[..p.len as usize])
                .map_err(|e| format!("send: {e}"))?;
            ss.bytes.fetch_add(p.len, Ordering::Relaxed);
        }
    }
    proto::write_frame(c, FRAME_END, &[]).map_err(|e| format!("send: {e}"))
}

/// Read one Chunk frame into `buf` (grown as needed). Returns the frame
/// length, or `None` at End.
fn read_chunk_frame(c: &mut Conn, cs: u64, buf: &mut Vec<u8>) -> Result<Option<usize>, String> {
    let (typ, n) = proto::read_header(c).map_err(|e| format!("data connection: {e}"))?;
    match typ {
        FRAME_END => return Ok(None),
        FRAME_CHUNK => {}
        t => return Err(format!("unexpected frame type {t} on data connection")),
    }
    let n = n as usize;
    if n < CHUNK_HEADER_LEN || n as u64 > CHUNK_HEADER_LEN as u64 + cs {
        return Err(format!("bad chunk frame length {n}"));
    }
    if buf.len() < n {
        buf.resize(n, 0);
    }
    proto::read_exact_sliced(c, &mut buf[..n]).map_err(|e| format!("data connection: {e}"))?;
    Ok(Some(n))
}

fn receive(ss: &Session, c: &mut Conn) -> Result<(), String> {
    let cs = ss.m.chunk_size;
    if ss.m.bench {
        let mut buf = Vec::new();
        while let Some(n) = read_chunk_frame(c, cs, &mut buf)? {
            let p = &buf[..n];
            let data = &p[CHUNK_HEADER_LEN..];
            accept_chunk(ss, &ChunkHeader::decode(p), data)?;
            ss.bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
        }
        return Ok(());
    }
    // Files: this thread only reads the socket; writers create, write and
    // close files, so per-file latency (creating, closing; on Windows the
    // virus scanner looking at each file) does not stall the stream.
    let (job_tx, job_rx) = mpsc::sync_channel::<(Vec<u8>, usize)>(WRITERS_PER_CONN);
    let job_rx = Mutex::new(job_rx);
    let (free_tx, free_rx) = mpsc::channel::<Vec<u8>>();
    for _ in 0..WRITERS_PER_CONN + 2 {
        let _ = free_tx.send(Vec::new());
    }
    let err: Mutex<Option<String>> = Mutex::new(None);
    let failed = AtomicBool::new(false);
    let read_res = std::thread::scope(|sc| {
        for _ in 0..WRITERS_PER_CONN {
            sc.spawn(|| loop {
                let job = job_rx.lock().unwrap().recv();
                let Ok((buf, n)) = job else { return };
                if !failed.load(Ordering::Relaxed) {
                    let p = &buf[..n];
                    let data = &p[CHUNK_HEADER_LEN..];
                    match accept_chunk(ss, &ChunkHeader::decode(p), data) {
                        Ok(()) => {
                            ss.bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
                        }
                        Err(e) => {
                            err.lock().unwrap().get_or_insert(e);
                            failed.store(true, Ordering::Relaxed);
                        }
                    }
                }
                let _ = free_tx.send(buf);
            });
        }
        let r = (|| loop {
            if failed.load(Ordering::Relaxed) {
                return Ok(());
            }
            // Writers always hand their buffer back, so this cannot hang.
            let mut buf = free_rx.recv().map_err(|_| "writer pool gone".to_string())?;
            match read_chunk_frame(c, cs, &mut buf)? {
                None => return Ok(()),
                Some(n) => job_tx
                    .send((buf, n))
                    .map_err(|_| "writer pool gone".to_string())?,
            }
        })();
        drop(job_tx); // writers drain the queue, then exit
        r
    });
    if let Some(e) = err.into_inner().unwrap() {
        return Err(e);
    }
    read_res
}

/// Validate one chunk and write it into its file's temp file.
fn accept_chunk(ss: &Session, ch: &ChunkHeader, data: &[u8]) -> Result<(), String> {
    let rf = ss
        .files
        .get(ch.file as usize)
        .ok_or_else(|| format!("chunk for unknown file {}", ch.file))?;
    let cs = ss.m.chunk_size;
    if rf.entry.dir || !ch.offset.is_multiple_of(cs) || ch.offset >= rf.entry.size {
        return Err(format!(
            "chunk out of range for {:?} at offset {}",
            rf.entry.path, ch.offset
        ));
    }
    let idx = (ch.offset / cs) as usize;
    if data.len() as u64 != chunk_len(rf.entry.size, cs, idx) {
        return Err(format!(
            "chunk {idx} of {:?} has wrong length {}",
            rf.entry.path,
            data.len()
        ));
    }
    let mut h = 0;
    if !ss.m.bench {
        h = xxh3_64(data);
        if h != ch.hash {
            return Err(format!(
                "checksum mismatch in chunk {idx} of {:?} (corrupted in transit)",
                rf.entry.path
            ));
        }
    }
    // Claim the chunk and get the file under the per-file lock, then write
    // without it, so chunks of one file are written in parallel too.
    let file = {
        let mut st = rf.st.lock().unwrap();
        if st.closed {
            return Err("session finished".into());
        }
        if st.got[idx] {
            return Err(format!("duplicate chunk {idx} of {:?}", rf.entry.path));
        }
        st.got[idx] = true;
        st.received += 1;
        if ss.m.bench {
            st.missing -= 1;
            return Ok(());
        }
        if st.file.is_none() {
            let r = match &st.tmp {
                Some(tmp) => OpenOptions::new().write(true).open(tmp),
                None => OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&st.tmp_name)
                    .inspect(|_| st.tmp = Some(st.tmp_name.clone()))
                    .and_then(|f| {
                        if rf.n_chunks > 1 {
                            size_file(&f, rf.entry.size)?;
                        }
                        Ok(f)
                    }),
            };
            match r {
                Ok(f) => st.file = Some(Arc::new(f)),
                Err(e) => {
                    let msg = format!("create {:?}: {e}", rf.entry.path);
                    st.write_err = Some(msg.clone());
                    return Err(msg);
                }
            }
            st.meta_done = false;
        }
        st.inflight += 1;
        Arc::clone(st.file.as_ref().unwrap())
    };
    let r = write_all_at(&file, data, ch.offset);
    drop(file);
    let mut st = rf.st.lock().unwrap();
    st.inflight -= 1;
    if let Err(e) = r {
        let msg = format!("write {:?}: {e}", rf.entry.path);
        st.write_err = Some(msg.clone());
        return Err(msg);
    }
    st.hashes[idx] = h;
    st.written[idx] = true;
    if !st.have[idx] {
        st.missing -= 1;
    }
    if st.missing == 0 && st.inflight == 0 {
        // Complete: set mode and times through the handle (saves reopening
        // the file by path later), then close.
        if let Some(f) = st.file.take() {
            apply_meta_handle(&f, &rf.entry);
            st.meta_done = true;
        }
    }
    Ok(())
}

fn file_time(e: &Entry) -> std::time::SystemTime {
    if e.mtime >= 0 {
        std::time::UNIX_EPOCH + Duration::from_nanos(e.mtime as u64)
    } else {
        std::time::UNIX_EPOCH - Duration::from_nanos(e.mtime.unsigned_abs())
    }
}

/// [`apply_meta`] through an open handle.
fn apply_meta_handle(f: &File, e: &Entry) {
    #[cfg(unix)]
    if e.mode != 0 {
        use std::os::unix::fs::PermissionsExt;
        let _ = f.set_permissions(fs::Permissions::from_mode(e.mode & 0o777));
    }
    if e.mtime != 0 {
        let t = file_time(e);
        let _ = f.set_times(fs::FileTimes::new().set_modified(t).set_accessed(t));
    }
}

fn apply_meta(path: &Path, e: &Entry) {
    #[cfg(unix)]
    if e.mode != 0 {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(e.mode & 0o777));
    }
    if e.mtime != 0 {
        let t = file_time(e);
        let _ = fs::set_times(path, fs::FileTimes::new().set_modified(t).set_accessed(t));
    }
}

/// `p`, or "name (n).ext" if `p` already exists or is in `reserved`
/// (lower-cased paths already promised to other files).
pub fn unique_path(p: &Path, reserved: &HashSet<String>) -> PathBuf {
    let free = |c: &Path| {
        !reserved.contains(&c.to_string_lossy().to_lowercase()) && fs::symlink_metadata(c).is_err()
    };
    if free(p) {
        return p.to_path_buf();
    }
    let stem = p
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let ext = p
        .extension()
        .map(|s| format!(".{}", s.to_string_lossy()))
        .unwrap_or_default();
    for i in 1.. {
        let c = p.with_file_name(format!("{stem} ({i}){ext}"));
        if free(&c) {
            return c;
        }
    }
    unreachable!()
}
