// SPDX-License-Identifier: GPL-3.0-or-later
//! The sender.

use crate::auth::{client_handshake, Auth, Conn, PeerRec};
use crate::connect::{self, Target};
use crate::plan::{
    chunk_len, file_digest, num_chunks, plan, plan_except, Piece, WorkItem, DEFAULT_CHUNK_SIZE,
};
use crate::proto::*;
use crate::server::OnExist;
use crate::util::{gbps, out_of_buffers, par_for, random_bytes, read_full_at, tune_stream};
use anyhow::{anyhow, bail, Context, Result};
use std::fs::{self, File};
use std::io::Read;
use std::net::{Shutdown, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};
use xxhash_rust::xxh3::xxh3_64;

/// Parallel data connections unless the user asks otherwise. Measured on a
/// USB4 Mac <-> Windows link, 1, 2, 4, 8 and 16 streams all reached the same
/// rate; two keeps one stream busy while the other waits on the disk.
pub const DEFAULT_STREAMS: usize = 2;

pub struct SendOptions {
    /// host:port; IPv6 link-local needs a zone: `[fe80::1%en5]:46702`.
    /// Used when `targets` is empty.
    pub addr: String,
    /// Addresses to try (happy eyeballs, in order); see [`connect`].
    pub targets: Vec<Target>,
    pub streams: usize,
    pub chunk_size: u64,
    /// Incremented as payload bytes are written (for progress display).
    pub sent: Arc<AtomicU64>,
    /// Set once the receiver said what it already has: bytes that will not
    /// be sent (for progress display).
    pub reused: Arc<AtomicU64>,
    pub sec: Security,
    /// Ask the receiver for this `--on-exist` policy (`None`: its own).
    pub on_exist: Option<OnExist>,
    /// Set when all data is sent and the receiver is finishing (for
    /// progress display).
    pub finalizing: Arc<AtomicBool>,
}

/// How a sender authenticates.
#[derive(Clone, Default)]
pub struct Security {
    /// This machine's identity and paired peers; `None`: never
    /// authenticate (only works with `--open` receivers).
    pub auth: Option<Arc<Auth>>,
    /// Encrypt everything (needs a paired receiver).
    pub encrypt: bool,
}

impl SendOptions {
    pub fn new(addr: impl Into<String>) -> Self {
        SendOptions {
            addr: addr.into(),
            targets: vec![],
            streams: DEFAULT_STREAMS,
            chunk_size: DEFAULT_CHUNK_SIZE,
            sent: Arc::default(),
            reused: Arc::default(),
            sec: Security::default(),
            on_exist: None,
            finalizing: Arc::default(),
        }
    }
}

/// Summary of a finished transfer.
#[derive(Debug, Default)]
pub struct Stats {
    pub peer: HelloAck,
    pub files: usize,
    pub bytes: u64,
    /// Sender wall time from opening data connections to the result.
    pub elapsed: Duration,
    pub result: ResultMsg,
    pub skipped: Vec<PathBuf>,
    pub dest_dir: String,
    /// The address that answered.
    pub via: Option<Target>,
    /// Time from start until the receiver accepted the manifest (connect,
    /// receiver creating its files), plus checking what it already had.
    pub setup: Duration,
    /// Bytes not sent because the receiver already had them (resume, or
    /// identical files with `--on-exist skip`).
    pub reused: u64,
    /// Files the receiver already had (identical), so nothing was sent.
    pub unchanged: usize,
    /// The receiver, if it authenticated as a paired peer.
    pub paired: Option<PeerRec>,
    pub encrypted: bool,
    /// The receiver's `--on-exist` policy for this transfer.
    pub on_exist: String,
    /// Times the transfer was started again because the system ran out of
    /// network buffers. The other numbers are about the last attempt.
    pub retries: usize,
}

impl Stats {
    pub fn gbps(&self) -> f64 {
        gbps(self.bytes, self.elapsed.as_secs_f64())
    }
}

/// Manifest entries plus the local source path of each.
pub struct Collected {
    pub entries: Vec<Entry>,
    pub sources: Vec<PathBuf>,
    pub skipped: Vec<PathBuf>,
}

fn entry_for(rel: &str, md: &fs::Metadata) -> Entry {
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        md.permissions().mode() & 0o777
    };
    #[cfg(not(unix))]
    let mode = if md.is_dir() {
        0o755
    } else if md.permissions().readonly() {
        0o444
    } else {
        0o644
    };
    let mtime = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0);
    Entry {
        path: rel.to_string(),
        dir: md.is_dir(),
        size: if md.is_dir() { 0 } else { md.len() },
        mode,
        mtime,
    }
}

/// Walk `paths` and build manifest entries. A file argument becomes its base
/// name; a directory argument becomes `dirname/...` with relative paths
/// preserved. Symlinks and special files are skipped and reported.
pub fn collect(paths: &[PathBuf]) -> Result<Collected> {
    let mut out = Collected {
        entries: vec![],
        sources: vec![],
        skipped: vec![],
    };
    let mut seen = std::collections::HashSet::new();
    fn add(
        out: &mut Collected,
        seen: &mut std::collections::HashSet<String>,
        rel: &str,
        src: &Path,
        md: &fs::Metadata,
    ) -> Result<()> {
        if !seen.insert(rel.to_lowercase()) {
            bail!("two inputs map to the same destination {rel:?}");
        }
        out.entries.push(entry_for(rel, md));
        out.sources.push(src.to_path_buf());
        Ok(())
    }
    fn walk(
        out: &mut Collected,
        seen: &mut std::collections::HashSet<String>,
        dir: &Path,
        rel: &str,
    ) -> Result<()> {
        let mut kids: Vec<_> = fs::read_dir(dir)
            .with_context(|| format!("read {}", dir.display()))?
            .collect::<Result<_, _>>()?;
        kids.sort_by_key(|k| k.file_name());
        for k in kids {
            let p = k.path();
            let name = k.file_name().to_string_lossy().into_owned();
            let child_rel = format!("{rel}/{name}");
            let md = fs::symlink_metadata(&p)?;
            if md.is_dir() {
                add(out, seen, &child_rel, &p, &md)?;
                walk(out, seen, &p, &child_rel)?;
            } else if md.is_file() {
                add(out, seen, &child_rel, &p, &md)?;
            } else {
                out.skipped.push(p); // symlink, socket, device...
            }
        }
        Ok(())
    }
    for p in paths {
        let md = fs::metadata(p).with_context(|| format!("{}", p.display()))?;
        let abs = fs::canonicalize(p).unwrap_or_else(|_| p.clone());
        let base = abs
            .file_name()
            .or_else(|| p.file_name())
            .map(|s| s.to_string_lossy().into_owned())
            .ok_or_else(|| anyhow!("cannot send {}", p.display()))?;
        if md.is_dir() {
            add(&mut out, &mut seen, &base, p, &md)?;
            walk(&mut out, &mut seen, p, &base)?;
        } else if md.is_file() {
            add(&mut out, &mut seen, &base, p, &md)?;
        } else {
            out.skipped.push(p.clone());
        }
    }
    if out.entries.is_empty() {
        bail!("nothing to send");
    }
    Ok(out)
}

/// Transfer `paths` to the receiver at `opts.addr`.
pub fn send(opts: &SendOptions, paths: &[PathBuf]) -> Result<Stats> {
    send_collected(opts, collect(paths)?)
}

/// Waits before starting a transfer again when the system ran out of
/// network buffers.
const RETRY_WAITS_MS: [u64; 5] = [250, 500, 1000, 2000, 4000];

/// Where the bytes of the manifest's files come from.
pub trait ReadPieces: Send + Sync {
    /// Read `pieces` back to back into the start of `buf`, which may be
    /// swapped for another one and is at least that long afterwards.
    /// `stop` is set when nobody needs the result any more.
    fn read(&self, pieces: &[Piece], buf: &mut Vec<u8>, stop: &AtomicBool) -> Result<()>;
}

/// Files on disk, by the manifest's file numbers.
struct OnDisk(Vec<PathBuf>);

impl ReadPieces for OnDisk {
    fn read(&self, pieces: &[Piece], buf: &mut Vec<u8>, _: &AtomicBool) -> Result<()> {
        let need = pieces.iter().map(|p| p.len).sum::<u64>() as usize;
        if buf.len() < need {
            buf.resize(need, 0);
        }
        let mut off = 0usize;
        for p in pieces {
            let path = &self.0[p.file];
            let f = File::open(path).with_context(|| format!("open {}", path.display()))?;
            let b = &mut buf[off..off + p.len as usize];
            let n = read_full_at(&f, b, p.offset)
                .with_context(|| format!("read {}", path.display()))?;
            if n != b.len() {
                bail!("{}: file shrank while sending", path.display());
            }
            off += b.len();
        }
        Ok(())
    }
}

/// Transfer what [`collect`] found.
pub fn send_collected(opts: &SendOptions, c: Collected) -> Result<Stats> {
    let mut st = send_from(opts, c.entries, Arc::new(OnDisk(c.sources)))?;
    st.skipped = c.skipped;
    Ok(st)
}

/// Transfer `entries`, reading their contents from `src`. If the system runs out of network
/// buffers on the way, the transfer is started again on new connections and
/// resumes: the receiver keeps what it got, as after any cut. (Repeating
/// the failed write is not safe, see [`out_of_buffers`].)
pub fn send_from(
    opts: &SendOptions,
    entries: Vec<Entry>,
    src: Arc<dyn ReadPieces>,
) -> Result<Stats> {
    let m = Manifest {
        chunk_size: opts.chunk_size,
        streams: opts.streams,
        bench: false,
        reverse: false,
        entries,
        on_exist: opts
            .on_exist
            .map(|o| o.as_str().to_string())
            .unwrap_or_default(),
    };
    let src = Arc::new(Source::Files(src));
    let mut retries = 0;
    let mut st = loop {
        let e = match run(opts, &m, src.clone()) {
            Ok(st) => break st,
            Err(e) => e,
        };
        let buffers = e
            .chain()
            .any(|c| c.downcast_ref().is_some_and(out_of_buffers));
        // Once the receiver was told that all data is sent, it may already
        // be moving files into place: a second run could save them twice.
        if !buffers || opts.finalizing.load(Ordering::Relaxed) {
            return Err(e);
        }
        let Some(&ms) = RETRY_WAITS_MS.get(retries) else {
            return Err(e.context(format!("gave up after {retries} retries")));
        };
        retries += 1;
        std::thread::sleep(Duration::from_millis(ms));
        opts.sent.store(0, Ordering::Relaxed);
        opts.reused.store(0, Ordering::Relaxed);
    };
    st.retries = retries;
    Ok(st)
}

/// Send `size` bytes from memory; the receiver discards them.
pub fn bench(opts: &SendOptions, size: u64) -> Result<Stats> {
    let m = Manifest {
        chunk_size: opts.chunk_size,
        streams: opts.streams,
        bench: true,
        reverse: false,
        entries: vec![Entry {
            path: "bench".into(),
            size,
            ..Default::default()
        }],
        on_exist: String::new(),
    };
    let mut buf = vec![0u8; opts.chunk_size as usize];
    getrandom::fill(&mut buf).ok();
    run(opts, &m, Arc::new(Source::Mem(buf)))
}

/// Ask the receiver to send `size` bytes from memory to us (like
/// `iperf3 -R`); we discard them. `Stats::bytes` / `elapsed` are what we
/// received, `Stats::result` the receiver's sending side.
pub fn bench_reverse(opts: &SendOptions, size: u64) -> Result<Stats> {
    let t0 = Instant::now();
    let id: SessionId = random_bytes();
    let targets = if opts.targets.is_empty() {
        connect::targets_for(&opts.addr).with_context(|| format!("resolve {}", opts.addr))?
    } else {
        opts.targets.clone()
    };
    let (mut ctl, ack, via) = dial_any(&targets, ROLE_CONTROL, id, &opts.sec)
        .with_context(|| format!("connect {}", opts.addr))?;
    if !ack.supports(FEATURE_REVERSE) {
        bail!(
            "{} runs cablecopy {}, which cannot send bench data back; update it to use --reverse",
            ack.hostname,
            ack.app
        );
    }
    let m = Manifest {
        chunk_size: opts.chunk_size,
        streams: opts.streams,
        bench: true,
        reverse: true,
        entries: vec![Entry {
            path: "bench".into(),
            size,
            ..Default::default()
        }],
        on_exist: String::new(),
    };
    write_json(&mut ctl, FRAME_MANIFEST, &m)?;
    let acc: Accept = read_json(&mut ctl, FRAME_ACCEPT)?;
    if !acc.ok {
        bail!("receiver refused reverse bench: {}", acc.reason);
    }
    let mut st = Stats {
        peer: ack,
        via: Some(via),
        dest_dir: acc.dir,
        setup: t0.elapsed(),
        paired: ctl.peer.clone(),
        encrypted: ctl.encrypted(),
        ..Default::default()
    };
    let nconn = opts
        .streams
        .max(1)
        .min(plan(&m.entries, m.chunk_size).len().max(1));
    let cs = m.chunk_size;
    let start = Instant::now();
    let handles: Vec<_> = (0..nconn)
        .map(|_| {
            let sent = opts.sent.clone();
            let sec = opts.sec.clone();
            std::thread::spawn(move || -> Result<u64> {
                let (mut c, _) =
                    dial_target(&via, ROLE_DATA, id, &sec).context("data connection")?;
                receive_discard(&mut c, cs, &sent)
            })
        })
        .collect();
    let mut first_err = None;
    let mut got = 0u64;
    for h in handles {
        match h.join() {
            Ok(Ok(n)) => got += n,
            Ok(Err(e)) => {
                first_err.get_or_insert(e);
            }
            Err(_) => {
                first_err.get_or_insert(anyhow!("receive thread panicked"));
            }
        }
    }
    if let Some(e) = first_err {
        return Err(e);
    }
    st.elapsed = start.elapsed();
    st.bytes = got;
    write_json(
        &mut ctl,
        FRAME_DONE,
        &Done {
            data_conns: nconn,
            digests: vec![0],
        },
    )?;
    let res: ResultMsg = read_json(&mut ctl, FRAME_RESULT)?;
    st.result = res.clone();
    if !res.ok {
        bail!("receiver reported failure: {}", res.message);
    }
    if got != size {
        bail!("received {got} of {size} bytes");
    }
    Ok(st)
}

/// Read Chunk frames until End, counting payload bytes.
fn receive_discard(c: &mut Conn, cs: u64, counter: &AtomicU64) -> Result<u64> {
    let mut buf = vec![0u8; CHUNK_HEADER_LEN + cs as usize];
    let mut total = 0u64;
    loop {
        let (typ, n) = read_header(c).context("data connection")?;
        match typ {
            FRAME_END => return Ok(total),
            FRAME_CHUNK => {}
            FRAME_ERROR => {
                let mut p = vec![0u8; (n as usize).min(64 << 10)];
                c.read_exact(&mut p).ok();
                let msg = serde_json::from_slice::<ErrorMsg>(&p)
                    .map(|e| e.message)
                    .unwrap_or_default();
                bail!("receiver: {msg}");
            }
            t => bail!("unexpected frame type {t} on data connection"),
        }
        let n = n as usize;
        if n < CHUNK_HEADER_LEN || n as u64 > CHUNK_HEADER_LEN as u64 + cs {
            bail!("bad chunk frame length {n}");
        }
        read_exact_sliced(c, &mut buf[..n]).context("data connection")?;
        let len = (n - CHUNK_HEADER_LEN) as u64;
        total += len;
        counter.fetch_add(len, Ordering::Relaxed);
    }
}

enum Source {
    Files(Arc<dyn ReadPieces>),
    Mem(Vec<u8>),
}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Connect to `addr` (any of its addresses), send Hello, read the
/// HelloAck, and answer the receiver's handshake if it offers one (without
/// an identity: only `--open` receivers accept that).
pub fn dial(addr: &str, role: u8, session: SessionId) -> Result<(Conn, HelloAck)> {
    let ts = connect::targets_for(addr).with_context(|| format!("resolve {addr}"))?;
    dial_any(&ts, role, session, &Security::default())
        .map(|(c, a, _)| (c, a))
        .with_context(|| format!("connect {addr}"))
}

/// Happy-eyeballs connect over `targets`, then the hello exchange.
pub fn dial_any(
    targets: &[Target],
    role: u8,
    session: SessionId,
    sec: &Security,
) -> Result<(Conn, HelloAck, Target)> {
    let (c, t) = connect::connect_any(targets, CONNECT_TIMEOUT)?;
    let (c, ack) = hello(c, role, session, sec)?;
    Ok((c, ack, t))
}

/// Connect to exactly `t`, then the hello exchange.
pub fn dial_target(
    t: &Target,
    role: u8,
    session: SessionId,
    sec: &Security,
) -> Result<(Conn, HelloAck)> {
    let c = connect::connect(t, CONNECT_TIMEOUT)
        .with_context(|| format!("connect {}", t.describe()))?;
    hello(c, role, session, sec)
}

fn hello(
    mut c: TcpStream,
    role: u8,
    session: SessionId,
    sec: &Security,
) -> Result<(Conn, HelloAck)> {
    tune_stream(&c);
    c.set_read_timeout(Some(Duration::from_secs(15)))?;
    let h = Hello {
        version: VERSION,
        role,
        session,
    };
    write_hello(&mut c, &h)?;
    let ack: HelloAck = read_json(&mut c, FRAME_HELLO_ACK)?;
    let conn = if role == ROLE_PAIR {
        Conn::plain(c)
    } else {
        authenticate(c, &h, &ack, sec)?
    };
    conn.tcp.set_read_timeout(None)?;
    Ok((conn, ack))
}

fn authenticate(mut c: TcpStream, h: &Hello, ack: &HelloAck, sec: &Security) -> Result<Conn> {
    let Some(offer) = &ack.auth else {
        if sec.encrypt {
            bail!(
                "{} runs cablecopy {}, which cannot encrypt; update it (and pair) to use --encrypt",
                ack.hostname,
                ack.app
            );
        }
        return Ok(Conn::plain(c)); // a receiver from before pairing
    };
    let known = sec.auth.as_ref().filter(|a| {
        crate::auth::unhex(&offer.id)
            .and_then(|v| <[u8; 32]>::try_from(v).ok())
            .is_some_and(|id| a.peer(&id).is_some())
    });
    match known {
        Some(auth) => match client_handshake(&mut c, auth, h, offer, sec.encrypt) {
            Ok((peer, keys)) => Ok(Conn::new(c, keys, Some(peer))),
            Err(e) => bail!("{}: {e}", ack.hostname),
        },
        None if offer.open && !sec.encrypt => {
            write_frame(&mut c, FRAME_NOAUTH, &[])?;
            Ok(Conn::plain(c))
        }
        None => bail!(
            "not paired with {}: run `cablecopy pair` on {} and `cablecopy pair --to ...` here{}",
            ack.hostname,
            ack.hostname,
            if offer.open {
                " (it accepts unpaired senders, but not with --encrypt)"
            } else {
                ""
            }
        ),
    }
}

/// Pair with the receiver at `targets` (which shows `code`).
pub fn pair(targets: &[Target], auth: &Auth, code: &str) -> Result<(PeerRec, HelloAck)> {
    let (mut c, ack, _) = dial_any(targets, ROLE_PAIR, [0; 16], &Security::default())?;
    if !ack.supports(FEATURE_PAIR) {
        bail!(
            "{} runs cablecopy {}, which cannot pair; update it",
            ack.hostname,
            ack.app
        );
    }
    c.tcp.set_read_timeout(Some(Duration::from_secs(30)))?;
    let rec = crate::auth::pair_client(&mut c, auth, code, &crate::util::hostname())
        .map_err(anyhow::Error::msg)?;
    Ok((rec, ack))
}

/// Readers per transfer, at least one per stream (see [`run`]).
const READERS: usize = 6;

/// One work item read into memory, waiting for a sender.
struct Ready {
    item: usize,
    buf: Vec<u8>,
    /// xxh3-64 of each piece, in order.
    hashes: Vec<u64>,
}

/// Read every piece of `item` back to back into `buf`; returns their hashes.
fn read_item(
    files: &dyn ReadPieces,
    item: &WorkItem,
    buf: &mut Vec<u8>,
    stop: &AtomicBool,
) -> Result<Vec<u64>> {
    files.read(&item.pieces, buf, stop)?;
    let mut off = 0usize;
    Ok(item
        .pieces
        .iter()
        .map(|p| {
            let b = &buf[off..off + p.len as usize];
            off += b.len();
            xxh3_64(b)
        })
        .collect())
}

/// Compare the chunks the receiver says it has with ours. Returns, per
/// file, which chunks need not be sent, and stores our hash of every chunk
/// checked in `hashes`. For a whole existing file, either every chunk
/// matches and none is sent, or the whole file is sent.
fn check_have(
    m: &Manifest,
    files: &dyn ReadPieces,
    have: &[Have],
    hashes: &[Vec<AtomicU64>],
) -> Vec<Vec<bool>> {
    let cs = m.chunk_size;
    let mut skip: Vec<Vec<bool>> = vec![Vec::new(); m.entries.len()];
    // (have index, chunk, receiver's hash)
    let mut tasks = Vec::new();
    for (hi, h) in have.iter().enumerate() {
        let f = h.file as usize;
        let Some(e) = m.entries.get(f) else { continue };
        let n = num_chunks(e.size, cs);
        if e.dir || h.chunks.len() != h.hashes.len() {
            continue;
        }
        skip[f] = vec![false; n];
        for (&c, &rh) in h.chunks.iter().zip(&h.hashes) {
            if (c as usize) < n {
                tasks.push((hi, c as usize, rh));
            }
        }
    }
    let ok: Vec<AtomicBool> = tasks.iter().map(|_| AtomicBool::new(false)).collect();
    par_for(tasks.len(), 8, |t| {
        let (hi, c, rh) = tasks[t];
        let f = have[hi].file as usize;
        let len = chunk_len(m.entries[f].size, cs, c) as usize;
        let p = Piece {
            file: f,
            offset: c as u64 * cs,
            len: len as u64,
        };
        let mut buf = Vec::new();
        if files.read(&[p], &mut buf, &AtomicBool::new(false)).is_err() {
            return;
        }
        let h = xxh3_64(&buf[..len]);
        if h == rh {
            hashes[f][c].store(h, Ordering::Relaxed);
            ok[t].store(true, Ordering::Relaxed);
        }
    });
    for (t, &(hi, c, _)) in tasks.iter().enumerate() {
        if ok[t].load(Ordering::Relaxed) {
            skip[have[hi].file as usize][c] = true;
        }
    }
    for h in have {
        let f = h.file as usize;
        if !h.whole || f >= skip.len() {
            continue;
        }
        let all = skip[f].len() == num_chunks(m.entries[f].size, cs) && skip[f].iter().all(|&s| s);
        if !all {
            skip[f].iter_mut().for_each(|s| *s = false);
        }
    }
    skip
}

fn run(opts: &SendOptions, m: &Manifest, src: Arc<Source>) -> Result<Stats> {
    let t0 = Instant::now();
    let id: SessionId = random_bytes();
    let targets = if opts.targets.is_empty() {
        connect::targets_for(&opts.addr).with_context(|| format!("resolve {}", opts.addr))?
    } else {
        opts.targets.clone()
    };
    let (mut ctl, ack, via) = dial_any(&targets, ROLE_CONTROL, id, &opts.sec)
        .with_context(|| format!("connect {}", opts.addr))?;
    let mut st = Stats {
        peer: ack,
        via: Some(via),
        paired: ctl.peer.clone(),
        encrypted: ctl.encrypted(),
        ..Default::default()
    };
    if !m.on_exist.is_empty() && !st.peer.supports(FEATURE_ON_EXIST) {
        bail!(
            "{} runs cablecopy {}, which does not take --on-exist from the sender; update it, or start it with `serve --on-exist {}`",
            st.peer.hostname,
            st.peer.app,
            m.on_exist
        );
    }
    write_json(&mut ctl, FRAME_MANIFEST, m)?;
    let acc: Accept = read_json(&mut ctl, FRAME_ACCEPT)?;
    if !acc.ok {
        bail!("receiver refused transfer: {}", acc.reason);
    }
    st.dest_dir = acc.dir;
    st.on_exist = acc.on_exist.clone();
    // Per-file chunk hashes; each slot is written by exactly one worker.
    let hashes: Arc<Vec<Vec<AtomicU64>>> = Arc::new(
        m.entries
            .iter()
            .map(|e| {
                (0..num_chunks(e.size, m.chunk_size))
                    .map(|_| AtomicU64::new(0))
                    .collect()
            })
            .collect(),
    );
    let skip = match &*src {
        Source::Files(files) if !acc.have.is_empty() => check_have(m, &**files, &acc.have, &hashes),
        _ => vec![Vec::new(); m.entries.len()],
    };
    for (i, e) in m.entries.iter().enumerate() {
        for (c, _) in skip[i].iter().enumerate().filter(|(_, &s)| s) {
            st.reused += chunk_len(e.size, m.chunk_size, c);
        }
    }
    st.setup = t0.elapsed();
    opts.reused.store(st.reused, Ordering::Relaxed);

    let items = Arc::new(plan_except(&m.entries, m.chunk_size, |f, c| {
        skip[f].get(c).copied().unwrap_or(false)
    }));
    let nconn = opts.streams.max(1).min(items.len());
    let next = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let first_err: Arc<Mutex<Option<anyhow::Error>>> = Arc::default();
    let conns: Arc<Mutex<Vec<TcpStream>>> = Arc::default();
    let bench = m.bench;
    let cs = m.chunk_size;

    let abort = {
        let (stop, first_err, conns) = (stop.clone(), first_err.clone(), conns.clone());
        move |e: anyhow::Error| {
            let mut fe = first_err.lock().unwrap();
            if fe.is_none() {
                *fe = Some(e);
                stop.store(true, Ordering::SeqCst);
                for c in conns.lock().unwrap().iter() {
                    let _ = c.shutdown(Shutdown::Both);
                }
            }
        }
    };

    let start = Instant::now();
    let mut handles = Vec::with_capacity(nconn);
    // Files: reader threads open, read and hash work items ahead of the
    // senders, so per-file open latency (on Windows, mostly the virus
    // scanner) overlaps instead of stalling each stream. Buffers come from a
    // fixed pool, which bounds memory to `pool * chunk_size`.
    let pipeline = matches!(*src, Source::Files(_));
    let (ready_tx, ready_rx) = mpsc::sync_channel::<Ready>(nconn * 2);
    let ready_rx = Arc::new(Mutex::new(ready_rx));
    let (free_tx, free_rx) = mpsc::channel::<Vec<u8>>();
    let free_rx = Arc::new(Mutex::new(free_rx));
    if pipeline {
        let readers = READERS.max(nconn).min(items.len());
        for _ in 0..readers + nconn + 2 {
            let _ = free_tx.send(Vec::new());
        }
        for _ in 0..readers {
            let (items, next, stop, src, abort, free_rx, ready_tx) = (
                items.clone(),
                next.clone(),
                stop.clone(),
                src.clone(),
                abort.clone(),
                free_rx.clone(),
                ready_tx.clone(),
            );
            handles.push(std::thread::spawn(move || {
                let Source::Files(files) = &*src else { return };
                loop {
                    if stop.load(Ordering::SeqCst) {
                        return;
                    }
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(i) else { return };
                    let mut buf = loop {
                        match free_rx
                            .lock()
                            .unwrap()
                            .recv_timeout(Duration::from_millis(100))
                        {
                            Ok(b) => break b,
                            Err(mpsc::RecvTimeoutError::Timeout) => {
                                if stop.load(Ordering::SeqCst) {
                                    return;
                                }
                            }
                            Err(mpsc::RecvTimeoutError::Disconnected) => return,
                        }
                    };
                    match read_item(&**files, item, &mut buf, &stop) {
                        Ok(hs) => {
                            if ready_tx
                                .send(Ready {
                                    item: i,
                                    buf,
                                    hashes: hs,
                                })
                                .is_err()
                            {
                                return;
                            }
                        }
                        Err(e) => return abort(e),
                    }
                }
            }));
        }
    }
    drop(ready_tx); // senders see the end once every reader is done
    for _ in 0..nconn {
        let sec = opts.sec.clone();
        let (items, hashes, next, stop, src, abort, conns, sent, ready_rx, free_tx) = (
            items.clone(),
            hashes.clone(),
            next.clone(),
            stop.clone(),
            src.clone(),
            abort.clone(),
            conns.clone(),
            opts.sent.clone(),
            ready_rx.clone(),
            free_tx.clone(),
        );
        handles.push(std::thread::spawn(move || {
            // Data connections use the address the control connection got through.
            let (mut c, _) = match dial_target(&via, ROLE_DATA, id, &sec) {
                Ok(x) => x,
                Err(e) => return abort(e.context("data connection")),
            };
            if let Ok(clone) = c.tcp.try_clone() {
                conns.lock().unwrap().push(clone);
            }
            let mut send = |p: &Piece, data: &[u8], h: u64| -> bool {
                if !bench {
                    hashes[p.file][(p.offset / cs) as usize].store(h, Ordering::Relaxed);
                }
                let ch = ChunkHeader {
                    file: p.file as u32,
                    offset: p.offset,
                    hash: h,
                };
                #[cfg(test)]
                let r =
                    tests::fail_write(&mut c, data).and_then(|()| write_chunk(&mut c, &ch, data));
                #[cfg(not(test))]
                let r = write_chunk(&mut c, &ch, data);
                if let Err(e) = r {
                    abort(anyhow::Error::new(e).context("send"));
                    return false;
                }
                sent.fetch_add(data.len() as u64, Ordering::Relaxed);
                true
            };
            if pipeline {
                loop {
                    if stop.load(Ordering::SeqCst) {
                        return;
                    }
                    let r = ready_rx.lock().unwrap().recv();
                    let Ok(r) = r else { break };
                    let mut off = 0usize;
                    for (p, h) in items[r.item].pieces.iter().zip(&r.hashes) {
                        let len = p.len as usize;
                        if !send(p, &r.buf[off..off + len], *h) {
                            return;
                        }
                        off += len;
                    }
                    let _ = free_tx.send(r.buf);
                }
            } else {
                let Source::Mem(m) = &*src else { return };
                loop {
                    if stop.load(Ordering::SeqCst) {
                        return;
                    }
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(i) else { break };
                    for p in &item.pieces {
                        if !send(p, &m[..p.len as usize], 0) {
                            return;
                        }
                    }
                }
            }
            if let Err(e) = write_frame(&mut c, FRAME_END, &[]) {
                abort(e.into());
            }
        }));
    }
    drop((ready_rx, free_tx, free_rx));
    for h in handles {
        let _ = h.join();
    }
    if let Some(e) = first_err.lock().unwrap().take() {
        // Dropping the control connection tells the receiver to discard.
        return Err(e);
    }

    let digests = m
        .entries
        .iter()
        .enumerate()
        .map(|(i, e)| {
            if bench || e.dir || e.size == 0 {
                0
            } else {
                let hs: Vec<u64> = hashes[i]
                    .iter()
                    .map(|a| a.load(Ordering::Relaxed))
                    .collect();
                file_digest(&hs)
            }
        })
        .collect();
    opts.finalizing.store(true, Ordering::Relaxed);
    write_json(
        &mut ctl,
        FRAME_DONE,
        &Done {
            data_conns: nconn,
            digests,
        },
    )?;
    let res: ResultMsg = read_json(&mut ctl, FRAME_RESULT)?;
    st.elapsed = start.elapsed();
    st.bytes = opts.sent.load(Ordering::Relaxed);
    st.files = res.files;
    st.unchanged = res.unchanged;
    st.result = res.clone();
    if !res.ok {
        let mut msg = res.message.clone();
        for fe in &res.errors {
            msg.push_str(&format!("\n  {}: {}", fe.path, fe.error));
        }
        bail!("receiver reported failure: {msg}");
    }
    Ok(st)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::{SenderOnExist, Server, ServerConfig};
    use std::collections::HashMap;
    use std::io::{self, Write};
    use std::net::{SocketAddr, TcpListener};

    /// Chunk writes that still succeed, failures after that, the receiver.
    type Fault = (usize, usize, Arc<Server>);

    /// By receiver address.
    static FAULTS: Mutex<Option<HashMap<SocketAddr, Fault>>> = Mutex::new(None);

    /// Fail like macOS does: part of the data goes out, then ENOBUFS.
    pub(super) fn fail_write(c: &mut Conn, data: &[u8]) -> io::Result<()> {
        let peer = c.tcp.peer_addr()?;
        {
            let mut f = FAULTS.lock().unwrap();
            let Some((ok, fail, srv)) = f.as_mut().and_then(|m| m.get_mut(&peer)) else {
                return Ok(());
            };
            if *ok > 0 {
                *ok -= 1;
                if *ok == 0 {
                    // The receiver only keeps what it has on disk when the
                    // connection drops, and a slow disk may have nothing
                    // yet. The lock holds back the other streams' failures.
                    let t0 = Instant::now();
                    while srv.written() < 1 << 20 && t0.elapsed() < Duration::from_secs(10) {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
                return Ok(());
            }
            if *fail == 0 {
                return Ok(());
            }
            *fail -= 1;
        }
        let _ = c.write_all(&data[..data.len() / 2]);
        #[cfg(unix)]
        let code = libc::ENOBUFS;
        #[cfg(windows)]
        let code = windows_sys::Win32::Networking::WinSock::WSAENOBUFS;
        Err(io::Error::from_raw_os_error(code))
    }

    /// Send a folder with a 24 MiB file, a small file and an empty one while
    /// writes fail as told; returns the result, and the receiver's folder.
    fn send_with_faults(
        ok: usize,
        fail: usize,
    ) -> (Result<Stats>, Vec<u8>, PathBuf, tempfile::TempDir) {
        let tmp = tempfile::TempDir::new().unwrap();
        let tree = tmp.path().join("tree");
        fs::create_dir(&tree).unwrap();
        let mut big = vec![0u8; 24 << 20];
        getrandom::fill(&mut big).unwrap();
        fs::write(tree.join("big"), &big).unwrap();
        fs::write(tree.join("small"), b"small").unwrap();
        fs::write(tree.join("empty"), b"").unwrap();
        let srv = Server::new(ServerConfig {
            dir: tmp.path().join("rx"),
            on_exist: OnExist::Rename,
            log: Arc::new(|s| eprintln!("server: {s}")),
            auth: None,
            open: true,
            sender_on_exist: SenderOnExist::Safe,
        })
        .unwrap();
        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = ln.local_addr().unwrap();
        let rx = srv.clone();
        std::thread::spawn(move || rx.serve(ln));
        FAULTS
            .lock()
            .unwrap()
            .get_or_insert_default()
            .insert(addr, (ok, fail, srv));
        let mut o = SendOptions::new(addr.to_string());
        o.chunk_size = 1 << 20;
        let r = send(&o, &[tree]);
        (r, big, tmp.path().join("rx"), tmp)
    }

    #[test]
    fn out_of_buffers_resumes_by_itself() {
        let (r, big, rx, _tmp) = send_with_faults(12, 2);
        let st = r.unwrap();
        assert!((1..=2).contains(&st.retries), "{} retries", st.retries);
        assert!(st.reused > 0, "started over instead of resuming");
        assert_eq!(st.reused + st.bytes, big.len() as u64 + 5);
        assert!(fs::read(rx.join("tree/big")).unwrap() == big);
        assert_eq!(fs::read(rx.join("tree/small")).unwrap(), b"small");
        assert_eq!(fs::read(rx.join("tree/empty")).unwrap(), b"");
        // No "tree (1)", no leftovers.
        assert_eq!(fs::read_dir(&rx).unwrap().count(), 1);
        assert_eq!(fs::read_dir(rx.join("tree")).unwrap().count(), 3);
    }

    #[test]
    fn out_of_buffers_gives_up() {
        let (r, _, rx, _tmp) = send_with_faults(0, usize::MAX);
        let e = format!("{:#}", r.unwrap_err());
        assert!(e.starts_with("gave up after 5 retries: send: "), "{e}");
        // The receiver tidies up in its own time.
        let t0 = Instant::now();
        while rx.join("tree").exists() && t0.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!rx.join("tree").exists());
    }
}
