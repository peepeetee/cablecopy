// SPDX-License-Identifier: GPL-3.0-or-later
//! Files dropped on the app page, read from where they are.
//!
//! A browser does not tell a page where a dropped file is on disk, but the
//! page may read it. So nothing is copied first: the app asks the page for
//! the bytes it needs, when it needs them. The page asks [`Hub::next`] for
//! work (a long poll), reads those pieces and hands them to
//! [`Hub::deliver`]; whoever sends the file waits on a [`Ticket`].
//!
//! The files can be read for as long as the page stays open.

use crate::client::ReadPieces;
use crate::plan::Piece;
use crate::proto::Entry;
use crate::sanitize::sanitize_rel;
use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

/// A page that says nothing for this long is gone. A page that closes says
/// so; this is for a browser that crashed. Long, because a page may be busy
/// with a disk that has to spin up, and a browser slows down the timers of
/// a page in the background to one a minute.
const PAGE_TTL: Duration = Duration::from_secs(90);
/// Work handed to a page that sends nothing is handed out again after this.
const HAND_AGAIN: Duration = Duration::from_secs(30);
/// Read at a time when a file is read from front to back.
const STEP: u64 = 8 << 20;
/// Steps asked for ahead.
const AHEAD: usize = 4;

const GONE: &str = "the app window these files were dropped on was closed or reloaded; \
                    drop them again (what already arrived is not sent twice)";

/// Bytes wanted from a page.
struct Want {
    id: u64,
    drop: u64,
    /// `Piece::file` is the page's number for the file.
    pieces: Vec<Piece>,
    need: usize,
    st: Mutex<WantState>,
    cv: Condvar,
}

struct WantState {
    /// Taken while a delivery fills it.
    buf: Option<Vec<u8>>,
    handed: Option<Instant>,
    done: Option<Result<(), String>>,
    cancelled: bool,
}

#[derive(Default)]
struct PageState {
    queue: VecDeque<Arc<Want>>,
    out: HashMap<u64, Arc<Want>>,
    drops: Vec<Weak<DropTree>>,
    /// Requests of this page being answered now.
    busy: usize,
    seen: Option<Instant>,
    closed: bool,
}

#[derive(Default)]
struct Page {
    st: Mutex<PageState>,
    cv: Condvar,
}

impl Page {
    fn gone(&self) -> bool {
        let s = self.st.lock().unwrap();
        s.closed || (s.busy == 0 && s.seen.is_none_or(|t| t.elapsed() > PAGE_TTL))
    }

    fn ask(self: &Arc<Self>, drop: u64, pieces: Vec<Piece>, buf: Vec<u8>) -> Ticket {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let need = pieces.iter().map(|p| p.len).sum::<u64>() as usize;
        let mut buf = buf;
        if buf.len() < need {
            buf.resize(need, 0);
        }
        let want = Arc::new(Want {
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            drop,
            pieces,
            need,
            st: Mutex::new(WantState {
                buf: Some(buf),
                handed: None,
                done: None,
                cancelled: false,
            }),
            cv: Condvar::new(),
        });
        self.st.lock().unwrap().queue.push_back(want.clone());
        self.cv.notify_one();
        Ticket {
            page: self.clone(),
            want,
        }
    }
}

/// Counts a request of the page as a sign of life while it runs.
struct Busy<'a>(&'a Page);

impl<'a> Busy<'a> {
    fn new(p: &'a Page) -> Self {
        let mut s = p.st.lock().unwrap();
        s.busy += 1;
        s.seen = Some(Instant::now());
        Busy(p)
    }
}

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        let mut s = self.0.st.lock().unwrap();
        s.busy -= 1;
        s.seen = Some(Instant::now());
    }
}

/// Bytes that were asked for and may not have arrived yet.
struct Ticket {
    page: Arc<Page>,
    want: Arc<Want>,
}

impl Ticket {
    /// Wait for the bytes. The buffer may be longer than what was asked.
    fn wait(self, stop: &AtomicBool) -> Result<Vec<u8>, String> {
        let mut st = self.want.st.lock().unwrap();
        loop {
            if let Some(r) = st.done.take() {
                r?;
                return st.buf.take().ok_or_else(|| "no data".to_string());
            }
            if stop.load(Ordering::SeqCst) {
                return Err("stopped".into());
            }
            st = self
                .want
                .cv
                .wait_timeout(st, Duration::from_millis(200))
                .unwrap()
                .0;
            if st.done.is_some() {
                continue;
            }
            let again = st.buf.is_some() && st.handed.is_some_and(|t| t.elapsed() > HAND_AGAIN);
            if again {
                st.handed = None;
            }
            // Never hold a want's lock while taking the page's.
            drop(st);
            if self.page.gone() {
                return Err(GONE.into());
            }
            if again {
                let mut p = self.page.st.lock().unwrap();
                p.queue.push_front(self.want.clone());
                self.page.cv.notify_one();
            }
            st = self.want.st.lock().unwrap();
        }
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        self.want.st.lock().unwrap().cancelled = true;
        self.page.st.lock().unwrap().out.remove(&self.want.id);
    }
}

/// One file or folder of a [`DropTree`].
pub struct Node {
    pub entry: Entry,
    /// The page's number for this file.
    client: usize,
    pub kids: Vec<usize>,
    /// Files and bytes in this folder and below (of a file: itself).
    pub files: u64,
    pub bytes: u64,
    /// Seconds since 1970; of a folder (a page is not told): of the newest
    /// file in it, 0 if there is none.
    pub mtime: u64,
}

impl Node {
    pub fn name(&self) -> &str {
        self.entry.path.rsplit('/').next().unwrap_or("")
    }
}

/// What was dropped at once: files, and folders with everything in them.
pub struct DropTree {
    id: u64,
    page: Arc<Page>,
    pub nodes: Vec<Node>,
    by_path: HashMap<String, usize>,
}

impl DropTree {
    pub fn id(&self) -> u64 {
        self.id
    }

    /// The page was closed: nothing can be read any more.
    pub fn gone(&self) -> bool {
        self.page.gone()
    }

    pub fn find(&self, path: &str) -> Option<usize> {
        self.by_path.get(path).copied()
    }

    /// The items that were dropped, without what is in them.
    pub fn tops(&self) -> impl Iterator<Item = &Node> {
        self.nodes.iter().filter(|n| !n.entry.path.contains('/'))
    }

    /// What a transfer lists.
    pub fn entries(&self) -> Vec<Entry> {
        self.nodes.iter().map(|n| n.entry.clone()).collect()
    }

    /// Read `len` bytes of file `node` from `off`, front to back.
    pub fn reader(self: &Arc<Self>, node: usize, off: u64, len: u64) -> DropReader {
        DropReader {
            tree: self.clone(),
            node,
            next: off,
            end: off + len,
            ahead: VecDeque::new(),
            cur: Vec::new(),
            pos: 0,
            have: 0,
            spare: Vec::new(),
        }
    }

    fn ask(&self, pieces: &[Piece], buf: Vec<u8>) -> Ticket {
        let ps = pieces
            .iter()
            .map(|p| Piece {
                file: self.nodes[p.file].client,
                ..*p
            })
            .collect();
        self.page.ask(self.id, ps, buf)
    }
}

impl ReadPieces for DropTree {
    fn read(&self, pieces: &[Piece], buf: &mut Vec<u8>, stop: &AtomicBool) -> Result<()> {
        *buf = self
            .ask(pieces, std::mem::take(buf))
            .wait(stop)
            .map_err(|e| anyhow!(e))?;
        Ok(())
    }
}

/// Reads part of a dropped file in order, asking a few steps ahead.
pub struct DropReader {
    tree: Arc<DropTree>,
    node: usize,
    next: u64,
    end: u64,
    ahead: VecDeque<(Ticket, usize)>,
    cur: Vec<u8>,
    pos: usize,
    have: usize,
    spare: Vec<Vec<u8>>,
}

impl Read for DropReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos == self.have {
            while self.ahead.len() < AHEAD && self.next < self.end {
                let len = STEP.min(self.end - self.next);
                let p = Piece {
                    file: self.node,
                    offset: self.next,
                    len,
                };
                let buf = self.spare.pop().unwrap_or_default();
                self.ahead
                    .push_back((self.tree.ask(&[p], buf), len as usize));
                self.next += len;
            }
            let Some((t, n)) = self.ahead.pop_front() else {
                return Ok(0);
            };
            let b = t.wait(&AtomicBool::new(false)).map_err(io::Error::other)?;
            let old = std::mem::replace(&mut self.cur, b);
            if !old.is_empty() {
                self.spare.push(old);
            }
            (self.pos, self.have) = (0, n);
        }
        let n = out.len().min(self.have - self.pos);
        out[..n].copy_from_slice(&self.cur[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// A file as the page lists it.
#[derive(serde::Deserialize)]
pub struct DroppedFile {
    pub path: String,
    pub size: u64,
    /// Milliseconds since 1970.
    #[serde(default)]
    pub mtime: i64,
}

/// The pages that files were dropped on.
#[derive(Default)]
pub struct Hub {
    pages: Mutex<HashMap<String, Arc<Page>>>,
    next: AtomicU64,
    /// Drops nobody has used yet.
    waiting: Mutex<HashMap<u64, Arc<DropTree>>>,
}

impl Hub {
    fn page(&self, id: &str) -> Option<Arc<Page>> {
        self.pages.lock().unwrap().get(id).cloned()
    }

    /// Something was dropped on page `page`; returns its number for
    /// [`Self::take`].
    pub fn add(&self, page: &str, files: Vec<DroppedFile>, dirs: Vec<String>) -> Result<u64> {
        if !(8..=64).contains(&page.len()) || !page.bytes().all(|c| c.is_ascii_alphanumeric()) {
            bail!("bad page id");
        }
        // By path, so a folder comes before what is in it.
        let mut all: BTreeMap<String, (Entry, usize)> = BTreeMap::new();
        let dir = |path: String| {
            let e = Entry {
                path,
                dir: true,
                mode: 0o755,
                ..Default::default()
            };
            (e, usize::MAX)
        };
        for d in dirs {
            all.insert(d.clone(), dir(d));
        }
        for (i, f) in files.into_iter().enumerate() {
            let mut p = f.path.as_str();
            while let Some((up, _)) = p.rsplit_once('/') {
                if !all.contains_key(up) {
                    all.insert(up.to_string(), dir(up.to_string()));
                }
                p = up;
            }
            let e = Entry {
                path: f.path.clone(),
                dir: false,
                size: f.size,
                mode: 0o644,
                mtime: f.mtime.saturating_mul(1_000_000),
            };
            if all.insert(f.path.clone(), (e, i)).is_some() {
                bail!("{:?} was dropped twice", f.path);
            }
        }
        if all.is_empty() {
            bail!("nothing was dropped");
        }
        let mut nodes: Vec<Node> = Vec::with_capacity(all.len());
        let mut by_path: HashMap<String, usize> = HashMap::with_capacity(all.len());
        let mut lower = std::collections::HashSet::new();
        for (path, (entry, client)) in all {
            sanitize_rel(&path, false).map_err(anyhow::Error::msg)?;
            if !lower.insert(path.to_lowercase()) {
                bail!("two inputs map to the same destination {path:?}");
            }
            let i = nodes.len();
            if let Some((up, _)) = path.rsplit_once('/') {
                match by_path.get(up) {
                    Some(&u) if nodes[u].entry.dir => nodes[u].kids.push(i),
                    _ => bail!("{up:?} is not a folder"),
                }
            }
            by_path.insert(path, i);
            nodes.push(Node {
                files: u64::from(!entry.dir),
                bytes: entry.size,
                mtime: (entry.mtime / 1_000_000_000).max(0) as u64,
                entry,
                client,
                kids: vec![],
            });
        }
        // A folder's number is lower than those of the things in it.
        for i in (0..nodes.len()).rev() {
            for k in 0..nodes[i].kids.len() {
                let k = nodes[i].kids[k];
                let (f, b, t) = (nodes[k].files, nodes[k].bytes, nodes[k].mtime);
                nodes[i].mtime = nodes[i].mtime.max(t);
                nodes[i].files += f;
                nodes[i].bytes = nodes[i].bytes.saturating_add(b);
            }
        }
        let pg = {
            let mut ps = self.pages.lock().unwrap();
            ps.retain(|_, p| !p.gone());
            ps.entry(page.to_string()).or_default().clone()
        };
        let t = Arc::new(DropTree {
            id: self.next.fetch_add(1, Ordering::Relaxed) + 1,
            page: pg.clone(),
            nodes,
            by_path,
        });
        {
            let mut s = pg.st.lock().unwrap();
            s.seen = Some(Instant::now());
            s.drops.push(Arc::downgrade(&t));
        }
        let mut w = self.waiting.lock().unwrap();
        w.retain(|_, t| !t.gone());
        w.insert(t.id, t.clone());
        Ok(t.id)
    }

    /// Use a drop (once). It is given up when the last reference goes.
    pub fn take(&self, id: u64) -> Result<Arc<DropTree>, String> {
        let t = self.waiting.lock().unwrap().remove(&id);
        t.filter(|t| !t.gone()).ok_or_else(|| GONE.into())
    }

    /// Page `page` is still there.
    pub fn alive(&self, page: &str) {
        if let Some(p) = self.page(page) {
            p.st.lock().unwrap().seen = Some(Instant::now());
        }
    }

    /// Page `page` is being closed.
    pub fn close(&self, page: &str) {
        let p = self.pages.lock().unwrap().remove(page);
        if let Some(p) = p {
            p.st.lock().unwrap().closed = true;
            p.cv.notify_all();
        }
    }

    /// The drops of page `page` that are still in use.
    pub fn in_use(&self, page: &str) -> Vec<u64> {
        let Some(p) = self.page(page) else {
            return vec![];
        };
        // Outside the lock: dropping the last reference to a tree may be up
        // to us.
        let trees: Vec<Arc<DropTree>> = {
            let mut s = p.st.lock().unwrap();
            s.drops.retain(|d| d.strong_count() > 0);
            s.drops.iter().filter_map(Weak::upgrade).collect()
        };
        trees.iter().map(|t| t.id).collect()
    }

    /// The next bytes to read, for page `page`; waits up to `wait`, unless
    /// `left()` says that the page stopped listening. `{"end": true}`: no
    /// drop of this page is in use any more.
    pub fn next(&self, page: &str, wait: Duration, left: &dyn Fn() -> bool) -> Value {
        let end = json!({ "end": true });
        let Some(p) = self.page(page) else {
            return end;
        };
        let _busy = Busy::new(&p);
        let t0 = Instant::now();
        loop {
            if self.in_use(page).is_empty() {
                return end;
            }
            let mut s = p.st.lock().unwrap();
            if s.queue.is_empty() {
                s =
                    p.cv.wait_timeout(s, wait.min(Duration::from_millis(250)))
                        .unwrap()
                        .0;
            }
            // Before taking work that nobody would do.
            if left() {
                if !s.queue.is_empty() {
                    p.cv.notify_one();
                }
                return json!({ "none": true });
            }
            while let Some(w) = s.queue.pop_front() {
                let mut ws = w.st.lock().unwrap();
                if ws.cancelled || ws.done.is_some() {
                    continue;
                }
                ws.handed = Some(Instant::now());
                drop(ws);
                let v = json!({
                    "id": w.id,
                    "drop": w.drop,
                    "pieces": w.pieces.iter()
                        .map(|p| json!([p.file, p.offset, p.len])).collect::<Vec<_>>(),
                });
                s.out.insert(w.id, w);
                return v;
            }
            drop(s);
            if t0.elapsed() >= wait {
                return json!({ "none": true });
            }
        }
    }

    /// The page sends the bytes of request `id`: `len` bytes from `r`.
    pub fn deliver(&self, page: &str, id: u64, len: u64, r: &mut impl Read) -> Result<(), String> {
        let p = self.page(page).ok_or("unknown page")?;
        let _busy = Busy::new(&p);
        let want = p.st.lock().unwrap().out.get(&id).cloned();
        let buf = want
            .as_ref()
            .filter(|w| w.need as u64 == len)
            .and_then(|w| w.st.lock().unwrap().buf.take());
        let (Some(w), Some(mut buf)) = (want, buf) else {
            // Nobody waits for it any more, or it came already.
            io::copy(&mut r.take(len), &mut io::sink()).map_err(|e| e.to_string())?;
            return Ok(());
        };
        let got = r.read_exact(&mut buf[..w.need]);
        let mut st = w.st.lock().unwrap();
        st.buf = Some(buf);
        match got {
            Ok(()) => {
                st.done = Some(Ok(()));
                w.cv.notify_all();
                Ok(())
            }
            Err(e) => {
                // The page tries again, or says what is wrong.
                st.handed = Some(Instant::now());
                Err(e.to_string())
            }
        }
    }

    /// The page cannot read what request `id` asks for.
    pub fn fail(&self, page: &str, id: u64, why: &str) {
        let Some(p) = self.page(page) else { return };
        let w = p.st.lock().unwrap().out.get(&id).cloned();
        if let Some(w) = w {
            let mut st = w.st.lock().unwrap();
            if st.done.is_none() {
                st.done = Some(Err(why.to_string()));
                w.cv.notify_all();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: &str = "page0001";

    fn f(path: &str, size: u64) -> DroppedFile {
        DroppedFile {
            path: path.into(),
            size,
            mtime: 1_700_000_000_000,
        }
    }

    fn byte(file: usize, off: u64) -> u8 {
        (off * 7 + off / 4096 + file as u64) as u8
    }

    /// Do one piece of work as the page would.
    fn serve_one(hub: &Hub) -> Value {
        let v = hub.next(PAGE, Duration::from_secs(5), &|| false);
        if let Some(id) = v["id"].as_u64() {
            let mut b = Vec::new();
            for p in v["pieces"].as_array().unwrap() {
                let n = |i: usize| p[i].as_u64().unwrap();
                b.extend((n(1)..n(1) + n(2)).map(|o| byte(n(0) as usize, o)));
            }
            hub.deliver(PAGE, id, b.len() as u64, &mut &b[..]).unwrap();
        }
        v
    }

    #[test]
    fn tree_has_folders_and_totals() {
        let hub = Hub::default();
        let id = hub
            .add(
                PAGE,
                vec![f("d/s/x", 5), f("top", 1), f("d/y", 7)],
                vec!["d".into(), "d/empty".into()],
            )
            .unwrap();
        let t = hub.take(id).unwrap();
        let ps: Vec<&str> = t.nodes.iter().map(|n| n.entry.path.as_str()).collect();
        assert_eq!(ps, ["d", "d/empty", "d/s", "d/s/x", "d/y", "top"]);
        let d = &t.nodes[t.find("d").unwrap()];
        assert_eq!((d.files, d.bytes, d.kids.len()), (2, 12, 3));
        assert_eq!(d.mtime, 1_700_000_000);
        assert_eq!(t.tops().count(), 2);
        assert_eq!(t.nodes[3].entry.mtime, 1_700_000_000_000_000_000);
        assert!(hub.take(id).is_err(), "used twice");
        for bad in ["../x", "/x", "a//b", "a\\b", ""] {
            assert!(hub.add(PAGE, vec![f(bad, 1)], vec![]).is_err(), "{bad:?}");
        }
        assert!(hub.add(PAGE, vec![f("a", 1), f("A", 1)], vec![]).is_err());
        assert!(hub.add(PAGE, vec![f("a", 1), f("a/b", 1)], vec![]).is_err());
        assert!(hub.add(PAGE, vec![], vec![]).is_err());
    }

    #[test]
    fn reads_in_order_and_ends() {
        let hub = Arc::new(Hub::default());
        let size = 3 * STEP + 12345;
        let id = hub
            .add(PAGE, vec![f("a", 1), f("big", size)], vec![])
            .unwrap();
        let t = hub.take(id).unwrap();
        assert_eq!(hub.in_use(PAGE), [id]);
        let h2 = hub.clone();
        let page = std::thread::spawn(move || while serve_one(&h2)["end"] != true {});
        let mut out = Vec::new();
        t.reader(t.find("big").unwrap(), 100, size - 100)
            .read_to_end(&mut out)
            .unwrap();
        assert_eq!(out.len() as u64, size - 100);
        assert!(out
            .iter()
            .enumerate()
            .all(|(i, &b)| b == byte(1, i as u64 + 100)));
        drop(t);
        page.join().unwrap();
        assert!(hub.in_use(PAGE).is_empty());
    }

    #[test]
    fn errors_reach_the_reader() {
        let hub = Arc::new(Hub::default());
        let id = hub.add(PAGE, vec![f("a", 9)], vec![]).unwrap();
        let t = hub.take(id).unwrap();
        // A delivery that is cut short can be repeated.
        let (h2, t2) = (hub.clone(), t.clone());
        let rd = std::thread::spawn(move || {
            let mut s = Vec::new();
            t2.reader(0, 0, 9).read_to_end(&mut s).map(|_| s)
        });
        let v = h2.next(PAGE, Duration::from_secs(5), &|| false);
        let rid = v["id"].as_u64().unwrap();
        assert!(h2.deliver(PAGE, rid, 9, &mut &b"1234"[..]).is_err());
        h2.deliver(PAGE, rid, 9, &mut &b"123456789"[..]).unwrap();
        assert_eq!(rd.join().unwrap().unwrap(), b"123456789");
        // A file the page cannot read.
        let t2 = t.clone();
        let rd = std::thread::spawn(move || t2.reader(0, 0, 9).read(&mut [0; 9]));
        let v = h2.next(PAGE, Duration::from_secs(5), &|| false);
        h2.fail(PAGE, v["id"].as_u64().unwrap(), "a: it changed");
        assert_eq!(rd.join().unwrap().unwrap_err().to_string(), "a: it changed");
        // The page is closed.
        let t2 = t.clone();
        let rd = std::thread::spawn(move || t2.reader(0, 0, 9).read(&mut [0; 9]));
        std::thread::sleep(Duration::from_millis(50));
        hub.close(PAGE);
        let e = rd.join().unwrap().unwrap_err().to_string();
        assert!(e.contains("closed or reloaded"), "{e}");
        assert!(t.gone());
    }
}
