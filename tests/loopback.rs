// SPDX-License-Identifier: GPL-3.0-or-later
//! serve + send over loopback.

use cablecopy::client::{self, dial, SendOptions};
use cablecopy::plan::{file_digest, DEFAULT_CHUNK_SIZE};
use cablecopy::proto::*;
use cablecopy::server::{OnExist, SenderOnExist, Server, ServerConfig};
use cablecopy::util::{gbps, human_bytes, random_bytes};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};
use tempfile::TempDir;
use xxhash_rust::xxh3::{xxh3_64, Xxh3};

fn start_server() -> (Arc<Server>, String, TempDir) {
    start_server_with(OnExist::Rename)
}

fn start_server_with(on_exist: OnExist) -> (Arc<Server>, String, TempDir) {
    start_server_policy(on_exist, SenderOnExist::Safe)
}

fn start_server_policy(
    on_exist: OnExist,
    sender_on_exist: SenderOnExist,
) -> (Arc<Server>, String, TempDir) {
    let dir = TempDir::new().unwrap();
    let srv = Server::new(ServerConfig {
        dir: dir.path().join("rx"),
        on_exist,
        log: Arc::new(|s| eprintln!("server: {s}")),
        auth: None,
        open: true,
        sender_on_exist,
    })
    .unwrap();
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = ln.local_addr().unwrap().to_string();
    let s = srv.clone();
    std::thread::spawn(move || s.serve(ln));
    (srv, addr, dir)
}

fn random_vec(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    getrandom::fill(&mut v).unwrap();
    v
}

fn write_random(path: &Path, n: usize) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, random_vec(n)).unwrap();
}

/// Sparse file of `n` bytes with random 1 MiB islands, including one that
/// straddles a chunk boundary and one at the very end.
fn write_sparse_random(path: &Path, n: u64) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let f = File::create(path).unwrap();
    f.set_len(n).unwrap();
    for off in [
        0,
        DEFAULT_CHUNK_SIZE - (512 << 10),
        300 << 20,
        n / 2 + 12345,
        n - (1 << 20),
    ] {
        cablecopy::util::write_all_at(&f, &random_vec(1 << 20), off).unwrap();
    }
}

fn hash_file(p: &Path) -> u64 {
    let mut f = File::open(p).unwrap();
    let mut h = Xxh3::new();
    let mut buf = vec![0u8; 4 << 20];
    loop {
        let n = f.read(&mut buf).unwrap();
        if n == 0 {
            return h.digest();
        }
        h.update(&buf[..n]);
    }
}

/// Relative path -> content hash ("dir" for directories).
fn tree_hashes(root: &Path) -> BTreeMap<String, String> {
    fn walk(root: &Path, d: &Path, out: &mut BTreeMap<String, String>) {
        // The receiver removes its empty staging folder just after a
        // transfer, so it can vanish while we look.
        let Ok(rd) = fs::read_dir(d) else { return };
        for e in rd {
            let p = e.unwrap().path();
            let rel = p
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let Ok(md) = fs::metadata(&p) else { continue };
            if md.is_dir() {
                out.insert(rel, "dir".into());
                walk(root, &p, out);
            } else {
                out.insert(rel, format!("{:016x}", hash_file(&p)));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn no_temp_files(root: &Path) {
    for (k, _) in tree_hashes(root) {
        assert!(
            !k.contains(".cablecopy-part-") && !k.ends_with(".part") && !k.ends_with(".json"),
            "leftover temp file {k}"
        );
    }
}

/// Top-level names in the receiver's folder (not the staging folder).
fn top_names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n != ".cablecopy-partial")
        .collect();
    v.sort();
    v
}

fn small_tree(root: &Path, n: usize) {
    for i in 0..n {
        write_random(
            &root.join(format!("d{}", i % 3)).join(format!("f{i}.dat")),
            1000 + i,
        );
    }
}

/// Sending a folder again saves it as "folder (1)", with nothing piled up
/// inside the first copy.
#[test]
fn resend_renames_top_level_folder() {
    let src = TempDir::new().unwrap();
    let tree = src.path().join("small");
    small_tree(&tree, 30);
    let (srv, addr, _keep) = start_server();
    for _ in 0..3 {
        client::send(&SendOptions::new(&addr), std::slice::from_ref(&tree)).unwrap();
    }
    assert_eq!(top_names(srv.dir()), ["small", "small (1)", "small (2)"]);
    let want = tree_hashes(&tree);
    for d in ["small", "small (1)", "small (2)"] {
        assert_eq!(tree_hashes(&srv.dir().join(d)), want, "{d}");
    }
    let st = client::send(&SendOptions::new(&addr), std::slice::from_ref(&tree)).unwrap();
    assert_eq!(st.result.renamed.len(), 1);
    assert_eq!(st.result.renamed[0].to, "small (3)");
    no_temp_files(srv.dir());
}

/// A finished receive leaves no empty `.cablecopy-partial` folder behind.
#[test]
fn no_empty_staging_folder_left() {
    let src = TempDir::new().unwrap();
    let tree = src.path().join("t");
    small_tree(&tree, 10);
    write_sparse_random(&tree.join("big.bin"), 20 << 20); // staged (> 8 MiB)
    let (srv, addr, _keep) = start_server();
    client::send(&SendOptions::new(&addr), std::slice::from_ref(&tree)).unwrap();
    let stage = srv.dir().join(".cablecopy-partial");
    // The session's cleanup runs right after the result goes out.
    for _ in 0..100 {
        if !stage.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!stage.exists(), "empty staging folder left behind");
    assert_eq!(tree_hashes(&srv.dir().join("t")), tree_hashes(&tree));
}

/// --on-exist skip: identical files are not sent again; changed ones are
/// sent and kept next to the old copy; new ones are added.
#[test]
fn on_exist_skip() {
    let src = TempDir::new().unwrap();
    let tree = src.path().join("t");
    small_tree(&tree, 20);
    write_sparse_random(&tree.join("big.bin"), 40 << 20);
    let (srv, addr, _keep) = start_server_with(OnExist::Skip);
    let st = client::send(&SendOptions::new(&addr), std::slice::from_ref(&tree)).unwrap();
    assert_eq!((st.unchanged, st.reused), (0, 0));
    let st = client::send(&SendOptions::new(&addr), std::slice::from_ref(&tree)).unwrap();
    assert_eq!(st.unchanged, 21);
    assert_eq!(st.bytes, 0, "identical files were sent again");
    assert_eq!(top_names(srv.dir()), ["t"]);
    assert_eq!(tree_hashes(&srv.dir().join("t")), tree_hashes(&tree));

    // Change one file but keep its size and time; add a new one.
    let p = tree.join("d0/f0.dat");
    let md = fs::metadata(&p).unwrap();
    let mut b = fs::read(&p).unwrap();
    b[10] ^= 0xff;
    fs::write(&p, &b).unwrap();
    File::options()
        .write(true)
        .open(&p)
        .unwrap()
        .set_modified(md.modified().unwrap())
        .unwrap();
    write_random(&tree.join("d1/new.dat"), 5000);
    let st = client::send(&SendOptions::new(&addr), std::slice::from_ref(&tree)).unwrap();
    assert_eq!(st.unchanged, 20);
    assert_eq!(st.files, 2);
    assert_eq!(fs::read(srv.dir().join("t/d0/f0 (1).dat")).unwrap(), b);
    assert!(srv.dir().join("t/d1/new.dat").exists());
    no_temp_files(srv.dir());
}

#[test]
fn on_exist_overwrite() {
    let src = TempDir::new().unwrap();
    let tree = src.path().join("t");
    small_tree(&tree, 6);
    let (srv, addr, _keep) = start_server_with(OnExist::Overwrite);
    client::send(&SendOptions::new(&addr), std::slice::from_ref(&tree)).unwrap();
    write_random(&tree.join("d0/f0.dat"), 777);
    client::send(&SendOptions::new(&addr), std::slice::from_ref(&tree)).unwrap();
    assert_eq!(top_names(srv.dir()), ["t"]);
    assert_eq!(tree_hashes(&srv.dir().join("t")), tree_hashes(&tree));
}

/// `send --on-exist`: the sender asks, the receiver's policy decides.
#[test]
fn sender_asks_for_on_exist() {
    let src = TempDir::new().unwrap();
    let tree = src.path().join("t");
    small_tree(&tree, 6);
    let ask = |addr: &str, o: Option<OnExist>| {
        let mut opts = SendOptions::new(addr);
        opts.on_exist = o;
        client::send(&opts, std::slice::from_ref(&tree))
    };
    // A renaming receiver: skip is allowed, overwrite is not.
    let (srv, addr, _keep) = start_server();
    assert_eq!(ask(&addr, None).unwrap().on_exist, "rename");
    let st = ask(&addr, Some(OnExist::Skip)).unwrap();
    assert_eq!(
        (st.on_exist.as_str(), st.unchanged, st.bytes),
        ("skip", 6, 0)
    );
    let e = ask(&addr, Some(OnExist::Overwrite)).unwrap_err();
    assert!(
        format!("{e:#}").contains("does not let senders overwrite"),
        "{e:#}"
    );
    assert_eq!(top_names(srv.dir()), ["t"]);
    assert_eq!(ask(&addr, None).unwrap().result.renamed[0].to, "t (1)");
    // Asking for what the receiver does anyway is fine under any policy.
    let (srv, addr, _keep) = start_server_policy(OnExist::Overwrite, SenderOnExist::Never);
    ask(&addr, Some(OnExist::Overwrite)).unwrap();
    write_random(&tree.join("d0/f0.dat"), 999);
    ask(&addr, Some(OnExist::Overwrite)).unwrap();
    assert_eq!(top_names(srv.dir()), ["t"]);
    assert_eq!(tree_hashes(&srv.dir().join("t")), tree_hashes(&tree));
    let e = ask(&addr, Some(OnExist::Rename)).unwrap_err();
    assert!(
        format!("{e:#}").contains("does not take --on-exist"),
        "{e:#}"
    );
    // --sender-on-exist all: overwrite on a renaming receiver.
    let (srv, addr, _keep) = start_server_policy(OnExist::Rename, SenderOnExist::All);
    ask(&addr, None).unwrap();
    write_random(&tree.join("d1/f1.dat"), 1234);
    assert_eq!(
        ask(&addr, Some(OnExist::Overwrite)).unwrap().on_exist,
        "overwrite"
    );
    assert_eq!(top_names(srv.dir()), ["t"]);
    assert_eq!(tree_hashes(&srv.dir().join("t")), tree_hashes(&tree));
    no_temp_files(srv.dir());
}

#[test]
fn loopback_transfer() {
    let src = TempDir::new().unwrap();
    let tree = src.path().join("tree");
    write_sparse_random(&tree.join("big.bin"), 1 << 30);
    write_random(
        &tree.join("medium.bin"),
        3 * DEFAULT_CHUNK_SIZE as usize + 4321,
    ); // not chunk aligned
    write_random(&tree.join("exact.bin"), 2 * DEFAULT_CHUNK_SIZE as usize);
    fs::write(tree.join("empty.txt"), b"").unwrap();
    for i in 0..50 {
        write_random(
            &tree
                .join("nested")
                .join("deeper")
                .join(format!("small-{i:02}.dat")),
            i * 997,
        );
    }
    fs::create_dir_all(tree.join("nested").join("empty-dir")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(tree.join("medium.bin"), fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mtime = UNIX_EPOCH + Duration::from_secs(1_577_934_245); // 2020-01-02T03:04:05Z
                                                                 // Multi-chunk, single-chunk (created lazily by the receiver) and empty.
    let timed = ["exact.bin", "nested/deeper/small-07.dat", "empty.txt"];
    for f in timed {
        File::options()
            .write(true)
            .open(tree.join(f))
            .unwrap()
            .set_modified(mtime)
            .unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let p = tree.join("nested").join("deeper").join("small-03.dat");
        fs::set_permissions(p, fs::Permissions::from_mode(0o444)).unwrap();
    }
    let single = src.path().join("single.txt");
    fs::write(&single, b"just one file\n").unwrap();

    let (srv, addr, _keep) = start_server();
    let st = client::send(&SendOptions::new(&addr), &[tree.clone(), single.clone()]).unwrap();
    eprintln!(
        "sent {} in {:?}: {:.2} Gb/s (receiver {:.2} Gb/s)",
        human_bytes(st.bytes),
        st.elapsed,
        st.gbps(),
        gbps(st.result.bytes, st.result.seconds)
    );

    let want = tree_hashes(&tree);
    let got = tree_hashes(&srv.dir().join("tree"));
    assert_eq!(got, want);
    assert!(want.contains_key("nested/empty-dir") && want.contains_key("empty.txt"));
    assert_eq!(
        fs::read(srv.dir().join("single.txt")).unwrap(),
        b"just one file\n"
    );
    for f in timed {
        let md = fs::metadata(srv.dir().join("tree").join(f)).unwrap();
        assert_eq!(md.modified().unwrap(), mtime, "mtime of {f} not preserved");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = fs::metadata(srv.dir().join("tree").join("medium.bin"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(m & 0o777, 0o600, "mode not preserved");
        let p = srv.dir().join("tree/nested/deeper/small-03.dat");
        let m = fs::metadata(p).unwrap().permissions().mode();
        assert_eq!(
            m & 0o777,
            0o444,
            "read-only mode of a small file not preserved"
        );
    }
    assert_eq!(
        fs::metadata(srv.dir().join("tree").join("empty.txt"))
            .unwrap()
            .len(),
        0
    );
    no_temp_files(srv.dir());

    // Sending again must not clobber: the new copy gets a " (1)" suffix.
    let mut o = SendOptions::new(&addr);
    o.streams = 2;
    let st = client::send(&o, &[single]).unwrap();
    assert!(
        srv.dir().join("single (1).txt").exists(),
        "second copy not renamed"
    );
    assert_eq!(st.result.renamed.len(), 1);
    assert_eq!(st.result.renamed[0].to, "single (1).txt");
}

#[test]
fn loopback_bench() {
    let (_srv, addr, _keep) = start_server();
    let mut o = SendOptions::new(&addr);
    o.streams = 4;
    let st = client::bench(&o, 512 << 20).unwrap();
    assert_eq!(st.result.bytes, 512 << 20);
    eprintln!("bench: {:.2} Gb/s", st.gbps());
}

#[test]
fn loopback_bench_reverse() {
    let (_srv, addr, _keep) = start_server();
    let mut o = SendOptions::new(&addr);
    o.streams = 3;
    // Not a multiple of the chunk size: the last chunk is short.
    let size = (100 << 20) + 12345;
    let st = client::bench_reverse(&o, size).unwrap();
    assert_eq!(st.bytes, size);
    assert_eq!(st.result.bytes, size);
    assert_eq!(o.sent.load(std::sync::atomic::Ordering::Relaxed), size);
    eprintln!("bench --reverse: {:.2} Gb/s", st.gbps());
}

#[test]
fn reverse_refused_for_file_transfers() {
    let (_srv, addr, _keep) = start_server();
    let mut m = manifest("x.bin", 10, DEFAULT_CHUNK_SIZE);
    m.reverse = true;
    let (_c, _, acc) = raw_session(&addr, &m);
    assert!(!acc.ok);
    assert!(acc.reason.contains("only for bench"), "{}", acc.reason);
}

/// A receiver from before `--reverse`: answers the hello without features.
#[test]
fn reverse_against_old_receiver_is_a_clear_error() {
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = ln.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let (mut c, _) = ln.accept().unwrap();
        read_hello(&mut c).unwrap();
        let old = r#"{"version":1,"hostname":"oldpc","os":"windows","app":"0.1.0-poc"}"#;
        write_frame(&mut c, FRAME_HELLO_ACK, old.as_bytes()).unwrap();
        // An old receiver would now wait for a manifest; hold the socket.
        let mut b = [0u8; 1];
        let _ = c.read(&mut b);
    });
    let e = client::bench_reverse(&SendOptions::new(&addr), 1 << 20).unwrap_err();
    let msg = format!("{e:#}");
    assert!(msg.contains("oldpc") && msg.contains("update it"), "{msg}");
}

/// Open a control connection and send a manifest.
fn raw_session(addr: &str, m: &Manifest) -> (cablecopy::auth::Conn, SessionId, Accept) {
    let id: SessionId = random_bytes();
    let (mut c, _) = dial(addr, ROLE_CONTROL, id).unwrap();
    write_json(&mut c, FRAME_MANIFEST, m).unwrap();
    let acc: Accept = read_json(&mut c, FRAME_ACCEPT).unwrap();
    (c, id, acc)
}

fn manifest(path: &str, size: u64, chunk: u64) -> Manifest {
    Manifest {
        chunk_size: chunk,
        streams: 1,
        bench: false,
        reverse: false,
        entries: vec![Entry {
            path: path.into(),
            size,
            ..Default::default()
        }],
        on_exist: String::new(),
    }
}

#[test]
fn receiver_refuses_traversal() {
    let (srv, addr, _keep) = start_server();
    for p in [
        "../escape.txt",
        "/etc/evil",
        "ok/../../escape",
        "..\\win",
        "C:/x",
    ] {
        let (_c, _, acc) = raw_session(&addr, &manifest(p, 4, DEFAULT_CHUNK_SIZE));
        assert!(!acc.ok, "receiver accepted {p:?}");
    }
    assert!(
        !srv.dir().parent().unwrap().join("escape.txt").exists(),
        "file escaped destination"
    );
}

fn finish(c: &mut cablecopy::auth::Conn, digests: Vec<u64>) -> ResultMsg {
    write_json(
        c,
        FRAME_DONE,
        &Done {
            data_conns: 1,
            digests,
        },
    )
    .unwrap();
    read_json(c, FRAME_RESULT).unwrap()
}

#[test]
fn receiver_detects_corruption() {
    let (srv, addr, _keep) = start_server();
    let data = b"some payload";
    let (mut c, id, acc) = raw_session(
        &addr,
        &manifest("f.bin", data.len() as u64, DEFAULT_CHUNK_SIZE),
    );
    assert!(acc.ok, "{}", acc.reason);
    let (mut d, _) = dial(&addr, ROLE_DATA, id).unwrap();
    // Right length, wrong hash: as if a bit flipped in transit.
    write_chunk(
        &mut d,
        &ChunkHeader {
            file: 0,
            offset: 0,
            hash: xxh3_64(data) ^ 1,
        },
        data,
    )
    .unwrap();
    write_frame(&mut d, FRAME_END, &[]).unwrap();
    d.flush().unwrap();
    let res = finish(&mut c, vec![file_digest(&[xxh3_64(data)])]);
    assert!(
        !res.ok && res.message.contains("checksum mismatch"),
        "{res:?}"
    );
    assert!(!srv.dir().join("f.bin").exists(), "corrupted file was kept");
    no_temp_files(srv.dir());
}

#[test]
fn receiver_detects_digest_mismatch() {
    let (srv, addr, _keep) = start_server();
    let data = b"payload";
    let (mut c, id, _) = raw_session(
        &addr,
        &manifest("g.bin", data.len() as u64, DEFAULT_CHUNK_SIZE),
    );
    let (mut d, _) = dial(&addr, ROLE_DATA, id).unwrap();
    write_chunk(
        &mut d,
        &ChunkHeader {
            file: 0,
            offset: 0,
            hash: xxh3_64(data),
        },
        data,
    )
    .unwrap();
    write_frame(&mut d, FRAME_END, &[]).unwrap();
    let res = finish(&mut c, vec![42]);
    assert!(
        !res.ok && res.errors.len() == 1 && res.errors[0].error.contains("integrity"),
        "{res:?}"
    );
    assert!(!srv.dir().join("g.bin").exists());
}

#[test]
fn receiver_detects_missing_chunks() {
    let (_srv, addr, _keep) = start_server();
    let (mut c, id, _) = raw_session(&addr, &manifest("h.bin", 200 << 10, 64 << 10));
    let (mut d, _) = dial(&addr, ROLE_DATA, id).unwrap();
    let part = vec![0u8; 64 << 10];
    write_chunk(
        &mut d,
        &ChunkHeader {
            file: 0,
            offset: 0,
            hash: xxh3_64(&part),
        },
        &part,
    )
    .unwrap();
    write_frame(&mut d, FRAME_END, &[]).unwrap();
    let res = finish(&mut c, vec![0]);
    assert!(
        !res.ok && res.errors.len() == 1 && res.errors[0].error.contains("missing"),
        "{res:?}"
    );
}

#[test]
fn collect_rejects_nothing_and_skips_symlinks() {
    let d = TempDir::new().unwrap();
    let root: PathBuf = d.path().join("t");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("a"), b"x").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("/etc/passwd", root.join("link")).unwrap();
    let c = client::collect(&[root]).unwrap();
    let paths: Vec<&str> = c.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["t", "t/a"]);
    #[cfg(unix)]
    assert_eq!(c.skipped.len(), 1);
}

/// A TCP proxy to `target` that cuts all connections once `limit` bytes
/// have gone from the client to the server. With `close_server_side`, the
/// receiver sees the connections close (sender killed); without, they just
/// go quiet (cable pulled) and only the sender notices.
///
/// The receiver keeps what it has on disk at the cut, and a slow disk may
/// have nothing yet, so the cut waits until `srv` has written 3 chunks.
/// The sender can meanwhile finish into the socket buffers; its Done (the
/// only thing the control connection, the first one, sends once the data
/// connections are open) never gets through.
fn cutting_proxy(srv: &Server, target: String, limit: u64, close_server_side: bool) -> String {
    let stage = srv.stage_dir().to_path_buf();
    use std::net::{Shutdown, TcpStream};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Mutex;
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = ln.local_addr().unwrap().to_string();
    let total = Arc::new(AtomicU64::new(0));
    let cut = Arc::new(AtomicBool::new(false));
    let clients: Arc<Mutex<Vec<TcpStream>>> = Arc::default();
    let servers: Arc<Mutex<Vec<TcpStream>>> = Arc::default();
    std::thread::spawn(move || {
        for (i, c) in ln.incoming().enumerate() {
            let Ok(c) = c else { return };
            if cut.load(Ordering::SeqCst) {
                continue;
            }
            let s = TcpStream::connect(&target).unwrap();
            clients.lock().unwrap().push(c.try_clone().unwrap());
            servers.lock().unwrap().push(s.try_clone().unwrap());
            let (mut s_rd, mut c_wr) = (s.try_clone().unwrap(), c.try_clone().unwrap());
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut s_rd, &mut c_wr);
            });
            let (total, cut, clients, servers) =
                (total.clone(), cut.clone(), clients.clone(), servers.clone());
            let (mut c_rd, mut s_wr, stage) = (c, s, stage.clone());
            std::thread::spawn(move || {
                let mut buf = vec![0u8; 64 << 10];
                loop {
                    if cut.load(Ordering::SeqCst) {
                        break;
                    }
                    let n = match c_rd.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    // Nothing read after the cut gets through.
                    let done = i == 0 && clients.lock().unwrap().len() > 1;
                    if done || cut.load(Ordering::SeqCst) || s_wr.write_all(&buf[..n]).is_err() {
                        break;
                    }
                    if total.fetch_add(n as u64, Ordering::SeqCst) + n as u64 >= limit
                        && !cut.swap(true, Ordering::SeqCst)
                    {
                        let t0 = Instant::now();
                        while chunks_on_disk(&stage) < 3 && t0.elapsed() < Duration::from_secs(20) {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        // The sender sees its connections closed (FIN).
                        for x in clients.lock().unwrap().iter() {
                            let _ = x.shutdown(Shutdown::Write);
                        }
                        if close_server_side {
                            for x in servers.lock().unwrap().iter() {
                                let _ = x.shutdown(Shutdown::Both);
                            }
                        } else {
                            // Keep the receiver's side open and silent.
                            std::mem::forget(servers.lock().unwrap().drain(..).collect::<Vec<_>>());
                        }
                        break;
                    }
                }
                // After the cut, read and drop whatever the sender still
                // writes until it gives up, so it never blocks in a write
                // (Linux keeps queueing data on a socket shut down for
                // reading, so shutting ours would not stop it).
                while matches!(c_rd.read(&mut buf), Ok(n) if n > 0) {}
            });
        }
    });
    addr
}

/// Whole 1 MiB chunks written to the partial files in `stage`. The test data
/// is random, so a chunk ending in zeros was not written yet.
fn chunks_on_disk(stage: &Path) -> usize {
    let Ok(rd) = fs::read_dir(stage) else {
        return 0;
    };
    let mut n = 0;
    for p in rd.flatten().map(|e| e.path()) {
        if p.extension().is_none_or(|x| x != "part") {
            continue;
        }
        let Ok(f) = File::open(&p) else { continue };
        let len = f.metadata().map_or(0, |m| m.len());
        for c in 1..=len >> 20 {
            let mut end = [0u8; 8];
            let got = cablecopy::util::read_full_at(&f, &mut end, (c << 20) - 8);
            n += usize::from(got.is_ok() && end != [0; 8]);
        }
    }
    n
}

fn stage_files(srv: &Server, ext: &str) -> Vec<PathBuf> {
    match fs::read_dir(srv.stage_dir()) {
        Ok(rd) => rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == ext))
            .collect(),
        Err(_) => vec![],
    }
}

/// Wait until the receiver has saved a resume sidecar that records at
/// least one written chunk (the file can appear before it is complete).
fn wait_for_sidecars(srv: &Server) {
    let t0 = std::time::Instant::now();
    while t0.elapsed() < Duration::from_secs(20) {
        if sidecar_with_chunks(srv).is_some() {
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("no sidecar with written chunks after the cut");
}

/// A sidecar that parses and lists written chunks: (path, contents).
fn sidecar_with_chunks(srv: &Server) -> Option<(PathBuf, serde_json::Value)> {
    stage_files(srv, "json").into_iter().find_map(|p| {
        let v: serde_json::Value = serde_json::from_slice(&fs::read(&p).ok()?).ok()?;
        v["chunks"]
            .as_array()
            .is_some_and(|c| !c.is_empty())
            .then_some((p, v))
    })
}

fn resume_tree(root: &Path) -> u64 {
    write_random(&root.join("big.bin"), 48 << 20);
    write_random(&root.join("odd.bin"), (5 << 20) + 777);
    for i in 0..40 {
        write_random(&root.join("small").join(format!("s{i}.dat")), 3000 + i * 10);
    }
    (48 << 20) + (5 << 20) + 777 + (0..40).map(|i| 3000 + i * 10).sum::<usize>() as u64
}

/// Cut a transfer in the middle (the sender is killed: the receiver sees the
/// connections close), damage one received chunk, and send again: only the
/// missing and damaged chunks are sent, and the result matches.
#[test]
fn resume_after_cut() {
    let src = TempDir::new().unwrap();
    let tree = src.path().join("tree");
    let total = resume_tree(&tree);
    let (srv, addr, _keep) = start_server();
    let mut o = SendOptions::new(cutting_proxy(&srv, addr.clone(), 20 << 20, true));
    o.chunk_size = 1 << 20;
    assert!(client::send(&o, std::slice::from_ref(&tree)).is_err());
    wait_for_sidecars(&srv);
    // The receiver removes the folder it claimed right after it has saved
    // the sidecars.
    let t0 = std::time::Instant::now();
    while srv.dir().join("tree").exists() {
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "partial tree in the destination"
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    // Damage one chunk that the receiver recorded as written.
    let (side, sc) = sidecar_with_chunks(&srv).unwrap();
    let chunk = sc["chunks"][0].as_u64().unwrap();
    // How far the receiver got before the cut depends on timing: at least what
    // it had recorded (minus the chunk damaged here) must be reused.
    let recorded = sc["chunks"].as_array().unwrap().len() as u64;
    let part = side.with_extension("part");
    let f = File::options().write(true).open(&part).unwrap();
    cablecopy::util::write_all_at(&f, b"XXXX", chunk * (1 << 20) + 5).unwrap();
    drop(f);

    let mut o = SendOptions::new(&addr);
    o.chunk_size = 1 << 20;
    let st = client::send(&o, std::slice::from_ref(&tree)).unwrap();
    eprintln!(
        "resumed: {} reused, {} sent of {}",
        human_bytes(st.reused),
        human_bytes(st.bytes),
        human_bytes(total)
    );
    assert!(
        st.reused > 0 && st.reused >= (recorded - 1) << 20,
        "too little reused: {} ({recorded} chunks recorded)",
        st.reused
    );
    assert_eq!(st.reused + st.bytes, total);
    assert_eq!(tree_hashes(&srv.dir().join("tree")), tree_hashes(&tree));
    assert_eq!(top_names(srv.dir()), ["tree"]);
    no_temp_files(srv.dir());
}

/// Partial files left in `.usb4xfer-partial` by a receiver of a former name
/// resume: a new receiver moves them into `.cablecopy-partial`.
#[test]
fn resumes_partials_of_the_former_name() {
    let src = TempDir::new().unwrap();
    let tree = src.path().join("tree");
    let total = resume_tree(&tree);
    let (srv, addr, _keep) = start_server();
    let mut o = SendOptions::new(cutting_proxy(&srv, addr.clone(), 20 << 20, true));
    o.chunk_size = 1 << 20;
    assert!(client::send(&o, std::slice::from_ref(&tree)).is_err());
    wait_for_sidecars(&srv);
    std::thread::sleep(Duration::from_millis(500));
    let dir = srv.dir().to_path_buf();
    fs::rename(srv.stage_dir(), dir.join(".usb4xfer-partial")).unwrap();

    let srv = Server::new(ServerConfig {
        dir: dir.clone(),
        on_exist: OnExist::Rename,
        log: Arc::new(|s| eprintln!("server: {s}")),
        auth: None,
        open: true,
        sender_on_exist: SenderOnExist::Safe,
    })
    .unwrap();
    assert!(!dir.join(".usb4xfer-partial").exists());
    assert!(sidecar_with_chunks(&srv).is_some());
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = ln.local_addr().unwrap().to_string();
    let s = srv.clone();
    std::thread::spawn(move || s.serve(ln));
    let mut o = SendOptions::new(&addr);
    o.chunk_size = 1 << 20;
    let st = client::send(&o, std::slice::from_ref(&tree)).unwrap();
    // How much was written before the cut depends on timing (5 MiB seen on
    // Linux CI); any reuse shows the old partial files were picked up.
    assert!(st.reused > 0, "nothing resumed");
    assert_eq!(st.reused + st.bytes, total);
    assert_eq!(tree_hashes(&dir.join("tree")), tree_hashes(&tree));
    no_temp_files(&dir);
}

/// A cut transfer into a renamed folder leaves neither the claimed
/// "tree (1)" nor temp files of small files (written next to their
/// destination) behind; sending again lands in "tree (1)".
#[test]
fn cut_transfer_leaves_no_claimed_folder() {
    let src = TempDir::new().unwrap();
    let tree = src.path().join("tree");
    resume_tree(&tree);
    let (srv, addr, _keep) = start_server();
    client::send(&SendOptions::new(&addr), std::slice::from_ref(&tree)).unwrap();
    let mut o = SendOptions::new(cutting_proxy(&srv, addr.clone(), 30 << 20, true));
    o.chunk_size = 1 << 20;
    o.streams = 1;
    assert!(client::send(&o, std::slice::from_ref(&tree)).is_err());
    wait_for_sidecars(&srv);
    // The receiver removes the claimed folder just after the cut.
    let until = Instant::now() + Duration::from_secs(10);
    while top_names(srv.dir()) != ["tree"] && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(top_names(srv.dir()), ["tree"]);
    no_temp_files(&srv.dir().join("tree"));
    let mut o = SendOptions::new(&addr);
    o.chunk_size = 1 << 20;
    let st = client::send(&o, std::slice::from_ref(&tree)).unwrap();
    assert!(st.reused > 0, "nothing resumed");
    assert_eq!(top_names(srv.dir()), ["tree", "tree (1)"]);
    assert_eq!(tree_hashes(&srv.dir().join("tree (1)")), tree_hashes(&tree));
    no_temp_files(srv.dir());
}

/// A pulled cable: the receiver does not notice the cut. Sending again
/// stops the stale session (which keeps its partial files) and resumes.
#[test]
fn resume_takes_over_stale_session() {
    let src = TempDir::new().unwrap();
    let tree = src.path().join("tree");
    let total = resume_tree(&tree);
    let (srv, addr, _keep) = start_server();
    let mut o = SendOptions::new(cutting_proxy(&srv, addr.clone(), 24 << 20, false));
    o.chunk_size = 1 << 20;
    assert!(client::send(&o, std::slice::from_ref(&tree)).is_err());
    std::thread::sleep(Duration::from_millis(300));
    // Not judged by its saved state: a slow transfer saves that as it runs.
    assert_eq!(srv.running(), 1, "stale session already ended");

    let mut o = SendOptions::new(&addr);
    o.chunk_size = 1 << 20;
    let st = client::send(&o, std::slice::from_ref(&tree)).unwrap();
    assert!(st.reused >= 8 << 20, "too little reused: {}", st.reused);
    assert_eq!(st.reused + st.bytes, total);
    assert_eq!(tree_hashes(&srv.dir().join("tree")), tree_hashes(&tree));
    no_temp_files(srv.dir());
}

/// A changed source file is not resumed from the old partial (different
/// size or time), and partial files expire.
#[test]
fn partials_expire_and_need_the_same_file() {
    let src = TempDir::new().unwrap();
    let tree = src.path().join("tree");
    resume_tree(&tree);
    let (srv, addr, _keep) = start_server();
    let mut o = SendOptions::new(cutting_proxy(&srv, addr.clone(), 20 << 20, true));
    o.chunk_size = 1 << 20;
    assert!(client::send(&o, std::slice::from_ref(&tree)).is_err());
    wait_for_sidecars(&srv);
    let n_parts = stage_files(&srv, "part").len();
    assert!(n_parts > 0);
    assert_eq!(srv.expire_partials(Duration::from_secs(3600)), 0);

    // Same names, new contents and times: nothing to reuse.
    let tree2 = src.path().join("again").join("tree");
    resume_tree(&tree2);
    let mut o = SendOptions::new(&addr);
    o.chunk_size = 1 << 20;
    let st = client::send(&o, std::slice::from_ref(&tree2)).unwrap();
    assert_eq!(st.reused, 0);
    assert_eq!(tree_hashes(&srv.dir().join("tree")), tree_hashes(&tree2));
    // The first transfer's partial files are still there, until they expire.
    assert!(!stage_files(&srv, "part").is_empty());
    assert!(srv.expire_partials(Duration::ZERO) >= 2);
    assert!(stage_files(&srv, "part").is_empty() && stage_files(&srv, "json").is_empty());
}

/// The receiver saves resume sidecars while a transfer runs, so a receiver
/// that is killed can resume too. A completed transfer leaves none.
#[test]
fn checkpoints_while_receiving() {
    let (srv, addr, _keep) = start_server();
    // A raw sender: one chunk of a 3-chunk file, then wait.
    let cs = 64u64 << 10;
    let data = random_vec(3 * cs as usize);
    let mut m = manifest("slow.bin", data.len() as u64, cs);
    m.entries[0].mtime = 1;
    let (c, id, acc) = raw_session(&addr, &m);
    assert!(acc.ok && acc.have.is_empty());
    let (mut d, _) = dial(&addr, ROLE_DATA, id).unwrap();
    let first = &data[..cs as usize];
    write_chunk(
        &mut d,
        &ChunkHeader {
            file: 0,
            offset: 0,
            hash: xxh3_64(first),
        },
        first,
    )
    .unwrap();
    // Checkpoints are saved every 5 s; a busy CI machine can be late.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let mut side = stage_files(&srv, "json");
    while side.is_empty() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(200));
        side = stage_files(&srv, "json");
    }
    assert_eq!(side.len(), 1, "no checkpoint while receiving");
    // The receiver dies here; simulate a restart with a new server on the
    // same folder: the next session resumes from the checkpoint.
    let dir = srv.dir().to_path_buf();
    drop((c.tcp.shutdown(std::net::Shutdown::Both), d));
    std::thread::sleep(Duration::from_millis(300));
    let srv2 = Server::new(ServerConfig {
        dir,
        on_exist: OnExist::Rename,
        log: Arc::new(|s| eprintln!("server2: {s}")),
        auth: None,
        open: true,
        sender_on_exist: SenderOnExist::Safe,
    })
    .unwrap();
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr2 = ln.local_addr().unwrap().to_string();
    let s2 = srv2.clone();
    std::thread::spawn(move || s2.serve(ln));
    let (mut c, id, acc) = raw_session(&addr2, &m);
    assert_eq!(acc.have.len(), 1);
    assert_eq!(acc.have[0].chunks, [0]);
    let (mut d, _) = dial(&addr2, ROLE_DATA, id).unwrap();
    let mut hs = vec![xxh3_64(first)];
    for i in 1..3 {
        let b = &data[i * cs as usize..(i + 1) * cs as usize];
        hs.push(xxh3_64(b));
        write_chunk(
            &mut d,
            &ChunkHeader {
                file: 0,
                offset: i as u64 * cs,
                hash: xxh3_64(b),
            },
            b,
        )
        .unwrap();
    }
    write_frame(&mut d, FRAME_END, &[]).unwrap();
    let res = finish(&mut c, vec![file_digest(&hs)]);
    assert!(res.ok, "{res:?}");
    assert_eq!(fs::read(srv2.dir().join("slow.bin")).unwrap(), data);
    no_temp_files(srv2.dir());
}
