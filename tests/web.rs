// SPDX-License-Identifier: GPL-3.0-or-later
//! `cablecopy web` over loopback: key, ranged downloads, folder zips, uploads.

use cablecopy::server::OnExist;
use cablecopy::web::{WebConfig, WebServer};
use cablecopy::zipstream::{write_zip, zip_len, ZipEntry};
use std::fs;
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;
use xxhash_rust::xxh3::xxh3_64;

struct Resp {
    code: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Resp {
    fn h(&self, k: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(a, _)| a.eq_ignore_ascii_case(k))
            .map(|(_, v)| v.as_str())
    }
}

/// A keep-alive HTTP/1.1 connection.
struct Conn {
    r: BufReader<TcpStream>,
    w: TcpStream,
}

impl Conn {
    fn new(addr: &str) -> Conn {
        let s = TcpStream::connect(addr).unwrap();
        Conn {
            w: s.try_clone().unwrap(),
            r: BufReader::new(s),
        }
    }

    fn req(&mut self, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Resp {
        let mut h = format!("{method} {path} HTTP/1.1\r\nHost: test\r\n");
        for (k, v) in headers {
            h.push_str(&format!("{k}: {v}\r\n"));
        }
        if method == "PUT" || method == "POST" {
            h.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        h.push_str("\r\n");
        self.w.write_all(h.as_bytes()).unwrap();
        self.w.write_all(body).unwrap();
        let mut line = String::new();
        self.r.read_line(&mut line).unwrap();
        let code: u16 = line.split_whitespace().nth(1).unwrap().parse().unwrap();
        let mut headers = Vec::new();
        loop {
            let mut l = String::new();
            self.r.read_line(&mut l).unwrap();
            let l = l.trim_end();
            if l.is_empty() {
                break;
            }
            let (k, v) = l.split_once(':').unwrap();
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
        let mut resp = Resp {
            code,
            headers,
            body: vec![],
        };
        let n: usize = resp.h("content-length").unwrap().parse().unwrap();
        if method != "HEAD" {
            resp.body = vec![0; n];
            self.r.read_exact(&mut resp.body).unwrap();
        }
        resp
    }
}

fn random_vec(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    getrandom::fill(&mut v).unwrap();
    v
}

struct Fixture {
    addr: String,
    key: String,
    dir: TempDir,
}

fn start() -> Fixture {
    start_with(OnExist::Rename, "k7m2qp")
}

fn start_with(on_exist: OnExist, key: &str) -> Fixture {
    let dir = TempDir::new().unwrap();
    let share = dir.path().join("share");
    fs::create_dir_all(share.join("sub/deeper")).unwrap();
    fs::create_dir_all(share.join("empty")).unwrap();
    fs::write(share.join("big.bin"), random_vec(5 << 20)).unwrap();
    fs::write(share.join("sub/ü x.txt"), b"hello").unwrap();
    fs::write(share.join("sub/deeper/r.bin"), random_vec(300_000)).unwrap();
    fs::write(share.join("sub/zero"), b"").unwrap();
    fs::write(share.join("x.cablecopy-part-abc"), b"partial").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("/etc/hosts", share.join("link")).unwrap();
    let srv = WebServer::new(WebConfig {
        roots: vec![share],
        upload_dir: Some(dir.path().join("up")),
        key: key.into(),
        open_on_cable: true,
        apps: vec![],
        from_app: false,
        on_exist,
        log: Arc::new(|s| eprintln!("web: {s}")),
    })
    .unwrap();
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = ln.local_addr().unwrap().to_string();
    std::thread::spawn(move || srv.serve(ln));
    Fixture {
        addr,
        key: key.into(),
        dir,
    }
}

/// Log in with ?k= and return the cookie header value.
fn login(c: &mut Conn, key: &str) -> String {
    let r = c.req("GET", &format!("/?k={key}"), &[], b"");
    assert_eq!(r.code, 303);
    assert_eq!(r.h("location"), Some("/"));
    let sc = r.h("set-cookie").unwrap();
    assert!(sc.contains("HttpOnly"), "{sc}");
    sc.split(';').next().unwrap().to_string()
}

#[test]
fn key_is_required() {
    let f = start();
    let mut c = Conn::new(&f.addr);
    let r = c.req("GET", "/", &[], b"");
    assert_eq!(r.code, 401);
    assert!(String::from_utf8_lossy(&r.body).contains("access key"));
    let r = c.req("GET", "/f/share/big.bin", &[], b"");
    assert_eq!(r.code, 401);
    // The key form always goes to "/", never back to the file.
    let body = String::from_utf8_lossy(&r.body).into_owned();
    assert!(
        body.contains("action=\"/\"") && !body.contains("big.bin"),
        "{body}"
    );
    let r = c.req("PUT", "/upload?path=a", &[], b"x");
    assert_eq!(r.code, 401);
    assert!(!f.dir.path().join("up/a").exists());
    let r = c.req("GET", "/?k=aaaaaa", &[], b"");
    assert_eq!(r.code, 401);
    assert!(String::from_utf8_lossy(&r.body).contains("id=kerr>That key is not right"));
    // A wrong cookie does not count either.
    let mut c = Conn::new(&f.addr);
    let r = c.req("GET", "/", &[("Cookie", "cablecopy_session=nope")], b"");
    assert_eq!(r.code, 401);
    // Typed key: case and a dash do not matter.
    let cookie = login(&mut c, "K7M-2QP");
    let r = c.req("GET", "/", &[("Cookie", &cookie)], b"");
    assert_eq!(r.code, 200);
    // ?k= works directly on a download (curl, wget).
    let r = c.req("GET", &format!("/f/share/sub/zero?k={}", f.key), &[], b"");
    assert_eq!(r.code, 200);
}

/// A 4-digit key has 10 tries in all, however many connections make them,
/// and then even the right key is refused. Browsers already in stay in.
#[test]
fn short_key_has_ten_tries() {
    let f = start_with(OnExist::Rename, "4071");
    let mut c = Conn::new(&f.addr);
    let cookie = login(&mut c, "40-71");
    // The same wrong key again, or one of another length, does not count.
    for k in ["0000", "0000", "0000", "123", "k7m2qp"] {
        let r = Conn::new(&f.addr).req("GET", &format!("/?k={k}"), &[], b"");
        assert_eq!(r.code, 401);
        assert!(String::from_utf8_lossy(&r.body).contains("id=kerr>That key is not right"));
    }
    let hs: Vec<_> = (1..=40)
        .map(|i| {
            let addr = f.addr.clone();
            std::thread::spawn(move || {
                let r = Conn::new(&addr).req("GET", &format!("/?k={i:04}"), &[], b"");
                String::from_utf8_lossy(&r.body).contains("id=kerr>That key is not right")
            })
        })
        .collect();
    let judged = hs.into_iter().map(|h| h.join().unwrap());
    // 0000 was the first; the tenth answers "too many".
    assert_eq!(judged.filter(|x| *x).count(), 8);
    let r = Conn::new(&f.addr).req("GET", "/?k=4071", &[], b"");
    assert_eq!(r.code, 401);
    assert!(String::from_utf8_lossy(&r.body).contains("id=kerr>Too many wrong keys"));
    let r = c.req("GET", "/", &[("Cookie", &cookie)], b"");
    assert_eq!(r.code, 200);
}

#[test]
fn listing_and_ranges() {
    let f = start();
    let mut c = Conn::new(&f.addr);
    let cookie = login(&mut c, &f.key);
    let ck = [("Cookie", cookie.as_str())];
    // The shared folder itself, then what is in it.
    let top = String::from_utf8(c.req("GET", "/", &ck, b"").body).unwrap();
    assert!(top.contains("/b/share\"") && !top.contains("big.bin"));
    let page = String::from_utf8(c.req("GET", "/b/share", &ck, b"").body).unwrap();
    assert!(page.contains("big.bin") && page.contains("/b/share/sub"));
    assert!(page.contains("/z/share/sub"));
    assert!(!page.contains("cablecopy-part"), "partial files are hidden");
    assert!(!page.contains(">link<"), "symlinks are hidden");
    let sub = String::from_utf8(c.req("GET", "/b/share/sub", &ck, b"").body).unwrap();
    assert!(sub.contains("/f/share/sub/%C3%BC%20x.txt"), "{sub}");

    let want = fs::read(f.dir.path().join("share/big.bin")).unwrap();
    let full = c.req("GET", "/f/share/big.bin", &ck, b"");
    assert_eq!(full.code, 200);
    assert_eq!(full.h("accept-ranges"), Some("bytes"));
    assert!(full.h("content-disposition").unwrap().contains("big.bin"));
    assert_eq!(xxh3_64(&full.body), xxh3_64(&want));
    let etag = full.h("etag").unwrap().to_string();

    // A resumed download: first part, then the rest from where it stopped.
    let a = c.req(
        "GET",
        "/f/share/big.bin",
        &[ck[0], ("Range", "bytes=0-1234566")],
        b"",
    );
    assert_eq!(a.code, 206);
    assert_eq!(
        a.h("content-range"),
        Some(format!("bytes 0-1234566/{}", want.len()).as_str())
    );
    let b = c.req(
        "GET",
        "/f/share/big.bin",
        &[ck[0], ("Range", "bytes=1234567-"), ("If-Range", &etag)],
        b"",
    );
    assert_eq!(b.code, 206);
    let mut joined = a.body.clone();
    joined.extend_from_slice(&b.body);
    assert_eq!(xxh3_64(&joined), xxh3_64(&want));

    let t = c.req(
        "GET",
        "/f/share/big.bin",
        &[ck[0], ("Range", "bytes=-100")],
        b"",
    );
    assert_eq!(t.body, &want[want.len() - 100..]);
    let bad = c.req(
        "GET",
        "/f/share/big.bin",
        &[ck[0], ("Range", "bytes=99999999-")],
        b"",
    );
    assert_eq!(bad.code, 416);
    assert_eq!(
        bad.h("content-range"),
        Some(format!("bytes */{}", want.len()).as_str())
    );
    // The file changed (different validator): the whole file again.
    let stale = c.req(
        "GET",
        "/f/share/big.bin",
        &[ck[0], ("Range", "bytes=10-"), ("If-Range", "\"old\"")],
        b"",
    );
    assert_eq!(stale.code, 200);
    assert_eq!(stale.body.len(), want.len());
    let head = c.req("HEAD", "/f/share/big.bin", &ck, b"");
    assert_eq!(head.code, 200);
    assert_eq!(
        head.h("content-length"),
        Some(want.len().to_string().as_str())
    );

    for bad in [
        "/f/share/../share/big.bin",
        "/f/share/%2e%2e/x",
        "/f/share/link",
        "/f/share/x.cablecopy-part-abc",
        "/f/nope/big.bin",
        "/f/share/sub%2F..%2F..%2Fx",
    ] {
        assert_eq!(c.req("GET", bad, &ck, b"").code, 404, "{bad}");
    }
}

#[test]
fn folder_zip() {
    let f = start();
    let mut c = Conn::new(&f.addr);
    let cookie = login(&mut c, &f.key);
    let ck = [("Cookie", cookie.as_str())];
    let r = c.req("GET", "/z/share/sub", &ck, b"");
    assert_eq!(r.code, 200);
    assert_eq!(r.h("content-type"), Some("application/zip"));
    assert!(r.h("content-disposition").unwrap().contains("sub.zip"));
    let mut z = zip::ZipArchive::new(Cursor::new(&r.body)).unwrap();
    let mut names = vec![];
    for i in 0..z.len() {
        let mut e = z.by_index(i).unwrap();
        let name = e.name().unwrap().to_string();
        let mut data = vec![];
        e.read_to_end(&mut data).unwrap();
        if !name.ends_with('/') {
            let disk = fs::read(f.dir.path().join("share").join(&name)).unwrap();
            assert_eq!(xxh3_64(&data), xxh3_64(&disk), "{name}");
        }
        names.push(name);
    }
    names.sort();
    assert_eq!(
        names,
        [
            "sub/",
            "sub/deeper/",
            "sub/deeper/r.bin",
            "sub/zero",
            "sub/ü x.txt"
        ]
    );
    // "Download all" includes empty folders and leaves out symlinks.
    let all = c.req("GET", "/z/share", &ck, b"");
    let z = zip::ZipArchive::new(Cursor::new(&all.body)).unwrap();
    let names: Vec<String> = z.file_names().map(|n| n.unwrap().to_string()).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    assert!(names.contains(&"share/empty/") && names.contains(&"share/big.bin"));
    assert!(!names
        .iter()
        .any(|n| n.contains("link") || n.contains("part")));
    unzip_test(&all.body, f.dir.path());
}

/// Check an archive with Info-ZIP's `unzip -t` where it is installed.
fn unzip_test(data: &[u8], tmp: &Path) {
    let p = tmp.join("t.zip");
    fs::write(&p, data).unwrap();
    match std::process::Command::new("unzip")
        .arg("-t")
        .arg(&p)
        .output()
    {
        Ok(o) => assert!(
            o.status.success(),
            "unzip -t: {}",
            String::from_utf8_lossy(&o.stdout)
        ),
        Err(_) => eprintln!("unzip not installed; skipped"),
    }
}

#[test]
fn zip64_end_records_for_many_entries() {
    // 70,000 entries forces the ZIP64 end of central directory.
    let d = TempDir::new().unwrap();
    let one = d.path().join("one");
    fs::write(&one, b"x").unwrap();
    let entries: Vec<ZipEntry> = (0..70_000)
        .map(|i| ZipEntry {
            name: format!("d/{i}"),
            src: Some(cablecopy::zipstream::FileSource::Disk(one.clone())),
            size: 1,
            mtime: 1_797_417_042,
        })
        .collect();
    let mut out = Vec::new();
    write_zip(&entries, &mut out).unwrap();
    assert_eq!(out.len() as u64, zip_len(&entries));
    let z = zip::ZipArchive::new(Cursor::new(&out)).unwrap();
    assert_eq!(z.len(), 70_000);
    unzip_test(&out, d.path());
}

#[test]
fn uploads() {
    let f = start();
    let up = f.dir.path().join("up");
    let mut c = Conn::new(&f.addr);
    let cookie = login(&mut c, &f.key);
    let ck = [("Cookie", cookie.as_str())];
    let data = random_vec(3 << 20);
    let r = c.req(
        "PUT",
        "/upload?path=photos%2Fa%20b.jpg&mtime=1700000000000",
        &ck,
        &data,
    );
    assert_eq!(r.code, 201, "{}", String::from_utf8_lossy(&r.body));
    let j: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(j["saved"], "photos/a b.jpg");
    let got = fs::read(up.join("photos/a b.jpg")).unwrap();
    assert_eq!(xxh3_64(&got), xxh3_64(&data));
    let mt = fs::metadata(up.join("photos/a b.jpg"))
        .unwrap()
        .modified()
        .unwrap();
    assert_eq!(
        mt.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
        1_700_000_000
    );
    // Same name again: kept side by side, never overwritten.
    let r = c.req("PUT", "/upload?path=photos%2Fa%20b.jpg", &ck, b"second");
    assert_eq!(r.code, 201);
    let j: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(j["saved"], "photos/a b (1).jpg");
    assert_eq!(fs::read(up.join("photos/a b (1).jpg")).unwrap(), b"second");
    assert_eq!(
        xxh3_64(&fs::read(up.join("photos/a b.jpg")).unwrap()),
        xxh3_64(&data)
    );
    // The connection is still usable after uploads.
    assert_eq!(c.req("GET", "/", &ck, b"").code, 200);

    for bad in [
        "..%2Fescape",
        "%2Fabs",
        "a%2F..%2F..%2Fb",
        "",
        "x.cablecopy-part-1",
    ] {
        let mut c = Conn::new(&f.addr);
        let r = c.req("PUT", &format!("/upload?path={bad}"), &ck, b"nope");
        assert_eq!(r.code, 400, "{bad}");
    }
    assert!(!f.dir.path().join("escape").exists());
    let leftovers: Vec<_> = fs::read_dir(up.join("photos"))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains("cablecopy-part"))
        .collect();
    assert!(leftovers.is_empty());
}

#[test]
fn interrupted_upload_leaves_nothing() {
    let f = start();
    let mut c = Conn::new(&f.addr);
    let cookie = login(&mut c, &f.key);
    let head = format!(
        "PUT /upload?path=cut.bin HTTP/1.1\r\nHost: t\r\nCookie: {cookie}\r\nContent-Length: 1000000\r\n\r\n"
    );
    c.w.write_all(head.as_bytes()).unwrap();
    c.w.write_all(&[7u8; 1000]).unwrap();
    c.w.shutdown(std::net::Shutdown::Both).unwrap();
    drop(c);
    std::thread::sleep(std::time::Duration::from_millis(300));
    let up = f.dir.path().join("up");
    let names: Vec<String> = fs::read_dir(&up)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.is_empty(), "{names:?}");
}

fn put(c: &mut Conn, ck: &[(&str, &str)], q: &str, body: &[u8]) -> serde_json::Value {
    let r = c.req("PUT", &format!("/upload?{q}"), ck, body);
    assert_eq!(r.code, 201, "{}", String::from_utf8_lossy(&r.body));
    serde_json::from_slice(&r.body).unwrap()
}

/// Dropping a folder that already exists saves the new upload as
/// "folder (1)/" as a whole, instead of "(1)" copies inside the folder.
#[test]
fn folder_upload_renames_top_level() {
    let f = start();
    let up = f.dir.path().join("up");
    let mut c = Conn::new(&f.addr);
    let cookie = login(&mut c, &f.key);
    let ck = [("Cookie", cookie.as_str())];
    for batch in ["b1", "b2", "b3"] {
        for name in ["a.txt", "sub%2Fb.txt"] {
            put(
                &mut c,
                &ck,
                &format!("path=album%2F{name}&batch={batch}"),
                batch.as_bytes(),
            );
        }
    }
    for (dir, batch) in [("album", "b1"), ("album (1)", "b2"), ("album (2)", "b3")] {
        assert_eq!(
            fs::read(up.join(dir).join("a.txt")).unwrap(),
            batch.as_bytes()
        );
        assert_eq!(
            fs::read(up.join(dir).join("sub/b.txt")).unwrap(),
            batch.as_bytes()
        );
        let n = fs::read_dir(up.join(dir)).unwrap().count();
        assert_eq!(n, 2, "{dir} has extra entries");
    }
    // Single files still get "name (1).ext".
    put(&mut c, &ck, "path=one.txt&batch=b4", b"1");
    let j = put(&mut c, &ck, "path=one.txt&batch=b5", b"2");
    assert_eq!(j["saved"], "one (1).txt");
}

#[test]
fn upload_skip_and_overwrite() {
    let f = start_with(OnExist::Skip, "k7m2qp");
    let up = f.dir.path().join("up");
    let mut c = Conn::new(&f.addr);
    let cookie = login(&mut c, &f.key);
    let ck = [("Cookie", cookie.as_str())];
    let q = "path=d%2Fx.bin&batch=a&mtime=1700000000000";
    let j = put(&mut c, &ck, q, b"same");
    assert_eq!(j["unchanged"], false);
    // Identical: left alone, nothing new.
    let j = put(
        &mut c,
        &ck,
        "path=d%2Fx.bin&batch=b&mtime=1700000000000",
        b"same",
    );
    assert_eq!(
        (j["saved"].as_str(), j["unchanged"].as_bool()),
        (Some("d/x.bin"), Some(true))
    );
    // Same size and time, other contents: kept side by side.
    let j = put(
        &mut c,
        &ck,
        "path=d%2Fx.bin&batch=c&mtime=1700000000000",
        b"diff",
    );
    assert_eq!(j["saved"], "d/x (1).bin");
    assert_eq!(fs::read_dir(up.join("d")).unwrap().count(), 2);
    assert!(!up.join("d (1)").exists());

    let f = start_with(OnExist::Overwrite, "k7m2qp");
    let up = f.dir.path().join("up");
    let mut c = Conn::new(&f.addr);
    let cookie = login(&mut c, &f.key);
    let ck = [("Cookie", cookie.as_str())];
    put(&mut c, &ck, "path=d%2Fx.bin&batch=a", b"old");
    let j = put(&mut c, &ck, "path=d%2Fx.bin&batch=b", b"new contents");
    assert_eq!(j["saved"], "d/x.bin");
    assert_eq!(fs::read(up.join("d/x.bin")).unwrap(), b"new contents");
    assert_eq!(fs::read_dir(up.join("d")).unwrap().count(), 1);
}

fn json(r: &Resp) -> serde_json::Value {
    serde_json::from_slice(&r.body)
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&r.body)))
}

fn names(j: &serde_json::Value) -> Vec<String> {
    j["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["n"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn api_listing_of_subfolders() {
    let f = start();
    let mut c = Conn::new(&f.addr);
    let cookie = login(&mut c, &f.key);
    let ck = [("Cookie", cookie.as_str())];
    assert_eq!(c.req("GET", "/api/ls", &[], b"").code, 401);
    let top = json(&c.req("GET", "/api/ls", &ck, b""));
    assert_eq!(top["path"], serde_json::json!([]));
    assert_eq!(names(&top), ["share"]);
    let top = json(&c.req("GET", "/api/ls/share", &ck, b""));
    assert_eq!(top["path"], serde_json::json!(["share"]));
    let n = names(&top);
    assert!(
        n.contains(&"big.bin".into()) && n.contains(&"sub".into()),
        "{n:?}"
    );
    assert!(
        !n.iter().any(|x| x.contains("part") || x == "link"),
        "{n:?}"
    );
    let sub = &top["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["n"] == "sub")
        .unwrap()
        .clone();
    assert_eq!(
        (sub["d"].as_bool(), sub["f"].as_u64()),
        (Some(true), Some(3))
    );
    assert_eq!(sub["s"].as_u64(), Some(300_005));
    let sub = json(&c.req("GET", "/api/ls/share/sub", &ck, b""));
    assert_eq!(sub["path"], serde_json::json!(["share", "sub"]));
    let mut n = names(&sub);
    n.sort();
    assert_eq!(n, ["deeper", "zero", "ü x.txt"]);
    let deep = json(&c.req("GET", "/api/ls/share/sub/deeper", &ck, b""));
    assert_eq!(names(&deep), ["r.bin"]);
    assert_eq!(deep["items"][0]["s"].as_u64(), Some(300_000));
    for bad in [
        "/api/ls/share/big.bin",
        "/api/ls/share/link",
        "/api/ls/share/..",
        "/api/ls/share/%2e%2e/share",
        "/api/ls/nope",
    ] {
        assert_eq!(c.req("GET", bad, &ck, b"").code, 404, "{bad}");
    }
    // The page itself carries the same listing, with no raw "<" in it.
    let page = String::from_utf8(c.req("GET", "/b/share/sub", &ck, b"").body).unwrap();
    let boot = page
        .split("id=\"boot\" type=\"application/json\">")
        .nth(1)
        .unwrap();
    let boot = boot.split("</script>").next().unwrap();
    assert!(!boot.contains('<'));
    let j: serde_json::Value = serde_json::from_str(boot).unwrap();
    assert_eq!(j["ls"]["path"], serde_json::json!(["share", "sub"]));
    assert_eq!(j["key"], f.key.as_str());
}

#[test]
fn zip_of_a_selection() {
    let f = start();
    let mut c = Conn::new(&f.addr);
    let cookie = login(&mut c, &f.key);
    let ck = [("Cookie", cookie.as_str())];
    let form = [ck[0], ("Content-Type", "application/x-www-form-urlencoded")];
    let r = c.req("POST", "/zip", &form, b"b=share&n=sub&n=big.bin&n=big.bin");
    assert_eq!(r.code, 200, "{}", String::from_utf8_lossy(&r.body));
    assert!(r
        .h("content-disposition")
        .unwrap()
        .contains("share (2 items).zip"));
    let z = zip::ZipArchive::new(Cursor::new(&r.body)).unwrap();
    let mut n: Vec<String> = z.file_names().map(|n| n.unwrap().to_string()).collect();
    n.sort();
    assert_eq!(
        n,
        [
            "big.bin",
            "sub/",
            "sub/deeper/",
            "sub/deeper/r.bin",
            "sub/zero",
            "sub/ü x.txt"
        ]
    );
    unzip_test(&r.body, f.dir.path());
    // In a subfolder, one item: named after it. The connection stays usable.
    let r = c.req("POST", "/zip", &form, b"b=share&b=sub&n=%C3%BC+x.txt");
    assert_eq!(r.code, 200);
    assert!(r.h("content-disposition").unwrap().contains("x.txt.zip"));
    let mut z = zip::ZipArchive::new(Cursor::new(&r.body)).unwrap();
    let mut s = String::new();
    z.by_index(0).unwrap().read_to_string(&mut s).unwrap();
    assert_eq!(s, "hello");
    for (body, code) in [
        (&b"b=share&n=..%2Fx"[..], 404),
        (b"b=share&n=link", 404),
        (b"b=share&n=x.cablecopy-part-abc", 404),
        (b"b=nope&n=big.bin", 404),
        (b"b=share", 400),
    ] {
        let mut c = Conn::new(&f.addr);
        assert_eq!(
            c.req("POST", "/zip", &form, body).code,
            code,
            "{}",
            String::from_utf8_lossy(body)
        );
    }
    // Another site cannot make the browser ask (cookie or not).
    for h in [
        ("Origin", "http://evil.example"),
        ("Sec-Fetch-Site", "cross-site"),
    ] {
        let mut c = Conn::new(&f.addr);
        assert_eq!(
            c.req("POST", "/zip", &[form[0], form[1], h], b"b=share&n=big.bin")
                .code,
            403
        );
    }
    // Chrome posts a form from a no-referrer page with "Origin: null";
    // Sec-Fetch-Site tells whether it came from this page.
    for (hs, code) in [
        (
            &[("Origin", "null"), ("Sec-Fetch-Site", "same-origin")][..],
            200,
        ),
        (
            &[("Origin", "null"), ("Sec-Fetch-Site", "cross-site")][..],
            403,
        ),
        (
            &[("Origin", "null"), ("Sec-Fetch-Site", "same-site")][..],
            403,
        ),
        (&[("Origin", "null")][..], 403),
    ] {
        let mut c = Conn::new(&f.addr);
        let mut h = vec![form[0], form[1]];
        h.extend_from_slice(hs);
        assert_eq!(
            c.req("POST", "/zip", &h, b"b=share&n=big.bin").code,
            code,
            "{hs:?}"
        );
    }
    let mut c = Conn::new(&f.addr);
    let ok = c.req(
        "POST",
        "/zip",
        &[form[0], ("Origin", "http://test")],
        b"b=share&n=big.bin",
    );
    assert_eq!(ok.code, 200);
    // Pages keep the referrer to this origin only (not no-referrer, which
    // makes Chrome send "Origin: null").
    assert_eq!(ok.h("referrer-policy"), Some("same-origin"));
    let mut c = Conn::new(&f.addr);
    assert_eq!(c.req("POST", "/zip", &[], b"b=share&n=big.bin").code, 401);
}

#[test]
fn previews_and_thumbnails() {
    let f = start();
    let share = f.dir.path().join("share");
    fs::write(share.join("page.html"), b"<script>alert(1)</script>").unwrap();
    fs::write(share.join("p.png"), b"\x89PNG fake").unwrap();
    fs::write(share.join("d.pdf"), b"%PDF-1.4").unwrap();
    let mut c = Conn::new(&f.addr);
    let cookie = login(&mut c, &f.key);
    let ck = [("Cookie", cookie.as_str())];
    let r = c.req("GET", "/v/share/sub/%C3%BC%20x.txt", &ck, b"");
    assert_eq!(r.code, 200);
    assert_eq!(r.h("content-type"), Some("text/plain; charset=utf-8"));
    assert!(r.h("content-disposition").unwrap().starts_with("inline;"));
    assert!(r
        .h("content-security-policy")
        .unwrap()
        .starts_with("sandbox"));
    assert_eq!(r.body, b"hello");
    // HTML is shown as text, never run.
    let r = c.req("GET", "/v/share/page.html", &ck, b"");
    assert_eq!(r.h("content-type"), Some("text/plain; charset=utf-8"));
    assert_eq!(r.h("x-content-type-options"), Some("nosniff"));
    let r = c.req("GET", "/v/share/p.png", &ck, b"");
    assert_eq!(r.h("content-type"), Some("image/png"));
    let r = c.req("GET", "/v/share/d.pdf", &ck, b"");
    assert_eq!(r.h("content-type"), Some("application/pdf"));
    // Ranges work (video seeking, text previews of big files).
    let r = c.req(
        "GET",
        "/v/share/sub/%C3%BC%20x.txt",
        &[ck[0], ("Range", "bytes=1-2")],
        b"",
    );
    assert_eq!((r.code, r.body.as_slice()), (206, &b"el"[..]));
    assert_eq!(c.req("GET", "/v/share/big.bin", &ck, b"").code, 415);
    for bad in [
        "/v/share/link",
        "/v/share/x.cablecopy-part-abc",
        "/v/share/%2e%2e/share/p.png",
    ] {
        assert_eq!(c.req("GET", bad, &ck, b"").code, 404, "{bad}");
    }
    let qr = c.req("GET", "/qr.svg", &ck, b"");
    assert_eq!(qr.h("content-type"), Some("image/svg+xml"));
    assert!(qr.body.starts_with(b"<svg") && qr.body.len() > 1000);
    let mut c = Conn::new(&f.addr);
    assert_eq!(c.req("GET", "/qr.svg", &[], b"").code, 401);
    assert_eq!(c.req("GET", "/v/share/p.png", &[], b"").code, 401);
}

#[test]
fn chunked_upload_resumes() {
    let f = start();
    let up = f.dir.path().join("up");
    let data = random_vec(250_000);
    let mut c = Conn::new(&f.addr);
    let cookie = login(&mut c, &f.key);
    let ck = cookie.as_str();
    let q = "path=dir%2Fbig.dat&batch=bt1&id=abcdefgh12&mtime=1700000000000";
    let chunk = |c: &mut Conn, a: usize, b: usize| {
        let cr = format!("bytes {a}-{b}/{}", data.len());
        c.req(
            "PUT",
            &format!("/upload?{q}"),
            &[("Cookie", ck), ("Content-Range", &cr)],
            &data[a..=b],
        )
    };
    let r = chunk(&mut c, 0, 99_999);
    assert_eq!(r.code, 200);
    assert_eq!(json(&r)["have"], 100_000);
    assert!(!up.join("dir/big.dat").exists());
    let st = json(&c.req("GET", &format!("/api/upload?{q}"), &[("Cookie", ck)], b""));
    assert_eq!(st["have"], 100_000);
    // A gap: the server says where to go on.
    let mut c2 = Conn::new(&f.addr);
    let r = chunk(&mut c2, 200_000, 249_999);
    assert_eq!(r.code, 409);
    assert_eq!(json(&r)["have"], 100_000);
    // Sending part of a chunk again (after a drop) is fine.
    let r = chunk(&mut c, 50_000, 199_999);
    assert_eq!(json(&r)["have"], 200_000);
    let r = chunk(&mut c, 200_000, 249_999);
    assert_eq!(r.code, 201, "{}", String::from_utf8_lossy(&r.body));
    let j = json(&r);
    assert_eq!(
        (j["saved"].as_str(), j["renamed"].as_bool()),
        (Some("dir/big.dat"), Some(false))
    );
    assert_eq!(
        xxh3_64(&fs::read(up.join("dir/big.dat")).unwrap()),
        xxh3_64(&data)
    );
    let left: Vec<_> = fs::read_dir(up.join("dir"))
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    assert_eq!(left.len(), 1, "{left:?}");
    let st = json(&c.req("GET", &format!("/api/upload?{q}"), &[("Cookie", ck)], b""));
    assert_eq!(st["have"], 0);

    // The same name again, in one chunk: saved beside it, and it says so.
    let q2 = "path=dir%2Fbig.dat&id=zzzzzzzz99";
    let r = c.req(
        "PUT",
        &format!("/upload?{q2}"),
        &[("Cookie", ck), ("Content-Range", "bytes 0-2/3")],
        b"abc",
    );
    let j = json(&r);
    assert_eq!(
        (j["saved"].as_str(), j["renamed"].as_bool()),
        (Some("dir/big (1).dat"), Some(true))
    );

    for (cr, id) in [
        ("bytes 0-9/5", "abcdefgh12"),
        ("bytes 5-1/9", "abcdefgh12"),
        ("bytes 0-2/3", "short"),
        ("bytes 0-2/3", "UPPER12345"),
        ("bytes 0-1/3", "abcdefgh12"), // length does not match the body
        ("items 0-2/3", "abcdefgh12"),
    ] {
        let mut c = Conn::new(&f.addr);
        let r = c.req(
            "PUT",
            &format!("/upload?path=x&id={id}"),
            &[("Cookie", ck), ("Content-Range", cr)],
            b"abc",
        );
        assert_eq!(r.code, 400, "{cr} {id}");
    }
    let mut c = Conn::new(&f.addr);
    let r = c.req(
        "PUT",
        "/upload?path=evil",
        &[("Cookie", ck), ("Origin", "http://evil.example")],
        b"x",
    );
    assert_eq!(r.code, 403);
    assert!(!up.join("evil").exists());
}

/// Browsing a folder inside the upload folder: the page says so (`up`) and
/// uploads with `into=` land in it.
#[test]
fn upload_into_the_folder_shown() {
    let dir = TempDir::new().unwrap();
    let up = dir.path().join("up");
    fs::create_dir_all(up.join("sub/inner")).unwrap();
    fs::create_dir_all(up.join("sub/album")).unwrap();
    let srv = WebServer::new(WebConfig {
        roots: vec![up.clone()],
        upload_dir: Some(up.clone()),
        key: "k7m2qp".into(),
        open_on_cable: false,
        apps: vec![],
        from_app: false,
        on_exist: OnExist::Rename,
        log: Arc::new(|s| eprintln!("web: {s}")),
    })
    .unwrap();
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = ln.local_addr().unwrap().to_string();
    std::thread::spawn(move || srv.serve(ln));
    let mut c = Conn::new(&addr);
    let cookie = login(&mut c, "k7m2qp");
    let ck = [("Cookie", cookie.as_str())];
    assert_eq!(json(&c.req("GET", "/api/ls/up", &ck, b""))["up"], "");
    assert_eq!(
        json(&c.req("GET", "/api/ls/up/sub/inner", &ck, b""))["up"],
        "sub/inner"
    );
    let j = put(&mut c, &ck, "path=a.txt&into=sub%2Finner", b"one");
    assert_eq!(j["saved"], "sub/inner/a.txt");
    assert_eq!(j["renamed"], false);
    assert_eq!(fs::read(up.join("sub/inner/a.txt")).unwrap(), b"one");
    // A folder dropped there that already exists gets "name (1)" there.
    let j = put(&mut c, &ck, "path=album%2Fx.txt&batch=b1&into=sub", b"two");
    assert_eq!(j["saved"], "sub/album (1)/x.txt");
    // Resumable status uses the same folder.
    let r = c.req(
        "GET",
        "/api/upload?path=big.bin&into=sub%2Finner&id=abcdefgh12345678",
        &ck,
        b"",
    );
    assert_eq!(json(&r)["have"], 0);
    for bad in [
        "nope",
        "..%2Fx",
        "sub%2F.cablecopy-partial",
        "sub%2Finner%2Fa.txt",
    ] {
        let mut c = Conn::new(&addr);
        let r = c.req("PUT", &format!("/upload?path=z.txt&into={bad}"), &ck, b"z");
        assert!(r.code == 400 || r.code == 404, "{bad}: {}", r.code);
    }
    // Shared folders outside the upload folder have no `up`.
    let f = start();
    let mut c = Conn::new(&f.addr);
    let cookie = login(&mut c, &f.key);
    let r = c.req("GET", "/api/ls", &[("Cookie", cookie.as_str())], b"");
    assert!(json(&r)["up"].is_null());
}

/// The commands the page offers for a folder without a .zip (share.js,
/// `rawOpen`), run the way a person would.
#[test]
fn paste_command_fetches_a_folder() {
    let f = start();
    let src = f.dir.path().join("share/sub");
    fs::write(src.join("deeper/ファイル '1' [2] & 50%.txt"), b"name").unwrap();
    fs::create_dir(src.join("nothing")).unwrap();
    let out = tempfile::TempDir::new().unwrap();
    // `pick`: the folder window's answer (Some("") is Cancel), None saves
    // where the terminal is. The window itself is only stood in for.
    let bin = f.dir.path().join("bin");
    let run_in = |cwd: &std::path::Path, pick: Option<&std::path::Path>| {
        let what = format!(
            "share/sub?k={}{}",
            f.key,
            if pick.is_some() { "" } else { "&here" }
        );
        let mut c = if cfg!(windows) {
            let mut c = std::process::Command::new("powershell");
            let cmd = format!("irm 'http://{}/ps/{what}' | iex", f.addr);
            c.args(["-NoProfile", "-Command", &cmd]);
            c
        } else {
            fs::create_dir_all(&bin).unwrap();
            let p = pick.map_or(String::new(), |p| p.display().to_string());
            for (tool, text) in [
                ("osascript", format!("[ -n '{p}' ] && echo '{p}'")),
                ("zenity", format!("[ -n '{p}' ] && echo '{p}'")),
            ] {
                fs::write(bin.join(tool), format!("#!/bin/sh\n{text}\n")).unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let x = fs::Permissions::from_mode(0o755);
                    fs::set_permissions(bin.join(tool), x).unwrap();
                }
            }
            let mut c = std::process::Command::new("sh");
            c.arg("-c")
                .arg(format!("curl -fsS 'http://{}/sh/{what}' | sh", f.addr));
            let path = std::env::var("PATH").unwrap();
            c.env("PATH", format!("{}:{path}", bin.display()));
            c
        };
        c.current_dir(cwd).env("NO_PROXY", "*").output().unwrap()
    };
    let run = || {
        let o = run_in(out.path(), None);
        let err = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(o.status.success(), "{err}");
        assert!(!cfg!(windows) || err.is_empty(), "{err}");
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    };
    let check = || {
        for n in [
            "ü x.txt",
            "zero",
            "deeper/r.bin",
            "deeper/ファイル '1' [2] & 50%.txt",
        ] {
            let got = fs::read(out.path().join("sub").join(n));
            assert!(got.unwrap() == fs::read(src.join(n)).unwrap(), "{n}");
        }
        assert!(out.path().join("sub/nothing").is_dir());
    };
    let n = run();
    check();
    // Run again after one file was cut short.
    fs::write(out.path().join("sub/deeper/r.bin"), b"part").unwrap();
    let again = run();
    check();
    if cfg!(windows) {
        assert!(n.starts_with("Downloaded 4 files to "), "{n}");
        assert!(again.starts_with("Downloaded 1 files to "), "{again}");
        assert!(again.ends_with(" (3 were already there)"), "{again}");
    } else {
        assert!(n.starts_with("Downloaded to "), "{n}");
    }
    #[cfg(windows)]
    {
        // An error is said in two lines, not with the whole script.
        let r = Conn::new(&f.addr).req("GET", &format!("/ps?here&k={}", f.key), &[], b"");
        let s = String::from_utf8(r.body).unwrap();
        let p = out.path().join("s.ps1");
        fs::write(&p, s.replace(&f.key, "wrong")).unwrap();
        let o = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command"])
            .arg(format!("iex (Get-Content -Raw '{}')", p.display()))
            .output()
            .unwrap();
        let s = String::from_utf8_lossy(&o.stdout) + String::from_utf8_lossy(&o.stderr);
        assert!(s.contains("Stopped: ") && !s.contains("AddScript"), "{s}");
    }
    // Saved into the folder chosen, not where the terminal is.
    #[cfg(unix)]
    {
        let cwd = tempfile::TempDir::new().unwrap();
        let to = cwd.path().join("my place");
        fs::create_dir(&to).unwrap();
        let o = run_in(cwd.path(), Some(&to));
        assert!(o.status.success(), "{o:?}");
        assert!(to.join("sub/deeper/r.bin").is_file());
        assert!(!cwd.path().join("sub").exists());
        // Cancel: nothing is downloaded.
        let o = run_in(cwd.path(), Some(std::path::Path::new("")));
        assert!(!o.status.success());
        assert_eq!(fs::read_dir(cwd.path()).unwrap().count(), 1);
    }
    let mut c = Conn::new(&f.addr);
    let cookie = login(&mut c, &f.key);
    let ck = [("Cookie", cookie.as_str())];
    let l = json(&c.req("GET", "/api/files/share/sub", &ck, b""));
    let l = l["files"].as_array().unwrap();
    assert!(
        l.iter().any(|x| x["u"] == "/f/share/sub/%C3%BC%20x.txt"),
        "{l:?}"
    );
    // Some of a folder, or of the shares.
    let l = json(&c.req("GET", "/api/files/share?n=big.bin&n=sub", &ck, b""));
    let l = l["files"].as_array().unwrap();
    assert!(l.iter().any(|x| x["u"] == "/f/share/big.bin"), "{l:?}");
    assert!(
        l.iter()
            .any(|x| x["n"] == "sub/zero" && x["u"] == "/f/share/sub/zero"),
        "{l:?}"
    );
    let l = json(&c.req("GET", "/api/files?n=share", &ck, b""));
    let l = l["files"].as_array().unwrap();
    assert!(l.iter().any(|x| x["u"] == "/f/share/sub/zero"), "{l:?}");
    let r = c.req("GET", "/z/share/sub?n=zero&n=deeper", &ck, b"");
    assert_eq!(r.code, 200);
    assert!(r.h("content-disposition").unwrap().contains("(2 items)"));
    for bad in ["nope", "..", "deeper%2Fr.bin", ""] {
        let r = c.req("GET", &format!("/t/share/sub?n={bad}"), &ck, b"");
        assert_eq!(r.code, 404, "{bad}");
    }
    assert_eq!(c.req("GET", "/t/share/nope", &ck, b"").code, 404);
    for kind in ["ps", "sh"] {
        let u = format!("/{kind}/share/sub");
        assert_eq!(c.req("GET", &u, &[], b"").code, 401);
        assert_eq!(c.req("GET", &format!("/{kind}/nope"), &ck, b"").code, 404);
        // A host that is not one stays out of the script.
        let mut s = TcpStream::connect(&f.addr).unwrap();
        write!(s, "GET {u}?k={} HTTP/1.0\r\nHost: x';evil;'\r\n\r\n", f.key).unwrap();
        let mut got = String::new();
        s.read_to_string(&mut got).unwrap();
        assert!(got.starts_with("HTTP/1.1 400"), "{got}");
    }
    let r = c.req("GET", "/api/progress?id=none", &ck, b"");
    assert_eq!((r.code, r.body.len()), (200, 0));
    assert_eq!(c.req("GET", "/t/share/sub", &[], b"").code, 401);
}

/// `sh` cannot read Windows line endings, whatever system built the program.
#[test]
fn scripts_have_unix_line_endings() {
    let f = start();
    for s in ["sh", "ps"] {
        let r = Conn::new(&f.addr).req("GET", &format!("/{s}?here&k={}", f.key), &[], b"");
        assert_eq!(r.code, 200);
        assert!(r.body.contains(&b'\n') && !r.body.contains(&b'\r'), "{s}");
    }
}

/// Names that macOS and Linux allow and Windows does not: they can be
/// fetched one by one, and a visitor on Windows gets names it can store.
#[cfg(unix)]
#[test]
fn awkward_names_download() {
    let f = start();
    let dir = f.dir.path().join("share/odd");
    fs::create_dir_all(dir.join("x:y")).unwrap();
    fs::create_dir_all(dir.join("Inc.")).unwrap();
    let odd = [
        "Inc./end..",
        "a:b.txt",
        "back\\slash.txt",
        "end ",
        "what?.txt",
        "x:y/Icon\r",
    ];
    for n in odd {
        fs::write(dir.join(n), n).unwrap();
    }
    let mut c = Conn::new(&f.addr);
    let cookie = login(&mut c, &f.key);
    let ck = [("Cookie", cookie.as_str())];
    for (u, want) in [
        ("a%3Ab.txt", "a:b.txt"),
        ("back%5Cslash.txt", "back\\slash.txt"),
        ("x%3Ay/Icon%0D", "x:y/Icon\r"),
    ] {
        let r = c.req("GET", &format!("/f/share/odd/{u}"), &ck, b"");
        assert_eq!((r.code, &r.body[..]), (200, want.as_bytes()), "{u}");
    }
    for up in ["..", "..%2F..", "x%3Ay/..", "%2E%2E"] {
        let r = c.req("GET", &format!("/f/share/odd/{up}/big.bin"), &ck, b"");
        assert_eq!(r.code, 404, "{up}");
    }

    let zip_names = |c: &mut Conn, url: &str, agent: &str| {
        let r = c.req("GET", url, &[ck[0], ("User-Agent", agent)], b"");
        assert_eq!(r.code, 200, "{url}");
        let z = zip::ZipArchive::new(Cursor::new(&r.body)).unwrap();
        let mut n: Vec<String> = z.file_names().map(|n| n.unwrap().to_string()).collect();
        n.sort();
        n
    };
    let win = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)";
    let mac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)";
    let pick = "/z/share/odd?n=a%3Ab.txt&n=back%5Cslash.txt";
    assert_eq!(zip_names(&mut c, pick, win), ["a_b.txt", "back_slash.txt"]);
    let mut all = zip_names(&mut c, "/z/share/odd", win);
    all.retain(|n| !n.ends_with('/'));
    assert_eq!(
        all,
        [
            "odd/Inc_/end__",
            "odd/a_b.txt",
            "odd/back_slash.txt",
            "odd/end_",
            "odd/what_.txt",
            "odd/x_y/Icon_"
        ]
    );
    assert!(zip_names(&mut c, "/z/share/odd", mac).contains(&"odd/what?.txt".into()));

    // The list for the Windows script: new names, addresses that work.
    let r = c.req("GET", "/api/files/share/odd?win=1", &ck, b"");
    let j = json(&r);
    let one = j["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["n"] == "odd/a_b.txt")
        .unwrap();
    let r = c.req("GET", one["u"].as_str().unwrap(), &ck, b"");
    assert_eq!(r.body, b"a:b.txt");
    // Every address works, and none has a part that ends with a dot: Windows
    // PowerShell 5.1 drops those and would stop at "not found".
    let mut got = vec![];
    for e in j["files"].as_array().unwrap() {
        let Some(u) = e["u"].as_str() else { continue };
        assert!(!u.split('/').any(|p| p.ends_with('.')), "{u}");
        let r = c.req("GET", u, &ck, b"");
        assert_eq!(r.code, 200, "{e}");
        got.push(String::from_utf8(r.body).unwrap());
    }
    got.sort();
    assert_eq!(got, odd);
    let r = c.req("GET", "/ps/share/odd/Inc%2E", &ck, b"");
    let script = String::from_utf8(r.body).unwrap();
    assert!(script.contains("/api/files/share/odd/Inc%2E?win=1"));
}

/// An upload with a name that cannot be stored here gets another one.
#[test]
fn awkward_names_upload() {
    let f = start();
    let mut c = Conn::new(&f.addr);
    let cookie = login(&mut c, &f.key);
    let ck = [("Cookie", cookie.as_str())];
    let j = put(&mut c, &ck, "path=d%2Fa%3Ab.txt&batch=1", b"1");
    assert_eq!(
        (&j["saved"], &j["fixed"]),
        (&"d/a_b.txt".into(), &true.into())
    );
    let j = put(&mut c, &ck, "path=d%2Fa%3Ab.txt&batch=1", b"2");
    assert_eq!(j["saved"], "d/a_b (1).txt");
    let j = put(&mut c, &ck, "path=..%5C..%5Cup.txt", b"3");
    assert_eq!(j["saved"], ".._.._up.txt");
    let j = put(&mut c, &ck, "path=plain.txt", b"4");
    assert_eq!(j["fixed"], false);
    if cfg!(windows) {
        let j = put(&mut c, &ck, "path=con.txt", b"5");
        assert_eq!(j["saved"], "_con.txt");
        let j = put(&mut c, &ck, "path=what%3F.txt", b"6");
        assert_eq!(j["saved"], "what_.txt");
    }
}
