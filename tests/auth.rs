// SPDX-License-Identifier: GPL-3.0-or-later
//! Pairing, authentication and encryption over loopback.

use cablecopy::auth::{client_handshake, hex, pair_client, Auth, AuthMsg, AuthOffer, AuthOk};
use cablecopy::client::{self, Security, SendOptions};
use cablecopy::connect;
use cablecopy::proto::*;
use cablecopy::server::{Server, ServerConfig};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use xxhash_rust::xxh3::xxh3_64;

fn server(auth: Option<Arc<Auth>>, open: bool) -> (Arc<Server>, String, TempDir) {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::new(
        dir.path().join("rx"),
        Arc::new(|s| eprintln!("server: {s}")),
    );
    cfg.auth = auth;
    cfg.open = open;
    let srv = Server::new(cfg).unwrap();
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = ln.local_addr().unwrap().to_string();
    let s = srv.clone();
    std::thread::spawn(move || s.serve(ln));
    (srv, addr, dir)
}

fn paired() -> (Arc<Auth>, Arc<Auth>) {
    let (a, b) = (Arc::new(Auth::ephemeral()), Arc::new(Auth::ephemeral()));
    a.add_peer("sender", &b.id()).unwrap();
    b.add_peer("receiver", &a.id()).unwrap();
    (a, b)
}

fn opts(addr: &str, auth: Option<Arc<Auth>>, encrypt: bool) -> SendOptions {
    let mut o = SendOptions::new(addr);
    o.sec = Security { auth, encrypt };
    o
}

fn data_file(dir: &Path, n: usize) -> std::path::PathBuf {
    let mut v = vec![0u8; n];
    getrandom::fill(&mut v).unwrap();
    let p = dir.join("payload.bin");
    fs::write(&p, &v).unwrap();
    p
}

#[test]
fn paired_send_plain_and_encrypted() {
    let (ra, sa) = paired();
    let (srv, addr, _k) = server(Some(ra), false);
    let src = TempDir::new().unwrap();
    let f = data_file(src.path(), (20 << 20) + 12345);
    let want = xxh3_64(&fs::read(&f).unwrap());
    for enc in [false, true] {
        let st = client::send(
            &opts(&addr, Some(sa.clone()), enc),
            std::slice::from_ref(&f),
        )
        .unwrap();
        assert_eq!(st.paired.as_ref().unwrap().name, "receiver");
        assert_eq!(st.encrypted, enc);
    }
    for name in ["payload.bin", "payload (1).bin"] {
        assert_eq!(
            xxh3_64(&fs::read(srv.dir().join(name)).unwrap()),
            want,
            "{name}"
        );
    }
    let mut o = opts(&addr, Some(sa.clone()), true);
    o.streams = 3;
    let st = client::bench(&o, 64 << 20).unwrap();
    assert!(st.encrypted && st.result.ok);
    let st = client::bench_reverse(&o, (40 << 20) + 7).unwrap();
    assert!(st.encrypted && st.bytes == (40 << 20) + 7);
}

#[test]
fn unpaired_senders_are_refused_unless_open() {
    let (ra, _sa) = paired();
    let stranger = Arc::new(Auth::ephemeral());
    let (_srv, addr, _k) = server(Some(ra.clone()), false);
    let src = TempDir::new().unwrap();
    let f = data_file(src.path(), 1000);
    // A sender with an identity the receiver does not know: it does not
    // know the receiver either, so it stops before sending anything.
    let e = client::send(
        &opts(&addr, Some(stranger.clone()), false),
        std::slice::from_ref(&f),
    )
    .unwrap_err();
    assert!(format!("{e:#}").contains("not paired"), "{e:#}");
    // It knows the receiver, but the receiver does not know it.
    stranger.add_peer("receiver", &ra.id()).unwrap();
    let e = client::send(
        &opts(&addr, Some(stranger.clone()), false),
        std::slice::from_ref(&f),
    )
    .unwrap_err();
    assert!(format!("{e:#}").contains("not paired"), "{e:#}");
    // No identity at all.
    let e = client::send(&opts(&addr, None, false), std::slice::from_ref(&f)).unwrap_err();
    assert!(format!("{e:#}").contains("not paired"), "{e:#}");
    // A sender from before pairing: hello, then straight to the manifest.
    let mut c = TcpStream::connect(&addr).unwrap();
    write_hello(
        &mut c,
        &Hello {
            version: VERSION,
            role: ROLE_CONTROL,
            session: [9; 16],
        },
    )
    .unwrap();
    let ack: HelloAck = read_json(&mut c, FRAME_HELLO_ACK).unwrap();
    assert!(ack.auth.is_some());
    write_json(&mut c, FRAME_MANIFEST, &Manifest::default()).unwrap();
    match read_json::<Accept>(&mut c, FRAME_ACCEPT) {
        Err(ProtoError::Remote(m)) => assert!(m.contains("only accepts paired senders"), "{m}"),
        other => panic!("old sender not refused: {other:?}"),
    }

    // --open: unpaired senders work, unauthenticated; --encrypt still needs pairing.
    let (srv, addr, _k2) = server(Some(ra), true);
    let st = client::send(&opts(&addr, None, false), std::slice::from_ref(&f)).unwrap();
    assert!(st.paired.is_none() && !st.encrypted);
    assert!(srv.dir().join("payload.bin").exists());
    let e = client::send(
        &opts(&addr, Some(Arc::new(Auth::ephemeral())), true),
        std::slice::from_ref(&f),
    )
    .unwrap_err();
    assert!(format!("{e:#}").contains("not paired"), "{e:#}");
}

/// A data connection cannot join someone else's session.
#[test]
fn data_connection_must_match_session() {
    let (ra, sa) = paired();
    let (_srv, addr, _k) = server(Some(ra), true);
    let id = [5u8; 16];
    let ts = connect::targets_for(&addr).unwrap();
    let sec = Security {
        auth: Some(sa),
        encrypt: false,
    };
    let (mut ctl, _, _) = client::dial_any(&ts, ROLE_CONTROL, id, &sec).unwrap();
    let m = Manifest {
        chunk_size: 1 << 20,
        streams: 1,
        bench: true,
        entries: vec![Entry {
            path: "bench".into(),
            size: 1 << 20,
            ..Default::default()
        }],
        ..Default::default()
    };
    write_json(&mut ctl, FRAME_MANIFEST, &m).unwrap();
    let acc: Accept = read_json(&mut ctl, FRAME_ACCEPT).unwrap();
    assert!(acc.ok);
    // Unauthenticated (allowed by --open) but not the session's peer.
    let (mut d, _) = client::dial(&addr, ROLE_DATA, id).unwrap();
    match read_frame(&mut d, 1 << 16) {
        Ok((t, p)) => {
            assert!(t == FRAME_ERROR && String::from_utf8_lossy(&p).contains("does not match"))
        }
        Err(e) => panic!("{e}"),
    }
}

#[test]
fn pairing_over_the_network() {
    let recv = Arc::new(Auth::ephemeral());
    let (srv, addr, _k) = server(Some(recv.clone()), false);
    let ts = connect::targets_for(&addr).unwrap();
    let send = Auth::ephemeral();
    // Not in pairing mode.
    let e = client::pair(&ts, &send, "000000").unwrap_err();
    assert!(format!("{e:#}").contains("not waiting to pair"), "{e:#}");
    // Three wrong codes close the window.
    let rx = srv.start_pairing("246810", Duration::from_secs(60));
    for _ in 0..3 {
        let e = client::pair(&ts, &send, "111111").unwrap_err();
        assert!(format!("{e:#}").contains("wrong pairing code"), "{e:#}");
    }
    assert!(rx.recv_timeout(Duration::from_secs(5)).unwrap().is_err());
    let e = client::pair(&ts, &send, "246810").unwrap_err();
    assert!(format!("{e:#}").contains("not waiting"), "{e:#}");
    assert!(send.peers().is_empty() && recv.peers().is_empty());
    // The right code pairs both sides; then sending works.
    let rx = srv.start_pairing("246810", Duration::from_secs(60));
    let (rec, _) = client::pair(&ts, &send, "246 810").unwrap();
    assert_eq!(rec.id_bytes().unwrap(), recv.id());
    assert_eq!(
        rx.recv_timeout(Duration::from_secs(5))
            .unwrap()
            .unwrap()
            .id_bytes()
            .unwrap(),
        send.id()
    );
    let src = TempDir::new().unwrap();
    let f = data_file(src.path(), 5000);
    let st = client::send(&opts(&addr, Some(Arc::new(send)), true), &[f]).unwrap();
    assert!(st.encrypted);
}

/// A TCP proxy to `target` that flips one bit in the receiver-to-sender
/// direction of each connection once `after` bytes have passed.
fn flipping_proxy(target: String, after: u64) -> String {
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = ln.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for c in ln.incoming() {
            let Ok(c) = c else { return };
            let s = TcpStream::connect(&target).unwrap();
            let (mut c_rd, mut s_wr) = (c.try_clone().unwrap(), s.try_clone().unwrap());
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut c_rd, &mut s_wr);
            });
            let (mut s_rd, mut c_wr) = (s, c);
            std::thread::spawn(move || {
                let mut buf = vec![0u8; 64 << 10];
                let mut seen = 0u64;
                let mut flipped = false;
                loop {
                    let n = match s_rd.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    if !flipped && seen + n as u64 > after {
                        buf[(after - seen) as usize] ^= 0x10;
                        flipped = true;
                    }
                    seen += n as u64;
                    if c_wr.write_all(&buf[..n]).is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

/// `bench --reverse --encrypt` really decrypts and authenticates what the
/// receiver sends: one flipped bit fails the run. Unencrypted, the same
/// flip goes unnoticed (bench data carries no checksums), which shows the
/// proxy does change the stream.
#[test]
fn reverse_encrypted_bench_detects_tampering() {
    let (ra, sa) = paired();
    let (_srv, addr, _k) = server(Some(ra), false);
    let proxy = flipping_proxy(addr, 3 << 20);
    let mut o = opts(&proxy, Some(sa.clone()), true);
    o.streams = 1;
    let e = client::bench_reverse(&o, 32 << 20).unwrap_err();
    assert!(
        format!("{e:#}").contains("decryption failed"),
        "tampered reverse stream accepted: {e:#}"
    );
    let mut o = opts(&proxy, Some(sa), false);
    o.streams = 1;
    let st = client::bench_reverse(&o, 32 << 20).unwrap();
    assert!(!st.encrypted && st.bytes == 32 << 20);
}

/// The handshake message `auth` would send for this Hello and offer.
fn handshake_msg(auth: &Auth, hello: &Hello, offer: &AuthOffer) -> AuthMsg {
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut a = TcpStream::connect(ln.local_addr().unwrap()).unwrap();
    let (mut b, _) = ln.accept().unwrap();
    std::thread::scope(|s| {
        let t = s.spawn(move || {
            let m: AuthMsg = read_json(&mut b, FRAME_AUTH).unwrap();
            m // closes b: the handshake below fails, its message is out
        });
        let _ = client_handshake(&mut a, auth, hello, offer, false);
        t.join().unwrap()
    })
}

fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        if e.file_type().unwrap().is_dir() {
            v.extend(files_under(&e.path()));
        } else {
            v.push(e.path());
        }
    }
    v
}

/// The first frame a hand-written sender sends after the HelloAck.
enum First {
    Auth(AuthMsg),
    NoAuth,
    Nothing,
}

/// A sender without any checks of its own: whatever the receiver answers,
/// it goes on with the manifest and the file's data. Returns the
/// connection, to read the receiver's answers from.
fn rude_send(
    addr: &str,
    role: u8,
    id: SessionId,
    f: impl Fn(&Hello, &AuthOffer) -> First,
) -> TcpStream {
    let hello = Hello {
        version: VERSION,
        role,
        session: id,
    };
    let mut c = TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write_hello(&mut c, &hello).unwrap();
    let ack: HelloAck = read_json(&mut c, FRAME_HELLO_ACK).unwrap();
    match f(&hello, &ack.auth.unwrap()) {
        First::Auth(m) => write_json(&mut c, FRAME_AUTH, &m).unwrap(),
        First::NoAuth => write_frame(&mut c, FRAME_NOAUTH, &[]).unwrap(),
        First::Nothing => {}
    }
    if role == ROLE_CONTROL {
        let m = Manifest {
            chunk_size: 1 << 20,
            streams: 1,
            entries: vec![Entry {
                path: "stranger.bin".into(),
                size: 4,
                ..Default::default()
            }],
            ..Default::default()
        };
        let _ = write_json(&mut c, FRAME_MANIFEST, &m);
    } else {
        let ch = ChunkHeader {
            file: 0,
            offset: 0,
            hash: xxh3_64(b"data"),
        };
        let _ = write_chunk(&mut c, &ch, b"data");
    }
    c
}

/// The receiver itself refuses a sender that skips its own checks, whatever
/// it claims, on control and data connections, and writes nothing.
#[test]
fn receiver_refuses_senders_that_skip_their_checks() {
    let (ra, sa) = paired();
    let (_srv, addr, keep) = server(Some(ra.clone()), false);
    let stranger = Auth::ephemeral();
    stranger.add_peer("receiver", &ra.id()).unwrap();
    // A paired sender's message from another connection.
    let old = std::cell::RefCell::new(None);
    drop(rude_send(&addr, ROLE_PAIR, [7; 16], |h, o| {
        *old.borrow_mut() = Some(handshake_msg(&sa, h, o));
        First::Nothing
    }));
    let old = old.into_inner().unwrap();
    type Forge<'a> = Box<dyn Fn(&Hello, &AuthOffer) -> First + 'a>;
    let cases: Vec<(&str, Forge, &str)> = vec![
        (
            "its own identity",
            Box::new(|h, o| First::Auth(handshake_msg(&stranger, h, o))),
            "not paired with the sender",
        ),
        (
            "a paired identity it has no key for",
            Box::new(|h, o| {
                let mut m = handshake_msg(&stranger, h, o);
                m.id = hex(&sa.id());
                First::Auth(m)
            }),
            "does not verify",
        ),
        (
            "a paired sender's message, replayed",
            Box::new(|_, _| First::Auth(old.clone())),
            "does not verify",
        ),
        (
            "no authentication",
            Box::new(|_, _| First::NoAuth),
            "only accepts paired senders",
        ),
        (
            "no answer to the offer",
            Box::new(|_, _| First::Nothing),
            "only accepts paired senders",
        ),
    ];
    for role in [ROLE_CONTROL, ROLE_DATA] {
        for (what, forge, want) in &cases {
            let mut c = rude_send(&addr, role, [7; 16], forge);
            match read_json::<Accept>(&mut c, FRAME_ACCEPT) {
                Err(ProtoError::Remote(m)) => assert!(m.contains(want), "{what}: {m}"),
                other => panic!("{what} (role {role}): not refused: {other:?}"),
            }
            assert!(read_frame(&mut c, 1 << 16).is_err(), "{what}: still open");
        }
    }
    assert_eq!(files_under(keep.path()), Vec::<PathBuf>::new());
    // A stranger cannot make the receiver wait for a huge handshake frame.
    let mut c = TcpStream::connect(&addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write_hello(
        &mut c,
        &Hello {
            version: VERSION,
            role: ROLE_CONTROL,
            session: [7; 16],
        },
    )
    .unwrap();
    let _: HelloAck = read_json(&mut c, FRAME_HELLO_ACK).unwrap();
    let mut head = vec![FRAME_AUTH];
    head.extend_from_slice(&(MAX_AUTH_LEN + 1).to_be_bytes());
    c.write_all(&head).unwrap();
    assert_eq!(
        c.read(&mut [0; 1]).unwrap(),
        0,
        "still waiting for the frame"
    );
    // Control: the same code with a paired sender's key is let in.
    let mut c = rude_send(&addr, ROLE_CONTROL, [8; 16], |h, o| {
        First::Auth(handshake_msg(&sa, h, o))
    });
    let _: AuthOk = read_json(&mut c, FRAME_AUTH_OK).unwrap();
    let acc: Accept = read_json(&mut c, FRAME_ACCEPT).unwrap();
    assert!(acc.ok, "{}", acc.reason);
}

/// A connection that stops before its second message (the proof that it
/// knows the pairing code) until told to go on.
struct Held {
    c: TcpStream,
    read_any: bool,
    ready: mpsc::Sender<()>,
    go: Option<mpsc::Receiver<()>>,
}

impl Read for Held {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        self.read_any = true;
        self.c.read(b)
    }
}

impl Write for Held {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        if self.read_any {
            if let Some(go) = self.go.take() {
                self.ready.send(()).unwrap();
                go.recv().unwrap();
            }
        }
        self.c.write(b)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.c.flush()
    }
}

/// Three wrong codes end the pairing for connections that were already
/// under way too: opening many at once does not give more guesses.
#[test]
fn parallel_pairing_attempts_share_three_guesses() {
    let recv = Arc::new(Auth::ephemeral());
    let (srv, addr, _k) = server(Some(recv.clone()), false);
    let done = srv.start_pairing("246810", Duration::from_secs(60));
    let start = |code: &'static str| {
        let mut c = TcpStream::connect(&addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        write_hello(
            &mut c,
            &Hello {
                version: VERSION,
                role: ROLE_PAIR,
                session: [0; 16],
            },
        )
        .unwrap();
        let _: HelloAck = read_json(&mut c, FRAME_HELLO_ACK).unwrap();
        let (ready, is_ready) = mpsc::channel();
        let (go, wait) = mpsc::channel();
        let t = std::thread::spawn(move || {
            let mut c = Held {
                c,
                read_any: false,
                ready,
                go: Some(wait),
            };
            pair_client(&mut c, &Auth::ephemeral(), code, "stranger")
        });
        is_ready.recv_timeout(Duration::from_secs(10)).unwrap();
        (go, t)
    };
    // All five are past the receiver's first look at the window.
    let mut held: Vec<_> = ["111111", "222222", "333333", "444444", "246810"]
        .into_iter()
        .map(start)
        .collect();
    let late = held.split_off(3);
    for (go, t) in held {
        go.send(()).unwrap();
        let e = t.join().unwrap().unwrap_err();
        assert!(e.contains("wrong pairing code"), "{e}");
    }
    assert!(done.recv_timeout(Duration::from_secs(5)).unwrap().is_err());
    // A wrong and the right fourth guess get the same answer.
    for (go, t) in late {
        go.send(()).unwrap();
        let e = t
            .join()
            .unwrap()
            .expect_err("paired after three wrong codes");
        assert!(e.contains("not waiting to pair"), "{e}");
    }
    assert!(recv.peers().is_empty());
}
