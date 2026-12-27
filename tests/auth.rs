// SPDX-License-Identifier: GPL-3.0-or-later
//! Pairing, authentication and encryption over loopback.

use cablecopy::auth::Auth;
use cablecopy::client::{self, Security, SendOptions};
use cablecopy::connect;
use cablecopy::proto::*;
use cablecopy::server::{Server, ServerConfig};
use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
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
    use std::io::{Read, Write};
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
