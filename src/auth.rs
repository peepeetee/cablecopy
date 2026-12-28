// SPDX-License-Identifier: GPL-3.0-or-later
//! Pairing, authentication and optional encryption.
//!
//! Every machine has a long-term Ed25519 identity, made on first use and
//! kept in the config folder ([`config_dir`]). `cablecopy pair` introduces two
//! machines once: the receiver shows a 6-digit code, the sender types it,
//! and SPAKE2 (a password-authenticated key exchange: an eavesdropper learns
//! nothing, and an active attacker gets one guess per attempt) turns the
//! code into a shared key that authenticates the two identities. Each side
//! stores the other's public key in `peers.json`.
//!
//! On every connection afterwards, right after the Hello, the receiver
//! offers its identity and a fresh X25519 key; the sender answers with its
//! identity, its own fresh key and an Ed25519 signature over the whole
//! handshake (both identities, both keys, the Hello); the receiver checks
//! the sender is a paired peer and signs too. With `--encrypt`, the X25519
//! secret (through HKDF over the handshake hash) keys AES-256-GCM in both
//! directions, and every byte after the handshake travels in sealed records.

use crate::proto::{self, *};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::agreement::{self, EphemeralPrivateKey, X25519};
use ring::rand::SystemRandom;
use ring::signature::{self, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use ring::{digest, hkdf, hmac};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, IoSlice, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Public key of a long-term identity (Ed25519).
pub type PeerId = [u8; 32];

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    unhex(s)?.try_into().ok()
}

/// Short form of an identity for people to compare ("3f9a 12c4 ...").
pub fn fingerprint(id: &PeerId) -> String {
    let h = digest::digest(&digest::SHA256, id);
    h.as_ref()[..8]
        .chunks(2)
        .map(hex)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Where identity and peers live: `$CABLECOPY_CONFIG_DIR` (or the former
/// `$USB4XFER_CONFIG_DIR`, `$TBXFER_CONFIG_DIR`), else ~/Library/Application Support/cablecopy
/// (macOS), %APPDATA%\\cablecopy (Windows), $XDG_CONFIG_HOME/cablecopy or
/// ~/.config/cablecopy. The first time the default folder is used, the
/// identity and pairings of the folder of a former name (usb4xfer, else
/// tbxfer) are copied into it.
/// Former names of the app, newest first.
pub const OLD_NAMES: [&str; 2] = ["usb4xfer", "tbxfer"];

pub fn config_dir() -> PathBuf {
    if let Some(d) = crate::util::env_var_os("CONFIG_DIR") {
        return PathBuf::from(d);
    }
    let dir = default_config_dir("cablecopy");
    for old in OLD_NAMES {
        if migrate_config(&default_config_dir(old), &dir) {
            break;
        }
    }
    dir
}

fn default_config_dir(app: &str) -> PathBuf {
    let home = || {
        std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
    };
    if cfg!(windows) {
        if let Some(a) = std::env::var_os("APPDATA") {
            return PathBuf::from(a).join(app);
        }
        return home().join("AppData").join("Roaming").join(app);
    }
    if cfg!(target_os = "macos") {
        return home().join("Library").join("Application Support").join(app);
    }
    match std::env::var_os("XDG_CONFIG_HOME") {
        Some(x) => PathBuf::from(x).join(app),
        None => home().join(".config").join(app),
    }
}

/// Copy the files of `old` (the config folder of a former name) into `new` if `new`
/// does not exist yet. The old folder is left as it was. Copies into a
/// temporary folder first, so a failed copy is retried on the next run.
pub fn migrate_config(old: &Path, new: &Path) -> bool {
    if new.exists() || !old.is_dir() {
        return false;
    }
    let Some(parent) = new.parent() else {
        return false;
    };
    let tmp = parent.join(format!(
        ".cablecopy-migrate-{}",
        crate::util::random_bytes::<4>()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ));
    let copy = || -> io::Result<()> {
        fs::create_dir_all(&tmp)?;
        for e in fs::read_dir(old)? {
            let e = e?;
            if e.file_type()?.is_file() {
                fs::copy(e.path(), tmp.join(e.file_name()))?;
            }
        }
        fs::rename(&tmp, new)
    };
    match copy() {
        Ok(()) => true,
        Err(_) => {
            let _ = fs::remove_dir_all(&tmp);
            false
        }
    }
}

/// A paired machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerRec {
    pub name: String,
    /// Hex of the Ed25519 public key.
    pub id: String,
    /// Unix seconds.
    pub paired: u64,
}

impl PeerRec {
    pub fn id_bytes(&self) -> Option<PeerId> {
        unhex32(&self.id)
    }
}

/// This machine's identity plus the machines it is paired with.
pub struct Auth {
    key: Ed25519KeyPair,
    id: PeerId,
    /// Where peers.json is saved; `None` keeps peers in memory (tests).
    dir: Option<PathBuf>,
    peers: Mutex<Vec<PeerRec>>,
    /// Size and time of peers.json when last read or written, so a
    /// running receiver notices pairings made by another cablecopy process.
    stamp: Mutex<Option<FileStamp>>,
}

type FileStamp = (u64, Option<std::time::SystemTime>);

fn stamp_of(p: &Path) -> Option<FileStamp> {
    let md = fs::metadata(p).ok()?;
    Some((md.len(), md.modified().ok()))
}

fn read_peers(p: &Path) -> io::Result<Vec<PeerRec>> {
    match fs::read(p) {
        Ok(b) => serde_json::from_slice(&b)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("peers.json: {e}"))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// The names of the paired machines; none if they cannot be read.
pub fn peer_names() -> Vec<String> {
    let peers = read_peers(&config_dir().join("peers.json")).unwrap_or_default();
    peers.into_iter().map(|p| p.name).collect()
}

fn write_private(p: &Path, b: &[u8]) -> io::Result<()> {
    let tmp = p.with_extension("new");
    {
        let mut o = fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        o.open(&tmp)?.write_all(b)?;
    }
    fs::rename(&tmp, p)
}

impl Auth {
    /// A new identity with no peers, not saved (tests).
    pub fn ephemeral() -> Auth {
        let pk8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("rng");
        Self::from_pkcs8(pk8.as_ref(), None, Vec::new()).expect("fresh key")
    }

    fn from_pkcs8(pk8: &[u8], dir: Option<PathBuf>, peers: Vec<PeerRec>) -> io::Result<Auth> {
        let key = Ed25519KeyPair::from_pkcs8(pk8)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad identity key file"))?;
        let mut id = [0u8; 32];
        id.copy_from_slice(key.public_key().as_ref());
        let stamp = dir.as_ref().and_then(|d| stamp_of(&d.join("peers.json")));
        Ok(Auth {
            key,
            id,
            dir,
            peers: Mutex::new(peers),
            stamp: Mutex::new(stamp),
        })
    }

    /// Load the identity and peers from `dir`, making a new identity on
    /// first use.
    pub fn load(dir: &Path) -> io::Result<Auth> {
        fs::create_dir_all(dir)?;
        let kf = dir.join("identity.pk8");
        let pk8 = match fs::read(&kf) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let pk8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                    .map_err(|_| io::Error::other("random number generator failed"))?;
                write_private(&kf, pk8.as_ref())?;
                pk8.as_ref().to_vec()
            }
            Err(e) => return Err(e),
        };
        let peers = read_peers(&dir.join("peers.json"))?;
        Self::from_pkcs8(&pk8, Some(dir.to_path_buf()), peers)
    }

    pub fn id(&self) -> PeerId {
        self.id
    }

    /// The peer list, re-read from peers.json if another process changed it.
    fn current(&self) -> std::sync::MutexGuard<'_, Vec<PeerRec>> {
        let mut peers = self.peers.lock().unwrap();
        if let Some(d) = &self.dir {
            let p = d.join("peers.json");
            let now = stamp_of(&p);
            let mut stamp = self.stamp.lock().unwrap();
            if now != *stamp {
                // A file being replaced may fail to parse for a moment:
                // keep the old list and look again next time.
                if let Ok(v) = read_peers(&p) {
                    *peers = v;
                    *stamp = now;
                }
            }
        }
        peers
    }

    pub fn peers(&self) -> Vec<PeerRec> {
        self.current().clone()
    }

    pub fn peer(&self, id: &PeerId) -> Option<PeerRec> {
        let h = hex(id);
        self.current().iter().find(|p| p.id == h).cloned()
    }

    fn save(&self, peers: &[PeerRec]) -> io::Result<()> {
        if let Some(d) = &self.dir {
            let b = serde_json::to_vec_pretty(peers).map_err(io::Error::other)?;
            let p = d.join("peers.json");
            write_private(&p, &b)?;
            *self.stamp.lock().unwrap() = stamp_of(&p);
        }
        Ok(())
    }

    /// Remember a peer (replacing an older entry with the same key or name).
    pub fn add_peer(&self, name: &str, id: &PeerId) -> io::Result<PeerRec> {
        let rec = PeerRec {
            name: name.chars().filter(|c| !c.is_control()).take(64).collect(),
            id: hex(id),
            paired: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        };
        let mut peers = self.current();
        peers.retain(|p| p.id != rec.id && !p.name.eq_ignore_ascii_case(&rec.name));
        peers.push(rec.clone());
        self.save(&peers)?;
        Ok(rec)
    }

    /// Forget peers whose name or id (or id prefix of 8+) matches.
    pub fn forget(&self, what: &str) -> io::Result<Vec<PeerRec>> {
        let w = what.to_lowercase();
        let mut peers = self.current();
        let (gone, keep): (Vec<_>, Vec<_>) = peers
            .drain(..)
            .partition(|p| p.name.to_lowercase() == w || (w.len() >= 8 && p.id.starts_with(&w)));
        *peers = keep;
        self.save(&peers)?;
        Ok(gone)
    }

    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.key.sign(msg).as_ref().to_vec()
    }
}

fn verify(id: &PeerId, msg: &[u8], sig: &[u8]) -> bool {
    UnparsedPublicKey::new(&signature::ED25519, id)
        .verify(msg, sig)
        .is_ok()
}

// ---------------------------------------------------------------------
// Handshake messages

/// In the HelloAck: the receiver's identity and a fresh X25519 key.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuthOffer {
    pub id: String,
    pub eph: String,
    /// The receiver also accepts unauthenticated senders (`serve --open`).
    #[serde(default)]
    pub open: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuthMsg {
    pub id: String,
    pub eph: String,
    pub sig: String,
    #[serde(default)]
    pub encrypt: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuthOk {
    pub sig: String,
}

fn transcript(
    hello: &Hello,
    s_id: &[u8],
    s_eph: &[u8],
    c_id: &[u8],
    c_eph: &[u8],
    enc: bool,
) -> Vec<u8> {
    let mut ctx = digest::Context::new(&digest::SHA256);
    // Protocol labels keep the app's former name: peers must agree on them.
    ctx.update(b"tbxfer auth v1\0");
    ctx.update(&encode_hello(hello));
    for part in [s_id, s_eph, c_id, c_eph] {
        ctx.update(part);
    }
    ctx.update(&[enc as u8]);
    ctx.finish().as_ref().to_vec()
}

fn signed(role: &[u8], th: &[u8]) -> Vec<u8> {
    [role, th].concat()
}

/// The receiver's half: made before the HelloAck, finished with the
/// sender's [`AuthMsg`].
pub struct ServerHandshake {
    eph: EphemeralPrivateKey,
    eph_pub: [u8; 32],
}

impl ServerHandshake {
    pub fn new(auth: &Auth, open: bool) -> (ServerHandshake, AuthOffer) {
        let eph = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new()).expect("rng");
        let mut eph_pub = [0u8; 32];
        eph_pub.copy_from_slice(eph.compute_public_key().expect("x25519").as_ref());
        let offer = AuthOffer {
            id: hex(&auth.id),
            eph: hex(&eph_pub),
            open,
        };
        (ServerHandshake { eph, eph_pub }, offer)
    }

    /// Check the sender's message; returns the sender's identity, our
    /// answer, and the record keys if it asked for encryption. A sender
    /// that is not a paired peer is refused.
    pub fn finish(
        self,
        auth: &Auth,
        hello: &Hello,
        m: &AuthMsg,
    ) -> Result<(PeerRec, AuthOk, Option<Keys>), String> {
        let c_id = unhex32(&m.id).ok_or("bad identity")?;
        let c_eph = unhex32(&m.eph).ok_or("bad key")?;
        let sig = unhex(&m.sig).ok_or("bad signature")?;
        let th = transcript(hello, &auth.id, &self.eph_pub, &c_id, &c_eph, m.encrypt);
        if !verify(&c_id, &signed(b"client", &th), &sig) {
            return Err("handshake signature does not verify".into());
        }
        let peer = auth.peer(&c_id).ok_or_else(|| {
            format!(
                "this receiver is not paired with the sender (key {}); run `cablecopy pair` here and `cablecopy pair --to ...` there",
                fingerprint(&c_id)
            )
        })?;
        let keys = if m.encrypt {
            Some(derive(self.eph, &c_eph, &th, false)?)
        } else {
            None
        };
        let ok = AuthOk {
            sig: hex(&auth.sign(&signed(b"server", &th))),
        };
        Ok((peer, ok, keys))
    }
}

/// Sender side: answer the receiver's offer. Returns the receiver's peer
/// record and the record keys if `encrypt`.
pub fn client_handshake(
    c: &mut TcpStream,
    auth: &Auth,
    hello: &Hello,
    offer: &AuthOffer,
    encrypt: bool,
) -> Result<(PeerRec, Option<Keys>), String> {
    let s_id = unhex32(&offer.id).ok_or("receiver sent a bad identity")?;
    let s_eph = unhex32(&offer.eph).ok_or("receiver sent a bad key")?;
    let peer = auth.peer(&s_id).ok_or_else(|| {
        format!(
            "not paired with this receiver (key {}): run `cablecopy pair` on it and `cablecopy pair --to ...` here",
            fingerprint(&s_id)
        )
    })?;
    let eph = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new()).expect("rng");
    let mut c_eph = [0u8; 32];
    c_eph.copy_from_slice(eph.compute_public_key().expect("x25519").as_ref());
    let th = transcript(hello, &s_id, &s_eph, &auth.id, &c_eph, encrypt);
    let m = AuthMsg {
        id: hex(&auth.id),
        eph: hex(&c_eph),
        sig: hex(&auth.sign(&signed(b"client", &th))),
        encrypt,
    };
    write_json(c, FRAME_AUTH, &m).map_err(|e| format!("handshake: {e}"))?;
    let ok: AuthOk = read_json(c, FRAME_AUTH_OK).map_err(|e| format!("handshake: {e}"))?;
    let sig = unhex(&ok.sig).ok_or("receiver sent a bad signature")?;
    if !verify(&s_id, &signed(b"server", &th), &sig) {
        return Err("the receiver's handshake signature does not verify".into());
    }
    let keys = if encrypt {
        Some(derive(eph, &s_eph, &th, true)?)
    } else {
        None
    };
    Ok((peer, keys))
}

/// AES-256-GCM keys for one connection.
pub struct Keys {
    tx: LessSafeKey,
    rx: LessSafeKey,
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Keys(..)")
    }
}

fn derive(
    eph: EphemeralPrivateKey,
    peer_eph: &[u8; 32],
    th: &[u8],
    client: bool,
) -> Result<Keys, String> {
    let pk = agreement::UnparsedPublicKey::new(&X25519, peer_eph);
    agreement::agree_ephemeral(eph, &pk, |shared| {
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, th).extract(shared);
        let key = |info: &[u8]| -> LessSafeKey {
            let info = [info];
            let okm = prk.expand(&info, &AES_256_GCM).expect("hkdf length");
            LessSafeKey::new(UnboundKey::from(okm))
        };
        let (c2s, s2c) = (key(b"tbxfer c2s"), key(b"tbxfer s2c"));
        if client {
            Keys { tx: c2s, rx: s2c }
        } else {
            Keys { tx: s2c, rx: c2s }
        }
    })
    .map_err(|_| "key agreement failed".to_string())
}

// ---------------------------------------------------------------------
// Sealed records

/// Plaintext per record. Large enough that the per-record cost (a 4-byte
/// header, a 16-byte tag, one syscall) is noise.
const RECORD: usize = 256 << 10;
const TAG: usize = 16;

struct Secure {
    keys: Keys,
    tx_n: u64,
    rx_n: u64,
    rbuf: Vec<u8>,
    rpos: usize,
    rend: usize,
    wbuf: Vec<u8>,
}

fn nonce(n: u64) -> Nonce {
    let mut b = [0u8; 12];
    b[4..].copy_from_slice(&n.to_be_bytes());
    Nonce::assume_unique_for_key(b)
}

/// A connection after the handshake: plain TCP, or AES-256-GCM records.
pub struct Conn {
    pub tcp: TcpStream,
    sec: Option<Box<Secure>>,
    /// The authenticated peer, if any.
    pub peer: Option<PeerRec>,
}

impl Conn {
    pub fn plain(tcp: TcpStream) -> Conn {
        Conn {
            tcp,
            sec: None,
            peer: None,
        }
    }

    pub fn new(tcp: TcpStream, keys: Option<Keys>, peer: Option<PeerRec>) -> Conn {
        Conn {
            tcp,
            sec: keys.map(|keys| {
                Box::new(Secure {
                    keys,
                    tx_n: 0,
                    rx_n: 0,
                    rbuf: Vec::new(),
                    rpos: 0,
                    rend: 0,
                    wbuf: Vec::with_capacity(4 + RECORD + TAG),
                })
            }),
            peer,
        }
    }

    pub fn encrypted(&self) -> bool {
        self.sec.is_some()
    }

    /// Decrypted bytes are waiting to be read (so the socket may have none).
    pub fn buffered(&self) -> bool {
        self.sec.as_ref().is_some_and(|s| s.rpos < s.rend)
    }

    fn seal_and_send(tcp: &mut TcpStream, s: &mut Secure) -> io::Result<()> {
        let n = s.wbuf.len() - 4;
        let tag = s
            .keys
            .tx
            .seal_in_place_separate_tag(nonce(s.tx_n), Aad::empty(), &mut s.wbuf[4..])
            .map_err(|_| io::Error::other("encryption failed"))?;
        s.tx_n += 1;
        s.wbuf.extend_from_slice(tag.as_ref());
        s.wbuf[..4].copy_from_slice(&((n + TAG) as u32).to_be_bytes());
        tcp.write_all(&s.wbuf)?;
        s.wbuf.clear();
        Ok(())
    }
}

impl Read for Conn {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let Some(s) = &mut self.sec else {
            return self.tcp.read(out);
        };
        if out.is_empty() {
            return Ok(0);
        }
        while s.rpos == s.rend {
            let mut h = [0u8; 4];
            match self.tcp.read_exact(&mut h) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(0),
                Err(e) => return Err(e),
            }
            let len = u32::from_be_bytes(h) as usize;
            if !(TAG..=RECORD + TAG).contains(&len) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "bad encrypted record length",
                ));
            }
            s.rbuf.resize(len, 0);
            self.tcp.read_exact(&mut s.rbuf[..len])?;
            let pt = s
                .keys
                .rx
                .open_in_place(nonce(s.rx_n), Aad::empty(), &mut s.rbuf[..len])
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "decryption failed: data changed in transit",
                    )
                })?;
            s.rx_n += 1;
            s.rend = pt.len();
            s.rpos = 0;
        }
        let n = out.len().min(s.rend - s.rpos);
        out[..n].copy_from_slice(&s.rbuf[s.rpos..s.rpos + n]);
        s.rpos += n;
        Ok(n)
    }
}

impl Write for Conn {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.write_vectored(&[IoSlice::new(b)])
    }

    /// Encrypted: seals everything given into records and sends them, so
    /// it always consumes all of `bufs`.
    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        let Some(s) = &mut self.sec else {
            return self.tcp.write_vectored(bufs);
        };
        let mut total = 0;
        for b in bufs {
            let mut b: &[u8] = b;
            total += b.len();
            while !b.is_empty() {
                if s.wbuf.is_empty() {
                    s.wbuf.extend_from_slice(&[0; 4]);
                }
                let room = 4 + RECORD - s.wbuf.len();
                let n = room.min(b.len());
                s.wbuf.extend_from_slice(&b[..n]);
                b = &b[n..];
                if s.wbuf.len() == 4 + RECORD {
                    Self::seal_and_send(&mut self.tcp, s)?;
                }
            }
        }
        if s.wbuf.len() > 4 {
            Self::seal_and_send(&mut self.tcp, s)?;
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

// ---------------------------------------------------------------------
// Pairing (SPAKE2 over a 6-digit code)

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PairMsg {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// SPAKE2 message.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub msg: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    /// Key confirmation: HMAC-SHA256 with the SPAKE2 key.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mac: String,
}

/// A fresh 6-digit code.
pub fn new_code() -> String {
    loop {
        let r = u32::from_be_bytes(crate::util::random_bytes::<4>());
        // Rejection sampling: every code equally likely.
        if r < u32::MAX - u32::MAX % 1_000_000 {
            return format!("{:06}", r % 1_000_000);
        }
    }
}

fn norm_code(c: &str) -> String {
    c.chars().filter(|c| c.is_ascii_digit()).collect()
}

type Spake = spake2::Spake2<spake2::Ed25519Group>;
// Former app name, kept: both sides of a pairing must use the same ids.
const PAIR_ID_A: &[u8] = b"tbxfer pair sender";
const PAIR_ID_B: &[u8] = b"tbxfer pair receiver";

fn confirm(key: &[u8], label: &[u8], a: &[u8], b: &[u8], ids: &[&[u8]]) -> Vec<u8> {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut ctx = hmac::Context::with_key(&k);
    ctx.update(label);
    ctx.update(a);
    ctx.update(b);
    for i in ids {
        ctx.update(i);
    }
    ctx.sign().as_ref().to_vec()
}

fn mac_ok(key: &[u8], label: &[u8], a: &[u8], b: &[u8], ids: &[&[u8]], mac: &[u8]) -> bool {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut msg = [label, a, b].concat();
    for i in ids {
        msg.extend_from_slice(i);
    }
    hmac::verify(&k, &msg, mac).is_ok()
}

/// Sender side of pairing, on a connection whose Hello (role pair) was
/// answered. Stores the receiver as a peer and returns it.
pub fn pair_client(
    c: &mut impl ReadWrite,
    auth: &Auth,
    code: &str,
    my_name: &str,
) -> Result<PeerRec, String> {
    let e = |e: ProtoError| format!("pairing: {e}");
    let (st, out_a) = Spake::start_a(
        &spake2::Password::new(norm_code(code).as_bytes()),
        &spake2::Identity::new(PAIR_ID_A),
        &spake2::Identity::new(PAIR_ID_B),
    );
    write_json(
        c,
        FRAME_PAIR,
        &PairMsg {
            name: my_name.into(),
            msg: hex(&out_a),
            ..Default::default()
        },
    )
    .map_err(e)?;
    let r: PairMsg = read_json(c, FRAME_PAIR).map_err(e)?;
    let out_b = unhex(&r.msg).ok_or("pairing: bad message")?;
    let key = st
        .finish(&out_b)
        .map_err(|_| "pairing: bad message".to_string())?;
    let mac = confirm(&key, b"sender", &out_a, &out_b, &[&auth.id]);
    write_json(
        c,
        FRAME_PAIR,
        &PairMsg {
            id: hex(&auth.id),
            mac: hex(&mac),
            ..Default::default()
        },
    )
    .map_err(e)?;
    let r2: PairMsg = match read_json(c, FRAME_PAIR) {
        Ok(m) => m,
        Err(ProtoError::Remote(m)) => return Err(m),
        Err(x) => return Err(e(x)),
    };
    let s_id = unhex32(&r2.id).ok_or("pairing: bad identity")?;
    let smac = unhex(&r2.mac).ok_or("pairing: bad confirmation")?;
    if !mac_ok(&key, b"receiver", &out_a, &out_b, &[&s_id, &auth.id], &smac) {
        return Err("pairing failed: the receiver could not prove it knows the code".into());
    }
    auth.add_peer(&r.name, &s_id)
        .map_err(|e| format!("saving peer: {e}"))
}

/// Receiver side of pairing: `code` is the one shown on this machine.
/// `decide` is told whether the sender proved it knows the code, before the
/// sender learns it, and has the last word: its error is sent instead.
pub fn pair_server(
    c: &mut impl ReadWrite,
    auth: &Auth,
    code: &str,
    my_name: &str,
    decide: impl FnOnce(bool) -> Result<(), String>,
) -> Result<PeerRec, String> {
    let e = |e: ProtoError| format!("pairing: {e}");
    let m: PairMsg = read_json_max(c, FRAME_PAIR, MAX_AUTH_LEN).map_err(e)?;
    let out_a = unhex(&m.msg).ok_or("pairing: bad message")?;
    let (st, out_b) = Spake::start_b(
        &spake2::Password::new(norm_code(code).as_bytes()),
        &spake2::Identity::new(PAIR_ID_A),
        &spake2::Identity::new(PAIR_ID_B),
    );
    let key = st
        .finish(&out_a)
        .map_err(|_| "pairing: bad message".to_string())?;
    write_json(
        c,
        FRAME_PAIR,
        &PairMsg {
            name: my_name.into(),
            msg: hex(&out_b),
            ..Default::default()
        },
    )
    .map_err(e)?;
    let m2: PairMsg = read_json_max(c, FRAME_PAIR, MAX_AUTH_LEN).map_err(e)?;
    let c_id = unhex32(&m2.id).ok_or("pairing: bad identity")?;
    let cmac = unhex(&m2.mac).ok_or("pairing: bad confirmation")?;
    let ok = mac_ok(&key, b"sender", &out_a, &out_b, &[&c_id], &cmac);
    let verdict = decide(ok).and(if ok {
        Ok(())
    } else {
        Err("wrong pairing code".to_string())
    });
    if let Err(why) = verdict {
        proto::send_error(c, &why);
        return Err(why);
    }
    let mac = confirm(&key, b"receiver", &out_a, &out_b, &[&auth.id, &c_id]);
    write_json(
        c,
        FRAME_PAIR,
        &PairMsg {
            id: hex(&auth.id),
            mac: hex(&mac),
            ..Default::default()
        },
    )
    .map_err(e)?;
    auth.add_peer(&m.name, &c_id)
        .map_err(|err| format!("saving peer: {err}"))
}

/// Read + Write (a TcpStream or a [`Conn`]).
pub trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    /// The first run copies the identity and pairings of the tbxfer folder,
    /// once, and leaves the old folder as it was.
    #[test]
    fn migrates_former_config_dir() {
        let d = tempfile::TempDir::new().unwrap();
        let (old, new) = (d.path().join("tbxfer"), d.path().join("cablecopy"));
        assert!(!migrate_config(&old, &new), "nothing to migrate");
        assert!(!new.exists());
        fs::create_dir(&old).unwrap();
        fs::write(old.join("identity"), b"key").unwrap();
        fs::write(old.join("peers.json"), b"[]").unwrap();
        assert!(migrate_config(&old, &new));
        assert_eq!(fs::read(new.join("identity")).unwrap(), b"key");
        assert_eq!(fs::read(new.join("peers.json")).unwrap(), b"[]");
        assert!(old.join("identity").exists());
        fs::write(old.join("peers.json"), b"changed").unwrap();
        assert!(!migrate_config(&old, &new), "only once");
        assert_eq!(fs::read(new.join("peers.json")).unwrap(), b"[]");
        let left: Vec<_> = fs::read_dir(d.path()).unwrap().flatten().collect();
        assert_eq!(left.len(), 2, "no temp folder left");
    }

    fn pipe() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (b, _) = l.accept().unwrap();
        (a, b)
    }

    #[test]
    fn hex_round_trip() {
        assert_eq!(
            unhex(&hex(&[0, 1, 0xab, 0xff])).unwrap(),
            [0, 1, 0xab, 0xff]
        );
        assert!(unhex("abc").is_none() && unhex("zz").is_none());
        let c = new_code();
        assert_eq!(c.len(), 6);
        assert!(c.chars().all(|c| c.is_ascii_digit()));
        assert_eq!(norm_code("123 456"), "123456");
    }

    #[test]
    fn records_round_trip_and_detect_tampering() {
        let hello = Hello {
            version: VERSION,
            role: ROLE_DATA,
            session: [3; 16],
        };
        let (srv, cli) = (Auth::ephemeral(), Auth::ephemeral());
        srv.add_peer("cli", &cli.id).unwrap();
        cli.add_peer("srv", &srv.id).unwrap();
        let (mut a, mut b) = pipe();
        let (hs, offer) = ServerHandshake::new(&srv, false);
        let t = std::thread::spawn(move || {
            let m: AuthMsg = read_json(&mut b, FRAME_AUTH).unwrap();
            let (peer, ok, keys) = hs.finish(&srv, &hello, &m).unwrap();
            assert_eq!(peer.name, "cli");
            write_json(&mut b, FRAME_AUTH_OK, &ok).unwrap();
            let mut c = Conn::new(b, keys, Some(peer));
            let mut got = vec![0u8; 3 << 20];
            c.read_exact(&mut got).unwrap();
            c.write_all(b"thanks").unwrap();
            got
        });
        let (peer, keys) = client_handshake(&mut a, &cli, &hello, &offer, true).unwrap();
        assert_eq!(peer.name, "srv");
        let mut c = Conn::new(a, keys, None);
        let data: Vec<u8> = (0..3u32 << 20).map(|i| (i * 7 % 251) as u8).collect();
        let mut bufs = [IoSlice::new(&data[..100]), IoSlice::new(&data[100..])];
        proto::write_all_vectored(&mut c, &mut bufs).unwrap();
        let mut ack = [0u8; 6];
        c.read_exact(&mut ack).unwrap();
        assert_eq!(&ack, b"thanks");
        assert_eq!(t.join().unwrap(), data);

        // A flipped bit in a record is caught.
        let (a, mut b) = pipe();
        let k1 = Keys {
            tx: LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &[1; 32]).unwrap()),
            rx: LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &[2; 32]).unwrap()),
        };
        let k2 = Keys {
            tx: LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &[2; 32]).unwrap()),
            rx: LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &[1; 32]).unwrap()),
        };
        let mut w = Conn::new(a.try_clone().unwrap(), Some(k1), None);
        w.write_all(b"secret message").unwrap();
        let mut raw = vec![0u8; 4 + 14 + 16];
        b.read_exact(&mut raw).unwrap();
        assert!(
            !raw.windows(6).any(|x| x == b"secret"),
            "plaintext on the wire"
        );
        raw[10] ^= 1;
        let (mut x, y) = pipe();
        x.write_all(&raw).unwrap();
        let mut r = Conn::new(y, Some(k2), None);
        let mut buf = [0u8; 14];
        assert!(r.read_exact(&mut buf).is_err());
        drop(a);
    }

    #[test]
    fn unpaired_sender_is_refused() {
        let hello = Hello {
            version: VERSION,
            role: ROLE_CONTROL,
            session: [0; 16],
        };
        let (srv, cli) = (Auth::ephemeral(), Auth::ephemeral());
        cli.add_peer("srv", &srv.id).unwrap(); // one-sided
        let (mut a, mut b) = pipe();
        let (hs, offer) = ServerHandshake::new(&srv, false);
        let t = std::thread::spawn(move || {
            let m: AuthMsg = read_json(&mut b, FRAME_AUTH).unwrap();
            match hs.finish(&srv, &hello, &m) {
                Err(e) => {
                    send_error(&mut b, &e);
                    e
                }
                Ok(_) => panic!("accepted an unpaired sender"),
            }
        });
        let e = client_handshake(&mut a, &cli, &hello, &offer, false).unwrap_err();
        assert!(e.contains("not paired"), "{e}");
        assert!(t.join().unwrap().contains("not paired"));
        // And a client does not talk to a receiver it is not paired with.
        let (_, offer) = ServerHandshake::new(&Auth::ephemeral(), false);
        let (mut a, _b) = pipe();
        assert!(client_handshake(&mut a, &cli, &hello, &offer, false)
            .unwrap_err()
            .contains("not paired"));
    }

    #[test]
    fn pairing_right_and_wrong_code() {
        for (given, ok) in [("123456", true), ("123457", false)] {
            let (srv, cli) = (Auth::ephemeral(), Auth::ephemeral());
            let (mut a, mut b) = pipe();
            let (srv_id, cli_id) = (srv.id, cli.id);
            let t = std::thread::spawn(move || {
                let r = pair_server(&mut b, &srv, "123 456", "mac", |_| Ok(()));
                (r, srv.peers())
            });
            let r = pair_client(&mut a, &cli, given, "pc");
            let (sr, speers) = t.join().unwrap();
            if ok {
                assert_eq!(r.unwrap().id, hex(&srv_id));
                assert_eq!(sr.unwrap().name, "pc");
                assert_eq!(speers[0].id, hex(&cli_id));
                assert_eq!(cli.peers()[0].name, "mac");
            } else {
                assert!(r.unwrap_err().contains("wrong pairing code"));
                assert!(sr.unwrap_err().contains("wrong pairing code"));
                assert!(speers.is_empty() && cli.peers().is_empty());
            }
        }
    }

    /// A running receiver sees pairings made by another process (`cablecopy
    /// pair` while `serve` runs) and forgets removed ones.
    #[test]
    fn peers_reload_when_the_file_changes() {
        let d = tempfile::TempDir::new().unwrap();
        let running = Auth::load(d.path()).unwrap();
        let other = Auth::ephemeral();
        assert!(running.peer(&other.id).is_none());
        let second = Auth::load(d.path()).unwrap();
        second.add_peer("pc", &other.id).unwrap();
        assert_eq!(running.peer(&other.id).unwrap().name, "pc");
        // Adding through the running one keeps what the other process added.
        let third = Auth::ephemeral();
        running.add_peer("linux", &third.id).unwrap();
        assert_eq!(Auth::load(d.path()).unwrap().peers().len(), 2);
        second.forget("pc").unwrap();
        assert!(running.peer(&other.id).is_none());
        assert!(running.peer(&third.id).is_some());
        // A damaged file keeps the last good list.
        fs::write(d.path().join("peers.json"), b"{not json").unwrap();
        assert!(running.peer(&third.id).is_some());
    }

    #[test]
    fn store_round_trip() {
        let d = tempfile::TempDir::new().unwrap();
        let a = Auth::load(d.path()).unwrap();
        let other = Auth::ephemeral();
        a.add_peer("pc", &other.id).unwrap();
        let b = Auth::load(d.path()).unwrap();
        assert_eq!(a.id, b.id);
        assert_eq!(b.peers().len(), 1);
        assert!(b.peer(&other.id).is_some());
        assert_eq!(b.forget("PC").unwrap().len(), 1);
        assert!(Auth::load(d.path()).unwrap().peers().is_empty());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = fs::metadata(d.path().join("identity.pk8"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(m & 0o777, 0o600);
        }
    }
}
