// SPDX-License-Identifier: GPL-3.0-or-later
//! The cablecopy wire protocol.
//!
//! Every message is a frame: `type u8 | length u32 (big endian) | payload`.
//!
//! The first frame on every TCP connection is a Hello. A control connection
//! then exchanges JSON-encoded Manifest/Accept/Done/Result frames. Data
//! connections attach to a session by id and carry binary Chunk frames,
//! terminated by an End frame.

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io::{self, IoSlice, Read, Write};

/// Protocol version spoken by this build.
pub const VERSION: u16 = 1;
/// Identifies a Hello frame ("TBXF" from the former name tbxfer; kept for
/// compatibility).
pub const MAGIC: [u8; 4] = *b"TBXF";

pub const FRAME_HELLO: u8 = 1;
pub const FRAME_HELLO_ACK: u8 = 2;
pub const FRAME_MANIFEST: u8 = 3;
pub const FRAME_ACCEPT: u8 = 4;
pub const FRAME_CHUNK: u8 = 5;
pub const FRAME_END: u8 = 6;
pub const FRAME_DONE: u8 = 7;
pub const FRAME_RESULT: u8 = 8;
pub const FRAME_ERROR: u8 = 9;
/// Sender's handshake ([`crate::auth::AuthMsg`]).
pub const FRAME_AUTH: u8 = 10;
/// Receiver's handshake answer ([`crate::auth::AuthOk`]).
pub const FRAME_AUTH_OK: u8 = 11;
/// Sender does not authenticate (receiver must be `--open`).
pub const FRAME_NOAUTH: u8 = 12;
/// Pairing messages ([`crate::auth::PairMsg`]).
pub const FRAME_PAIR: u8 = 13;

pub const ROLE_CONTROL: u8 = 1;
pub const ROLE_DATA: u8 = 2;
pub const ROLE_PAIR: u8 = 3;

pub const HEADER_LEN: usize = 5;
pub const HELLO_LEN: usize = 4 + 2 + 1 + 16;
/// File index u32, offset u64, xxh3-64 of the payload u64.
pub const CHUNK_HEADER_LEN: usize = 4 + 8 + 8;
/// Bound for JSON control frames (manifests of many files).
pub const MAX_CONTROL_LEN: u32 = 256 << 20;
/// Bound for handshake and pairing frames, which are read before the other
/// side has proved who it is.
pub const MAX_AUTH_LEN: u32 = 16 << 10;
/// Bound for chunk payloads accepted by a receiver.
pub const MAX_CHUNK_LEN: u64 = 64 << 20;

/// Identifies one transfer; data connections attach with it.
pub type SessionId = [u8; 16];

pub fn session_hex(id: &SessionId) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug, thiserror::Error)]
pub enum ProtoError {
    #[error("{0}")]
    Io(#[from] io::Error),
    #[error("frame too large: type {typ} length {len} > {max}")]
    TooLarge { typ: u8, len: u32, max: u32 },
    #[error("bad magic (not a cablecopy peer?)")]
    BadMagic,
    #[error("bad hello length {0}")]
    BadHelloLen(usize),
    #[error("expected frame type {want}, got {got}")]
    Unexpected { want: u8, got: u8 },
    #[error("peer: {0}")]
    Remote(String),
    #[error("bad JSON: {0}")]
    Json(#[from] serde_json::Error),
}

/// First frame on every connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hello {
    pub version: u16,
    pub role: u8,
    pub session: SessionId,
}

/// Write `bufs` completely using vectored I/O (writev on sockets).
pub fn write_all_vectored(w: &mut impl Write, mut bufs: &mut [IoSlice<'_>]) -> io::Result<()> {
    IoSlice::advance_slices(&mut bufs, 0);
    while !bufs.is_empty() {
        match w.write_vectored(bufs) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => IoSlice::advance_slices(&mut bufs, n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Write one frame.
pub fn write_frame(w: &mut impl Write, typ: u8, payload: &[u8]) -> io::Result<()> {
    let mut h = [0u8; HEADER_LEN];
    h[0] = typ;
    h[1..].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    write_all_vectored(w, &mut [IoSlice::new(&h), IoSlice::new(payload)])
}

/// Read a frame header: (type, payload length).
pub fn read_header(r: &mut impl Read) -> io::Result<(u8, u32)> {
    let mut h = [0u8; HEADER_LEN];
    r.read_exact(&mut h)?;
    Ok((h[0], u32::from_be_bytes([h[1], h[2], h[3], h[4]])))
}

/// Read a whole frame, refusing payloads larger than `max`.
pub fn read_frame(r: &mut impl Read, max: u32) -> Result<(u8, Vec<u8>), ProtoError> {
    let (typ, len) = read_header(r)?;
    if len > max {
        return Err(ProtoError::TooLarge { typ, len, max });
    }
    let mut buf = vec![0u8; len as usize];
    r.read_exact(&mut buf)?;
    Ok((typ, buf))
}

pub fn encode_hello(h: &Hello) -> [u8; HELLO_LEN] {
    let mut b = [0u8; HELLO_LEN];
    b[0..4].copy_from_slice(&MAGIC);
    b[4..6].copy_from_slice(&h.version.to_be_bytes());
    b[6] = h.role;
    b[7..].copy_from_slice(&h.session);
    b
}

pub fn decode_hello(b: &[u8]) -> Result<Hello, ProtoError> {
    if b.len() != HELLO_LEN {
        return Err(ProtoError::BadHelloLen(b.len()));
    }
    if b[0..4] != MAGIC {
        return Err(ProtoError::BadMagic);
    }
    let mut session = [0u8; 16];
    session.copy_from_slice(&b[7..]);
    Ok(Hello {
        version: u16::from_be_bytes([b[4], b[5]]),
        role: b[6],
        session,
    })
}

pub fn write_hello(w: &mut impl Write, h: &Hello) -> io::Result<()> {
    write_frame(w, FRAME_HELLO, &encode_hello(h))
}

pub fn read_hello(r: &mut impl Read) -> Result<Hello, ProtoError> {
    let (typ, p) = read_frame(r, HELLO_LEN as u32)?;
    if typ != FRAME_HELLO {
        return Err(ProtoError::Unexpected {
            want: FRAME_HELLO,
            got: typ,
        });
    }
    decode_hello(&p)
}

/// Precedes a chunk's data inside a Chunk frame payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkHeader {
    pub file: u32,
    pub offset: u64,
    pub hash: u64,
}

impl ChunkHeader {
    pub fn decode(b: &[u8]) -> ChunkHeader {
        ChunkHeader {
            file: u32::from_be_bytes(b[0..4].try_into().unwrap()),
            offset: u64::from_be_bytes(b[4..12].try_into().unwrap()),
            hash: u64::from_be_bytes(b[12..20].try_into().unwrap()),
        }
    }
}

/// Largest single socket write or read. Chunks are 8 MiB (the unit of
/// hashing and resume), but handing the socket 8 MiB at a time is slower:
/// measured on the Windows USB4 link, a sender writing 8 MiB per call
/// reached 22-24.8 Gb/s, and 512 KiB-2 MiB per call 25.1-25.3 Gb/s.
/// `CABLECOPY_IO_MAX` (or the former `USB4XFER_IO_MAX`, `TBXFER_IO_MAX`; e.g. "256KiB") overrides it, for
/// measuring.
pub const DEFAULT_IO_MAX: usize = 1 << 20;

/// See [`DEFAULT_IO_MAX`].
pub fn io_max() -> usize {
    static V: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *V.get_or_init(|| {
        crate::util::env_var("IO_MAX")
            .and_then(|v| crate::util::parse_size(&v).ok())
            .map(|n| (n as usize).max(4 << 10))
            .unwrap_or(DEFAULT_IO_MAX)
    })
}

/// `read_exact`, asking the socket for at most [`io_max`] bytes per call.
pub fn read_exact_sliced(r: &mut impl Read, buf: &mut [u8]) -> io::Result<()> {
    let max = io_max();
    for part in buf.chunks_mut(max) {
        r.read_exact(part)?;
    }
    Ok(())
}

/// Write a Chunk frame (frame header + chunk header + data): the headers
/// and the first slice of data in one writev, then the rest in slices of
/// at most [`io_max`] bytes.
pub fn write_chunk(w: &mut impl Write, ch: &ChunkHeader, data: &[u8]) -> io::Result<()> {
    let mut h = [0u8; HEADER_LEN + CHUNK_HEADER_LEN];
    h[0] = FRAME_CHUNK;
    h[1..5].copy_from_slice(&((CHUNK_HEADER_LEN + data.len()) as u32).to_be_bytes());
    h[5..9].copy_from_slice(&ch.file.to_be_bytes());
    h[9..17].copy_from_slice(&ch.offset.to_be_bytes());
    h[17..25].copy_from_slice(&ch.hash.to_be_bytes());
    let max = io_max();
    let first = data.len().min(max);
    write_all_vectored(w, &mut [IoSlice::new(&h), IoSlice::new(&data[..first])])?;
    for part in data[first..].chunks(max) {
        w.write_all(part)?;
    }
    Ok(())
}

/// Send a control frame with a JSON payload.
pub fn write_json<T: Serialize>(w: &mut impl Write, typ: u8, v: &T) -> Result<(), ProtoError> {
    let b = serde_json::to_vec(v)?;
    write_frame(w, typ, &b)?;
    Ok(())
}

/// Read a control frame of the expected type. An Error frame becomes
/// [`ProtoError::Remote`].
pub fn read_json<T: DeserializeOwned>(r: &mut impl Read, want: u8) -> Result<T, ProtoError> {
    read_json_max(r, want, MAX_CONTROL_LEN)
}

/// [`read_json`], refusing payloads larger than `max`.
pub fn read_json_max<T: DeserializeOwned>(
    r: &mut impl Read,
    want: u8,
    max: u32,
) -> Result<T, ProtoError> {
    let (typ, p) = read_frame(r, max)?;
    if typ == FRAME_ERROR {
        let msg = serde_json::from_slice::<ErrorMsg>(&p)
            .map(|e| e.message)
            .unwrap_or_default();
        return Err(ProtoError::Remote(msg));
    }
    if typ != want {
        return Err(ProtoError::Unexpected { want, got: typ });
    }
    Ok(serde_json::from_slice(&p)?)
}

/// Report an error to the peer (best effort).
pub fn send_error(w: &mut impl Write, msg: &str) {
    let _ = write_json(
        w,
        FRAME_ERROR,
        &ErrorMsg {
            message: msg.to_string(),
        },
    );
}

/// Answers a Hello.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HelloAck {
    pub version: u16,
    pub hostname: String,
    pub os: String,
    pub app: String,
    /// Optional features this receiver supports (see [`FEATURE_REVERSE`]).
    /// Older receivers send none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
    /// The receiver's identity and handshake key; the sender must answer
    /// with [`FRAME_AUTH`] or [`FRAME_NOAUTH`]. Older receivers send none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<crate::auth::AuthOffer>,
}

/// The receiver can send bench data back (`bench --reverse`).
pub const FEATURE_REVERSE: &str = "reverse";
/// The receiver may list chunks it already has in [`Accept::have`].
pub const FEATURE_HAVE: &str = "have";
/// The receiver takes pairing connections ([`ROLE_PAIR`]).
pub const FEATURE_PAIR: &str = "pair";
/// The receiver takes [`Manifest::on_exist`] requests.
pub const FEATURE_ON_EXIST: &str = "on-exist";

impl HelloAck {
    pub fn supports(&self, feature: &str) -> bool {
        self.features.iter().any(|f| f == feature)
    }
}

/// One file or directory in a manifest. `path` is relative and always
/// '/'-separated; the receiver sanitises it again.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub path: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dir: bool,
    pub size: u64,
    /// Permission bits (0o777).
    pub mode: u32,
    /// Unix nanoseconds.
    pub mtime: i64,
}

/// Describes the whole transfer.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Manifest {
    pub chunk_size: u64,
    pub streams: usize,
    /// Receiver discards data, no disk.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bench: bool,
    /// Bench only: the receiver sends the data on the data connections and
    /// the client discards it. Only sent to receivers that list
    /// [`FEATURE_REVERSE`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reverse: bool,
    pub entries: Vec<Entry>,
    /// `send --on-exist`: "rename", "skip" or "overwrite"; empty: the
    /// receiver's own setting. Only sent to receivers that list
    /// [`FEATURE_ON_EXIST`]; the receiver may refuse it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub on_exist: String,
}

/// The receiver's answer to a Manifest.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Accept {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dir: String,
    /// Chunks the receiver already has. The sender reads and hashes those
    /// chunks itself and sends only the ones that differ (or are missing).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub have: Vec<Have>,
    /// The `--on-exist` policy this transfer uses (file transfers only).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub on_exist: String,
}

/// Chunks of one manifest entry that the receiver already holds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Have {
    /// Manifest index.
    pub file: u32,
    /// The chunks belong to an existing file at the destination
    /// (`--on-exist skip`): send nothing if every chunk matches, otherwise
    /// send the whole file. Without it, the chunks are a partial temp file
    /// from an interrupted transfer, and only differing chunks are resent.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub whole: bool,
    pub chunks: Vec<u32>,
    /// xxh3-64 of each chunk in `chunks`.
    pub hashes: Vec<u64>,
}

/// A top-level item saved under another name ("photos" -> "photos (1)").
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Renamed {
    pub from: String,
    pub to: String,
}

/// Sent by the sender after all data connections finished.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Done {
    pub data_conns: usize,
    /// `digests[i]` is the xxh3-64 over the chunk hashes of entry i, in chunk
    /// order (0 for directories, empty files and bench mode).
    pub digests: Vec<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileError {
    pub path: String,
    pub error: String,
}

/// The receiver's final answer.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResultMsg {
    pub ok: bool,
    pub files: usize,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<FileError>,
    /// Receiver-side wall time of the data phase.
    pub seconds: f64,
    /// Receiver-side time from the sender's Done to this result: checking
    /// files and moving them into place.
    #[serde(default, skip_serializing_if = "is_zero_f64")]
    pub finish_seconds: f64,
    /// Receiver-local (not sent): of `finish_seconds`, the time spent
    /// verifying files and looking up their destinations.
    #[serde(skip)]
    pub check_seconds: f64,
    /// Files left alone because an identical copy was already there.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unchanged: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub renamed: Vec<Renamed>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

fn is_zero_f64(n: &f64) -> bool {
    *n == 0.0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ErrorMsg {
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn hello_round_trip() {
        let h = Hello {
            version: VERSION,
            role: ROLE_DATA,
            session: [7; 16],
        };
        let mut buf = Vec::new();
        write_hello(&mut buf, &h).unwrap();
        assert_eq!(buf.len(), HEADER_LEN + HELLO_LEN);
        assert_eq!(read_hello(&mut Cursor::new(buf)).unwrap(), h);
    }

    #[test]
    fn hello_bad_magic_and_length() {
        let mut b = encode_hello(&Hello {
            version: 1,
            role: 1,
            session: [0; 16],
        });
        b[0] = b'X';
        assert!(matches!(decode_hello(&b), Err(ProtoError::BadMagic)));
        assert!(matches!(
            decode_hello(&b[..5]),
            Err(ProtoError::BadHelloLen(5))
        ));
    }

    #[test]
    fn hello_wrong_frame_type() {
        let mut buf = Vec::new();
        write_frame(
            &mut buf,
            FRAME_CHUNK,
            &encode_hello(&Hello {
                version: 1,
                role: 1,
                session: [0; 16],
            }),
        )
        .unwrap();
        assert!(matches!(
            read_hello(&mut Cursor::new(buf)),
            Err(ProtoError::Unexpected { .. })
        ));
    }

    #[test]
    fn chunk_round_trip() {
        let data = b"hello thunderbolt";
        let ch = ChunkHeader {
            file: 7,
            offset: 1 << 40,
            hash: 0xdead_beef_cafe_f00d,
        };
        let mut buf = Vec::new();
        write_chunk(&mut buf, &ch, data).unwrap();
        let mut r = Cursor::new(buf);
        let (typ, n) = read_header(&mut r).unwrap();
        assert_eq!(
            (typ, n as usize),
            (FRAME_CHUNK, CHUNK_HEADER_LEN + data.len())
        );
        let mut p = vec![0; n as usize];
        r.read_exact(&mut p).unwrap();
        assert_eq!(ChunkHeader::decode(&p), ch);
        assert_eq!(&p[CHUNK_HEADER_LEN..], data);
    }

    #[test]
    fn json_and_error_frames() {
        let m = Manifest {
            chunk_size: 8 << 20,
            streams: 4,
            bench: false,
            reverse: false,
            entries: vec![Entry {
                path: "a/b".into(),
                size: 3,
                mode: 0o644,
                ..Default::default()
            }],
            on_exist: String::new(),
        };
        let mut buf = Vec::new();
        write_json(&mut buf, FRAME_MANIFEST, &m).unwrap();
        send_error(&mut buf, "nope");
        write_json(
            &mut buf,
            FRAME_ACCEPT,
            &Accept {
                ok: true,
                ..Default::default()
            },
        )
        .unwrap();
        let mut r = Cursor::new(buf);
        let got: Manifest = read_json(&mut r, FRAME_MANIFEST).unwrap();
        assert_eq!(got.entries, m.entries);
        assert_eq!(got.chunk_size, m.chunk_size);
        match read_json::<Accept>(&mut r, FRAME_ACCEPT) {
            Err(ProtoError::Remote(m)) => assert_eq!(m, "nope"),
            other => panic!("want Remote, got {other:?}"),
        }
        assert!(matches!(
            read_json::<Done>(&mut r, FRAME_DONE),
            Err(ProtoError::Unexpected { .. })
        ));
    }

    #[test]
    fn features_are_optional() {
        // An older receiver's ack has no features.
        let old = r#"{"version":1,"hostname":"pc","os":"windows","app":"0.1.0-poc"}"#;
        let a: HelloAck = serde_json::from_str(old).unwrap();
        assert!(!a.supports(FEATURE_REVERSE));
        let new = HelloAck {
            features: vec![FEATURE_REVERSE.into()],
            ..Default::default()
        };
        let j = serde_json::to_string(&new).unwrap();
        assert!(serde_json::from_str::<HelloAck>(&j)
            .unwrap()
            .supports(FEATURE_REVERSE));
        // A plain manifest does not mention reverse (older receivers ignore
        // unknown fields anyway).
        let m = Manifest::default();
        assert!(!serde_json::to_string(&m).unwrap().contains("reverse"));
    }

    #[test]
    fn frame_too_large() {
        let mut buf = Vec::new();
        write_frame(&mut buf, FRAME_MANIFEST, &[0; 100]).unwrap();
        assert!(matches!(
            read_frame(&mut Cursor::new(buf), 99),
            Err(ProtoError::TooLarge { .. })
        ));
    }

    #[test]
    fn empty_frame() {
        let mut buf = Vec::new();
        write_frame(&mut buf, FRAME_END, &[]).unwrap();
        let (t, p) = read_frame(&mut Cursor::new(buf), 10).unwrap();
        assert_eq!((t, p.len()), (FRAME_END, 0));
    }
}
