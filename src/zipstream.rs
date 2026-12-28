// SPDX-License-Identifier: GPL-3.0-or-later
//! Streaming ZIP writer for browser downloads of folders.
//!
//! Entries are stored (no compression), so the archive length is known
//! before the first byte is written and can be sent as Content-Length (the
//! browser then shows a real progress bar). CRC-32s are computed while the
//! data streams and written in a data descriptor after each file. ZIP64
//! records are added only where a size, offset or count needs them, so small
//! archives stay plain ZIP.

use crate::dropped::DropTree;
use crate::util::utc_offset;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Where a file's contents are.
#[derive(Clone)]
pub enum FileSource {
    Disk(PathBuf),
    /// A dropped file: the tree and its number there.
    Dropped(Arc<DropTree>, usize),
}

impl FileSource {
    pub fn open(&self) -> io::Result<Box<dyn Read>> {
        Ok(match self {
            FileSource::Disk(p) => Box::new(File::open(p)?),
            FileSource::Dropped(t, i) => Box::new(t.reader(*i, 0, t.nodes[*i].entry.size)),
        })
    }
}

/// One archive member.
#[derive(Clone)]
pub struct ZipEntry {
    /// '/'-separated path inside the archive; directories end with '/'.
    pub name: String,
    /// File to read; `None` for a directory.
    pub src: Option<FileSource>,
    pub size: u64,
    /// Modification time, seconds since the Unix epoch (UTC).
    pub mtime: u64,
}

impl ZipEntry {
    fn is_dir(&self) -> bool {
        self.src.is_none()
    }
}

const SIG_LOCAL: u32 = 0x0403_4b50;
const SIG_CENTRAL: u32 = 0x0201_4b50;
const SIG_DESCRIPTOR: u32 = 0x0807_4b50;
const SIG_EOCD: u32 = 0x0605_4b50;
const SIG_EOCD64: u32 = 0x0606_4b50;
const SIG_LOCATOR64: u32 = 0x0706_4b50;
const MAX32: u64 = 0xFFFF_FFFF;
/// Extended timestamp extra field (0x5455) with the modification time.
const TS_EXTRA_LEN: usize = 9;
/// Bit 3: CRC and sizes follow in a data descriptor. Bit 11: UTF-8 names.
const FLAGS_FILE: u16 = (1 << 3) | (1 << 11);
const FLAGS_DIR: u16 = 1 << 11;

/// Where each entry lands, worked out before writing.
struct Layout {
    offset: u64,
    /// The local header and data descriptor use ZIP64 sizes.
    zip64_local: bool,
}

fn zip64_local(e: &ZipEntry) -> bool {
    !e.is_dir() && e.size >= MAX32
}

fn local_len(e: &ZipEntry) -> u64 {
    let mut n = 30 + e.name.len() + TS_EXTRA_LEN;
    if zip64_local(e) {
        n += 20;
    }
    if !e.is_dir() {
        n += if zip64_local(e) { 24 } else { 16 };
    }
    n as u64 + e.size
}

/// Number of 8-byte values the central ZIP64 extra field carries.
fn central_zip64_fields(e: &ZipEntry, offset: u64) -> usize {
    let mut n = 0;
    if e.size >= MAX32 {
        n += 2; // uncompressed and compressed size
    }
    if offset >= MAX32 {
        n += 1;
    }
    n
}

fn central_len(e: &ZipEntry, offset: u64) -> u64 {
    let z = central_zip64_fields(e, offset);
    let extra = TS_EXTRA_LEN + if z > 0 { 4 + 8 * z } else { 0 };
    (46 + e.name.len() + extra) as u64
}

fn layout(entries: &[ZipEntry]) -> (Vec<Layout>, u64, u64) {
    let mut off = 0u64;
    let mut v = Vec::with_capacity(entries.len());
    for e in entries {
        v.push(Layout {
            offset: off,
            zip64_local: zip64_local(e),
        });
        off += local_len(e);
    }
    let cd_size: u64 = entries
        .iter()
        .zip(&v)
        .map(|(e, l)| central_len(e, l.offset))
        .sum();
    (v, off, cd_size)
}

fn needs_zip64_end(n: usize, cd_off: u64, cd_size: u64) -> bool {
    n >= 0xFFFF || cd_off >= MAX32 || cd_size >= MAX32
}

/// Exact length of the archive [`write_zip`] produces for `entries`.
pub fn zip_len(entries: &[ZipEntry]) -> u64 {
    let (_, cd_off, cd_size) = layout(entries);
    let mut n = cd_off + cd_size + 22;
    if needs_zip64_end(entries.len(), cd_off, cd_size) {
        n += 56 + 20;
    }
    n
}

/// Civil (year, month, day) for days since 1970-01-01 (H. Hinnant's
/// algorithm).
pub fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m as u32, d as u32)
}

/// MS-DOS date and time for `secs`, which are in the zone it should show.
pub fn dos_time(secs: u64) -> (u16, u16) {
    let rem = secs % 86400;
    let (y, m, d) = civil((secs / 86400) as i64);
    if y < 1980 {
        return (0, (1 << 5) | 1); // 1980-01-01 00:00
    }
    let y = y.min(2107);
    let date = (((y - 1980) as u16) << 9) | ((m as u16) << 5) | d as u16;
    let (h, mi, s) = (rem / 3600, (rem / 60) % 60, rem % 60);
    let time = ((h as u16) << 11) | ((mi as u16) << 5) | (s as u16 / 2);
    (time, date)
}

struct Buf(Vec<u8>);

impl Buf {
    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn bytes(&mut self, b: &[u8]) {
        self.0.extend_from_slice(b);
    }
    fn ts_extra(&mut self, mtime: u64) {
        self.u16(0x5455);
        self.u16(5);
        self.0.push(1); // modification time present
        self.u32(mtime.min(u32::MAX as u64) as u32);
    }
}

fn version_needed(zip64: bool) -> u16 {
    if zip64 {
        45
    } else {
        20
    }
}

/// The format has no zone and unpackers take it as local time; many ignore the
/// exact time in the extra field. The other computer is most likely in the
/// same zone as this one.
fn entry_time(e: &ZipEntry) -> (u16, u16) {
    dos_time(e.mtime.saturating_add_signed(utc_offset(e.mtime)))
}

fn local_header(e: &ZipEntry, l: &Layout) -> Vec<u8> {
    let (t, d) = entry_time(e);
    let mut b = Buf(Vec::with_capacity(64 + e.name.len()));
    b.u32(SIG_LOCAL);
    b.u16(version_needed(l.zip64_local));
    b.u16(if e.is_dir() { FLAGS_DIR } else { FLAGS_FILE });
    b.u16(0); // stored
    b.u16(t);
    b.u16(d);
    b.u32(0); // CRC: in the data descriptor (0 for directories)
    let sz = if l.zip64_local { u32::MAX } else { 0 };
    b.u32(sz);
    b.u32(sz);
    b.u16(e.name.len() as u16);
    b.u16((TS_EXTRA_LEN + if l.zip64_local { 20 } else { 0 }) as u16);
    b.bytes(e.name.as_bytes());
    b.ts_extra(e.mtime);
    if l.zip64_local {
        b.u16(0x0001);
        b.u16(16);
        b.u64(0); // sizes follow in the data descriptor
        b.u64(0);
    }
    b.0
}

fn descriptor(crc: u32, size: u64, zip64: bool) -> Vec<u8> {
    let mut b = Buf(Vec::with_capacity(24));
    b.u32(SIG_DESCRIPTOR);
    b.u32(crc);
    if zip64 {
        b.u64(size);
        b.u64(size);
    } else {
        b.u32(size as u32);
        b.u32(size as u32);
    }
    b.0
}

fn central_header(e: &ZipEntry, l: &Layout, crc: u32) -> Vec<u8> {
    let (t, d) = entry_time(e);
    let z = central_zip64_fields(e, l.offset);
    let mut b = Buf(Vec::with_capacity(80 + e.name.len()));
    b.u32(SIG_CENTRAL);
    b.u16((3 << 8) | 45); // made by Unix, spec 4.5
    b.u16(version_needed(z > 0 || l.zip64_local));
    b.u16(if e.is_dir() { FLAGS_DIR } else { FLAGS_FILE });
    b.u16(0);
    b.u16(t);
    b.u16(d);
    b.u32(crc);
    let sz = if e.size >= MAX32 {
        u32::MAX
    } else {
        e.size as u32
    };
    b.u32(sz);
    b.u32(sz);
    b.u16(e.name.len() as u16);
    b.u16((TS_EXTRA_LEN + if z > 0 { 4 + 8 * z } else { 0 }) as u16);
    b.u16(0); // comment
    b.u16(0); // disk
    b.u16(0); // internal attributes
    let attrs: u32 = if e.is_dir() {
        (0o040755 << 16) | 0x10
    } else {
        0o100644 << 16
    };
    b.u32(attrs);
    b.u32(if l.offset >= MAX32 {
        u32::MAX
    } else {
        l.offset as u32
    });
    b.bytes(e.name.as_bytes());
    b.ts_extra(e.mtime);
    if z > 0 {
        b.u16(0x0001);
        b.u16((8 * z) as u16);
        if e.size >= MAX32 {
            b.u64(e.size);
            b.u64(e.size);
        }
        if l.offset >= MAX32 {
            b.u64(l.offset);
        }
    }
    b.0
}

fn end_records(n: usize, cd_off: u64, cd_size: u64) -> Vec<u8> {
    let mut b = Buf(Vec::with_capacity(100));
    let z = needs_zip64_end(n, cd_off, cd_size);
    if z {
        let eocd64_off = cd_off + cd_size;
        b.u32(SIG_EOCD64);
        b.u64(44); // size of the rest of this record
        b.u16((3 << 8) | 45);
        b.u16(45);
        b.u32(0);
        b.u32(0);
        b.u64(n as u64);
        b.u64(n as u64);
        b.u64(cd_size);
        b.u64(cd_off);
        b.u32(SIG_LOCATOR64);
        b.u32(0);
        b.u64(eocd64_off);
        b.u32(1);
    }
    b.u32(SIG_EOCD);
    b.u16(0);
    b.u16(0);
    let cnt = if z { 0xFFFF } else { n as u16 };
    b.u16(cnt);
    b.u16(cnt);
    b.u32(if z { u32::MAX } else { cd_size as u32 });
    b.u32(if z { u32::MAX } else { cd_off as u32 });
    b.u16(0);
    b.0
}

/// Stream the archive into `out`, reading each file as it goes. Exactly
/// [`zip_len`] bytes are written; a file that changed size since it was
/// listed fails the download rather than corrupting it.
pub fn write_zip(entries: &[ZipEntry], out: &mut impl Write) -> io::Result<()> {
    let (lay, cd_off, cd_size) = layout(entries);
    let mut crcs = Vec::with_capacity(entries.len());
    let mut buf = vec![0u8; 1 << 20];
    for (e, l) in entries.iter().zip(&lay) {
        out.write_all(&local_header(e, l))?;
        let Some(src) = &e.src else {
            crcs.push(0);
            continue;
        };
        let mut f = src.open()?;
        let mut h = crc32fast::Hasher::new();
        let mut left = e.size;
        while left > 0 {
            let want = left.min(buf.len() as u64) as usize;
            let n = f.read(&mut buf[..want])?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("{} shrank while being sent", e.name),
                ));
            }
            h.update(&buf[..n]);
            out.write_all(&buf[..n])?;
            left -= n as u64;
        }
        let crc = h.finalize();
        crcs.push(crc);
        out.write_all(&descriptor(crc, e.size, l.zip64_local))?;
    }
    for ((e, l), crc) in entries.iter().zip(&lay).zip(&crcs) {
        out.write_all(&central_header(e, l, *crc))?;
    }
    out.write_all(&end_records(entries.len(), cd_off, cd_size))?;
    out.flush()
}

/// Seconds since the epoch for a file time (0 if unknown or before 1970).
pub fn unix_secs(t: io::Result<SystemTime>) -> u64 {
    t.ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dos_times() {
        // 2026-12-16 10:30:42 UTC
        let (t, d) = dos_time(1_797_417_042);
        assert_eq!(d >> 9, 46);
        assert_eq!((d >> 5) & 0xF, 12);
        assert_eq!(d & 0x1F, 16);
        assert_eq!(t >> 11, 10);
        assert_eq!((t >> 5) & 0x3F, 30);
        assert_eq!((t & 0x1F) * 2, 42);
        assert_eq!(dos_time(0), (0, (1 << 5) | 1));
        // 2000-02-29 (leap day) 00:00:00
        let (_, d) = dos_time(951_782_400);
        assert_eq!((d >> 9, (d >> 5) & 0xF, d & 0x1F), (20, 2, 29));
    }

    #[test]
    fn zip64_thresholds() {
        let e = |size| ZipEntry {
            name: "big".into(),
            src: Some(FileSource::Disk("x".into())),
            size,
            mtime: 0,
        };
        assert!(!zip64_local(&e(MAX32 - 1)));
        assert!(zip64_local(&e(MAX32)));
        assert_eq!(central_zip64_fields(&e(1), MAX32), 1);
        assert_eq!(central_zip64_fields(&e(MAX32), 0), 2);
        assert!(needs_zip64_end(70000, 0, 0));
        assert!(!needs_zip64_end(10, 0, 0));
        // Plan for a 5 GiB file: one header with ZIP64 extras, a 24-byte
        // descriptor, a central entry with two 8-byte sizes and ZIP64 end
        // records (the central directory starts past 4 GiB).
        let big = e(5 << 30);
        let n = 30 + 3 + 9 + 20 + (5u64 << 30) + 24;
        let cd = 46 + 3 + 9 + 4 + 16;
        assert_eq!(zip_len(&[big]), n + cd + 56 + 20 + 22);
    }
}
