// SPDX-License-Identifier: GPL-3.0-or-later
//! Streaming tar writer: a folder that `curl ... | tar -xf -` unpacks as it
//! arrives, so nothing is stored twice. POSIX (pax) format; the length is
//! known before the first byte.

use crate::zipstream::ZipEntry;
use std::io::{self, Read, Write};

const BLOCK: usize = 512;
/// Largest size the 11 octal digits of a plain header hold.
const MAX_OCTAL: u64 = 0o77_777_777_777;

fn pad(n: u64) -> u64 {
    n.next_multiple_of(BLOCK as u64) - n
}

/// One header block.
fn block(name: &[u8], mode: u32, size: u64, mtime: u64, kind: u8) -> [u8; BLOCK] {
    let mut h = [0u8; BLOCK];
    let n = name.len().min(100);
    h[..n].copy_from_slice(&name[..n]);
    let mut put = |at: usize, s: String| h[at..at + s.len()].copy_from_slice(s.as_bytes());
    put(100, format!("{mode:07o}"));
    put(108, format!("{:07o}", 0));
    put(116, format!("{:07o}", 0));
    // The pax record before it has the true size of a larger file.
    put(124, format!("{:011o}", size.min(MAX_OCTAL)));
    put(136, format!("{:011o}", mtime.min(MAX_OCTAL)));
    put(148, " ".repeat(8));
    put(257, "ustar\x0000".into());
    h[156] = kind;
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    h
}

/// "LEN key=value\n", where LEN counts itself.
fn pax(key: &str, value: &str) -> String {
    let rest = key.len() + value.len() + 3;
    let mut len = rest;
    while len != rest + len.to_string().len() {
        len = rest + len.to_string().len();
    }
    format!("{len} {key}={value}\n")
}

/// Everything before the contents of `e`.
fn head(e: &ZipEntry) -> Vec<u8> {
    let mut rec = String::new();
    if e.name.len() > 100 || !e.name.is_ascii() {
        rec += &pax("path", &e.name);
    }
    if e.size > MAX_OCTAL {
        rec += &pax("size", &e.size.to_string());
    }
    let mut out = Vec::new();
    if !rec.is_empty() {
        out.extend(block(b"pax", 0o644, rec.len() as u64, e.mtime, b'x'));
        out.extend(rec.as_bytes());
        out.resize(out.len() + pad(rec.len() as u64) as usize, 0);
    }
    let (mode, kind) = match e.src {
        None => (0o755, b'5'),
        Some(_) => (0o644, b'0'),
    };
    out.extend(block(e.name.as_bytes(), mode, e.size, e.mtime, kind));
    out
}

/// Exact length of what [`write_tar`] writes.
pub fn tar_len(entries: &[ZipEntry]) -> u64 {
    entries
        .iter()
        .map(|e| head(e).len() as u64 + e.size + pad(e.size))
        .sum::<u64>()
        + 2 * BLOCK as u64
}

/// Stream the archive into `out`. A file that changed size since it was
/// listed fails the download rather than corrupting it. `on_file` is told
/// each file as it starts, and where its contents begin in the archive.
pub fn write_tar(
    entries: &[ZipEntry],
    out: &mut impl Write,
    mut on_file: impl FnMut(&ZipEntry, u64),
) -> io::Result<()> {
    let mut buf = vec![0u8; 1 << 20];
    let mut at = 0;
    for e in entries {
        let h = head(e);
        out.write_all(&h)?;
        at += h.len() as u64;
        let Some(src) = &e.src else { continue };
        on_file(e, at);
        at += e.size + pad(e.size);
        let mut f = src.open()?;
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
            out.write_all(&buf[..n])?;
            left -= n as u64;
        }
        out.write_all(&[0; BLOCK][..pad(e.size) as usize])?;
    }
    out.write_all(&[0; 2 * BLOCK])?;
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zipstream::FileSource;

    #[test]
    fn pax_record_counts_itself() {
        assert_eq!(pax("path", "a"), "9 path=a\n");
        for n in 80..110 {
            let r = pax("path", &"x".repeat(n));
            let (len, _) = r.split_once(' ').unwrap();
            assert_eq!(len.parse::<usize>().unwrap(), r.len());
        }
    }

    /// Unpacked by the system's tar (every CI system has one).
    #[test]
    fn system_tar_unpacks_it() {
        let d = tempfile::TempDir::new().unwrap();
        let src = d.path().join("src");
        std::fs::write(&src, b"hello").unwrap();
        let long = format!("top/{}/{}.txt", "d".repeat(90), "f".repeat(90));
        let file = |name: &str| ZipEntry {
            name: name.into(),
            src: Some(FileSource::Disk(src.clone())),
            size: 5,
            mtime: 1_700_000_000,
        };
        let dir = |name: &str| ZipEntry {
            name: name.into(),
            src: None,
            size: 0,
            mtime: 1_700_000_000,
        };
        let es = [
            dir("top/"),
            dir("top/empty/"),
            file("top/a b.txt"),
            file("top/ü.txt"),
            file(&long),
            file("top/ファイル.txt"),
        ];
        // Windows' own tar skips names that are not in the system's code
        // page; the page offers a PowerShell command there.
        let es = &es[..if cfg!(windows) { 5 } else { 6 }];
        let mut tar = Vec::new();
        let mut starts = vec![];
        write_tar(es, &mut tar, |e, at| starts.push((e.size, at))).unwrap();
        for (size, at) in starts {
            assert_eq!(
                tar[at as usize..][..size as usize],
                b"hello"[..size as usize]
            );
        }
        assert_eq!(tar.len() as u64, tar_len(es));
        std::fs::write(d.path().join("t.tar"), &tar).unwrap();
        let st = std::process::Command::new("tar")
            .args(["-xf", "t.tar"])
            .current_dir(d.path())
            .status()
            .unwrap();
        assert!(st.success());
        assert!(d.path().join("top/empty").is_dir());
        for e in es.iter().filter(|e| e.src.is_some()) {
            let n = &e.name;
            assert_eq!(std::fs::read(d.path().join(n)).unwrap(), b"hello", "{n}");
        }
    }

    #[test]
    fn sizes_over_8_gib_have_a_record() {
        let e = ZipEntry {
            name: "big".into(),
            src: Some(FileSource::Disk("big".into())),
            size: MAX_OCTAL + 1,
            mtime: 0,
        };
        let h = head(&e);
        assert_eq!(h.len(), 3 * BLOCK);
        assert!(h[BLOCK..].starts_with(b"19 size=8589934592\n"));
    }
}
