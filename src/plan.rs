// SPDX-License-Identifier: GPL-3.0-or-later
//! Chunk planning: how files are split across parallel data connections.

use crate::proto::Entry;
use xxhash_rust::xxh3::xxh3_64;

/// Size of one chunk of a large file.
pub const DEFAULT_CHUNK_SIZE: u64 = 8 << 20;
/// At most this many small files go into one batched work item.
pub const MAX_BATCH_FILES: usize = 256;

/// One chunk of one file: `[offset, offset+len)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Piece {
    pub file: usize,
    pub offset: u64,
    pub len: u64,
}

/// A unit handed to one sender worker. Large files become one item per
/// chunk; small files are batched so a worker sends many back to back.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkItem {
    pub pieces: Vec<Piece>,
}

impl WorkItem {
    pub fn bytes(&self) -> u64 {
        self.pieces.iter().map(|p| p.len).sum()
    }
}

/// Number of chunks of a file. Empty files have zero chunks.
pub fn num_chunks(size: u64, chunk_size: u64) -> usize {
    size.div_ceil(chunk_size) as usize
}

/// Expected length of chunk `idx` of a file.
pub fn chunk_len(size: u64, chunk_size: u64, idx: usize) -> u64 {
    let off = idx as u64 * chunk_size;
    if off >= size {
        0
    } else {
        (size - off).min(chunk_size)
    }
}

/// Split the manifest's files into work items. Files at least one chunk large
/// become one item per chunk; smaller files are packed into items of up to
/// `chunk_size` bytes (and at most [`MAX_BATCH_FILES`] files).
pub fn plan(entries: &[Entry], chunk_size: u64) -> Vec<WorkItem> {
    plan_except(entries, chunk_size, |_, _| false)
}

/// [`plan`], leaving out chunk `c` of file `f` where `skip(f, c)` is true
/// (the receiver already has it).
pub fn plan_except(
    entries: &[Entry],
    chunk_size: u64,
    skip: impl Fn(usize, usize) -> bool,
) -> Vec<WorkItem> {
    let mut items = Vec::new();
    let mut batch = WorkItem::default();
    let mut batch_bytes = 0u64;
    for (i, e) in entries.iter().enumerate() {
        if e.dir || e.size == 0 {
            continue;
        }
        if e.size >= chunk_size {
            for c in 0..num_chunks(e.size, chunk_size) {
                if skip(i, c) {
                    continue;
                }
                items.push(WorkItem {
                    pieces: vec![Piece {
                        file: i,
                        offset: c as u64 * chunk_size,
                        len: chunk_len(e.size, chunk_size, c),
                    }],
                });
            }
            continue;
        }
        if skip(i, 0) {
            continue;
        }
        if batch_bytes + e.size > chunk_size || batch.pieces.len() >= MAX_BATCH_FILES {
            items.push(std::mem::take(&mut batch));
            batch_bytes = 0;
        }
        batch.pieces.push(Piece {
            file: i,
            offset: 0,
            len: e.size,
        });
        batch_bytes += e.size;
    }
    if !batch.pieces.is_empty() {
        items.push(batch);
    }
    items
}

/// Combine a file's per-chunk xxh3-64 hashes (in chunk order) into one file
/// digest. Both sides compute it from the chunks they handled, so the
/// whole-file check needs no second pass over the data.
pub fn file_digest(chunk_hashes: &[u64]) -> u64 {
    let mut b = Vec::with_capacity(chunk_hashes.len() * 8);
    for h in chunk_hashes {
        b.extend_from_slice(&h.to_be_bytes());
    }
    xxh3_64(&b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(path: &str, size: u64) -> Entry {
        Entry {
            path: path.into(),
            size,
            ..Default::default()
        }
    }

    #[test]
    fn chunk_math() {
        for (size, n, last) in [
            (0u64, 0usize, 0u64),
            (1, 1, 1),
            (8, 1, 8),
            (9, 2, 1),
            (16, 2, 8),
            (17, 3, 1),
        ] {
            assert_eq!(num_chunks(size, 8), n, "num_chunks({size})");
            if n > 0 {
                assert_eq!(chunk_len(size, 8, n - 1), last, "last chunk of {size}");
            }
            assert_eq!(chunk_len(size, 8, n), 0);
        }
    }

    /// Every byte of every non-empty file is covered exactly once.
    #[test]
    fn plan_coverage() {
        let cs = 100;
        let mut entries = vec![
            Entry {
                path: "d".into(),
                dir: true,
                ..Default::default()
            },
            e("empty", 0),
            e("big", 1050),
            e("exact", 300),
            e("s1", 40),
            e("s2", 40),
            e("s3", 40),
            e("s4", 99),
        ];
        entries[0].dir = true;
        let items = plan(&entries, cs);
        let mut covered: Vec<Vec<bool>> = entries
            .iter()
            .map(|e| vec![false; e.size as usize])
            .collect();
        for it in &items {
            assert!(
                it.pieces.len() == 1 || it.bytes() <= cs,
                "batch exceeds chunk size"
            );
            for p in &it.pieces {
                assert!(
                    !entries[p.file].dir && entries[p.file].size > 0,
                    "piece for dir/empty"
                );
                assert_eq!(p.offset % cs, 0);
                for b in p.offset..p.offset + p.len {
                    assert!(!covered[p.file][b as usize], "byte covered twice");
                    covered[p.file][b as usize] = true;
                }
            }
        }
        assert!(
            covered.iter().all(|c| c.iter().all(|&x| x)),
            "byte not covered"
        );
        // big: 11 chunks, exact: 3 chunks; small: [s1 s2], [s3], [s4].
        assert_eq!(items.len(), 14 + 3);
    }

    #[test]
    fn plan_batch_file_limit() {
        let entries: Vec<Entry> = (0..600).map(|_| e("f", 1)).collect();
        assert_eq!(plan(&entries, 8 << 20).len(), 3); // 256 + 256 + 88
    }

    #[test]
    fn plan_except_leaves_out_chunks() {
        let entries = vec![e("big", 1050), e("s1", 40), e("s2", 40)];
        let all = plan(&entries, 100);
        let some = plan_except(&entries, 100, |f, c| (f == 0 && c % 2 == 0) || f == 2);
        assert_eq!(all.len(), 11 + 1);
        // big keeps chunks 1,3,5,7,9; s1 alone in a batch.
        assert_eq!(some.len(), 5 + 1);
        assert!(some.iter().all(|it| it.pieces.iter().all(|p| p.file != 2)));
        assert!(some
            .iter()
            .flat_map(|it| &it.pieces)
            .filter(|p| p.file == 0)
            .all(|p| (p.offset / 100) % 2 == 1));
        assert!(plan_except(&entries, 100, |_, _| true).is_empty());
    }

    #[test]
    fn digest_is_order_sensitive_and_deterministic() {
        assert_ne!(file_digest(&[1, 2, 3]), file_digest(&[3, 2, 1]));
        assert_eq!(file_digest(&[1, 2, 3]), file_digest(&[1, 2, 3]));
    }
}
