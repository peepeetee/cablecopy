// SPDX-License-Identifier: GPL-3.0-or-later
//! Receiver-side path safety.

use std::path::{Component, Path, PathBuf};

const WINDOWS_RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Validate a manifest path from a peer and return it in clean
/// '/'-separated form. Refuses absolute paths, drive letters, `.`/`..`
/// components, backslashes, NUL/control characters and empty components.
/// With `windows` it also refuses names Windows cannot store (reserved device
/// names, trailing dots/spaces, `<>:"|?*`).
pub fn sanitize_rel(p: &str, windows: bool) -> Result<String, String> {
    let bad = |why: &str| Err(format!("unsafe path {p:?}: {why}"));
    if p.is_empty() {
        return bad("empty");
    }
    if p.contains('\0') {
        return bad("NUL byte");
    }
    if p.contains('\\') {
        return bad("backslash");
    }
    if p.starts_with('/') {
        return bad("absolute");
    }
    if p.as_bytes().get(1) == Some(&b':') {
        return bad("drive letter");
    }
    if windows && p.contains(':') {
        return bad("colon (alternate data stream) not allowed on Windows");
    }
    for c in p.split('/') {
        match c {
            "" => return bad("empty component"),
            "." | ".." => return bad("dot component"),
            _ => {}
        }
        if c.chars().any(|ch| (ch as u32) < 0x20) {
            return bad("control character");
        }
        if windows {
            if c.contains(['<', '>', '"', '|', '?', '*']) {
                return bad("character not allowed on Windows");
            }
            if c.ends_with('.') || c.ends_with(' ') {
                return bad("trailing dot or space");
            }
            let upper = c.to_uppercase();
            let base = upper.split('.').next().unwrap_or("").trim_end();
            if WINDOWS_RESERVED.contains(&base) {
                return bad("reserved Windows name");
            }
        }
    }
    Ok(p.to_string())
}

/// Sanitise `rel` for the current OS and join it under `root`,
/// double-checking that the result cannot escape `root`.
pub fn safe_join(root: &Path, rel: &str) -> Result<PathBuf, String> {
    let clean = sanitize_rel(rel, cfg!(windows))?;
    let mut full = root.to_path_buf();
    for part in clean.split('/') {
        full.push(part);
    }
    let rest = full
        .strip_prefix(root)
        .map_err(|_| format!("unsafe path {rel:?}: escapes destination"))?;
    if !rest.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err(format!("unsafe path {rel:?}: escapes destination"));
    }
    Ok(full)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_normal_paths() {
        for p in [
            "a",
            "a/b/c.txt",
            "dir with space/file",
            "über/ファイル",
            "a..b/c",
            "...x",
            ".hidden/x",
            "ab:c",
        ] {
            assert_eq!(sanitize_rel(p, false).as_deref(), Ok(p), "{p}");
        }
        assert!(
            sanitize_rel("console/x", true).is_ok(),
            "console is not reserved"
        );
    }

    #[test]
    fn refuses_unsafe_paths() {
        for p in [
            "",
            "/etc/passwd",
            "../x",
            "a/../../x",
            "a/..",
            "..",
            ".",
            "./a",
            "a//b",
            "a/",
            "a\\b",
            "..\\x",
            "C:/Windows",
            "c:x",
            "a\0b",
            "a/\u{1}b",
        ] {
            assert!(sanitize_rel(p, false).is_err(), "accepted {p:?}");
        }
    }

    #[test]
    fn refuses_windows_only_names() {
        for p in [
            "CON",
            "con.txt",
            "a/NUL",
            "Com1.log",
            "a/b.",
            "a/b ",
            "ab:c",
            "x/file:stream",
            "a<b",
            "q?",
        ] {
            assert!(sanitize_rel(p, true).is_err(), "accepted {p:?} on Windows");
        }
    }

    #[test]
    fn safe_join_stays_inside() {
        let root = Path::new("/tmp/root");
        assert_eq!(
            safe_join(root, "a/b.txt").unwrap(),
            root.join("a").join("b.txt")
        );
        for p in ["../escape", "/abs", "a/../../b"] {
            assert!(safe_join(root, p).is_err(), "{p}");
        }
    }
}
