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

/// `c`, one part of a path, with `_` for what [`sanitize_rel`] refuses in it,
/// so that a file can be kept under almost its own name. What could lead
/// elsewhere (``, `.`, `..`, a NUL byte) stays, and is still refused.
pub fn storable(c: &str, windows: bool) -> String {
    if c == "." || c == ".." {
        return c.to_string();
    }
    let mut s: String = c
        .char_indices()
        .map(|(i, ch)| match ch {
            '\0' => ch,
            '\\' => '_',
            ch if (ch as u32) < 0x20 => '_',
            ':' if i == 1 || windows => '_',
            '<' | '>' | '"' | '|' | '?' | '*' if windows => '_',
            ch => ch,
        })
        .collect();
    if windows {
        let kept = s.trim_end_matches(['.', ' ']).len();
        let tail = s.len() - kept;
        s.truncate(kept);
        s.push_str(&"_".repeat(tail));
        let base = s.split('.').next().unwrap_or("").trim_end().to_uppercase();
        if WINDOWS_RESERVED.contains(&base.as_str()) {
            s.insert(0, '_');
        }
    }
    s
}

/// Whether `c` can only be the name of something directly in a folder. Unlike
/// [`sanitize_rel`], this is for finding what is already on this computer,
/// where macOS and Linux allow names such as `a:b` and `a\b`.
pub fn is_child_name(c: &str, windows: bool) -> bool {
    if windows {
        return !c.contains('/') && sanitize_rel(c, true).is_ok();
    }
    !matches!(c, "" | "." | "..") && !c.contains(['/', '\0'])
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
    fn storable_names_pass_the_check() {
        for (c, unix, windows) in [
            ("a b.txt", "a b.txt", "a b.txt"),
            ("a:b.txt", "a_b.txt", "a_b.txt"),
            ("ab:c", "ab:c", "ab_c"),
            ("what?.txt", "what?.txt", "what_.txt"),
            ("back\\slash", "back_slash", "back_slash"),
            ("..\\..\\x", ".._.._x", ".._.._x"),
            ("Icon\r", "Icon_", "Icon_"),
            ("dot.", "dot.", "dot_"),
            ("dots. .", "dots. .", "dots___"),
            ("...", "...", "___"),
            ("con.txt", "con.txt", "_con.txt"),
            ("CON", "CON", "_CON"),
            ("測試?", "測試?", "測試_"),
        ] {
            for (w, want) in [(false, unix), (true, windows)] {
                let got = storable(c, w);
                assert_eq!(got, want, "{c:?} windows={w}");
                assert!(sanitize_rel(&got, w).is_ok(), "{got:?} windows={w}");
            }
        }
        for c in ["", ".", "..", "a\0b"] {
            assert!(sanitize_rel(&storable(c, true), true).is_err(), "{c:?}");
            assert!(sanitize_rel(&storable(c, false), false).is_err(), "{c:?}");
        }
    }

    #[test]
    fn child_names() {
        for c in ["a:b", "a\\b", "Icon\r", "what?", "..."] {
            assert!(is_child_name(c, false), "{c:?}");
            assert!(!is_child_name(c, true), "{c:?} on Windows");
        }
        for c in ["", ".", "..", "a/b", "../b", "a\0"] {
            assert!(!is_child_name(c, false), "{c:?}");
            assert!(!is_child_name(c, true), "{c:?} on Windows");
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
