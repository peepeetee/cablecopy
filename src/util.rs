// SPDX-License-Identifier: GPL-3.0-or-later
//! Small helpers: positional file I/O, file sizing, formatting, sockets.

use std::fs::File;
use std::io;
use std::net::TcpStream;

/// Write all of `buf` at `off` without touching a shared file position
/// (pwrite(2) on Unix, an offset WriteFile on Windows).
pub fn write_all_at(f: &File, buf: &[u8], off: u64) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        f.write_all_at(buf, off)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut done = 0;
        while done < buf.len() {
            match f.seek_write(&buf[done..], off + done as u64) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => done += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

/// Fill `buf` from `off` (pread(2) on Unix). Returns the bytes read, which is
/// less than `buf.len()` only at end of file.
pub fn read_full_at(f: &File, buf: &mut [u8], off: u64) -> io::Result<usize> {
    let mut done = 0;
    while done < buf.len() {
        #[cfg(unix)]
        let r = {
            use std::os::unix::fs::FileExt;
            f.read_at(&mut buf[done..], off + done as u64)
        };
        #[cfg(windows)]
        let r = {
            use std::os::windows::fs::FileExt;
            f.seek_read(&mut buf[done..], off + done as u64)
        };
        match r {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

/// Set a new temp file's length. This used to F_PREALLOCATE on macOS, but
/// closing an APFS file with 8 GiB preallocated takes ~1.4 s (measured on an
/// M1 Max), which the sender spent waiting before the first byte. A sparse
/// file plus the free-space check in [`free_space`] gives the same early
/// "disk full" refusal without that cost.
pub fn size_file(f: &File, size: u64) -> io::Result<()> {
    f.set_len(size)
}

/// Bytes available to this user on the file system holding `dir`.
pub fn free_space(dir: &std::path::Path) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
            return None;
        }
        Some(st.f_bavail as u64 * st.f_frsize as u64)
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
        let w: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
        let mut avail = 0u64;
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                w.as_ptr(),
                &mut avail,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        (ok != 0).then_some(avail)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = dir;
        None
    }
}

/// Mark `p` hidden in Explorer (Windows). Names starting with "." are
/// hidden already on macOS and Linux.
pub fn hide_path(p: &std::path::Path) {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_HIDDEN, INVALID_FILE_ATTRIBUTES,
        };
        let w: Vec<u16> = p.as_os_str().encode_wide().chain([0]).collect();
        unsafe {
            let a = GetFileAttributesW(w.as_ptr());
            if a != INVALID_FILE_ATTRIBUTES && a & FILE_ATTRIBUTE_HIDDEN == 0 {
                SetFileAttributesW(w.as_ptr(), a | FILE_ATTRIBUTE_HIDDEN);
            }
        }
    }
    #[cfg(not(windows))]
    let _ = p;
}

/// Run `f(0..n)` on up to `threads` threads (inline for small `n`). File
/// creation and renames are latency-bound, especially on Windows where
/// Defender inspects each one, so a few in flight at once help.
pub fn par_for(n: usize, threads: usize, f: impl Fn(usize) + Sync) {
    let t = threads.min(n / 16).max(1);
    if t == 1 {
        (0..n).for_each(f);
        return;
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|sc| {
        for _ in 0..t {
            sc.spawn(|| loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if i >= n {
                    break;
                }
                f(i);
            });
        }
    });
}

/// Larger socket buffers and no Nagle for high-bandwidth links.
pub fn tune_stream(s: &TcpStream) {
    let _ = s.set_nodelay(true);
    let n = sockbuf_size();
    if n == 0 {
        return; // OS autotuning
    }
    let sr = socket2::SockRef::from(s);
    let _ = sr.set_recv_buffer_size(n);
    let _ = sr.set_send_buffer_size(n);
}

/// Whether the system ran out of network buffers (ENOBUFS, "No buffer space
/// available"; WSAENOBUFS on Windows). It usually passes by itself.
///
/// Never repeat a *write* that failed with it: macOS reports the error even
/// when part of the data was already queued, without saying how much, so the
/// connection has to be given up.
pub fn out_of_buffers(e: &io::Error) -> bool {
    #[cfg(unix)]
    const CODE: i32 = libc::ENOBUFS;
    #[cfg(windows)]
    const CODE: i32 = windows_sys::Win32::Networking::WinSock::WSAENOBUFS;
    e.raw_os_error() == Some(CODE)
}

/// TCP keepalive that notices a dead peer (cable pulled, sender machine
/// asleep) within about half a minute instead of hours.
pub fn keepalive(s: &TcpStream) {
    let ka = socket2::TcpKeepalive::new()
        .with_time(std::time::Duration::from_secs(10))
        .with_interval(std::time::Duration::from_secs(5));
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    let ka = ka.with_retries(4);
    let _ = socket2::SockRef::from(s).set_tcp_keepalive(&ka);
}

/// Default SO_SNDBUF / SO_RCVBUF for data connections.
pub const DEFAULT_SOCKBUF: usize = 4 << 20;

/// Environment variable `CABLECOPY_<name>`, else the former
/// `USB4XFER_<name>` or `TBXFER_<name>`.
pub fn env_var(name: &str) -> Option<String> {
    std::env::var(format!("CABLECOPY_{name}"))
        .or_else(|_| std::env::var(format!("USB4XFER_{name}")))
        .or_else(|_| std::env::var(format!("TBXFER_{name}")))
        .ok()
}

/// [`env_var`] as an OS string.
pub fn env_var_os(name: &str) -> Option<std::ffi::OsString> {
    std::env::var_os(format!("CABLECOPY_{name}"))
        .or_else(|| std::env::var_os(format!("USB4XFER_{name}")))
        .or_else(|| std::env::var_os(format!("TBXFER_{name}")))
}

/// Socket buffer size: `CABLECOPY_SOCKBUF` (or the former `USB4XFER_SOCKBUF`, `TBXFER_SOCKBUF`;
/// e.g. "8MiB", or 0 for the OS autotuning) if set, else [`DEFAULT_SOCKBUF`].
pub fn sockbuf_size() -> usize {
    env_var("SOCKBUF")
        .and_then(|v| parse_size(&v).ok())
        .map_or(DEFAULT_SOCKBUF, |n| n as usize)
}

/// A path for people to read: Windows' verbatim prefix removed
/// (`\\?\C:\x` -> `C:\x`, `\\?\UNC\srv\x` -> `\\srv\x`), the rest as is.
pub fn show_path(p: &std::path::Path) -> String {
    let s = p.display().to_string();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{rest}");
    }
    match s.strip_prefix(r"\\?\") {
        // Only drive paths ("C:\..."); other verbatim forms keep the prefix.
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => rest.to_string(),
        _ => s,
    }
}

pub fn hostname() -> String {
    gethostname::gethostname().to_string_lossy().into_owned()
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("OS random generator");
    b
}

/// Human-readable byte count (binary units).
pub fn human_bytes(n: u64) -> String {
    if n < 1024 {
        return format!("{n} B");
    }
    let mut div = 1024u64;
    let mut exp = 0;
    let mut m = n / 1024;
    while m >= 1024 {
        div *= 1024;
        exp += 1;
        m /= 1024;
    }
    format!(
        "{:.2} {}iB",
        n as f64 / div as f64,
        ['K', 'M', 'G', 'T', 'P', 'E'][exp]
    )
}

/// Bytes over seconds, in gigabits per second.
pub fn gbps(bytes: u64, secs: f64) -> f64 {
    if secs <= 0.0 {
        0.0
    } else {
        bytes as f64 * 8.0 / secs / 1e9
    }
}

/// Parse sizes like `8MiB`, `1.5GB`, `16G`, `4096`.
pub fn parse_size(s: &str) -> Result<u64, String> {
    let t = s.trim().to_uppercase();
    const UNITS: &[(&str, f64)] = &[
        ("TIB", 1099511627776.0),
        ("GIB", 1073741824.0),
        ("MIB", 1048576.0),
        ("KIB", 1024.0),
        ("TB", 1e12),
        ("GB", 1e9),
        ("MB", 1e6),
        ("KB", 1e3),
        ("T", 1099511627776.0),
        ("G", 1073741824.0),
        ("M", 1048576.0),
        ("K", 1024.0),
        ("B", 1.0),
    ];
    let (num, mult) = UNITS
        .iter()
        .find_map(|(suf, m)| t.strip_suffix(suf).map(|n| (n.trim().to_string(), *m)))
        .unwrap_or((t.clone(), 1.0));
    match num.parse::<f64>() {
        Ok(f) if f >= 0.0 => Ok((f * mult) as u64),
        _ => Err(format!("bad size {s:?}")),
    }
}

/// Seconds that local time here was ahead of UTC at `secs` (since the epoch).
#[cfg(unix)]
pub fn utc_offset(secs: u64) -> i64 {
    let t = secs as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers are to live values of the right type.
    if unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
        return 0;
    }
    tm.tm_gmtoff as i64
}

/// Seconds that local time here was ahead of UTC at `secs` (since the epoch).
#[cfg(windows)]
pub fn utc_offset(secs: u64) -> i64 {
    use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows_sys::Win32::System::Time::{
        FileTimeToSystemTime, SystemTimeToFileTime, SystemTimeToTzSpecificLocalTime,
    };
    // Windows counts 100 ns from 1601.
    let ticks = (secs.min(1 << 40) + 11_644_473_600) * 10_000_000;
    let ft = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let mut utc: SYSTEMTIME = unsafe { std::mem::zeroed() };
    let mut local: SYSTEMTIME = unsafe { std::mem::zeroed() };
    let mut out = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    // SAFETY: the pointers are to live values; a null zone is the current one.
    let ok = unsafe {
        FileTimeToSystemTime(&ft, &mut utc) != 0
            && SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local) != 0
            && SystemTimeToFileTime(&local, &mut out) != 0
    };
    if !ok {
        return 0;
    }
    let got = (u64::from(out.dwHighDateTime) << 32) | u64::from(out.dwLowDateTime);
    (got as i64 - ticks as i64) / 10_000_000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shown_paths() {
        use std::path::Path;
        assert_eq!(
            show_path(Path::new(r"\\?\C:\Users\a\Downloads")),
            r"C:\Users\a\Downloads"
        );
        assert_eq!(show_path(Path::new(r"\\?\UNC\srv\share")), r"\\srv\share");
        assert_eq!(
            show_path(Path::new("/Users/a/Downloads")),
            "/Users/a/Downloads"
        );
        assert_eq!(show_path(Path::new(r"\\?\Volume{x}\a")), r"\\?\Volume{x}\a");
    }

    #[test]
    fn sizes() {
        assert_eq!(parse_size("8MiB"), Ok(8 << 20));
        assert_eq!(parse_size("1GiB"), Ok(1 << 30));
        assert_eq!(parse_size("8G"), Ok(8 << 30));
        assert_eq!(parse_size("1.5GB"), Ok(1_500_000_000));
        assert_eq!(parse_size("4096"), Ok(4096));
        assert!(parse_size("lots").is_err());
    }

    #[test]
    fn par_for_visits_each_index_once() {
        use std::sync::atomic::{AtomicU64, Ordering};
        for n in [0, 5, 1000] {
            let seen: Vec<AtomicU64> = (0..n).map(|_| AtomicU64::new(0)).collect();
            par_for(n, 8, |i| {
                seen[i].fetch_add(1, Ordering::Relaxed);
            });
            assert!(seen.iter().all(|a| a.load(Ordering::Relaxed) == 1));
        }
        assert!(free_space(std::path::Path::new(".")).unwrap_or(1) > 0);
    }

    #[test]
    fn human() {
        assert_eq!(human_bytes(10), "10 B");
        assert_eq!(human_bytes(1536), "1.50 KiB");
        assert_eq!(human_bytes(1 << 30), "1.00 GiB");
    }

    /// The offset is a real zone's, in summer and in winter.
    #[test]
    fn offset_from_utc() {
        for secs in [0, 1_700_000_000, 1_720_000_000] {
            let o = utc_offset(secs);
            assert!(o.abs() <= 15 * 3600 && o % 900 == 0, "{o}");
        }
    }
}
