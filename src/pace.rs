//! A gentle start for what the share page sends from a Mac.
//!
//! macOS hands the USB4 / Thunderbolt link blocks of up to 64 KB, and Windows
//! counts each as one packet. A download starts with a receive window of
//! about 64 KB, so one block fills it. Windows acknowledges every second
//! packet, or a single one after about 40 ms: now and then its window never
//! grew, and the download went on at one block per 48 ms, 1.3 MB/s.
//!
//! So a response starts in small pieces, with two or three on their way,
//! until the other side takes more at once. Measured between a Mac and a
//! Windows PC; see STATUS.md.

use std::io::{self, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// One small piece.
const PIECE: usize = 16 << 10;
/// Another piece is written while at most this much is not acknowledged.
const QUEUED: usize = 32 << 10;
/// Small pieces for at least this much of a response ...
const START: u64 = 1 << 20;
/// ... and until the other side's window is this large: room for two blocks,
/// so the second one is acknowledged at once. Not more, or a small device on
/// a slower network would get small pieces to the end.
const WINDOW: usize = 128 << 10;

/// What the system knows about a connection.
pub trait Link: Write {
    /// Bytes written and not yet acknowledged; `None` if the gentle start is
    /// not needed on this system, or the system does not say.
    fn queued(&self) -> Option<usize>;
    /// How much the other side takes at once.
    fn window(&self) -> Option<usize>;
    /// How long a write may take.
    fn patience(&self) -> Option<Duration>;
}

impl Link for &mut TcpStream {
    #[cfg(target_os = "macos")]
    fn queued(&self) -> Option<usize> {
        // SAFETY: a c_int is what SO_NWRITE fills in.
        let n: libc::c_int = unsafe { option(self, libc::SOL_SOCKET, libc::SO_NWRITE) }?;
        usize::try_from(n).ok()
    }
    #[cfg(target_os = "macos")]
    fn window(&self) -> Option<usize> {
        // SAFETY: plain numbers, for which zero is valid.
        let i: libc::tcp_connection_info =
            unsafe { option(self, libc::IPPROTO_TCP, libc::TCP_CONNECTION_INFO) }?;
        Some(i.tcpi_snd_wnd as usize)
    }
    #[cfg(not(target_os = "macos"))]
    fn queued(&self) -> Option<usize> {
        None
    }
    #[cfg(not(target_os = "macos"))]
    fn window(&self) -> Option<usize> {
        None
    }
    fn patience(&self) -> Option<Duration> {
        self.write_timeout().ok().flatten()
    }
}

/// Read a socket option.
///
/// # Safety
/// `T` must be the type the system fills in, and valid when all zero.
#[cfg(target_os = "macos")]
unsafe fn option<T>(s: &TcpStream, level: libc::c_int, name: libc::c_int) -> Option<T> {
    use std::os::fd::AsRawFd;
    let mut v: T = std::mem::zeroed();
    let mut len = std::mem::size_of::<T>() as libc::socklen_t;
    let p = (&mut v as *mut T).cast();
    (libc::getsockopt(s.as_raw_fd(), level, name, p, &mut len) == 0).then_some(v)
}

/// Writes one response: small pieces first, then as it comes.
pub struct Paced<L> {
    to: L,
    /// Sent in small pieces so far; `None` once that is over.
    small: Option<u64>,
}

impl<'a> Paced<&'a mut TcpStream> {
    pub fn new(to: &'a mut TcpStream) -> Self {
        Paced { to, small: Some(0) }
    }
}

impl<L: Link> Paced<L> {
    /// Wait until few enough bytes are on their way. `false`: cannot tell.
    fn wait(&self) -> io::Result<bool> {
        let start = Instant::now();
        loop {
            match self.to.queued() {
                None => return Ok(false),
                Some(n) if n <= QUEUED => return Ok(true),
                Some(_) => {}
            }
            let waited = start.elapsed();
            if self.to.patience().is_some_and(|p| waited >= p) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            // The answer takes a fraction of a millisecond on a cable; do
            // not keep a processor busy for a slower one.
            std::thread::sleep(
                (waited / 4).clamp(Duration::from_micros(50), Duration::from_millis(5)),
            );
        }
    }
}

impl<L: Link> Write for Paced<L> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let Some(sent) = self.small else {
            return self.to.write(b);
        };
        if !self.wait()? {
            self.small = None;
            return self.to.write(b);
        }
        let n = self.to.write(&b[..b.len().min(PIECE)])?;
        let sent = sent + n as u64;
        let over = sent >= START && self.to.window().is_none_or(|w| w >= WINDOW);
        self.small = (!over).then_some(sent);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.to.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::io::Read;

    /// A connection whose other side takes `window` at once.
    struct Fake {
        got: Vec<u8>,
        sizes: Vec<usize>,
        queued: Cell<Option<usize>>,
        window: Cell<usize>,
        /// The queue does not get shorter.
        stuck: bool,
    }

    fn fake(queued: Option<usize>, window: usize) -> Fake {
        Fake {
            got: vec![],
            sizes: vec![],
            queued: Cell::new(queued),
            window: Cell::new(window),
            stuck: false,
        }
    }

    impl Write for Fake {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.got.extend_from_slice(b);
            self.sizes.push(b.len());
            self.queued.set(self.queued.get().map(|q| q + b.len()));
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Link for Fake {
        fn queued(&self) -> Option<usize> {
            let q = self.queued.get();
            if !self.stuck {
                self.queued.set(q.map(|q| q.saturating_sub(PIECE)));
            }
            q
        }
        fn window(&self) -> Option<usize> {
            Some(self.window.get())
        }
        fn patience(&self) -> Option<Duration> {
            Some(Duration::from_millis(30))
        }
    }

    fn data(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 7 + i / 251) as u8).collect()
    }

    fn send(f: Fake, d: &[u8]) -> Fake {
        let mut p = Paced {
            to: f,
            small: Some(0),
        };
        p.write_all(d).unwrap();
        p.to
    }

    #[test]
    fn small_pieces_first_then_large() {
        let d = data(3 << 20);
        let f = send(fake(Some(0), 1 << 20), &d);
        assert!(f.got == d);
        let small = (START as usize) / PIECE;
        assert!(f.sizes[..small].iter().all(|&n| n == PIECE));
        assert_eq!(f.sizes[small..], [2 << 20]);
    }

    #[test]
    fn small_pieces_while_the_window_is_small() {
        let d = data(3 << 20);
        let f = send(fake(Some(0), 65280), &d);
        assert!(f.got == d);
        assert!(f.sizes.iter().all(|&n| n <= PIECE));
    }

    #[test]
    fn as_it_comes_where_the_system_does_not_say() {
        let d = data(3 << 20);
        let f = send(fake(None, 0), &d);
        assert!(f.got == d);
        assert_eq!(f.sizes, [d.len()]);
    }

    #[test]
    fn a_dead_connection_times_out() {
        let mut f = fake(Some(QUEUED + 1), 65280);
        f.stuck = true;
        let mut p = Paced {
            to: f,
            small: Some(0),
        };
        assert_eq!(p.write(b"x").unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(p.to.got.is_empty());
    }

    /// Over a real connection, on every system.
    #[test]
    fn arrives_whole() {
        let ln = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let to = ln.local_addr().unwrap();
        let d = data((5 << 20) + 123);
        let want = d.clone();
        let t = std::thread::spawn(move || {
            let mut s = TcpStream::connect(to).unwrap();
            let mut got = vec![];
            s.read_to_end(&mut got).unwrap();
            got
        });
        let (mut s, _) = ln.accept().unwrap();
        crate::util::tune_stream(&s);
        #[cfg(target_os = "macos")]
        {
            assert_eq!((&mut s).queued(), Some(0));
            assert!((&mut s).window().unwrap() > 0);
        }
        Paced::new(&mut s).write_all(&d).unwrap();
        drop(s);
        assert!(t.join().unwrap() == want);
    }
}
