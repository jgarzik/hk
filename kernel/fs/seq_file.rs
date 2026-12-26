//! Sequence files (Linux `fs/seq_file.c`), shared by procfs and kernfs:
//! - [`SeqBuf`]: fixed-capacity, non-allocating `fmt::Write` buffer for
//!   generators that may run under a spin lock or an RCU read guard. On
//!   overflow the buffer is dropped and regenerated at twice the capacity.
//! - [`SeqOps`]: Linux `struct seq_operations` (`start` / `next` / `show` /
//!   `stop`) driving multi-record output through [`SeqBuf`].
//! - [`SeqFile`]: per-open buffered reader (Linux `struct seq_file`) that
//!   caches one generation under a sleeping [`Mutex`] so chunked reads never
//!   tear across generations, while offset-0 or seeked reads regenerate fresh
//!   content.

use alloc::vec::Vec;
use core::fmt;

use crate::fs::KernelError;
use crate::fs::file::{File, RwFlags};
use crate::fs::iov_iter::IovDest;
use crate::sync::Mutex;

/// Initial buffer capacity (Linux `seq_buf_alloc`'s `PAGE_SIZE`).
const FIRST: usize = crate::mm::PAGE_SIZE as usize;

/// A fixed-capacity text buffer (Linux `struct seq_file`'s `buf`/`size`/`count`).
///
/// # Invariants
/// `buf.capacity()` is fixed at construction: writes that do not fit set
/// `overflow` and are dropped whole without allocating or reallocating.
pub struct SeqBuf {
    buf: Vec<u8>,
    overflow: bool,
    /// End column of the record being padded (Linux `pad_until`).
    pad_until: usize,
}

impl SeqBuf {
    /// Create a fixed-capacity buffer of `size` bytes.
    pub fn with_size(size: usize) -> Self {
        // Kernel-bounded: the generator's own data, doubled from a page.
        Self {
            buf: Vec::with_capacity(size),
            overflow: false,
            pad_until: 0,
        }
    }

    /// [`Self::with_size`] for a size the caller's data sets: ENOMEM
    pub fn try_with_size(size: usize) -> Result<Self, KernelError> {
        let mut buf = Vec::new();
        crate::util::kmem::try_reserve(&mut buf, size)?;
        Ok(Self {
            buf,
            overflow: false,
            pad_until: 0,
        })
    }

    /// True if a write did not fit and the caller should retry with a larger buffer
    /// (Linux `seq_has_overflowed`).
    pub fn has_overflowed(&self) -> bool {
        self.overflow
    }

    /// Record that the current output segment should be padded to `width` bytes
    /// by [`pad`](Self::pad) (Linux `seq_setwidth`).
    pub fn setwidth(&mut self, width: usize) {
        self.pad_until = self.buf.len() + width;
    }

    /// Emit spaces up to the width set by [`setwidth`](Self::setwidth), then `c`
    /// (Linux `seq_pad`).
    pub fn pad(&mut self, c: char) {
        const SPACES: &str = "                                ";
        let mut n = self.pad_until.saturating_sub(self.buf.len());
        while n > 0 && !self.overflow {
            let k = n.min(SPACES.len());
            let _ = fmt::Write::write_str(self, &SPACES[..k]);
            n -= k;
        }
        let _ = fmt::Write::write_char(self, c);
    }

    /// Append raw bytes without growing the buffer (all-or-nothing on overflow).
    pub fn write_bytes(&mut self, bytes: &[u8]) -> fmt::Result {
        if self.overflow || self.buf.capacity() - self.buf.len() < bytes.len() {
            self.overflow = true;
            return Err(fmt::Error);
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// Consume the buffer and return the accumulated bytes.
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

impl fmt::Write for SeqBuf {
    /// Linux `seq_printf`: all of `s` or nothing, recording overflow.
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.write_bytes(s.as_bytes())
    }
}

/// Generate a file with `show` into a non-allocating [`SeqBuf`], retrying with
/// a doubled buffer on overflow (Linux `seq_read` buffer growth).
pub fn generate(show: impl Fn(&mut SeqBuf)) -> Vec<u8> {
    let mut size = FIRST;
    loop {
        let mut m = SeqBuf::with_size(size);
        show(&mut m);
        if !m.has_overflowed() {
            return m.buf;
        }
        size = size.saturating_mul(2);
    }
}

/// Fallible counterpart of [`generate`]: stops immediately on `Err` unless
/// `m.has_overflowed()` is set (in which case it retries with a doubled buffer).
pub fn try_generate(
    show: impl Fn(&mut SeqBuf) -> Result<(), KernelError>,
) -> Result<Vec<u8>, KernelError> {
    let mut size = FIRST;
    loop {
        let mut m = SeqBuf::with_size(size);
        let res = show(&mut m);
        if m.has_overflowed() {
            size = size.saturating_mul(2);
            continue;
        }
        res?;
        return Ok(m.buf);
    }
}

/// Record-oriented sequence-file operations (Linux `struct seq_operations`).
///
/// Implementors iterate logical records indexed by `u64` via `start` / `next`
/// / `show` / `stop`. [`SeqOps::render`] drives the iteration through a
/// doubling [`SeqBuf`], calling `stop` on every exit path.
pub trait SeqOps: Send + Sync {
    /// Begin iteration at logical record index `pos`; return `None` at EOF.
    fn start(&self, pos: u64) -> Result<Option<u64>, KernelError>;

    /// Advance from logical record `pos` to the next record; return `None` at EOF.
    fn next(&self, pos: u64) -> Result<Option<u64>, KernelError>;

    /// Format record `pos` into `m`.
    fn show(&self, m: &mut SeqBuf, pos: u64) -> Result<(), KernelError>;

    /// Release any iteration state acquired by `start` (Linux `seq_operations::stop`).
    fn stop(&self) {}

    /// Render the full sequence into a byte buffer via `start`/`show`/`next`/`stop`,
    /// retrying with a doubled [`SeqBuf`] on overflow.
    fn render(&self, _file: &File) -> Result<Vec<u8>, KernelError> {
        let mut size = FIRST;
        loop {
            let mut m = SeqBuf::with_size(size);
            let mut cur = self.start(0)?;
            let mut err = None;
            while let Some(pos) = cur {
                if let Err(e) = self.show(&mut m, pos) {
                    if !m.has_overflowed() {
                        err = Some(e);
                    }
                    break;
                }
                if m.has_overflowed() {
                    break;
                }
                match self.next(pos) {
                    Ok(next) => cur = next,
                    Err(e) => {
                        err = Some(e);
                        break;
                    }
                }
            }
            self.stop();
            if let Some(e) = err {
                return Err(e);
            }
            if !m.has_overflowed() {
                return Ok(m.into_vec());
            }
            size = size.saturating_mul(2);
        }
    }
}

/// Copy `data` from byte offset `pos` into `to` (returns `Ok(0)` at or past EOF).
pub fn copy_slice_at(data: &[u8], to: &mut IovDest<'_>, pos: u64) -> Result<usize, KernelError> {
    match usize::try_from(pos).ok().and_then(|p| data.get(p..)) {
        Some(rest) if !rest.is_empty() => to.copy_to(rest),
        _ => Ok(0),
    }
}

/// One generated snapshot and the byte offset where the last read ended.
struct SeqSnap {
    data: Vec<u8>,
    read_pos: u64,
}

/// Per-open buffered sequence-file state (Linux `struct seq_file`).
///
/// Serializes generation and copy-out under a sleeping [`Mutex`] (Linux
/// `m->lock`). A read continuing where the previous read left off
/// (`pos != 0 && pos == read_pos`) slices the cached snapshot so chunked reads
/// never mix two generations; any other offset (including 0 or after a seek)
/// regenerates fresh content.
pub struct SeqFile {
    lock: Mutex<Option<SeqSnap>>,
}

impl SeqFile {
    /// Create an empty `SeqFile`. Marked `#[track_caller]` so distinct
    /// filesystems (`procfs`, `kernfs`) receive distinct lockdep classes.
    #[track_caller]
    pub const fn new() -> Self {
        Self {
            lock: Mutex::new(None),
        }
    }

    /// Read at byte offset `pos`, reusing the cached snapshot if `pos`
    /// continues directly after the previous read, otherwise invoking `fill`.
    pub fn read_at(
        &self,
        to: &mut IovDest<'_>,
        pos: u64,
        fill: impl FnOnce() -> Result<Vec<u8>, KernelError>,
    ) -> Result<usize, KernelError> {
        let mut guard = self.lock.lock();
        let stale = !matches!(&*guard, Some(s) if pos != 0 && s.read_pos == pos);
        if stale {
            *guard = Some(SeqSnap {
                data: fill()?,
                read_pos: pos,
            });
        }
        let snap = guard.as_mut().ok_or(KernelError::Io)?;
        let n = copy_slice_at(&snap.data, to, pos)?;
        snap.read_pos = pos + n as u64;
        Ok(n)
    }

    /// Standard `FileOps::read_iter` driver for buffered sequence files using
    /// [`File::with_pos`] (rejects `RWF_NOWAIT` with `EOPNOTSUPP`).
    pub fn read_iter(
        &self,
        file: &File,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        rw: RwFlags,
        fill: impl FnOnce() -> Result<Vec<u8>, KernelError>,
    ) -> Result<usize, KernelError> {
        if rw.nowait() {
            return Err(KernelError::OperationNotSupported);
        }
        file.with_pos(at, |pos| {
            let n = self.read_at(to, *pos, fill)?;
            *pos += n as u64;
            Ok(n)
        })
    }

    /// Run `f` while holding the sequence file's serialization lock (used by
    /// `kernfs` to serialize attribute `store()` against `show()`).
    pub fn serialize<R>(&self, f: impl FnOnce() -> R) -> R {
        let _guard = self.lock.lock();
        f()
    }
}

impl Default for SeqFile {
    #[track_caller]
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;
    use core::fmt::Write;
    use core::sync::atomic::{AtomicUsize, Ordering};

    /// Text larger than a page is generated whole by reruns; a short one in one pass.
    #[test]
    fn reruns_until_it_fits() {
        let runs = Cell::new(0);
        let out = generate(|m| {
            runs.set(runs.get() + 1);
            for i in 0..1000 {
                let _ = writeln!(m, "line {i:>8}");
            }
        });
        assert_eq!(out.len(), 1000 * 14);
        assert!(out.ends_with(b"line      999\n"));
        assert_eq!(runs.get(), 3);
        let out = generate(|m| {
            let _ = write!(m, "short");
        });
        assert_eq!(out, b"short");
    }

    /// A padded record fills its width, then ends with the character.
    #[test]
    fn pad_to_width() {
        let mut m = SeqBuf::with_size(64);
        m.setwidth(8);
        let _ = m.write_str("ab");
        m.pad('\n');
        m.setwidth(2);
        let _ = m.write_str("long");
        m.pad('\n');
        assert_eq!(m.buf, b"ab      \nlong\n");
    }

    /// A buffer of a size the caller's data sets holds that much and
    /// no more.
    #[test]
    fn try_with_size_is_fixed() {
        let mut m = SeqBuf::try_with_size(4).unwrap();
        assert!(m.write_str("abcd").is_ok());
        assert!(m.write_str("e").is_err());
        assert!(m.has_overflowed());
        assert_eq!(m.into_vec(), b"abcd");
    }

    /// A write that does not fit is dropped whole and marks overflow.
    #[test]
    fn overflow_drops_the_write() {
        let mut m = SeqBuf::with_size(8);
        let cap = m.buf.capacity();
        assert!(m.write_str("abc").is_ok());
        let long = "x".repeat(cap);
        assert!(m.write_str(&long).is_err());
        assert!(m.has_overflowed() && m.buf == b"abc");
    }

    /// `SeqFile::read_at` keeps one generation across contiguous chunked reads
    /// and regenerates on offset 0 or after a seek.
    #[test]
    fn seq_file_chunks_and_regenerates() {
        let sf = SeqFile::new();
        let gens = AtomicUsize::new(0);
        let fill = || {
            let g = gens.fetch_add(1, Ordering::Relaxed) + 1;
            Ok(alloc::format!("gen={g}:abcdef").into_bytes())
        };

        let mut buf = [0u8; 6];
        let mut dst = IovDest::kernel(&mut buf);
        let n1 = sf.read_at(&mut dst, 0, fill).unwrap();
        assert_eq!((n1, &buf[..n1]), (6, b"gen=1:".as_slice()));
        assert_eq!(gens.load(Ordering::Relaxed), 1);

        // Continuing at pos == 6 reuses generation 1.
        let mut dst = IovDest::kernel(&mut buf);
        let n2 = sf.read_at(&mut dst, 6, fill).unwrap();
        assert_eq!((n2, &buf[..n2]), (6, b"abcdef".as_slice()));
        assert_eq!(gens.load(Ordering::Relaxed), 1);

        // EOF at pos == 12 still reuses generation 1.
        let mut dst = IovDest::kernel(&mut buf);
        let n3 = sf.read_at(&mut dst, 12, fill).unwrap();
        assert_eq!(n3, 0);
        assert_eq!(gens.load(Ordering::Relaxed), 1);

        // Rewinding to 0 regenerates generation 2.
        let mut dst = IovDest::kernel(&mut buf);
        let n4 = sf.read_at(&mut dst, 0, fill).unwrap();
        assert_eq!((n4, &buf[..n4]), (6, b"gen=2:".as_slice()));
        assert_eq!(gens.load(Ordering::Relaxed), 2);
    }

    /// `SeqOps` drives `start` -> `show` -> `next` -> `stop` across buffer doublings.
    #[test]
    fn seq_ops_iterates_and_stops() {
        struct CountingSeq {
            count: u64,
            stops: AtomicUsize,
        }
        impl SeqOps for CountingSeq {
            fn start(&self, pos: u64) -> Result<Option<u64>, KernelError> {
                Ok((pos < self.count).then_some(pos))
            }
            fn next(&self, pos: u64) -> Result<Option<u64>, KernelError> {
                Ok((pos + 1 < self.count).then_some(pos + 1))
            }
            fn show(&self, m: &mut SeqBuf, pos: u64) -> Result<(), KernelError> {
                let _ = writeln!(m, "item-{pos:04}");
                Ok(())
            }
            fn stop(&self) {
                self.stops.fetch_add(1, Ordering::Relaxed);
            }
        }

        // 600 items * 10 bytes = 6000 bytes > 4096 -> triggers 1 retry (2 stops).
        let ops = CountingSeq {
            count: 600,
            stops: AtomicUsize::new(0),
        };
        let mut size = FIRST;
        let out = loop {
            let mut m = SeqBuf::with_size(size);
            let mut cur = ops.start(0).unwrap();
            while let Some(p) = cur {
                ops.show(&mut m, p).unwrap();
                if m.has_overflowed() {
                    break;
                }
                cur = ops.next(p).unwrap();
            }
            ops.stop();
            if !m.has_overflowed() {
                break m.into_vec();
            }
            size *= 2;
        };
        assert_eq!(out.len(), 600 * 10);
        assert!(out.starts_with(b"item-0000\n"));
        assert!(out.ends_with(b"item-0599\n"));
        assert_eq!(ops.stops.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn try_with_size_uses_kmem_bounds() {
        assert_eq!(
            SeqBuf::try_with_size(crate::util::kmem::MAX_KMALLOC + 1).err(),
            Some(KernelError::OutOfMemory)
        );
    }
}
