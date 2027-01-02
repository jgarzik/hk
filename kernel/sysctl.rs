//! /proc/sys tables (Linux kernel/sysctl.c, fs/proc/proc_sysctl.c subset)
//!
//! A `Ctl` is one global /proc/sys file: a path below /proc/sys, a mode and
//! show/store functions over a vector of integers (Linux proc_dointvec
//! family). Per-namespace sysctl sets (such as network sysctls in
//! `net::core::sysctl`) implement the generic [`CtlSet`] / [`CtlHandle`] traits
//! so this module stays completely decoupled from any subsystem.
//!
//! Writes follow Linux semantics: whitespace-separated decimal integers,
//! fewer values than the vector leaves the rest unchanged, anything
//! unparsable or out of range is EINVAL, writes at a non-zero file
//! offset are ignored (sysctl_writes_strict = 1).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{
    AtomicI32, AtomicI64, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};

use crate::task::Cap;
use crate::util::error::KernelError;
use crate::util::kalloc::{try_arc, try_box};

/// Handler backing one global [`Ctl`] entry (Linux `proc_dointvec_minmax`,
/// `proc_dostring`, and direct atomic-with-range shortcuts).
pub enum CtlHandler {
    /// Custom integer vector getter and validator/setter.
    Ints {
        show: fn() -> Vec<i64>,
        store: fn(&[i64]) -> Result<(), KernelError>,
    },
    /// String value (`proc_dostring`): show, and store of the trimmed text.
    Text {
        show: fn() -> String,
        store: fn(&str) -> Result<(), KernelError>,
    },
    /// Single `AtomicU8` clamped to `lo..=hi`.
    AtomicU8 {
        val: &'static AtomicU8,
        lo: u8,
        hi: u8,
    },
    /// Single `AtomicU32` clamped to `lo..=hi`.
    AtomicU32 {
        val: &'static AtomicU32,
        lo: u32,
        hi: u32,
    },
    /// Single `AtomicI32` clamped to `lo..=hi`.
    AtomicI32 {
        val: &'static AtomicI32,
        lo: i32,
        hi: i32,
    },
    /// Single `AtomicU64` clamped to `lo..=hi`.
    AtomicU64 {
        val: &'static AtomicU64,
        lo: u64,
        hi: u64,
    },
    /// Single `AtomicI64` clamped to `lo..=hi`.
    AtomicI64 {
        val: &'static AtomicI64,
        lo: i64,
        hi: i64,
    },
    /// Single `AtomicUsize` clamped to `lo..=hi`.
    AtomicUsize {
        val: &'static AtomicUsize,
        lo: usize,
        hi: usize,
    },
}

/// One /proc/sys entry
pub struct Ctl {
    /// Path below /proc/sys ("net/ipv4/ip_local_port_range")
    pub path: &'static str,
    /// File mode bits (0644, 0444)
    pub mode: u16,
    /// Numeric, text, or atomic-range handler
    pub handler: CtlHandler,
}

fn ro_ints(_: &[i64]) -> Result<(), KernelError> {
    Err(KernelError::PermissionDenied)
}

fn ro_text(_: &str) -> Result<(), KernelError> {
    Err(KernelError::PermissionDenied)
}

impl Ctl {
    pub const fn ints(
        path: &'static str,
        mode: u16,
        show: fn() -> Vec<i64>,
        store: fn(&[i64]) -> Result<(), KernelError>,
    ) -> Self {
        Self {
            path,
            mode,
            handler: CtlHandler::Ints { show, store },
        }
    }

    pub const fn ints_ro(path: &'static str, show: fn() -> Vec<i64>) -> Self {
        Self::ints(path, 0o444, show, ro_ints)
    }

    pub const fn text(
        path: &'static str,
        mode: u16,
        show: fn() -> String,
        store: fn(&str) -> Result<(), KernelError>,
    ) -> Self {
        Self {
            path,
            mode,
            handler: CtlHandler::Text { show, store },
        }
    }

    pub const fn text_ro(path: &'static str, show: fn() -> String) -> Self {
        Self::text(path, 0o444, show, ro_text)
    }

    pub const fn u8(path: &'static str, mode: u16, val: &'static AtomicU8, lo: u8, hi: u8) -> Self {
        Self {
            path,
            mode,
            handler: CtlHandler::AtomicU8 { val, lo, hi },
        }
    }

    pub const fn u32(
        path: &'static str,
        mode: u16,
        val: &'static AtomicU32,
        lo: u32,
        hi: u32,
    ) -> Self {
        Self {
            path,
            mode,
            handler: CtlHandler::AtomicU32 { val, lo, hi },
        }
    }

    pub const fn i32(
        path: &'static str,
        mode: u16,
        val: &'static AtomicI32,
        lo: i32,
        hi: i32,
    ) -> Self {
        Self {
            path,
            mode,
            handler: CtlHandler::AtomicI32 { val, lo, hi },
        }
    }

    pub const fn u64(
        path: &'static str,
        mode: u16,
        val: &'static AtomicU64,
        lo: u64,
        hi: u64,
    ) -> Self {
        Self {
            path,
            mode,
            handler: CtlHandler::AtomicU64 { val, lo, hi },
        }
    }

    pub const fn i64(
        path: &'static str,
        mode: u16,
        val: &'static AtomicI64,
        lo: i64,
        hi: i64,
    ) -> Self {
        Self {
            path,
            mode,
            handler: CtlHandler::AtomicI64 { val, lo, hi },
        }
    }

    pub const fn usize(
        path: &'static str,
        mode: u16,
        val: &'static AtomicUsize,
        lo: usize,
        hi: usize,
    ) -> Self {
        Self {
            path,
            mode,
            handler: CtlHandler::AtomicUsize { val, lo, hi },
        }
    }
}

/// What a permission check needs of an entry (Linux `sysctl_perm`: the
/// mode bits, plus an optional capability that grants owner-bit access,
/// such as `CAP_NET_ADMIN` for `net_sysctl_root`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Perm {
    pub mode: u16,
    pub admin_cap: Option<Cap>,
}

impl Perm {
    /// Standard global sysctl permissions (only euid 0 gets owner bits).
    pub const fn global(mode: u16) -> Self {
        Self {
            mode,
            admin_cap: None,
        }
    }

    /// Subsystem/namespace sysctl permissions where `cap` grants owner bits.
    pub const fn with_cap(mode: u16, cap: Cap) -> Self {
        Self {
            mode,
            admin_cap: Some(cap),
        }
    }
}

/// Value produced by reading a [`CtlHandle`].
pub enum CtlVal {
    Ints(Vec<i64>),
    Text(String),
}

/// A live handle to a grabbed sysctl entry (Linux `sysctl_head_grab` /
/// `use_table`).
///
/// While held, any owning namespace or subsystem registration stays pinned
/// active so teardown waits for in-flight reads and writes.
pub trait CtlHandle: Send + Sync {
    /// Read the entry's current numeric vector or text value.
    fn read(&self) -> CtlVal;

    /// Validate and store a numeric vector value.
    fn store_ints(&self, _v: &[i64]) -> Result<(), KernelError> {
        Err(KernelError::InvalidArgument)
    }

    /// Validate and store a trimmed string value.
    fn store_text(&self, _s: &str) -> Result<(), KernelError> {
        Err(KernelError::InvalidArgument)
    }
}

/// A sysctl entry belonging to a global table or a per-namespace sysctl set
/// (Linux `ctl_table_header` + `ctl_table` entry).
pub trait CtlSet: Send + Sync {
    /// Grab a live handle to this entry, or `ENOENT` once its namespace or
    /// subsystem registration is unregistering.
    fn grab(&self) -> Result<Box<dyn CtlHandle>, KernelError>;

    /// True once the entry's owning namespace or device has begun tearing
    /// down (lock-free flag read; takes no reference).
    fn unregistering(&self) -> bool {
        false
    }

    /// Permission metadata for `sysctl_perm`.
    fn perm(&self) -> Perm;

    /// True for a string (`proc_dostring`) sysctl.
    fn is_text(&self) -> bool {
        false
    }

    /// Optional namespace identity tag for dcache matching (`d_compare`).
    fn ns_id(&self) -> Option<u64> {
        None
    }
}

impl CtlHandle for &'static Ctl {
    fn read(&self) -> CtlVal {
        match &self.handler {
            CtlHandler::Ints { show, .. } => CtlVal::Ints(show()),
            CtlHandler::Text { show, .. } => CtlVal::Text(show()),
            CtlHandler::AtomicU8 { val, .. } => {
                CtlVal::Ints(alloc::vec![i64::from(val.load(Ordering::Relaxed))])
            }
            CtlHandler::AtomicU32 { val, .. } => {
                CtlVal::Ints(alloc::vec![i64::from(val.load(Ordering::Relaxed))])
            }
            CtlHandler::AtomicI32 { val, .. } => {
                CtlVal::Ints(alloc::vec![i64::from(val.load(Ordering::Relaxed))])
            }
            CtlHandler::AtomicU64 { val, .. } => {
                let v = i64::try_from(val.load(Ordering::Relaxed)).unwrap_or(i64::MAX);
                CtlVal::Ints(alloc::vec![v])
            }
            CtlHandler::AtomicI64 { val, .. } => {
                CtlVal::Ints(alloc::vec![val.load(Ordering::Relaxed)])
            }
            CtlHandler::AtomicUsize { val, .. } => {
                let v = i64::try_from(val.load(Ordering::Relaxed)).unwrap_or(i64::MAX);
                CtlVal::Ints(alloc::vec![v])
            }
        }
    }

    fn store_ints(&self, v: &[i64]) -> Result<(), KernelError> {
        match &self.handler {
            CtlHandler::Ints { store, .. } => store(v),
            CtlHandler::Text { .. } => Err(KernelError::InvalidArgument),
            CtlHandler::AtomicU8 { val, lo, hi } => {
                let x = v.first().copied().ok_or(KernelError::InvalidArgument)?;
                range(x, i64::from(*lo), i64::from(*hi))?;
                val.store(x as u8, Ordering::Relaxed);
                Ok(())
            }
            CtlHandler::AtomicU32 { val, lo, hi } => {
                let x = v.first().copied().ok_or(KernelError::InvalidArgument)?;
                range(x, i64::from(*lo), i64::from(*hi))?;
                val.store(x as u32, Ordering::Relaxed);
                Ok(())
            }
            CtlHandler::AtomicI32 { val, lo, hi } => {
                let x = v.first().copied().ok_or(KernelError::InvalidArgument)?;
                range(x, i64::from(*lo), i64::from(*hi))?;
                val.store(x as i32, Ordering::Relaxed);
                Ok(())
            }
            CtlHandler::AtomicU64 { val, lo, hi } => {
                let n = v
                    .first()
                    .and_then(|&x| u64::try_from(x).ok())
                    .ok_or(KernelError::InvalidArgument)?;
                if n < *lo || n > *hi {
                    return Err(KernelError::InvalidArgument);
                }
                val.store(n, Ordering::Relaxed);
                Ok(())
            }
            CtlHandler::AtomicI64 { val, lo, hi } => {
                let x = v.first().copied().ok_or(KernelError::InvalidArgument)?;
                range(x, *lo, *hi)?;
                val.store(x, Ordering::Relaxed);
                Ok(())
            }
            CtlHandler::AtomicUsize { val, lo, hi } => {
                let n = v
                    .first()
                    .and_then(|&x| usize::try_from(x).ok())
                    .ok_or(KernelError::InvalidArgument)?;
                if n < *lo || n > *hi {
                    return Err(KernelError::InvalidArgument);
                }
                val.store(n, Ordering::Relaxed);
                Ok(())
            }
        }
    }

    fn store_text(&self, s: &str) -> Result<(), KernelError> {
        match &self.handler {
            CtlHandler::Text { store, .. } => store(s),
            _ => Err(KernelError::InvalidArgument),
        }
    }
}

impl CtlSet for &'static Ctl {
    fn grab(&self) -> Result<Box<dyn CtlHandle>, KernelError> {
        try_box(*self).map(|b| b as Box<dyn CtlHandle>)
    }

    fn perm(&self) -> Perm {
        Perm::global(self.mode)
    }

    fn is_text(&self) -> bool {
        matches!(self.handler, CtlHandler::Text { .. })
    }
}

/// What a `/proc/sys` file acts on (Linux an inode's `ctl_table_header` and
/// `ctl_table` entry): type-erased [`CtlSet`] for both global and
/// per-namespace sysctls.
#[derive(Clone)]
pub struct Entry(Arc<dyn CtlSet>);

impl Entry {
    /// Wrap any [`CtlSet`] implementation as a `/proc/sys` entry.
    pub fn new(set: Arc<dyn CtlSet>) -> Self {
        Self(set)
    }

    /// Wrap a static global [`Ctl`] entry.
    pub fn from_global(ctl: &'static Ctl) -> Result<Self, KernelError> {
        let a = try_arc(ctl)?;
        Ok(Self(a))
    }

    /// In use, or `ENOENT` once its namespace/device is unregistering.
    fn grab(&self) -> Result<Box<dyn CtlHandle>, KernelError> {
        self.0.grab()
    }

    /// Its owning namespace/device teardown started (flag read, no reference).
    pub fn unregistering(&self) -> bool {
        self.0.unregistering()
    }

    /// Its permission data.
    pub fn perm(&self) -> Perm {
        self.0.perm()
    }

    /// A string sysctl (`proc_dostring`).
    pub fn is_text(&self) -> bool {
        self.0.is_text()
    }

    /// The namespace id this entry is bound to, if per-namespace.
    pub fn ns_id(&self) -> Option<u64> {
        self.0.ns_id()
    }
}

/// The entry is in use from an open on (Linux proc_sys_open:
/// sysctl_head_grab, ENOENT once unregistering)
pub fn open(e: &Entry) -> Result<(), KernelError> {
    e.grab().map(drop)
}

/// A read (`write` false) or write of `e` by the current task may go
/// ahead (Linux proc_sys_call_handler, before the handler: ENOENT once
/// its namespace is going, then sysctl_perm with MAY_READ / MAY_WRITE
/// on every call, EPERM)
pub fn call_check(e: &Entry, write: bool) -> Result<(), KernelError> {
    let _g = e.grab()?;
    let mask = if write {
        crate::fs::MAY_WRITE
    } else {
        crate::fs::MAY_READ
    };
    crate::task::with_current_cred(|c| permission(e.perm(), c, mask))
        .map_err(|_| KernelError::NotPermitted)
}

/// Current text of `e` (Linux proc_sys_call_handler: ENOENT once its
/// namespace is going)
pub fn read(e: &Entry) -> Result<Vec<u8>, KernelError> {
    let g = e.grab()?;
    Ok(match g.read() {
        CtlVal::Text(mut s) => {
            s.push('\n');
            s.into_bytes()
        }
        CtlVal::Ints(v) => format(&v),
    })
}

/// All global tables, mounted under /proc/sys (the network ones are
/// per namespace: `net::core::sysctl::registered`)
pub fn tables() -> &'static [&'static [Ctl]] {
    static TABLES: &[&[Ctl]] = &[
        crate::mm::alloc::frame_alloc::VM_CTLS,
        crate::mm::reclaim::vmscan::VMSCAN_CTLS,
        crate::mm::cache::writeback::WB_CTLS,
        crate::mm::MM_CTLS,
        crate::mm::cache::memfd::MEMFD_CTLS,
        crate::task::fdtable::FS_CTLS,
        crate::fs::dac::PROTECTED_CTLS,
        crate::io::pipe::PIPE_CTLS,
        crate::bpf::syscall::BPF_CTLS,
        crate::seccomp::SECCOMP_CTLS,
        crate::io::inotify::INOTIFY_CTLS,
        crate::io::aio::AIO_CTLS,
        crate::power::CAD_CTLS,
        crate::task::pid::PID_CTLS,
        crate::fs::filesystems::devpts::PTY_CTLS,
        crate::ns::uts::UTS_CTLS,
        crate::random::RANDOM_CTLS,
        crate::module::MODULE_CTLS,
    ];
    TABLES
}

/// Text of a value: integers separated by tabs, newline-terminated
pub fn format(v: &[i64]) -> Vec<u8> {
    let mut s = String::new();
    for (i, x) in v.iter().enumerate() {
        if i > 0 {
            s.push('\t');
        }
        s.push_str(&alloc::format!("{}", x));
    }
    s.push('\n');
    s.into_bytes()
}

/// Linux TMPBUFLEN: proc_get_long reads a number from at most this
/// many bytes less one, and refuses one that fills them
const TMPBUFLEN: usize = 22;

/// One integer, a whitespace-separated word, as Linux proc_get_long:
/// an optional '-', then a digit, then base 0 (`0x` hex, a leading `0`
/// octal, else decimal, strtoul_lenient: no overflow); no '+', nothing
/// after it, shorter than TMPBUFLEN - 1
fn parse_long(tok: &str) -> Option<i64> {
    if tok.len() >= TMPBUFLEN - 1 {
        return None;
    }
    let tok = tok.as_bytes();
    let (neg, body) = match tok.strip_prefix(b"-") {
        Some(b) => (true, b),
        None => (false, tok),
    };
    if !body.first()?.is_ascii_digit() {
        return None;
    }
    let (v, rest) = crate::util::kstrtox::strtoull_lenient(body, 0).ok()?;
    if !rest.is_empty() {
        return None;
    }
    if neg {
        0i64.checked_sub_unsigned(v)
    } else {
        i64::try_from(v).ok()
    }
}

/// Parse a write over `cur` (Linux __do_proc_dointvec): up to `cur.len()`
/// integers; at least one
pub fn parse(buf: &[u8], cur: &[i64]) -> Result<Vec<i64>, KernelError> {
    let text = core::str::from_utf8(buf).map_err(|_| KernelError::InvalidArgument)?;
    let text = text.trim_end_matches('\0');
    let mut out = cur.to_vec();
    let mut n = 0;
    for tok in text.split_ascii_whitespace() {
        if n == out.len() {
            break;
        }
        out[n] = parse_long(tok).ok_or(KernelError::InvalidArgument)?;
        n += 1;
    }
    if n == 0 {
        return Err(KernelError::InvalidArgument);
    }
    Ok(out)
}

/// Write `buf` at file offset `pos` to `e`; returns bytes consumed
/// (ENOENT once its namespace is going)
pub fn write(e: &Entry, buf: &[u8], pos: u64) -> Result<usize, KernelError> {
    let g = e.grab()?;
    if pos != 0 {
        return Ok(buf.len());
    }
    if e.is_text() {
        let s = core::str::from_utf8(buf).map_err(|_| KernelError::InvalidArgument)?;
        let s = s.trim_end_matches('\0').trim();
        g.store_text(s)?;
        return Ok(buf.len());
    }
    let CtlVal::Ints(cur) = g.read() else {
        return Err(KernelError::InvalidArgument);
    };
    let v = parse(buf, &cur)?;
    g.store_ints(&v)?;
    Ok(buf.len())
}

/// Linux `sysctl_perm` for credentials `c`: euid 0 or the entry's optional
/// `admin_cap` use the owner bits, egid 0 the group bits, others the rest
/// (no `CAP_DAC_OVERRIDE`: a read-only sysctl is read-only for root too).
/// `mask` holds `MAY_READ` / `MAY_WRITE` / `MAY_EXEC` bits.
pub fn permission(p: Perm, c: &crate::task::Cred, mask: u32) -> Result<(), KernelError> {
    let m = u32::from(p.mode);
    // Linux test_perm: root gets the owner bits; an entry's admin_cap (e.g.
    // CAP_NET_ADMIN for net_sysctl_root) counts as owner only for entries
    // that advertise it, never for vm/ and the rest.
    let cap_admin = p.admin_cap.is_some_and(|cap| c.cap_effective.has(cap));
    let bits = if c.euid.is_root() || cap_admin {
        m >> 6
    } else if c.egid.is_root() {
        m >> 3
    } else {
        m
    };
    if mask & !bits & 7 != 0 {
        return Err(KernelError::PermissionDenied);
    }
    Ok(())
}

/// Check an integer against an inclusive range (EINVAL outside)
pub fn range(v: i64, lo: i64, hi: i64) -> Result<(), KernelError> {
    if v < lo || v > hi {
        return Err(KernelError::InvalidArgument);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::Spinlock;
    use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};

    struct MockState {
        val: AtomicI64,
        text: Spinlock<Option<String>>,
        unregistering: AtomicBool,
        grabs: AtomicU32,
        drops: AtomicU32,
        perm: Perm,
        ns_id: Option<u64>,
    }

    struct MockHandle(Arc<MockState>);

    impl Drop for MockHandle {
        fn drop(&mut self) {
            self.0.drops.fetch_add(1, Ordering::AcqRel);
        }
    }

    impl CtlHandle for MockHandle {
        fn read(&self) -> CtlVal {
            if let Some(s) = self.0.text.lock().clone() {
                CtlVal::Text(s)
            } else {
                CtlVal::Ints(alloc::vec![self.0.val.load(Ordering::Acquire)])
            }
        }

        fn store_ints(&self, v: &[i64]) -> Result<(), KernelError> {
            range(v[0], 0, 1000)?;
            self.0.val.store(v[0], Ordering::Release);
            Ok(())
        }

        fn store_text(&self, s: &str) -> Result<(), KernelError> {
            let mut g = self.0.text.lock();
            if g.is_none() {
                return Err(KernelError::InvalidArgument);
            }
            *g = Some(String::from(s));
            Ok(())
        }
    }

    struct MockCtlSet(Arc<MockState>);

    impl CtlSet for MockCtlSet {
        fn grab(&self) -> Result<Box<dyn CtlHandle>, KernelError> {
            if self.0.unregistering.load(Ordering::Acquire) {
                return Err(KernelError::NotFound);
            }
            self.0.grabs.fetch_add(1, Ordering::AcqRel);
            try_box(MockHandle(self.0.clone())).map(|b| b as Box<dyn CtlHandle>)
        }

        fn unregistering(&self) -> bool {
            self.0.unregistering.load(Ordering::Acquire)
        }

        fn perm(&self) -> Perm {
            self.0.perm
        }

        fn is_text(&self) -> bool {
            self.0.text.lock().is_some()
        }

        fn ns_id(&self) -> Option<u64> {
            self.0.ns_id
        }
    }

    #[test]
    fn ctl_set_numeric_text_perm_and_unregister() {
        let state = try_arc(MockState {
            val: AtomicI64::new(42),
            text: Spinlock::new(None),
            unregistering: AtomicBool::new(false),
            grabs: AtomicU32::new(0),
            drops: AtomicU32::new(0),
            perm: Perm::with_cap(0o644, crate::task::CAP_SYS_ADMIN),
            ns_id: Some(77),
        })
        .unwrap();
        let entry = Entry::new(try_arc(MockCtlSet(state.clone())).unwrap());

        assert_eq!(entry.ns_id(), Some(77));
        assert!(!entry.is_text());
        assert!(!entry.unregistering());

        // open / read / write dispatch through CtlSet + CtlHandle
        open(&entry).unwrap();
        assert_eq!(read(&entry).unwrap(), b"42\n");
        assert_eq!(write(&entry, b"99\n", 0).unwrap(), 3);
        assert_eq!(read(&entry).unwrap(), b"99\n");
        // Non-zero offset write ignored (sysctl_writes_strict = 1)
        assert_eq!(write(&entry, b"123\n", 4).unwrap(), 4);
        assert_eq!(state.val.load(Ordering::Acquire), 99);
        // Out-of-range write rejected with EINVAL
        assert_eq!(
            write(&entry, b"5000\n", 0),
            Err(KernelError::InvalidArgument)
        );
        // Every grab was paired with a drop
        assert_eq!(
            state.grabs.load(Ordering::Acquire),
            state.drops.load(Ordering::Acquire)
        );

        // Capability-aware permission check without mentioning net
        let mut unpriv = crate::task::Cred::root();
        unpriv.euid = crate::task::Uid::new(1000);
        unpriv.egid = crate::task::Gid::new(1000);
        unpriv.cap_effective = crate::task::KernelCap(0);
        assert!(permission(entry.perm(), &unpriv, crate::fs::MAY_READ).is_ok());
        assert_eq!(
            permission(entry.perm(), &unpriv, crate::fs::MAY_WRITE),
            Err(KernelError::PermissionDenied)
        );
        unpriv.cap_effective.raise(crate::task::CAP_SYS_ADMIN);
        assert!(permission(entry.perm(), &unpriv, crate::fs::MAY_WRITE).is_ok());

        // String sysctl mode
        let text_state = try_arc(MockState {
            val: AtomicI64::new(0),
            text: Spinlock::new(Some(String::from("hello"))),
            unregistering: AtomicBool::new(false),
            grabs: AtomicU32::new(0),
            drops: AtomicU32::new(0),
            perm: Perm::global(0o644),
            ns_id: None,
        })
        .unwrap();
        let text_entry = Entry::new(try_arc(MockCtlSet(text_state)).unwrap());
        assert!(text_entry.is_text());
        assert_eq!(read(&text_entry).unwrap(), b"hello\n");
        write(&text_entry, b"world\n\0", 0).unwrap();
        assert_eq!(read(&text_entry).unwrap(), b"world\n");

        // Unregistering returns ENOENT on open/read/write
        state.unregistering.store(true, Ordering::Release);
        assert!(entry.unregistering());
        assert_eq!(open(&entry), Err(KernelError::NotFound));
        assert_eq!(read(&entry), Err(KernelError::NotFound));
        assert_eq!(write(&entry, b"1\n", 0), Err(KernelError::NotFound));
    }

    #[test]
    fn parse_vectors() {
        assert_eq!(parse(b"1 2\n", &[5, 6]).unwrap(), [1, 2]);
        assert_eq!(parse(b"  7\t", &[5, 6]).unwrap(), [7, 6]);
        assert_eq!(parse(b"1 2 3", &[5, 6]).unwrap(), [1, 2]);
        assert_eq!(parse(b"-4", &[5]).unwrap(), [-4]);
        assert!(parse(b"x", &[5]).is_err());
        // Base 0 as Linux proc_get_long; no '+'
        assert_eq!(parse(b"0x10 010 0", &[0, 0, 0]).unwrap(), [16, 8, 0]);
        assert_eq!(parse(b"-0x10", &[0]).unwrap(), [-16]);
        assert!(parse(b"+5", &[5]).is_err());
        assert!(parse(b"08", &[5]).is_err());
        assert!(parse(b"0x", &[5]).is_err());
        assert!(parse(b"-", &[5]).is_err());
        assert!(parse(b"1x", &[5]).is_err());
        assert!(parse(b"\n", &[5]).is_err());
        // u64::from_str_radix took a sign after the prefix; Linux not
        assert!(parse(b"0+5", &[5]).is_err());
        assert!(parse(b"0x-5", &[5]).is_err());
        // 21 bytes fill Linux's buffer: refused, however valid
        assert_eq!(parse(b"00000000000000000001", &[5]).unwrap(), [1]);
        assert!(parse(b"000000000000000000001", &[5]).is_err());
        assert!(parse(b"18446744073709551616", &[5]).is_err());
        assert_eq!(format(&[1, 0]), b"1\t0\n");
    }

    #[test]
    fn ctl_atomic_and_ro_constructors() {
        static U8: AtomicU8 = AtomicU8::new(1);
        static U32: AtomicU32 = AtomicU32::new(100);
        static I32: AtomicI32 = AtomicI32::new(-5);
        static U64: AtomicU64 = AtomicU64::new(42);
        static I64: AtomicI64 = AtomicI64::new(7);
        static USIZE: AtomicUsize = AtomicUsize::new(64);
        static CTLS: [Ctl; 8] = [
            Ctl::u8("t/u8", 0o644, &U8, 0, 2),
            Ctl::u32("t/u32", 0o644, &U32, 10, 200),
            Ctl::i32("t/i32", 0o644, &I32, -10, 10),
            Ctl::u64("t/u64", 0o644, &U64, 0, u64::MAX),
            Ctl::i64("t/i64", 0o644, &I64, 0, 100),
            Ctl::usize("t/usize", 0o644, &USIZE, 0, usize::MAX),
            Ctl::ints_ro("t/ro_int", || alloc::vec![9]),
            Ctl::text_ro("t/ro_txt", || String::from("ok")),
        ];

        let e_u8 = Entry::from_global(&CTLS[0]).unwrap();
        assert_eq!(read(&e_u8).unwrap(), b"1\n");
        write(&e_u8, b"2\n", 0).unwrap();
        assert_eq!(U8.load(Ordering::Relaxed), 2);
        assert_eq!(write(&e_u8, b"3\n", 0), Err(KernelError::InvalidArgument));

        let e_u32 = Entry::from_global(&CTLS[1]).unwrap();
        assert_eq!(write(&e_u32, b"9\n", 0), Err(KernelError::InvalidArgument));
        write(&e_u32, b"200\n", 0).unwrap();
        assert_eq!(U32.load(Ordering::Relaxed), 200);

        let e_i32 = Entry::from_global(&CTLS[2]).unwrap();
        write(&e_i32, b"-10\n", 0).unwrap();
        assert_eq!(I32.load(Ordering::Relaxed), -10);
        assert_eq!(
            write(&e_i32, b"-11\n", 0),
            Err(KernelError::InvalidArgument)
        );

        let e_u64 = Entry::from_global(&CTLS[3]).unwrap();
        assert_eq!(write(&e_u64, b"-1\n", 0), Err(KernelError::InvalidArgument));
        write(&e_u64, b"999999\n", 0).unwrap();
        assert_eq!(U64.load(Ordering::Relaxed), 999999);

        let e_i64 = Entry::from_global(&CTLS[4]).unwrap();
        write(&e_i64, b"100\n", 0).unwrap();
        assert_eq!(I64.load(Ordering::Relaxed), 100);
        assert_eq!(
            write(&e_i64, b"101\n", 0),
            Err(KernelError::InvalidArgument)
        );

        let e_usize = Entry::from_global(&CTLS[5]).unwrap();
        write(&e_usize, b"128\n", 0).unwrap();
        assert_eq!(USIZE.load(Ordering::Relaxed), 128);
        assert_eq!(
            write(&e_usize, b"-1\n", 0),
            Err(KernelError::InvalidArgument)
        );

        let e_ro_i = Entry::from_global(&CTLS[6]).unwrap();
        assert_eq!(read(&e_ro_i).unwrap(), b"9\n");
        assert_eq!(
            write(&e_ro_i, b"1\n", 0),
            Err(KernelError::PermissionDenied)
        );

        let e_ro_t = Entry::from_global(&CTLS[7]).unwrap();
        assert!(e_ro_t.is_text());
        assert_eq!(read(&e_ro_t).unwrap(), b"ok\n");
        assert_eq!(
            write(&e_ro_t, b"no\n", 0),
            Err(KernelError::PermissionDenied)
        );
    }
}
