//! /proc/sys tables (Linux kernel/sysctl.c, fs/proc/proc_sysctl.c subset)
//!
//! A `Ctl` is one global /proc/sys file: a path below /proc/sys, a mode and
//! show/store functions over a vector of integers (Linux proc_dointvec
//! family). Per-namespace sysctl sets (such as network sysctls in
//! `net::sysctl`) implement the generic [`CtlSet`] / [`CtlHandle`] traits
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

use crate::task::Cap;
use crate::util::error::KernelError;
use crate::util::kalloc::{try_arc, try_box};

/// One /proc/sys entry
pub struct Ctl {
    /// Path below /proc/sys ("net/ipv4/ip_local_port_range")
    pub path: &'static str,
    /// File mode bits (0644, 0444)
    pub mode: u16,
    /// Current value
    pub show: fn() -> Vec<i64>,
    /// Validate and store a value (as many integers as `show` returns;
    /// ones the writer left out are the current values)
    pub store: fn(&[i64]) -> Result<(), KernelError>,
    /// A string value instead (Linux proc_dostring users such as
    /// tcp_congestion_control): show, and store of the trimmed text
    pub text: Option<Text>,
}

/// Show / store of a string sysctl
pub struct Text {
    pub show: fn() -> String,
    pub store: fn(&str) -> Result<(), KernelError>,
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

/// A live handle to a grabbed sysctl entry (Linux `sysctl_head_grab` /
/// `use_table`).
///
/// While held, any owning namespace or subsystem registration stays pinned
/// active so teardown waits for in-flight reads and writes.
pub trait CtlHandle: Send + Sync {
    /// Current numeric vector value.
    fn show(&self) -> Vec<i64>;

    /// Validate and store a numeric vector value.
    fn store(&self, v: &[i64]) -> Result<(), KernelError>;

    /// Current string value, or `None` for a numeric sysctl.
    fn text_show(&self) -> Option<String> {
        None
    }

    /// Validate and store a string value, or `None` for a numeric sysctl.
    fn text_store(&self, _s: &str) -> Option<Result<(), KernelError>> {
        None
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
    fn show(&self) -> Vec<i64> {
        (self.show)()
    }

    fn store(&self, v: &[i64]) -> Result<(), KernelError> {
        (self.store)(v)
    }

    fn text_show(&self) -> Option<String> {
        self.text.as_ref().map(|t| (t.show)())
    }

    fn text_store(&self, s: &str) -> Option<Result<(), KernelError>> {
        self.text.as_ref().map(|t| (t.store)(s))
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
        self.text.is_some()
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
    Ok(match g.text_show() {
        Some(mut s) => {
            s.push('\n');
            s.into_bytes()
        }
        None => format(&g.show()),
    })
}

/// All global tables, mounted under /proc/sys (the network ones are
/// per namespace: `net::sysctl::registered`)
pub fn tables() -> &'static [&'static [Ctl]] {
    static TABLES: &[&[Ctl]] = &[
        crate::mm::alloc::frame_alloc::VM_CTLS,
        crate::mm::cache::writeback::WB_CTLS,
        crate::mm::MM_CTLS,
        crate::mm::cache::memfd::MEMFD_CTLS,
        crate::task::fdbits::FS_CTLS,
        crate::fs::dac::PROTECTED_CTLS,
        crate::io::pipe::PIPE_CTLS,
        crate::bpf::syscall::BPF_CTLS,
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
        g.text_store(s)
            .unwrap_or(Err(KernelError::InvalidArgument))?;
        return Ok(buf.len());
    }
    let v = parse(buf, &g.show())?;
    g.store(&v)?;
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
        fn show(&self) -> Vec<i64> {
            alloc::vec![self.0.val.load(Ordering::Acquire)]
        }

        fn store(&self, v: &[i64]) -> Result<(), KernelError> {
            range(v[0], 0, 1000)?;
            self.0.val.store(v[0], Ordering::Release);
            Ok(())
        }

        fn text_show(&self) -> Option<String> {
            self.0.text.lock().clone()
        }

        fn text_store(&self, s: &str) -> Option<Result<(), KernelError>> {
            let mut g = self.0.text.lock();
            g.as_mut()?;
            *g = Some(String::from(s));
            Some(Ok(()))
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
}
