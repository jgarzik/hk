//! IO controller - block I/O bandwidth limits and accounting
//!
//! The IO controller keeps:
//! - The per-device limits of io.max
//! - The per-device statistics file io.stat
//!
//! The limits are stored and read back; the block layer does not
//! throttle by them and io.stat is empty (BUGS.md, "cgroup controller
//! application gaps").
//!
//! # Control Files
//!
//! - `io.max`: Per-device limits ("$MAJ:$MIN rbps=$N wbps=$N riops=$N wiops=$N")
//! - `io.stat`: Per-device I/O statistics

use crate::sync::Spinlock;
use crate::util::kalloc::try_arc;
use crate::util::kmem::TryReserveExt;
use crate::util::rbtree::{RbTree, RbTreeNodeReservation};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::fmt::Write;

use crate::fs::chardev::DevId;
use crate::fs::seq_file::SeqBuf;
use crate::util::error::KernelError;
use crate::util::kstrtox::sscanf_uint;
use crate::util::string::isspace;

use super::CgroupSubsysState;
use super::subsys::{CgroupSubsysOps, ControlFile, CssPrivate};

/// One device's io.max limits (0 = unlimited)
#[derive(Clone, Copy, Default)]
pub struct IoMax {
    pub rbps: u64,
    pub wbps: u64,
    pub riops: u64,
    pub wiops: u64,
}

impl IoMax {
    fn has_limits(&self) -> bool {
        self.rbps | self.wbps | self.riops | self.wiops != 0
    }
}

/// Per-cgroup IO state: io.max per device (Linux the blkg's
/// throtl_grp), values under one lock, so a write's limits land
/// together (a spin leaf, thread context only; nothing allocates under
/// it). No IO is throttled or accounted yet (BUGS "cgroup controller
/// application"); when it is, the token bucket lives under the queue's
/// lock, as Linux blk-throttle under queue_lock.
struct IoState {
    /// The devices with limits, by device (an entry without limits is
    /// removed)
    devices: Spinlock<RbTree<DevId, IoMax>>,
}

impl Default for IoState {
    fn default() -> Self {
        Self {
            devices: Spinlock::new(RbTree::new()),
        }
    }
}

/// One io.max line's values (None keeps a value)
#[derive(Clone, Copy, Default)]
pub struct IoMaxSet {
    pub rbps: Option<u64>,
    pub wbps: Option<u64>,
    pub riops: Option<u64>,
    pub wiops: Option<u64>,
}

impl IoMax {
    fn apply(&mut self, s: IoMaxSet) {
        self.rbps = s.rbps.unwrap_or(self.rbps);
        self.wbps = s.wbps.unwrap_or(self.wbps);
        self.riops = s.riops.unwrap_or(self.riops);
        self.wiops = s.wiops.unwrap_or(self.wiops);
    }
}

impl IoState {
    /// The devices with limits, in device order: the copy is sized
    /// before the lock is taken, and made again if the map grew
    /// meanwhile; ENOMEM
    fn limits(&self) -> Result<Vec<(DevId, IoMax)>, KernelError> {
        let mut n = self.devices.lock().len();
        loop {
            let mut v = Vec::new();
            v.ktry_reserve_exact(n)?;
            let devices = self.devices.lock();
            if devices.len() <= n {
                v.extend(devices.iter().map(|(&d, &m)| (d, m)));
                return Ok(v);
            }
            n = devices.len();
        }
    }

    /// Set limits for a device, all in one hold (Linux blkg_conf_prep,
    /// then tg_set_limit): a device with none yet needs a node, made
    /// with the lock dropped and the lookup repeated; the node of a
    /// device left without limits is freed after the unlock. ENOMEM.
    fn set_limits(&self, dev: DevId, set: IoMaxSet) -> Result<(), KernelError> {
        let mut spare = None;
        loop {
            let mut devices = self.devices.lock();
            if let Some(m) = devices.get_mut(&dev) {
                m.apply(set);
                let gone = if m.has_limits() {
                    None
                } else {
                    devices.remove_node(&dev)
                };
                drop(devices);
                drop(gone);
                return Ok(());
            }
            let mut m = IoMax::default();
            m.apply(set);
            if !m.has_limits() {
                return Ok(());
            }
            if let Some(node) = spare.take() {
                // Absent (looked up above): nothing is replaced
                let old = devices.insert(RbTreeNodeReservation::into_node(node, dev, m));
                drop(devices);
                drop(old);
                return Ok(());
            }
            drop(devices);
            spare = Some(RbTreeNodeReservation::new()?);
        }
    }
}

impl CssPrivate for IoState {
    fn as_any_arc(self: Arc<Self>) -> Arc<dyn Any + Send + Sync> {
        self
    }
}

/// IO controller implementation
pub struct IoController;

impl CgroupSubsysOps for IoController {
    fn css_alloc(
        &self,
        parent_css: Option<&Arc<CgroupSubsysState>>,
    ) -> Result<Arc<dyn CssPrivate>, KernelError> {
        let _ = parent_css;
        Ok(try_arc(IoState::default())?)
    }

    fn css_free(&self, _css: &CgroupSubsysState) {
        // Nothing to clean up
    }

    fn control_files(&self) -> &'static [ControlFile] {
        &IO_FILES
    }
}

/// Static IO controller instance
pub static IO_CONTROLLER: IoController = IoController;

/// Control files for IO controller
static IO_FILES: [ControlFile; 2] = [
    ControlFile {
        name: "io.max",
        mode: 0o644,
        not_on_root: true,
        read: Some(io_max_read),
        write: Some(io_max_write),
    },
    ControlFile {
        name: "io.stat",
        mode: 0o444,
        not_on_root: false,
        read: Some(io_stat_read),
        write: None,
    },
];

/// Read io.max
fn io_max_read(css: &CgroupSubsysState, out: &mut SeqBuf) -> Result<(), KernelError> {
    let state = css.private_as::<IoState>().ok_or(KernelError::Io)?;
    for (dev, m) in state.limits()? {
        let _ = write!(out, "{}:{}", dev.major(), dev.minor());
        if m.rbps > 0 {
            let _ = write!(out, " rbps={}", m.rbps);
        }
        if m.wbps > 0 {
            let _ = write!(out, " wbps={}", m.wbps);
        }
        if m.riops > 0 {
            let _ = write!(out, " riops={}", m.riops);
        }
        if m.wiops > 0 {
            let _ = write!(out, " wiops={}", m.wiops);
        }
        let _ = out.write_char('\n');
    }
    Ok(())
}

/// Write io.max (Linux `blkg_conf_open_bdev` + `tg_set_limit`):
/// one device per write, `"MAJ:MIN rbps=N wbps=N riops=N wiops=N"`.
/// Resolves `MAJ:MIN` to a live whole-disk block device (`ENODEV` otherwise)
/// before parsing parameter tokens.
fn io_max_write(css: &CgroupSubsysState, data: &[u8]) -> Result<(), KernelError> {
    let state = css.private_as::<IoState>().ok_or(KernelError::Io)?;
    let s = core::str::from_utf8(crate::util::string::until_nul(data))
        .map_err(|_| KernelError::InvalidArgument)?;
    let (dev, body) = parse_io_dev(s)?;
    #[cfg(not(test))]
    {
        let bdev = crate::block::bdev::get_blkdev(dev).ok_or(KernelError::NoDevice)?;
        if bdev.is_dead() || bdev.partno != 0 {
            return Err(KernelError::NoDevice);
        }
    }
    let set = parse_io_params(body)?;
    state.set_limits(dev, set)
}

/// Parse the leading `MAJ:MIN` device prefix of an `io.max` line.
fn parse_io_dev(s: &str) -> Result<(DevId, &str), KernelError> {
    let trimmed = s.trim_start_matches(|c: char| c.is_ascii_whitespace());
    let (major, minor, body) = parse_dev(trimmed)?;
    // Numbers a dev_t has no room for name no disk (Linux
    // blkg_conf_open_bdev: ENODEV)
    let dev = u16::try_from(major)
        .ok()
        .and_then(|major| DevId::try_new(major, minor))
        .ok_or(KernelError::NoDevice)?;
    Ok((dev, body))
}

/// Parse the `key=val` limit parameters following `MAJ:MIN`.
fn parse_io_params(body: &str) -> Result<IoMaxSet, KernelError> {
    let mut set = IoMaxSet::default();
    for param in body.split_ascii_whitespace() {
        let (key, val_str) = param.split_once('=').ok_or(KernelError::InvalidArgument)?;
        let val = parse_io_value(val_str)?;
        match key {
            "rbps" => set.rbps = Some(val),
            "wbps" => set.wbps = Some(val),
            "riops" => set.riops = Some(val.min(u64::from(u32::MAX))),
            "wiops" => set.wiops = Some(val.min(u64::from(u32::MAX))),
            _ => return Err(KernelError::InvalidArgument),
        }
    }
    Ok(set)
}

/// Parse one `io.max` write as Linux `blkg_conf_open_bdev` + `tg_set_limit`
#[cfg(test)]
fn parse_io_max(s: &str) -> Result<(DevId, IoMaxSet), KernelError> {
    let (dev, body) = parse_io_dev(s)?;
    Ok((dev, parse_io_params(body)?))
}

/// The device of an io.max line and what follows it (Linux
/// blkg_conf_open_bdev: sscanf("%u:%u"), each number narrowed to 32
/// bits as "%u" stores it, followed by white space)
fn parse_dev(line: &str) -> Result<(u32, u32, &str), KernelError> {
    let inval = KernelError::InvalidArgument;
    let (major, rest) = sscanf_uint(line.as_bytes(), 10).ok_or(inval)?;
    let rest = rest.strip_prefix(b":").ok_or(inval)?;
    let (minor, rest) = sscanf_uint(rest, 10).ok_or(inval)?;
    if !rest.first().copied().is_some_and(isspace) {
        return Err(inval);
    }
    // The numbers and the colon are ASCII: the rest starts on a
    // character boundary
    Ok((major as u32, minor as u32, &line[line.len() - rest.len()..]))
}

/// An io.max limit: a non-zero number as Linux tg_set_limit's
/// sscanf("%llu") reads it (0 is ERANGE), or "max" (returned as 0)
fn parse_io_value(s: &str) -> Result<u64, KernelError> {
    match sscanf_uint(s.as_bytes(), 10) {
        Some((0, _)) => Err(KernelError::Range),
        Some((v, _)) => Ok(v),
        None if s == "max" => Ok(0),
        None => Err(KernelError::InvalidArgument),
    }
}

/// Read io.stat: a line per device with IO accounted (Linux); none is
/// accounted yet
fn io_stat_read(css: &CgroupSubsysState, _out: &mut SeqBuf) -> Result<(), KernelError> {
    css.private_as::<IoState>().ok_or(KernelError::Io)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(rbps: Option<u64>, wiops: Option<u64>) -> IoMaxSet {
        IoMaxSet {
            rbps,
            wiops,
            ..IoMaxSet::default()
        }
    }

    /// The device and the limits as Linux's sscanf calls read them
    #[test]
    fn numbers_as_sscanf() {
        let inval = KernelError::InvalidArgument;
        let range = KernelError::Range;
        assert_eq!(parse_dev("8:16 rbps=1"), Ok((8, 16, " rbps=1")));
        assert_eq!(parse_dev("8: 16\n"), Ok((8, 16, "\n")));
        assert_eq!(parse_dev("08:016\twbps=max"), Ok((8, 16, "\twbps=max")));
        for bad in [
            "8",
            "8:",
            ":0",
            "+8:0",
            "8:-1",
            "8 :0",
            "8:0",
            "8:0rbps=1",
            "a:b",
            "",
        ] {
            assert_eq!(parse_dev(bad), Err(inval), "{bad:?}");
        }
        assert_eq!(parse_io_value("1048576"), Ok(1_048_576));
        assert_eq!(parse_io_value("max"), Ok(0));
        assert_eq!(parse_io_value("10k"), Ok(10));
        assert_eq!(parse_io_value("0"), Err(range));
        assert_eq!(parse_io_value("0x10"), Err(range));
        for bad in ["", "+10", "-1", "maxi"] {
            assert_eq!(parse_io_value(bad), Err(inval), "{bad:?}");
        }
    }

    /// Reject unknown keys, tokens without '=', 0 limits (ERANGE), and
    /// multi-device writes as Linux tg_set_limit does
    #[test]
    fn io_max_rejects_bad_writes() {
        let inval = Some(KernelError::InvalidArgument);
        let range = Some(KernelError::Range);
        assert_eq!(parse_io_max("8:0 foo=1").err(), inval);
        assert_eq!(parse_io_max("8:0 bogus").err(), inval);
        assert_eq!(parse_io_max("8:0 rbps=0").err(), range);
        assert_eq!(parse_io_max("8:0 foo=0").err(), range);
        assert_eq!(parse_io_max("8:0 rbps=1\n8:16 wbps=2\n").err(), inval);
        assert_eq!(parse_io_max("").err(), inval);
        assert_eq!(parse_io_max("   \n").err(), inval);
        let (dev, s) = parse_io_max(" 8:16 rbps=100 riops=99999999999 wbps=max\n").unwrap();
        assert_eq!(dev, DevId::new(8, 16));
        assert_eq!(s.rbps, Some(100));
        assert_eq!(s.wbps, Some(0));
        assert_eq!(s.riops, Some(u64::from(u32::MAX)));
        assert_eq!(s.wiops, None);
    }

    /// A device appears with its first limit, keeps values a later line
    /// leaves out, and goes when all are "max"; listed in device order
    #[test]
    fn limits_merge_and_clear() {
        let st = IoState::default();
        st.set_limits(DevId::new(8, 16), set(Some(100), None))
            .unwrap();
        st.set_limits(DevId::new(8, 0), set(None, Some(5))).unwrap();
        st.set_limits(DevId::new(8, 0), set(Some(7), None)).unwrap();
        let l = st.limits().unwrap();
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].0, DevId::new(8, 0));
        assert_eq!((l[0].1.rbps, l[0].1.wiops), (7, 5));
        st.set_limits(DevId::new(8, 0), set(Some(0), Some(0)))
            .unwrap();
        st.set_limits(DevId::new(9, 0), set(Some(0), None)).unwrap();
        let l = st.limits().unwrap();
        assert_eq!(l.len(), 1);
        assert_eq!((l[0].0, l[0].1.rbps), (DevId::new(8, 16), 100));
    }
}
