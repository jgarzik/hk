//! procfs mount options (Linux fs/proc/root.c proc_fs_parameters,
//! struct proc_fs_info): hidepid=, gid= and subset=pid, per superblock
//! (each mount of procfs is its own), changed by a remount; and the
//! superblock's pid namespace, the mounter's, fixed at mount

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::fs::Inode;
use crate::fs::superblock::{SuperBlock, SuperBlockData};
use crate::ns::PidNamespace;
use crate::task::Task;
use crate::util::error::KernelError;
use crate::util::kstrtox::kstrtouint;

/// hidepid=: every /proc/<pid> visible and accessible (Linux HIDEPID_OFF)
const HIDEPID_OFF: u8 = 0;
/// Other users' /proc/<pid> visible, not accessible (HIDEPID_NO_ACCESS)
const HIDEPID_NO_ACCESS: u8 = 1;
/// ... not even visible (HIDEPID_INVISIBLE)
const HIDEPID_INVISIBLE: u8 = 2;
/// Only processes the caller may ptrace-read (HIDEPID_NOT_PTRACEABLE)
const HIDEPID_NOT_PTRACEABLE: u8 = 4;

/// Bit layout for `ProcOpts.packed`:
/// - bits 0..32: `gid: u32`
/// - bits 32..40: `hidepid: u8`
/// - bit 40: `pidonly: bool`
const HIDEPID_SHIFT: u32 = 32;
const PIDONLY_BIT: u64 = 1 << 40;

#[inline]
const fn pack_opts(gid: u32, hidepid: u8, pidonly: bool) -> u64 {
    (gid as u64) | ((hidepid as u64) << HIDEPID_SHIFT) | if pidonly { PIDONLY_BIT } else { 0 }
}

#[inline]
const fn unpack_opts(raw: u64) -> (u32, u8, bool) {
    (
        raw as u32,
        ((raw >> HIDEPID_SHIFT) & 0xff) as u8,
        (raw & PIDONLY_BIT) != 0,
    )
}

/// One procfs superblock's options (Linux proc_fs_info)
pub struct ProcOpts {
    /// The pid namespace whose processes it shows, numbered as there
    /// (Linux proc_fs_info.pid_ns: the mounter's active one); fixed at
    /// mount, read with no lock
    pid_ns: Arc<PidNamespace>,
    /// Packed `(gid, hidepid, pidonly)` so remount updates and readers observe
    /// a coherent snapshot in a single atomic load/CAS.
    packed: core::sync::atomic::AtomicU64,
}

impl SuperBlockData for ProcOpts {}

/// What one options string sets (None: left as it is)
#[derive(Default)]
struct Parsed {
    hidepid: Option<u8>,
    gid: Option<u32>,
    pidonly: Option<bool>,
}

/// Linux proc_parse_hidepid_param: a number (kstrtouint, base 0) that
/// is one of the modes, or else a mode's name
fn hidepid(v: &[u8]) -> Option<u8> {
    const MODES: [u8; 4] = [
        HIDEPID_OFF,
        HIDEPID_NO_ACCESS,
        HIDEPID_INVISIBLE,
        HIDEPID_NOT_PTRACEABLE,
    ];
    if let Ok(n) = kstrtouint(v, 0) {
        return MODES.into_iter().find(|&m| u32::from(m) == n);
    }
    match v {
        b"off" => Some(HIDEPID_OFF),
        b"noaccess" => Some(HIDEPID_NO_ACCESS),
        b"invisible" => Some(HIDEPID_INVISIBLE),
        b"ptraceable" => Some(HIDEPID_NOT_PTRACEABLE),
        _ => None,
    }
}

/// Linux `proc_fs_parameters`.
const OPT_SPECS: &[crate::fs::fs_parse::OptSpec] = &[
    crate::fs::fs_parse::OptSpec::string("hidepid"),
    crate::fs::fs_parse::OptSpec::u32("gid"),
    crate::fs::fs_parse::OptSpec::string("subset"),
];

/// Parse a comma-separated options string: EINVAL for an unknown
/// option or a bad value (Linux proc_parse_param, "Unknown parameter")
fn parse(data: &[u8]) -> Result<Parsed, KernelError> {
    use crate::fs::fs_parse::{OptVal, UnknownOptPolicy, fs_parse_bytes};

    let mut p = Parsed::default();
    fs_parse_bytes(data, OPT_SPECS, UnknownOptPolicy::Reject, |k, v| {
        match (k, v) {
            ("hidepid", OptVal::Str(s)) => {
                p.hidepid = Some(hidepid(s.as_bytes()).ok_or(KernelError::InvalidArgument)?);
            }
            ("gid", OptVal::U32(g)) => p.gid = Some(g),
            // Linux proc_parse_subset_param (fsparam_string rejects empty)
            ("subset", OptVal::Str("pid")) => p.pidonly = Some(true),
            _ => return Err(KernelError::InvalidArgument),
        }
        Ok(())
    })?;
    Ok(p)
}

impl ProcOpts {
    /// The options of a new mount by the caller, whose pid namespace it
    /// shows (Linux proc_init_fs_context)
    pub fn new(data: &[u8]) -> Result<Self, KernelError> {
        let o = Self {
            pid_ns: crate::task::pid::get_current_pid_ns(),
            packed: core::sync::atomic::AtomicU64::new(pack_opts(0, HIDEPID_OFF, false)),
        };
        o.apply(data)?;
        Ok(o)
    }

    /// A remount (Linux proc_reconfigure): what `data` names changes,
    /// the rest stays; nothing changes on an error
    pub fn apply(&self, data: &[u8]) -> Result<(), KernelError> {
        let p = parse(data)?;
        let mut cur = self.packed.load(Ordering::Relaxed);
        loop {
            let (gid, hidepid, pidonly) = unpack_opts(cur);
            let next = pack_opts(
                p.gid.unwrap_or(gid),
                p.hidepid.unwrap_or(hidepid),
                p.pidonly.unwrap_or(pidonly),
            );
            match self
                .packed
                .compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return Ok(()),
                Err(v) => cur = v,
            }
        }
    }

    /// The pid namespace it shows, borrowed
    pub fn pid_ns_ref(&self) -> &PidNamespace {
        &self.pid_ns
    }

    /// subset=pid is set
    pub fn pidonly(&self) -> bool {
        unpack_opts(self.packed.load(Ordering::Relaxed)).2
    }

    /// Linux has_pid_permissions: may the caller see process `pid` at
    /// hidepid level `min` (NO_ACCESS for its files, INVISIBLE for
    /// lookup and readdir), evaluated against one coherent snapshot.
    fn allows_snap(t: &Task, gid: u32, h: u8, min: u8) -> bool {
        if h == HIDEPID_NOT_PTRACEABLE {
            return crate::task::ptrace::may_access_task(t, true);
        }
        if h < min {
            return true;
        }
        if crate::task::with_current_cred(|c| crate::fs::dac::in_group(c, gid)) {
            return true;
        }
        crate::task::ptrace::may_access_task(t, true)
    }

    /// The process shows in lookup and readdir
    pub fn visible(&self, t: &Task) -> bool {
        let (gid, h, _) = unpack_opts(self.packed.load(Ordering::Relaxed));
        Self::allows_snap(t, gid, h, HIDEPID_INVISIBLE)
    }

    /// Linux proc_pid_permission: a process directory the options hide
    /// is ENOENT (invisible) or EPERM
    pub fn pid_permission(&self, t: &Task) -> Result<(), KernelError> {
        let (gid, h, _) = unpack_opts(self.packed.load(Ordering::Relaxed));
        if Self::allows_snap(t, gid, h, HIDEPID_NO_ACCESS) {
            return Ok(());
        }
        if h == HIDEPID_INVISIBLE {
            return Err(KernelError::NotFound);
        }
        Err(KernelError::NotPermitted)
    }

    /// Linux proc_show_options: gid, hidepid, subset
    pub fn show(&self, out: &mut Vec<u8>) {
        use alloc::fmt::Write;
        let (gid, h, pidonly) = unpack_opts(self.packed.load(Ordering::Relaxed));
        let mut s = alloc::string::String::new();
        if gid != 0 {
            let _ = write!(s, ",gid={gid}");
        }
        let name = match h {
            HIDEPID_NO_ACCESS => "noaccess",
            HIDEPID_INVISIBLE => "invisible",
            HIDEPID_NOT_PTRACEABLE => "ptraceable",
            _ => "",
        };
        if !name.is_empty() {
            let _ = write!(s, ",hidepid={name}");
        }
        if pidonly {
            s.push_str(",subset=pid");
        }
        out.extend_from_slice(s.as_bytes());
    }
}

/// `f` on the options of the procfs superblock `sb`
pub fn with_sb<R>(sb: &SuperBlock, f: impl FnOnce(&ProcOpts) -> R) -> Option<R> {
    sb.fs_info::<ProcOpts>().map(|o| f(&o))
}

/// `f` on the options of the procfs superblock `inode` is on
pub fn with<R>(inode: &Inode, f: impl FnOnce(&ProcOpts) -> R) -> Option<R> {
    with_sb(inode.superblock()?, f)
}

/// The pid namespace the procfs superblock `sb` shows
pub fn sb_pid_ns(sb: &SuperBlock) -> Arc<PidNamespace> {
    with_sb(sb, |o| o.pid_ns.clone()).unwrap_or_else(|| crate::ns::init_pid_ns().clone())
}

/// The pid namespace of the procfs `inode` is on
pub fn pid_ns(inode: &Inode) -> Arc<PidNamespace> {
    inode
        .superblock()
        .map_or_else(|| crate::ns::init_pid_ns().clone(), |sb| sb_pid_ns(sb))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_options() {
        let p = parse(b"rw,hidepid=invisible,gid=27,subset=pid").unwrap();
        assert_eq!(p.hidepid, Some(HIDEPID_INVISIBLE));
        assert_eq!(p.gid, Some(27));
        assert_eq!(p.pidonly, Some(true));
        assert_eq!(parse(b"hidepid=4").unwrap().hidepid, Some(4));
        assert!(parse(b"hidepid=3").is_err());
        assert!(parse(b"subset=sys").is_err());
        assert!(parse(b"subset=").is_err());
        assert!(parse(b"hidepid=").is_err());
        assert!(parse(b"nosuid").is_err());
        assert!(parse(b"gid=x").is_err());
        assert!(parse(b"").is_ok());
    }

    /// Numbers as Linux kstrtouint base 0 (fs_param_is_u32,
    /// proc_parse_hidepid_param)
    #[test]
    fn numbers_take_a_base_prefix() {
        assert_eq!(parse(b"gid=0x1b").unwrap().gid, Some(27));
        assert_eq!(parse(b"gid=033").unwrap().gid, Some(27));
        assert_eq!(parse(b"gid=+27").unwrap().gid, Some(27));
        assert_eq!(
            parse(b"hidepid=0x2").unwrap().hidepid,
            Some(HIDEPID_INVISIBLE)
        );
        assert_eq!(
            parse(b"hidepid=01").unwrap().hidepid,
            Some(HIDEPID_NO_ACCESS)
        );
        assert!(parse(b"gid=4294967296").is_err());
        assert!(parse(b"gid=-1").is_err());
        assert!(parse(b"gid=").is_err());
    }
}
