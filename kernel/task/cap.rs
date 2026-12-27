//! Linux capability types, constants, and credential fixups
//!
//! Defines the [`Cap`] newtype, [`KernelCap`] 64-bit capability bitmask,
//! all 41 Linux `CAP_*` constants (`CAP_CHOWN`..`CAP_CHECKPOINT_RESTORE`),
//! [`securebits`], [`capable`], set-uid/fsuid capability transition
//! fixups (`cap_fix_setuid`, `cap_fix_setfsuid`), and exec credential
//! computation (`exec_creds`, Linux `security/commoncap.c`).

use super::cred::{Cred, Gid, Uid, prepare_creds};
use super::current::{current, with_current_cred};
use super::pf;
use crate::fs::File;
use crate::util::error::{KernelError, KernelResult};
use alloc::sync::Arc;

/// A single Linux capability number (`0..=40`).
///
/// Validated on construction so capability checks and bit operations
/// are branchless and cannot accidentally receive an arbitrary integer
/// or UID/GID.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cap(u8);

impl Cap {
    /// Construct a capability constant (`0..=40`).
    ///
    /// Panics (at compile time in `const` contexts) if `raw > 40`.
    #[inline]
    pub const fn new(raw: u8) -> Self {
        assert!(raw <= 40, "invalid capability number");
        Self(raw)
    }

    /// Parse a capability number from userspace / ABI (`0..=CAP_LAST_CAP`).
    #[inline]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        if raw <= CAP_LAST_CAP.raw() {
            Some(Self(raw as u8))
        } else {
            None
        }
    }

    /// Raw Linux capability number (`u32`).
    #[inline]
    pub const fn raw(self) -> u32 {
        self.0 as u32
    }

    /// Single-bit mask `(1u64 << cap)` for this capability.
    #[inline]
    pub const fn bit(self) -> u64 {
        1u64 << self.0
    }
}

/// Kernel capability set (64-bit bitmask)
///
/// Mirrors Linux's `kernel_cap_t` - a single 64-bit value that can hold
/// all 41 Linux capabilities (`CAP_CHOWN=0` through `CAP_CHECKPOINT_RESTORE=40`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(transparent)]
pub struct KernelCap(pub u64);

// POSIX-draft capabilities (0-7)
/// Override chown restrictions
pub const CAP_CHOWN: Cap = Cap::new(0);
/// Override DAC access restrictions
pub const CAP_DAC_OVERRIDE: Cap = Cap::new(1);
/// Override DAC read/search restrictions
pub const CAP_DAC_READ_SEARCH: Cap = Cap::new(2);
/// Override file ownership checks
pub const CAP_FOWNER: Cap = Cap::new(3);
/// Override setuid/setgid bits
pub const CAP_FSETID: Cap = Cap::new(4);
/// Override signal sending restrictions
pub const CAP_KILL: Cap = Cap::new(5);
/// Allow setgid manipulation
pub const CAP_SETGID: Cap = Cap::new(6);
/// Allow setuid manipulation
pub const CAP_SETUID: Cap = Cap::new(7);

// Linux-specific capabilities (8-40)
/// Transfer/remove capabilities
pub const CAP_SETPCAP: Cap = Cap::new(8);
/// Modify S_IMMUTABLE and S_APPEND attributes
pub const CAP_LINUX_IMMUTABLE: Cap = Cap::new(9);
/// Bind to ports below 1024
pub const CAP_NET_BIND_SERVICE: Cap = Cap::new(10);
/// Allow broadcasting/multicasting
pub const CAP_NET_BROADCAST: Cap = Cap::new(11);
/// Allow network administration
pub const CAP_NET_ADMIN: Cap = Cap::new(12);
/// Allow raw sockets
pub const CAP_NET_RAW: Cap = Cap::new(13);
/// Lock memory (mlock, mlockall, etc.)
pub const CAP_IPC_LOCK: Cap = Cap::new(14);
/// Override IPC ownership checks
pub const CAP_IPC_OWNER: Cap = Cap::new(15);
/// Insert/remove kernel modules
pub const CAP_SYS_MODULE: Cap = Cap::new(16);
/// Allow raw I/O access
pub const CAP_SYS_RAWIO: Cap = Cap::new(17);
/// Use chroot()
pub const CAP_SYS_CHROOT: Cap = Cap::new(18);
/// Allow ptrace of any process
pub const CAP_SYS_PTRACE: Cap = Cap::new(19);
/// Configure process accounting
pub const CAP_SYS_PACCT: Cap = Cap::new(20);
/// System administration capabilities
pub const CAP_SYS_ADMIN: Cap = Cap::new(21);
/// Use reboot()
pub const CAP_SYS_BOOT: Cap = Cap::new(22);
/// Raise process nice value, set real-time priorities
pub const CAP_SYS_NICE: Cap = Cap::new(23);
/// Override resource limits
pub const CAP_SYS_RESOURCE: Cap = Cap::new(24);
/// Manipulate system clock
pub const CAP_SYS_TIME: Cap = Cap::new(25);
/// Configure TTY devices
pub const CAP_SYS_TTY_CONFIG: Cap = Cap::new(26);
/// Privileged mknod operations
pub const CAP_MKNOD: Cap = Cap::new(27);
/// Configure audit
pub const CAP_AUDIT_CONTROL: Cap = Cap::new(30);
/// Set file capabilities
pub const CAP_SETFCAP: Cap = Cap::new(31);
/// Override MAC access
pub const CAP_MAC_OVERRIDE: Cap = Cap::new(32);
/// Configure syslog
pub const CAP_SYSLOG: Cap = Cap::new(34);
/// Trigger wake alarms
pub const CAP_WAKE_ALARM: Cap = Cap::new(35);
/// Prevent system suspend
pub const CAP_BLOCK_SUSPEND: Cap = Cap::new(36);
/// BPF operations
pub const CAP_BPF: Cap = Cap::new(39);
/// Checkpoint/restore operations
pub const CAP_CHECKPOINT_RESTORE: Cap = Cap::new(40);

/// Last valid capability
pub const CAP_LAST_CAP: Cap = CAP_CHECKPOINT_RESTORE;

/// Bitmask of all valid capabilities
pub const CAP_VALID_MASK: u64 = (1u64 << (CAP_LAST_CAP.raw() + 1)) - 1;

/// Full capability set (all capabilities enabled)
pub const CAP_FULL_SET: KernelCap = KernelCap(CAP_VALID_MASK);

/// Empty capability set (no capabilities enabled)
pub const CAP_EMPTY_SET: KernelCap = KernelCap(0);

/// Capabilities that fsuid 0 historically implied (Linux `CAP_FS_SET`)
pub const CAP_FS_SET: KernelCap = KernelCap(
    CAP_CHOWN.bit()
        | CAP_MKNOD.bit()
        | CAP_DAC_OVERRIDE.bit()
        | CAP_DAC_READ_SEARCH.bit()
        | CAP_FOWNER.bit()
        | CAP_FSETID.bit()
        | CAP_MAC_OVERRIDE.bit()
        | CAP_LINUX_IMMUTABLE.bit(),
);

/// Capability securebits (Linux `include/uapi/linux/securebits.h`)
pub mod securebits {
    pub const SECBIT_NOROOT: u32 = 1 << 0;
    pub const SECBIT_NO_SETUID_FIXUP: u32 = 1 << 2;
    pub const SECBIT_KEEP_CAPS: u32 = 1 << 4;
    pub const SECBIT_KEEP_CAPS_LOCKED: u32 = 1 << 5;
    pub const SECBIT_NO_CAP_AMBIENT_RAISE: u32 = 1 << 6;

    pub const SECURE_ALL_BITS: u32 =
        SECBIT_NOROOT | SECBIT_NO_SETUID_FIXUP | SECBIT_KEEP_CAPS | SECBIT_NO_CAP_AMBIENT_RAISE;
    pub const SECURE_ALL_LOCKS: u32 = SECURE_ALL_BITS << 1;
}

impl KernelCap {
    /// Create a new full capability set
    #[cfg(test)]
    pub const fn full() -> Self {
        Self(CAP_VALID_MASK)
    }

    /// Check if a capability is set
    #[inline]
    pub const fn has(&self, cap: Cap) -> bool {
        (self.0 & cap.bit()) != 0
    }

    /// Raise (enable) a capability
    #[inline]
    pub fn raise(&mut self, cap: Cap) {
        self.0 |= cap.bit();
    }

    /// Drop (disable) a capability
    #[inline]
    pub fn drop(&mut self, cap: Cap) {
        self.0 &= !cap.bit();
    }

    /// Check if this set is a subset of another
    #[inline]
    pub const fn is_subset(&self, superset: &KernelCap) -> bool {
        (self.0 & !superset.0) == 0
    }

    /// Intersect two capability sets
    #[inline]
    pub const fn intersect(&self, other: &KernelCap) -> KernelCap {
        KernelCap(self.0 & other.0)
    }

    /// Union two capability sets
    #[inline]
    pub const fn union(&self, other: &KernelCap) -> KernelCap {
        KernelCap(self.0 | other.0)
    }

    /// Get lower 32 bits (for syscall ABI)
    #[inline]
    pub const fn low(&self) -> u32 {
        self.0 as u32
    }

    /// Get upper 32 bits (for syscall ABI)
    #[inline]
    pub const fn high(&self) -> u32 {
        (self.0 >> 32) as u32
    }

    /// Create from low and high 32-bit values (for syscall ABI)
    #[inline]
    pub const fn from_u32s(low: u32, high: u32) -> Self {
        Self((low as u64) | ((high as u64) << 32))
    }
}

/// Linux `cap_task_fix_setuid` (`LSM_SETID_ID`/`RE`/`RES`): skipped when
/// `SECBIT_NO_SETUID_FIXUP` is set; otherwise leaving uid 0 entirely
/// (real, effective and saved all non-zero) clears permitted and
/// effective capabilities (unless `SECBIT_KEEP_CAPS`) and ambient ones;
/// an effective uid change away from 0 clears effective capabilities,
/// back to 0 restores them from permitted
pub fn cap_fix_setuid(old: &Cred, new: &mut Cred) {
    if old.securebits & securebits::SECBIT_NO_SETUID_FIXUP != 0 {
        return;
    }
    let keep_caps = old.securebits & securebits::SECBIT_KEEP_CAPS != 0;
    let had_root = old.uid.is_root() || old.euid.is_root() || old.suid.is_root();
    let has_root = new.uid.is_root() || new.euid.is_root() || new.suid.is_root();
    if had_root && !has_root {
        if !keep_caps {
            new.cap_permitted = CAP_EMPTY_SET;
            new.cap_effective = CAP_EMPTY_SET;
        }
        new.cap_ambient = CAP_EMPTY_SET;
    }
    if old.euid.is_root() && !new.euid.is_root() {
        new.cap_effective = CAP_EMPTY_SET;
    }
    if !old.euid.is_root() && new.euid.is_root() {
        new.cap_effective = new.cap_permitted;
    }
}

/// Linux `cap_task_fix_setuid(LSM_SETID_FS)`: skipped when
/// `SECBIT_NO_SETUID_FIXUP` is set; otherwise leaving fsuid 0 drops the
/// file system capabilities from the effective set, returning to fsuid 0
/// raises them again from the permitted set
pub fn cap_fix_setfsuid(old: &Cred, new: &mut Cred) {
    if old.securebits & securebits::SECBIT_NO_SETUID_FIXUP != 0 {
        return;
    }
    if old.fsuid.is_root() && !new.fsuid.is_root() {
        new.cap_effective = KernelCap(new.cap_effective.0 & !CAP_FS_SET.0);
    }
    if !old.fsuid.is_root() && new.fsuid.is_root() {
        new.cap_effective = KernelCap(new.cap_effective.0 | (new.cap_permitted.0 & CAP_FS_SET.0));
    }
}

/// Check whether the current task holds `cap` in its effective set
/// (Linux `capable`: `ns_capable_common`, which marks `PF_SUPERPRIV`
/// when granted). Borrows `&Cred` lock-free with zero cloning.
pub fn capable(cap: Cap) -> bool {
    let ok = with_current_cred(|c| c.has_cap(cap));
    if ok {
        current().set_flag(pf::SUPERPRIV);
    }
    ok
}

/// Personality flags cleared on set-id or capability-gaining exec
/// (Linux `PER_CLEAR_ON_SETID`: `READ_IMPLIES_EXEC | ADDR_NO_RANDOMIZE |
/// ADDR_COMPAT_LAYOUT | MMAP_PAGE_ZERO`)
const PER_CLEAR_ON_SETID: u32 = 0x0040_0000 | 0x0004_0000 | 0x0020_0000 | 0x0010_0000;

/// Creds staged for the new image: the creds its auxv and identity
/// report, the allocation to publish in `exec_replace_image` (None when
/// they are identical to the caller's), whether the exec is secure
/// (`bprm->secureexec`, AT_SECURE), whether effective/fs ids or
/// permitted caps changed (`commit_creds` dumpability / pdeath_signal
/// trigger), and personality bits to clear (`bprm->per_clear`)
pub(super) struct ExecCreds {
    pub(super) cred: Arc<Cred>,
    pub(super) changed: bool,
    pub(super) secure: bool,
    pub(super) creds_raised: bool,
    pub(super) per_clear: u32,
}

/// Mount allows set-id / file-capability elevation (Linux `mnt_may_suid`):
/// fail-closed without a mount, refuses `MNT_NOSUID` and foreign or
/// detached mounts outside the caller's mount namespace (`check_mnt`).
fn mnt_may_suid(file: &File) -> bool {
    file.mnt().is_some_and(|m| {
        m.flags() & crate::fs::mount::MNT_NOSUID == 0 && crate::fs::mount::check_mnt(m)
    })
}

/// Read set-id attributes and `security.capability` atomically from
/// `file` under one shared `i_rwsem` hold (Linux `bprm_fill_uid` +
/// `get_file_caps`), so a racing `chown`/`chmod`/`setxattr` can never
/// pair old set-id bits with cleared file caps or a new owner.
fn read_exec_privs(
    file: &File,
    no_new_privs: bool,
    ns: &crate::ns::UserNamespace,
    new: &mut Cred,
    per_clear: &mut u32,
) -> KernelResult<Option<crate::fs::dac::VfsFileCaps>> {
    const S_ISUID: u16 = 0o4000;
    const S_ISGID: u16 = 0o2000;
    const S_IXGRP: u16 = 0o010;

    if !mnt_may_suid(file) {
        return Ok(None);
    }
    let Some(inode) = file.get_inode() else {
        return Ok(None);
    };
    let (mode, uid, gid, may_exec, fcaps) = {
        let _lock = inode.lock_shared();
        let mode = inode.mode();
        let fcaps = crate::fs::dac::read_vfs_cap(&inode, ns)?;
        if !no_new_privs && mode.perm() & (S_ISUID | S_ISGID) != 0 {
            (
                mode,
                inode.uid(),
                inode.gid(),
                crate::fs::dac::permission(&inode, crate::fs::MAY_EXEC).is_ok(),
                fcaps,
            )
        } else {
            (mode, 0, 0, false, fcaps)
        }
    };
    if may_exec && ns.from_kuid(uid).is_some() && ns.from_kgid(gid).is_some() {
        let perm = mode.perm();
        if perm & S_ISUID != 0 {
            *per_clear |= PER_CLEAR_ON_SETID;
            new.euid = Uid::new(uid);
        }
        // A setgid bit without group execute is mandatory locking, not a
        // privilege raise (Linux `bprm_fill_uid`)
        if perm & (S_ISGID | S_IXGRP) == S_ISGID | S_IXGRP {
            *per_clear |= PER_CLEAR_ON_SETID;
            new.egid = Gid::new(gid);
        }
    }
    Ok(fcaps)
}

/// The new image's creds from the executable file (Linux
/// `bprm_creds_from_file`: `bprm_fill_uid` for set-id bits, then
/// `cap_bprm_creds_from_file` with file capabilities unconditionally on
/// every exec). Always resets saved/fs ids to the effective ones and
/// recomputes capability sets, even for a plain binary; downgrades any
/// privilege gain under `no_new_privs`, `LSM_UNSAFE_SHARE` (`CLONE_FS`),
/// or an incapable ptracer (`ptracer_cred`).
pub(super) fn exec_creds(file: &File, unsafe_share: bool) -> KernelResult<ExecCreds> {
    let me = current();
    let no_new_privs = me.no_new_privs();
    let ns = crate::ns::current_user_ns();

    let mut new = prepare_creds()?;
    let mut per_clear = 0u32;
    let fcaps = read_exec_privs(file, no_new_privs, &ns, &mut new, &mut per_clear)?;

    // Linux `cap_bprm_creds_from_file` (runs unconditionally on every exec)
    let (secure, creds_raised, changed) = with_current_cred(|old| -> KernelResult<_> {
        new.cap_permitted = CAP_EMPTY_SET;
        let mut effective = false;
        let mut has_fcap = false;
        if let Some(fc) = fcaps {
            // Linux `bprm_caps_from_vfs_caps`:
            // pP' = (X & fP) | (pI & fI); EPERM if forced fP bits are missing
            // with the legacy effective bit set
            effective = fc.effective;
            has_fcap = true;
            new.cap_permitted = old
                .cap_bset
                .intersect(&fc.permitted)
                .union(&old.cap_inheritable.intersect(&fc.inheritable));
            if (fc.permitted.0 & !new.cap_permitted.0) != 0 && effective {
                return Err(KernelError::NotPermitted);
            }
        }

        let root_uid = ns.to_kuid(0).map(Uid::new);
        // Linux `handle_privileged_root`: skipped when `SECBIT_NOROOT` is
        // set, or when a setuid-root binary run by non-root also carries
        // file capabilities (`has_fcap && __is_suid(root_uid, new)`)
        let suid_root_with_fcap =
            has_fcap && root_uid.is_some_and(|root| new.uid != root && new.euid == root);
        if old.securebits & securebits::SECBIT_NOROOT == 0 && !suid_root_with_fcap {
            if root_uid.is_some_and(|root| new.euid == root || new.uid == root) {
                new.cap_permitted = old.cap_bset.union(&old.cap_inheritable);
            }
            if root_uid.is_some_and(|root| new.euid == root) {
                effective = true;
            }
        }
        let cap_gained = !new.cap_permitted.is_subset(&old.cap_permitted);
        if cap_gained {
            per_clear |= PER_CLEAR_ON_SETID;
        }

        let id_changed = new.euid != old.euid || !old.in_group(new.egid);
        if (id_changed || cap_gained)
            && (unsafe_share || no_new_privs || !crate::task::ptrace::ptracer_capable(&me))
        {
            // Downgrade: no new ids without CAP_SETUID (or under
            // no_new_privs), and never more permitted caps than the caller
            // had (Linux `cap_bprm_creds_from_file`)
            if !capable(CAP_SETUID) || no_new_privs {
                new.euid = new.uid;
                new.egid = new.gid;
            }
            new.cap_permitted = new.cap_permitted.intersect(&old.cap_permitted);
        }

        new.suid = new.euid;
        new.fsuid = new.euid;
        new.sgid = new.egid;
        new.fsgid = new.egid;

        if has_fcap || id_changed {
            new.cap_ambient = CAP_EMPTY_SET;
        }
        new.cap_permitted = new.cap_permitted.union(&new.cap_ambient);
        new.cap_effective = if effective {
            new.cap_permitted
        } else {
            new.cap_ambient
        };
        // Linux `cap_bprm_creds_from_file`: SECURE_KEEP_CAPS is always cleared on exec
        new.securebits &= !securebits::SECBIT_KEEP_CAPS;

        let secure = id_changed
            || new.euid != old.uid
            || new.egid != old.gid
            || (root_uid.is_some_and(|root| new.uid != root)
                && (effective || !new.cap_permitted.is_subset(&new.cap_ambient)));
        let creds_raised = old.euid != new.euid
            || old.egid != new.egid
            || old.fsuid != new.fsuid
            || old.fsgid != new.fsgid
            || !new.cap_permitted.is_subset(&old.cap_permitted);
        let changed = *new != *old;
        Ok((secure, creds_raised, changed))
    })?;
    Ok(ExecCreds {
        cred: new.into_arc(),
        changed,
        secure,
        creds_raised,
        per_clear,
    })
}
