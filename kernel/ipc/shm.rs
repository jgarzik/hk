//! System V Shared Memory Implementation
//!
//! Provides shared memory segments that can be attached to multiple process
//! address spaces for inter-process communication.
//!
//! A segment is a file on the kernel's tmpfs ("SYSV<key>", Linux
//! shmem_kernel_file_setup), its pages in that file's page cache,
//! faulted in on demand. Each attachment is a VMA mapping the file and
//! holding a [`ShmAttach`]: shm_nattch counts those VMAs (Linux
//! shm_open/shm_close), so fork's copies, split pieces and their removal
//! by munmap, shmdt, exit or exec all keep it right. IPC_RMID of an
//! attached segment marks it SHM_DEST and drops its key; it stays found
//! by id (IPC_STAT, shmat) until the last detach removes and destroys it
//! (Linux do_shm_rmid, shm_close). The pages go with the file, when the
//! segment and its last VMA are gone.
//!
//! Locking: attach, detach and IPC_RMID decide under the segment's
//! `KernIpcPerm.lock` (spin leaf: nattch with SHM_DEST, and the deleted
//! mark), then remove it from the table (`IpcIds.inner`) after releasing
//! it; a detach may run under the mm lock (both are leaves below it).

use crate::sync::Spinlock;
use crate::util::kalloc::try_arc;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::ipc::util::{
    IPC_PERM_READ, IPC_PERM_WRITE, IpcObject, IpcOps, KernIpcPerm, StatKind, ipc_checkperm, ipcget,
};
use crate::ipc::{
    IPC_64, IPC_INFO, IPC_RMID, IPC_SET, IPC_STAT, IpcNamespace, Shmid64Ds, current_ipc_ns,
};
use crate::mm::{Prot, VmFlags, Vma};
use crate::task::current::current_pid;
use crate::task::{Gid, Uid};
use crate::time::TIMEKEEPER;
use crate::uaccess::UserPtr;
use crate::util::error::{KernelError, KernelResult};

const PAGE_SIZE: usize = 4096;

/// Get current time in seconds
fn current_time_secs() -> i64 {
    TIMEKEEPER.current_time().sec
}

// ============================================================================
// Shared Memory Constants
// ============================================================================

/// Read-only attach
pub const SHM_RDONLY: i32 = 0o10000;
/// Round attach address to SHMLBA
pub const SHM_RND: i32 = 0o20000;
/// Take over region on attach
pub const SHM_REMAP: i32 = 0o40000;
/// Execution access
#[expect(dead_code, reason = "Linux uapi constant")]
pub const SHM_EXEC: i32 = 0o100000;

/// Lock segment in memory
pub const SHM_LOCK: i32 = 11;
/// Unlock segment
pub const SHM_UNLOCK: i32 = 12;
/// Get stats by index
pub const SHM_STAT: i32 = 13;
/// Get info
pub const SHM_INFO: i32 = 14;
/// SHM_STAT without the read permission check
pub const SHM_STAT_ANY: i32 = 15;
/// Removed, destroyed at its last detach (mode bit)
pub const SHM_DEST: u16 = 0o1000;

/// Minimum segment size
pub const SHMMIN: usize = 1;

// ============================================================================
// Shared Memory Segment
// ============================================================================

/// Mutable accounting state of a shared memory segment, protected by
/// `ShmidKernel.state` (ordered above `KernIpcPerm.lock`, matching `MsgQueue.q`).
pub struct ShmState {
    /// Number of current attaches
    pub nattch: u32,
    /// Last attach time
    pub atim: i64,
    /// Last detach time
    pub dtim: i64,
    /// Last operation PID
    pub lpid: i32,
    /// Destroyed (namespace totals given back): at most once
    destroyed: bool,
}

/// Kernel shared memory segment
pub struct ShmidKernel {
    /// IPC permissions and ID
    pub perm: KernIpcPerm,
    /// Size in bytes
    pub segsz: usize,
    /// Creator PID
    pub cpid: i32,
    /// Mutable segment metadata (attach count, timestamps, lpid, destroyed)
    pub state: Spinlock<ShmState>,
    /// The segment's file on the kernel's tmpfs (its pages)
    pub file: crate::fs::FileRef,
    /// That file's inode (its resident pages, read under the table lock)
    inode: crate::fs::InodeRef,
    /// Weak namespace reference (avoids `IpcNamespace <-> ShmidKernel` Arc cycle)
    ns: alloc::sync::Weak<IpcNamespace>,
}

impl ShmidKernel {
    /// Create a new shared memory segment
    /// (Pages are allocated as they are first touched.)
    pub fn new(key: i32, size: usize, mode: u16, ns: Arc<IpcNamespace>) -> KernelResult<Arc<Self>> {
        let pid = current_pid() as i32;
        let file = crate::fs::filesystems::ramfs::tmpfs::shmem_kernel_file_setup(
            alloc::format!("SYSV{:08x}", key as u32).as_bytes(),
            size as u64,
        )?;
        let inode = file.get_inode().ok_or(KernelError::Io)?;

        try_arc(Self {
            perm: KernIpcPerm::new(key, mode),
            segsz: size,
            cpid: pid,
            state: Spinlock::new(ShmState {
                nattch: 0,
                atim: 0,
                dtim: 0,
                // No attach or detach yet (Linux newseg: shm_lprid NULL)
                lpid: 0,
                destroyed: false,
            }),
            file,
            inode,
            ns: Arc::downgrade(&ns),
        })
    }

    /// Fill shmid64_ds structure for IPC_STAT: coherent snapshot under `state`
    /// -> `perm.lock` so multi-field readers never observe torn state.
    pub fn fill_shmid64_ds(&self, ds: &mut Shmid64Ds) {
        let st = self.state.lock();
        ds.shm_ctime = self.perm.fill_ipc64_perm(&mut ds.shm_perm);
        ds.shm_segsz = self.segsz;
        ds.shm_atime = st.atim;
        ds.shm_dtime = st.dtim;
        let lpid = st.lpid;
        let nattch = st.nattch;
        drop(st);
        // In the caller's namespace (Linux shm: pid_vnr)
        ds.shm_cpid = crate::task::pid::vnr(self.cpid as u64) as i32;
        ds.shm_lpid = crate::task::pid::vnr(lpid as u64) as i32;
        ds.shm_nattch = u64::from(nattch);
        ds.__unused4 = 0;
        ds.__unused5 = 0;
    }
}

impl IpcObject for ShmidKernel {
    fn perm(&self) -> &KernIpcPerm {
        &self.perm
    }

    /// Linux shm_destroy: once removed (IPC_RMID) and detached. The
    /// pages go with the last reference to the segment's file.
    fn destroy(&self) {
        {
            let mut st = self.state.lock();
            if st.destroyed {
                return;
            }
            st.destroyed = true;
        }
        let pages = self.segsz.div_ceil(PAGE_SIZE) as u64;
        if let Some(ns) = self.ns.upgrade() {
            ns.shm_tot.fetch_sub(pages, Ordering::Relaxed);
        }
    }
}

// ============================================================================
// Attachments
// ============================================================================

/// One attachment of a segment, held by its VMA (Linux shm_open /
/// shm_close through the VMA's vm_ops): counted in shm_nattch for as long
/// as the VMA exists. Cloned with the VMA (fork, split) and dropped with
/// it (munmap, shmdt, exit, exec); the last drop of a removed segment
/// destroys it. Takes the segment's perm lock (a leaf; safe under the mm
/// lock).
///
/// shmat makes it in two steps, as Linux: counted first (do_shmat's
/// own shm_nattch++), so that the segment stays while the VMA is made,
/// and [`Self::open`] once it is (shm_mmap: __shm_open). One that is
/// dropped in between (no memory for the VMA) only gives its count
/// back (do_shmat's out_nattch): no attach or detach time, no last pid.
pub struct ShmAttach {
    seg: Arc<ShmidKernel>,
    /// Attached SHM_RDONLY: never writable (Linux: no VM_MAYWRITE)
    rdonly: bool,
    /// `open` ran. Set once, by shmat with the mm lock held for writing
    /// and the VMA not yet in the map; read by the drop alone.
    open: AtomicBool,
}

impl ShmAttach {
    fn shm(&self) -> &ShmidKernel {
        &self.seg
    }

    /// A new attachment, counted and not yet open, unless the segment
    /// was destroyed meanwhile (its last detach after IPC_RMID raced
    /// the lookup): EINVAL like a removed id. A removed segment still
    /// attached (SHM_DEST) may be attached again, as Linux.
    fn attach_live(seg: Arc<ShmidKernel>, rdonly: bool) -> Option<Self> {
        {
            let mut st = seg.state.lock();
            let _l = seg.perm().lock.lock();
            if seg.perm().is_deleted() {
                return None;
            }
            st.nattch += 1;
        }
        Some(Self {
            seg,
            rdonly,
            open: AtomicBool::new(false),
        })
    }

    /// Its VMA is made: attach time and last pid (Linux __shm_open)
    fn open(&self) {
        let now = current_time_secs();
        let pid = current_pid() as i32;
        {
            let mut st = self.seg.state.lock();
            st.atim = now;
            st.lpid = pid;
        }
        self.open.store(true, Ordering::Release);
    }

    /// Attached read-only (SHM_RDONLY)
    pub fn rdonly(&self) -> bool {
        self.rdonly
    }

    /// Same segment as `other`
    pub fn same(&self, other: &ShmAttach) -> bool {
        Arc::ptr_eq(&self.seg, &other.seg)
    }
}

impl Clone for ShmAttach {
    /// Another VMA of an attachment (fork, split): the segment is
    /// attached, so it is not destroyed
    fn clone(&self) -> Self {
        let now = current_time_secs();
        let pid = current_pid() as i32;
        {
            let mut st = self.seg.state.lock();
            st.nattch += 1;
            st.atim = now;
            st.lpid = pid;
        }
        Self {
            seg: self.seg.clone(),
            rdonly: self.rdonly,
            open: AtomicBool::new(true),
        }
    }
}

impl Drop for ShmAttach {
    /// Linux shm_close: detach time, last pid; the last detach of a
    /// removed (SHM_DEST) segment marks it deleted, then takes it out of
    /// its table and destroys it. One never opened was no attach: only
    /// the count (Linux do_shmat: out_nattch).
    fn drop(&mut self) {
        let open = *self.open.get_mut();
        let shp = self.shm();
        let now = current_time_secs();
        let pid = current_pid() as i32;
        let last = {
            let mut st = shp.state.lock();
            let p = shp.perm().lock.lock();
            if open {
                st.dtim = now;
                st.lpid = pid;
            }
            st.nattch -= 1;
            let last = st.nattch == 0 && p.mode & SHM_DEST != 0;
            if last {
                shp.perm().mark_deleted();
            }
            last.then_some(p.id)
        };
        if let Some(id) = last {
            if let Some(ns) = shp.ns.upgrade() {
                ns.shm_ids().remove_obj(id, &self.seg);
            }
            self.seg.destroy();
        }
    }
}

// ============================================================================
// Syscalls
// ============================================================================

/// shmget - get shared memory segment
///
/// # Arguments
/// * `key` - Key to identify segment (IPC_PRIVATE for new private segment)
/// * `size` - Size of segment in bytes
/// * `shmflg` - Flags (IPC_CREAT, IPC_EXCL, permission bits)
pub fn sys_shmget(key: i32, size: usize, shmflg: i32) -> KernelResult<i32> {
    let ns = current_ipc_ns();

    // Validate size
    if size < SHMMIN || size > ns.shm_ctlmax {
        return Err(KernelError::InvalidArgument);
    }

    let ns_clone = ns.clone();
    let ns_added = ns.clone();
    let pages = size.div_ceil(PAGE_SIZE) as u64;
    let ops = IpcOps {
        // Linux newseg: ENOSPC past SHMALL
        new: move |k, mode| {
            // Linux newseg: whole pages that cannot hold `size` (the
            // page-rounded size wraps), or past SHMALL, are ENOSPC
            if pages.checked_mul(PAGE_SIZE as u64).is_none() {
                return Err(KernelError::NoSpace);
            }
            let tot = ns_clone.shm_tot.load(Ordering::Relaxed);
            if tot
                .checked_add(pages)
                .is_none_or(|t| t > ns_clone.shm_ctlall as u64)
            {
                return Err(KernelError::NoSpace);
            }
            // The shmem file past the largest file size (Linux
            // __shmem_file_setup) is EINVAL
            if size as u64 > crate::fs::superblock::MAX_LFS_FILESIZE {
                return Err(KernelError::InvalidArgument);
            }
            ShmidKernel::new(k, size, mode, ns_clone.clone())
        },
        // Linux shm_more_checks
        more_checks: |shm: &ShmidKernel| {
            if shm.segsz < size {
                return Err(KernelError::InvalidArgument);
            }
            Ok(())
        },
        added: move |_: &ShmidKernel| {
            ns_added.shm_tot.fetch_add(pages, Ordering::Relaxed);
        },
    };
    ipcget(ns.shm_ids(), key, shmflg, ns.shm_ctlmni, ops)
}

/// shmat - attach shared memory segment
///
/// # Arguments
/// * `shmid` - Segment ID from shmget
/// * `shmaddr` - Desired attach address (0 = kernel chooses)
/// * `shmflg` - Flags (SHM_RDONLY, SHM_RND, etc.)
///
/// # Returns
/// * Address where segment was attached
pub fn sys_shmat(shmid: i32, shmaddr: u64, shmflg: i32) -> KernelResult<u64> {
    let ns = current_ipc_ns();
    let einval = KernelError::InvalidArgument;

    let access = if shmflg & SHM_RDONLY != 0 {
        IPC_PERM_READ
    } else {
        IPC_PERM_READ | IPC_PERM_WRITE
    };
    let shm_obj = ns
        .shm_ids()
        .obtain_check(shmid, |p| ipc_checkperm(p, access))?;
    let shm_kernel: &ShmidKernel = &shm_obj;
    let size = (shm_kernel.segsz as u64).div_ceil(PAGE_SIZE as u64) * PAGE_SIZE as u64;
    let file = shm_kernel.file.clone();

    // SHM_REMAP needs an address (Linux do_shmat)
    if shmaddr == 0 && shmflg & SHM_REMAP != 0 {
        return Err(einval);
    }
    let mm = crate::task::current::current()
        .mm()
        .ok_or(KernelError::OutOfMemory)?;
    let mut replaced = Vec::new();
    let mut mm_guard = mm
        .mmap_write_killable()
        .map_err(|_| KernelError::Interrupted)?;
    let (addr, attach) = if shmaddr == 0 {
        // RLIMIT_AS, as for any mapping (Linux may_expand_vm)
        if !mm_guard.may_expand(size, 0) {
            return Err(KernelError::OutOfMemory);
        }
        let free = mm_guard
            .find_free_region(size)
            .ok_or(KernelError::OutOfMemory)?;
        let att = ShmAttach::attach_live(shm_obj, shmflg & SHM_RDONLY != 0).ok_or(einval)?;
        (free, att)
    } else {
        let aligned = if shmflg & SHM_RND != 0 {
            shmaddr & !(PAGE_SIZE as u64 - 1)
        } else if shmaddr & (PAGE_SIZE as u64 - 1) != 0 {
            return Err(einval);
        } else {
            shmaddr
        };
        // A user address range (Linux do_shmat / do_mmap MAP_FIXED):
        // EINVAL if it wraps, EPERM below mmap_min_addr, ENOMEM past
        // TASK_SIZE
        if aligned.checked_add(size).is_none() {
            return Err(einval);
        }
        crate::mm::check_fixed(aligned, size)?;
        let old = mm_guard.mapped_in(aligned, aligned + size);
        if old != 0 && shmflg & SHM_REMAP == 0 {
            return Err(einval);
        }
        // RLIMIT_AS counts what the attach adds, what SHM_REMAP replaces
        // apart, before anything is unmapped (Linux do_mmap ->
        // mmap_region)
        if !mm_guard.may_expand(size, old) {
            return Err(KernelError::OutOfMemory);
        }
        // Confirm the segment is still live before unmapping any existing
        // SHM_REMAP range so an EINVAL failure never destroys caller VMAs.
        let att = ShmAttach::attach_live(shm_obj, shmflg & SHM_RDONLY != 0).ok_or(einval)?;
        if old != 0 {
            // SHM_REMAP: unmap what was there (dropped after unlocking)
            replaced = crate::mm::vma::syscall::munmap_locked(
                &mut mm_guard,
                &mm,
                aligned,
                aligned + size,
            )?;
        }
        (aligned, att)
    };
    let prot = if shmflg & SHM_RDONLY != 0 {
        Prot::READ
    } else {
        Prot::READ | Prot::WRITE
    };
    // A mapping of the segment's file (Linux shm_mmap)
    let vma = Vma::new_file(addr, addr + size, prot, VmFlags::SHARED, file, 0).with_shm(attach);
    let vma = mm_guard.insert_prepare(vma)?;
    // Made: the attach proper (Linux shm_mmap, once do_mmap has the VMA)
    if let Some(a) = vma.shm() {
        a.open();
    }
    mm_guard.insert_commit(vma);
    mm_guard.add_total_vm(size / PAGE_SIZE as u64);
    drop(mm_guard);
    drop(replaced);
    Ok(addr)
}

/// shmdt - detach shared memory segment (Linux ksys_shmdt)
///
/// Unmap the attachment starting at `shmaddr`, all of
/// its VMAs (a split one included) up to the segment's size; dropping
/// them updates shm_nattch
pub fn sys_shmdt(shmaddr: u64) -> KernelResult<()> {
    let einval = KernelError::InvalidArgument;
    let mm = crate::mm::current_mm().ok_or(einval)?;
    let gone = {
        let mut map = mm
            .mmap_write_killable()
            .map_err(|_| KernelError::Interrupted)?;
        let mut cur = map.cursor_exact(shmaddr);
        let first = cur.get().ok_or(einval)?;
        let att = first.shm().ok_or(einval)?;
        let limit =
            shmaddr + (att.shm().segsz as u64).div_ceil(PAGE_SIZE as u64) * PAGE_SIZE as u64;
        // The contiguous VMAs of this attachment
        let mut end = first.end();
        while end < limit {
            match cur.move_next() {
                Some(v) if v.start() == end && v.shm().is_some_and(|b| b.same(att)) => {
                    end = v.end();
                }
                _ => break,
            }
        }
        crate::mm::vma::syscall::munmap_locked(&mut map, &mm, shmaddr, end)?
    };
    // Dropped unlocked: the last detach may destroy the segment
    drop(gone);
    Ok(())
}

/// shmctl - shared memory control
///
/// # Arguments
/// * `shmid` - Segment ID
/// * `cmd` - Command (IPC_STAT, IPC_SET, IPC_RMID, etc.)
/// * `buf` - User buffer for data
pub fn sys_shmctl(shmid: i32, cmd: i32, buf: UserPtr<Shmid64Ds>) -> KernelResult<i32> {
    let ns = current_ipc_ns();
    let cmd_only = cmd & !IPC_64;

    match cmd_only {
        // Linux shmctl_stat: IPC_STAT by id (0), SHM_STAT / SHM_STAT_ANY
        // by table index (the full id); SHM_STAT_ANY skips the read check
        IPC_STAT | SHM_STAT | SHM_STAT_ANY => {
            let kind = match cmd_only {
                IPC_STAT => StatKind::Id,
                SHM_STAT => StatKind::Index,
                SHM_STAT_ANY => StatKind::IndexAny,
                _ => unreachable!(),
            };
            let (shm, ret) = ns.shm_ids().stat_object(shmid, kind)?;
            let mut ds = Shmid64Ds::default();
            shm.fill_shmid64_ds(&mut ds);
            buf.write(&ds)?;
            Ok(ret)
        }

        IPC_INFO => {
            let info = ShmInfo64 {
                shmmax: ns.shm_ctlmax as u64,
                shmmin: SHMMIN as u64,
                shmmni: u64::from(ns.shm_ctlmni),
                shmseg: u64::from(ns.shm_ctlmni),
                shmall: ns.shm_ctlall as u64,
                unused: [0; 4],
            };
            let idx = ns.shm_ids().max_id();
            buf.cast::<ShmInfo64>().write(&info)?;
            Ok(idx)
        }

        SHM_INFO => {
            let ids = ns.shm_ids();
            let info = ShmInfo {
                used_ids: ids.in_use() as i32,
                pad: 0,
                shm_tot: ns.shm_tot.load(Ordering::Relaxed),
                shm_rss: shm_rss(&ns),
                shm_swp: shm_swp(&ns),
                swap_attempts: 0,
                swap_successes: 0,
            };
            let idx = ids.max_id();
            buf.cast::<ShmInfo>().write(&info)?;
            Ok(idx)
        }

        IPC_SET => {
            // Copied in first, before the IPC locks (Linux: the copy
            // may fault)
            let ds = buf.read()?;
            let _w = ns.shm_ids().rwsem.write();
            let shm = ns.shm_ids().obtain_for_set_or_rmid(shmid)?;

            // Hold state lock above perm.lock so fill_shmid64_ds sees a
            // coherent snapshot; SHM_DEST stays (only low 9 bits change)
            let _st = shm.state.lock();
            ns.shm_ids().update_perm(
                shm.perm(),
                Uid::new(ds.shm_perm.uid),
                Gid::new(ds.shm_perm.gid),
                ds.shm_perm.mode,
            );

            Ok(0)
        }

        IPC_RMID => {
            let _w = ns.shm_ids().rwsem.write();
            let shm = ns.shm_ids().obtain_for_set_or_rmid(shmid)?;
            let perm = shm.perm();

            // Linux do_shm_rmid: attached, it becomes SHM_DEST without a
            // key and the last detach destroys it; else it goes now.
            // Decided under state -> perm lock, where attach and detach count.
            let now = {
                let st = shm.state.lock();
                let mut p = perm.lock.lock();
                if p.mode & SHM_DEST != 0 {
                    false
                } else if st.nattch > 0 {
                    p.mode |= SHM_DEST;
                    false
                } else {
                    perm.mark_deleted();
                    true
                }
            };
            if now {
                ns.shm_ids().remove_obj(shmid, &shm);
                shm.destroy();
            } else {
                ns.shm_ids().set_key_private(&shm);
            }
            Ok(0)
        }

        SHM_LOCK | SHM_UNLOCK => {
            // Without CAP_IPC_LOCK only the owner or creator (Linux
            // shmctl_do_lock); nothing to lock (pages are never swapped)
            let _shm = ns.shm_ids().obtain_check(shmid, |perm| {
                let uid = crate::task::current_euid().raw();
                let owner = perm.lock.lock().uid;
                if crate::task::capable(crate::task::CAP_IPC_LOCK)
                    || uid == owner
                    || uid == perm.cuid
                {
                    Ok(())
                } else {
                    Err(KernelError::NotPermitted)
                }
            })?;
            Ok(0)
        }

        _ => Err(KernelError::InvalidArgument),
    }
}

/// shminfo64 (Linux IPC_INFO): limits, then four unused words
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ShmInfo64 {
    shmmax: u64,
    shmmin: u64,
    shmmni: u64,
    shmseg: u64,
    shmall: u64,
    unused: [u64; 4],
}
crate::pod!(ShmInfo64 {
    shmmax,
    shmmin,
    shmmni,
    shmseg,
    shmall,
    unused
});

/// struct shm_info (Linux SHM_INFO)
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ShmInfo {
    used_ids: i32,
    pad: u32,
    shm_tot: u64,
    shm_rss: u64,
    shm_swp: u64,
    swap_attempts: u64,
    swap_successes: u64,
}
crate::pod!(ShmInfo {
    used_ids,
    pad,
    shm_tot,
    shm_rss,
    shm_swp,
    swap_attempts,
    swap_successes
});

/// The resident pages of a segment (Linux shm_add_rss_swap: its file's
/// cached pages)
fn rss(shm: &ShmidKernel) -> u64 {
    shm.inode.i_mapping().nrpages()
}

/// The swapped pages of a segment
fn swp(shm: &ShmidKernel) -> u64 {
    shm.inode.i_mapping().swapped()
}

/// The resident pages of every segment of `ns` (Linux shm_get_stat)
fn shm_rss(ns: &IpcNamespace) -> u64 {
    let mut n = 0;
    ns.shm_ids().for_each(|s, _| n += rss(s));
    n
}

/// The swapped pages of every segment of `ns` (Linux shm_get_stat)
fn shm_swp(ns: &IpcNamespace) -> u64 {
    let mut n = 0;
    ns.shm_ids().for_each(|s, _| n += swp(s));
    n
}

/// /proc/sysvipc/shm of the reader's IPC namespace (Linux
/// sysvipc_shm_proc_show): a header, then a line per segment
pub fn proc_sysvipc_shm() -> Vec<u8> {
    use core::fmt::Write;
    let ns = current_ipc_ns();
    let ids = ns.shm_ids();
    let mut out = alloc::string::String::from(
        "       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime                   rss                  swap\n",
    );
    // The segments taken in one walk of the table, printed after it
    for (s, id) in ids.snapshot().unwrap_or_default() {
        let p = s.perm();
        let (uid, gid, mode, lpid, nattch, atim, dtim, ctim) = {
            let st = s.state.lock();
            let l = p.lock.lock();
            (
                l.uid, l.gid, l.mode, st.lpid, st.nattch, st.atim, st.dtim, l.ctime,
            )
        };
        let vnr = |pid: i32| crate::task::pid::vnr(pid as u64) as i32;
        let _ = writeln!(
            out,
            "{:>10} {:>10}  {:>4o} {:>21} {:>5} {:>5}  {:>5} {:>5} {:>5} {:>5} {:>5} {:>10} {:>10} {:>10} {:>21} {:>21}",
            p.key(),
            id,
            mode,
            s.segsz,
            vnr(s.cpid),
            vnr(lpid),
            nattch,
            uid,
            gid,
            p.cuid,
            p.cgid,
            atim,
            dtim,
            ctim,
            rss(&s) * PAGE_SIZE as u64,
            swp(&s) * PAGE_SIZE as u64
        );
    }
    out.into_bytes()
}
