//! File - open file description
//!
//! A File represents an open file handle. Multiple file descriptors
//! can point to the same file (e.g., after dup()).
//!
//! Page-cache file I/O is `mm::cache::filemap` (read_iter, write_iter).

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::sync::Spinlock;
use ::core::mem::ManuallyDrop;
use ::core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::sync;

use super::KernelError;
use super::dentry::DentryRef;
use super::inode::{FileType, Inode, InodeId, InodeRef};
use super::iov_iter::{IovDest, IovSource};
use super::mount::MountRef;
use crate::io::poll::{DEFAULT_POLLMASK, POLLERR, POLLHUP, PollTable};
use crate::sync::IrqSpinlock;
use crate::task::task_work::{CallbackHead, CbAdapter, Twa, task_work_add};
use crate::task::workqueue::{DelayedWork, SYSTEM_WQ};
use crate::util::list::List;
use crate::util::refcount;

/// Largest kernel buffer a pseudo-file write (sysctl, cgroup attribute)
/// copies in for one store
pub const WRITE_CHUNK: usize = 64 * 1024;

/// Open file flags (Linux O_* flags)
pub mod flags {
    /// Open for reading only
    pub const O_RDONLY: u32 = 0;
    /// Open for writing only
    pub const O_WRONLY: u32 = 1;
    /// Open for reading and writing
    pub const O_RDWR: u32 = 2;
    /// Access mode mask
    pub const O_ACCMODE: u32 = 3;

    /// Create file if it doesn't exist
    pub const O_CREAT: u32 = 0o100;
    /// Fail if file exists (with O_CREAT)
    pub const O_EXCL: u32 = 0o200;
    /// Don't make a tty the controlling terminal
    pub const O_NOCTTY: u32 = 0o400;
    /// Truncate file to zero length
    pub const O_TRUNC: u32 = 0o1000;
    /// Append mode
    pub const O_APPEND: u32 = 0o2000;
    /// Non-blocking mode
    pub const O_NONBLOCK: u32 = 0o4000;
    /// Writes reach storage before returning (O_SYNC includes it)
    pub const O_DSYNC: u32 = 0o10000;
    /// Asynchronous I/O (generate SIGIO)
    pub const O_ASYNC: u32 = 0o20000;
    /// Must be a directory / don't follow symlinks (values differ per arch)
    pub use crate::arch::uapi::{O_DIRECT, O_DIRECTORY, O_LARGEFILE, O_NOFOLLOW};
    /// Don't update the access time
    pub const O_NOATIME: u32 = 0o1000000;
    /// Close on exec
    pub const O_CLOEXEC: u32 = 0o2000000;
    /// File integrity sync (O_SYNC is it with O_DSYNC)
    pub const __O_SYNC: u32 = 0o4000000;
    /// A path-only file: a place in the tree, no I/O (asm-generic,
    /// both arches)
    pub const O_PATH: u32 = 0o10000000;
    /// An empty path names dirfd itself (asm-generic, both arches;
    /// Linux 7.2 LOOKUP_EMPTY)
    pub const O_EMPTYPATH: u32 = 1 << 26;
    /// An unnamed file in the directory named (asm-generic __O_TMPFILE;
    /// O_TMPFILE is it with O_DIRECTORY)
    pub const __O_TMPFILE: u32 = 0o20000000;

    /// Every flag open(2) knows (Linux VALID_OPEN_FLAGS; O_NDELAY is
    /// O_NONBLOCK); the old calls drop the rest
    pub const VALID_OPEN_FLAGS: u32 = O_ACCMODE
        | O_CREAT
        | O_EXCL
        | O_NOCTTY
        | O_TRUNC
        | O_APPEND
        | O_NONBLOCK
        | __O_SYNC
        | O_DSYNC
        | O_ASYNC
        | O_DIRECT
        | O_LARGEFILE
        | O_DIRECTORY
        | O_NOFOLLOW
        | O_NOATIME
        | O_CLOEXEC
        | O_PATH
        | __O_TMPFILE
        | O_EMPTYPATH;

    /// What O_PATH keeps (Linux O_PATH_FLAGS)
    pub const O_PATH_FLAGS: u32 = O_DIRECTORY | O_NOFOLLOW | O_PATH | O_CLOEXEC | O_EMPTYPATH;

    /// The *at() calls' dirfd for the current directory
    pub const AT_FDCWD: i32 = -100;
    /// Do not follow a final symlink
    pub const AT_SYMLINK_NOFOLLOW: i32 = 0x100;
    /// faccessat: check with the effective ids
    pub const AT_EACCESS: i32 = 0x200;
    /// unlinkat: remove a directory
    pub const AT_REMOVEDIR: i32 = 0x200;
    /// linkat: follow a final symlink
    pub const AT_SYMLINK_FOLLOW: i32 = 0x400;
    /// Do not automount a final component
    pub const AT_NO_AUTOMOUNT: i32 = 0x800;
    /// An empty path names dirfd itself
    pub const AT_EMPTY_PATH: i32 = 0x1000;
}

/// Seek whence values (for lseek)
pub mod seek {
    /// Seek from beginning of file
    pub const SEEK_SET: i32 = 0;
    /// Seek from current position
    pub const SEEK_CUR: i32 = 1;
    /// Seek from end of file
    pub const SEEK_END: i32 = 2;
    /// Next data at or after the offset / next hole
    pub const SEEK_DATA: i32 = 3;
    pub const SEEK_HOLE: i32 = 4;
}

bitflags::bitflags! {
    /// Flags of one read or write (Linux kiocb ki_flags, IOCB_*): the
    /// file's own (`File::iocb_flags`, from O_APPEND, O_DIRECT,
    /// O_DSYNC, __O_SYNC) and the call's RWF_* ones; the values are
    /// Linux's, where the RWF_* flags share them
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct RwFlags: u32 {
        /// RWF_HIPRI: poll for completion
        const HIPRI = 1 << 0;
        /// O_DSYNC / RWF_DSYNC: the data reaches storage before return
        const DSYNC = 1 << 1;
        /// __O_SYNC / RWF_SYNC: the file's metadata too
        const SYNC = 1 << 2;
        /// RWF_NOWAIT: EAGAIN rather than block
        const NOWAIT = 1 << 3;
        /// O_APPEND / RWF_APPEND
        const APPEND = 1 << 4;
        /// RWF_NOAPPEND: suppress O_APPEND for this write (cleared before FileOps)
        const NOAPPEND = 1 << 5;
        /// O_DIRECT: bypass the page cache
        const DIRECT = 1 << 17;
        /// Internal stacked-filesystem write (`hk_vfs_write_file`): lock the
        /// underlying inode's `i_rwsem` at nested lockdep subclass 2 beneath
        /// the outer overlay inode's `i_rwsem` (subclass 0).
        const STACKED = 1 << 31;
    }
}

impl RwFlags {
    /// RWF_NOWAIT
    #[inline]
    pub const fn nowait(self) -> bool {
        self.contains(Self::NOWAIT)
    }

    /// The file flags' part (Linux iocb_flags)
    const fn from_file(f: u32) -> Self {
        let mut r = Self::empty();
        if f & flags::O_APPEND != 0 {
            r = r.union(Self::APPEND);
        }
        if f & flags::O_DIRECT != 0 {
            r = r.union(Self::DIRECT);
        }
        if f & flags::O_DSYNC != 0 {
            r = r.union(Self::DSYNC);
        }
        if f & flags::__O_SYNC != 0 {
            r = r.union(Self::SYNC);
        }
        r
    }

    /// Resolve effective I/O flags from file-level flags (`O_APPEND`,
    /// `O_DIRECT`, `O_DSYNC`, `__O_SYNC`) and per-call `RWF_*` flags
    /// (Linux `init_sync_kiocb` + `kiocb_set_rw_flags`). `RWF_NOAPPEND`
    /// overrides `O_APPEND` and is stripped from the resolved mask.
    #[inline]
    pub const fn resolve(file: Self, call: Self) -> Self {
        let mut combined = file.union(call);
        if call.contains(Self::NOAPPEND) {
            combined = combined.difference(Self::APPEND.union(Self::NOAPPEND));
        }
        combined
    }
}

bitflags::bitflags! {
    /// Open file mode and capability flags fixed at open time (Linux `fmode_t`, `FMODE_*`).
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct FMode: u32 {
        /// File is open for reading (Linux `FMODE_READ`)
        const READ = 1 << 0;
        /// File is open for writing (Linux `FMODE_WRITE`)
        const WRITE = 1 << 1;
        /// File supports `lseek` (Linux `FMODE_LSEEK`)
        const LSEEK = 1 << 2;
        /// File supports positioned `pread` (Linux `FMODE_PREAD`)
        const PREAD = 1 << 3;
        /// File supports positioned `pwrite` (Linux `FMODE_PWRITE`)
        const PWRITE = 1 << 4;
        /// File's `f_op->open` succeeded (or pseudo file completed setup);
        /// gates `f_op->release` in `__fput` (Linux `FMODE_OPENED`).
        const OPENED = 1 << 11;
        /// File is open `O_PATH` only (Linux `FMODE_PATH`)
        const PATH = 1 << 14;
        /// Position updates are serialized by `f_pos_lock` (Linux `FMODE_ATOMIC_POS`)
        const ATOMIC_POS = 1 << 15;
        /// File has a real `poll` implementation; accepted by `epoll_ctl` (Linux `file_can_poll`)
        const CAN_POLL = 1 << 16;
        /// File supports `O_DIRECT` (Linux `FMODE_CAN_ODIRECT`)
        const CAN_ODIRECT = 1 << 17;
        /// File supports asynchronous `O_DIRECT` via `dio_submit`
        const CAN_ASYNC_DIO = 1 << 18;
        /// File supports polled I/O reaping via `iopoll` (Linux `f_op->iopoll`)
        const CAN_IOPOLL = 1 << 19;
        /// File supports nonblocking `RWF_NOWAIT` (Linux `FMODE_NOWAIT`)
        const NOWAIT = 1 << 20;
    }
}

impl FMode {
    /// Base `FMode` bits derived from open flags and dentry inode type
    /// (`READ`, `WRITE`, `PATH`, `ATOMIC_POS`).
    fn from_open_flags(open_flags: u32, dentry: &DentryRef) -> Self {
        if open_flags & flags::O_PATH != 0 {
            return Self::PATH;
        }
        let mut m = Self::empty();
        match open_flags & flags::O_ACCMODE {
            flags::O_RDONLY => m |= Self::READ,
            flags::O_WRONLY => m |= Self::WRITE,
            flags::O_RDWR => m |= Self::READ | Self::WRITE,
            _ => {}
        }
        if dentry
            .get_inode()
            .is_some_and(|i| i.mode().is_file() || i.mode().is_dir())
        {
            m |= Self::ATOMIC_POS;
        }
        m
    }
}

/// Request passed to [`FileOps::mmap`] (Linux `f_op->mmap` / `vm_area_desc`).
#[derive(Debug, Clone, Copy)]
pub struct MmapReq {
    /// Byte offset in the file (page-aligned)
    pub offset: u64,
    /// Mapping length in bytes (page-aligned, non-zero)
    pub len: u64,
    /// `true` for `MAP_SHARED` / `MAP_SHARED_VALIDATE`, `false` for `MAP_PRIVATE`
    pub shared: bool,
}

/// Source of driver-owned RAM frames inserted into a VMA at `mmap` time
/// (`VM_MIXEDMAP`; Linux `vm_insert_pages` from `f_op->mmap`).
///
/// # Safety
/// Every physical frame address returned by [`DriverPages::page`] must be a
/// valid RAM frame carrying a fresh reference taken for the caller's PTE
/// (dropped when the PTE is unmapped) and containing only memory user space
/// may read and write.
pub unsafe trait DriverPages: Send + Sync {
    /// Physical address of page `idx` of the mapping (with a reference taken
    /// for its PTE), or `None` past the end of the driver's pages.
    fn page(&self, idx: u64) -> Option<u64>;
}

/// Backing strategy returned by [`FileOps::mmap`].
pub enum MmapKind {
    /// Regular page-cache file mapping (`filemap::fault`).
    PageCache,
    /// Shared anonymous memory backed by kernel tmpfs (`/dev/zero` with
    /// `MAP_SHARED`, Linux `shmem_zero_setup`).
    SharedAnon,
    /// Driver-owned RAM frames inserted eagerly at `mmap` time (`VM_MIXEDMAP`).
    DriverPages(Arc<dyn DriverPages>),
}

/// VMA specification returned by [`FileOps::mmap`] (Linux `f_op->mmap` filling
/// flags, `vm_ops`, and backing).
pub struct MmapSpec {
    /// How the VMA's pages are backed.
    pub kind: MmapKind,
    /// Additional VMA flags requested by the file/driver (e.g. `MIXEDMAP`,
    /// `DONTCOPY`, `DONTEXPAND`, `IO`).
    pub vm_flags: crate::mm::vma::VmFlags,
    /// Optional driver mapping hold (`vm_ops` open/close accounting).
    pub hold: Option<crate::mm::vma::VmHold>,
}

impl MmapSpec {
    /// Standard page-cache file mapping (Linux `generic_file_mmap`).
    pub const fn page_cache() -> Self {
        Self {
            kind: MmapKind::PageCache,
            vm_flags: crate::mm::vma::VmFlags::empty(),
            hold: None,
        }
    }

    /// Shared anonymous memory (`/dev/zero` with `MAP_SHARED`).
    pub const fn shared_anon() -> Self {
        Self {
            kind: MmapKind::SharedAnon,
            vm_flags: crate::mm::vma::VmFlags::empty(),
            hold: None,
        }
    }

    /// Driver-owned RAM frames inserted eagerly (`VM_MIXEDMAP`).
    pub fn driver_pages(pages: Arc<dyn DriverPages>) -> Self {
        Self {
            kind: MmapKind::DriverPages(pages),
            vm_flags: crate::mm::vma::VmFlags::MIXEDMAP,
            hold: None,
        }
    }

    /// Attach a `VmHold` (`vm_ops` open/close accounting) to this spec.
    pub fn with_hold(mut self, hold: crate::mm::vma::VmHold) -> Self {
        self.hold = Some(hold);
        self
    }
}

/// Directory entry for getdents
#[derive(Debug, Clone)]
pub struct DirEntry {
    /// Inode number
    pub ino: InodeId,
    /// File type
    pub file_type: FileType,
    /// Entry name
    pub name: Vec<u8>,
}

/// Directory iteration state (Linux struct dir_context): `pos` is where
/// iteration starts and, after each accepted entry, the position just
/// past it (that entry's d_off). File systems hand entries to `emit_at`
/// (stable positions, increasing) or `emit` (the n-th entry of a fixed
/// listing order is position n); both skip entries before `pos` and
/// return false once the consumer is full.
pub struct DirContext<'a> {
    /// Current position (resume point)
    pub pos: u64,
    /// Position of the next `emit`
    next: u64,
    /// Consumer: entry and its d_off; false = no room, stop
    actor: &'a mut dyn FnMut(&DirEntry, u64) -> bool,
}

impl<'a> DirContext<'a> {
    /// Iterate from `pos`, feeding `actor`
    pub fn new(pos: u64, actor: &'a mut dyn FnMut(&DirEntry, u64) -> bool) -> Self {
        Self {
            pos,
            next: 0,
            actor,
        }
    }

    /// dir_emit of the entry at position `at`
    pub fn emit_at(&mut self, at: u64, e: DirEntry) -> bool {
        if at < self.pos {
            return true;
        }
        if !(self.actor)(&e, at + 1) {
            return false;
        }
        self.pos = at + 1;
        true
    }

    /// dir_emit of the next entry of a fixed listing order
    pub fn emit(&mut self, e: DirEntry) -> bool {
        let at = self.next;
        self.next += 1;
        self.emit_at(at, e)
    }
}

/// Linux `noop_llseek`: return the current file position unchanged.
pub fn noop_llseek(file: &File, _offset: i64, _whence: i32) -> Result<u64, KernelError> {
    Ok(file.get_pos())
}

/// Seek in a file of `size` bytes (Linux generic_file_llseek_size with
/// the filesystem's s_maxbytes): the whole file is data, its end the
/// only hole; a position below 0 or past s_maxbytes is EINVAL, SEEK_DATA
/// / SEEK_HOLE at or past the end ENXIO
pub fn generic_llseek(
    file: &File,
    size: u64,
    offset: i64,
    whence: i32,
) -> Result<u64, KernelError> {
    let max = file.get_inode().map_or(i64::MAX as u64, |i| i.maxbytes());
    let new = match whence {
        seek::SEEK_SET => Some(offset),
        seek::SEEK_CUR => (file.get_pos() as i64).checked_add(offset),
        seek::SEEK_END => (size as i64).checked_add(offset),
        seek::SEEK_DATA | seek::SEEK_HOLE => {
            if offset < 0 || offset as u64 >= size {
                return Err(KernelError::NoDeviceOrAddress);
            }
            Some(if whence == seek::SEEK_DATA {
                offset
            } else {
                size as i64
            })
        }
        _ => return Err(KernelError::InvalidArgument),
    };
    // Linux vfs_setpos
    let pos = match new {
        Some(p) if p >= 0 && p as u64 <= max => p as u64,
        _ => return Err(KernelError::InvalidArgument),
    };
    file.set_pos(pos);
    Ok(pos)
}

/// For `read_iter`/`write_iter` of a file with neither a position nor
/// RWF_NOWAIT support (eventfd, sockets, ...): positioned I/O or
/// RWF_NOWAIT is EOPNOTSUPP, which the syscalls report as ESPIPE resp.
/// EOPNOTSUPP
pub fn stream_rw(at: Option<u64>, flags: RwFlags) -> Result<(), KernelError> {
    if at.is_some() || flags.nowait() {
        return Err(KernelError::OperationNotSupported);
    }
    Ok(())
}

/// The default `read_iter`/`write_iter`: no such operation is EINVAL
/// (Linux vfs_read without read_iter), and positioned I/O or RWF_NOWAIT
/// EOPNOTSUPP (the syscalls report ESPIPE resp. EOPNOTSUPP)
fn no_rw(at: Option<u64>, flags: RwFlags) -> Result<usize, KernelError> {
    if at.is_some() || flags.nowait() {
        return Err(KernelError::OperationNotSupported);
    }
    Err(KernelError::InvalidArgument)
}

/// For `read_iter`/`write_iter` of a stream that Linux marks
/// FMODE_NOWAIT (eventfd, signalfd, timerfd, sockets): positioned I/O
/// is EOPNOTSUPP (ESPIPE at the syscall); RWF_NOWAIT makes this call
/// nonblocking. True if the call must not block.
pub fn nowait_rw(file: &File, at: Option<u64>, flags: RwFlags) -> Result<bool, KernelError> {
    if at.is_some() {
        return Err(KernelError::OperationNotSupported);
    }
    Ok(flags.nowait() || file.get_flags() & self::flags::O_NONBLOCK != 0)
}

/// Directory `read_iter` returning `EISDIR` (Linux `generic_read_dir`).
pub fn generic_read_dir(
    _file: &File,
    _to: &mut IovDest<'_>,
    _at: Option<u64>,
    _flags: RwFlags,
) -> Result<usize, KernelError> {
    Err(KernelError::IsDirectory)
}

/// File operations trait - filesystem-specific behavior for open files
pub trait FileOps: core::any::Any + Send + Sync {
    /// Called once when the file is opened, before the descriptor
    /// exists (Linux f_op->open): may refuse the open or set
    /// `file.private`
    fn open(&self, _file: &File) -> Result<(), KernelError> {
        Ok(())
    }

    /// Read into `to` at `at`, or at the file position (advancing it)
    /// when None (Linux f_op->read_iter). Data already copied wins over
    /// a later error. Default: `EISDIR` for directories (Linux
    /// `generic_read_dir`), `EINVAL` from read(2) (no read), `ESPIPE`
    /// positioned.
    fn read_iter(
        &self,
        file: &File,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        flags: RwFlags,
    ) -> Result<usize, KernelError> {
        if file.is_dir() {
            return generic_read_dir(file, to, at, flags);
        }
        let _ = to;
        no_rw(at, flags)
    }

    /// Write from `from` at `at`, or at the file position (advancing it)
    /// when None (Linux f_op->write_iter). Storage/page-cache filesystems
    /// wrap their write path with [`generic_file_write_iter`] to take
    /// `i_rwsem` and apply `O_APPEND`/size checks; virtual filesystems
    /// run without `i_rwsem` (Linux `vfs_write`). Default: EINVAL (no
    /// write), ESPIPE positioned.
    fn write_iter(
        &self,
        file: &File,
        from: &mut IovSource<'_>,
        at: Option<u64>,
        flags: RwFlags,
    ) -> Result<usize, KernelError> {
        let _ = (file, from);
        no_rw(at, flags)
    }

    /// Seek to a position
    fn llseek(&self, file: &File, offset: i64, whence: i32) -> Result<u64, KernelError> {
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;
        generic_llseek(file, inode.get_size(), offset, whence)
    }

    /// The open file has a position to seek: [`FMode::LSEEK`] (Linux
    /// FMODE_LSEEK, which a file without f_op->llseek, nonseekable_open
    /// and stream_open lose). No for one whose `llseek` is ESPIPE.
    fn seekable(&self, _file: &File) -> bool {
        true
    }

    /// The open file reads and writes at a position given with the
    /// call: [`FMode::PREAD`] and [`FMode::PWRITE`] (Linux FMODE_PREAD,
    /// FMODE_PWRITE, which stream_open and nonseekable_open take). No
    /// for a stream.
    fn positional(&self, _file: &File) -> bool {
        true
    }

    /// The open file supports splicing out (`sendfile`/`splice` input,
    /// Linux `f_op->splice_read`). False for `anon_inode`, `mqueue`, `nsfs`.
    fn can_splice_read(&self, _file: &File) -> bool {
        true
    }

    /// The open file supports splicing in (`splice` output, Linux
    /// `f_op->splice_write`). False for `anon_inode`, `mqueue`, `nsfs`.
    fn can_splice_write(&self, _file: &File) -> bool {
        true
    }

    /// Read directory entries from `ctx.pos` on (Linux iterate_shared)
    fn readdir(&self, file: &File, ctx: &mut DirContext<'_>) -> Result<(), KernelError> {
        let _ = (file, ctx);
        Err(KernelError::NotDirectory)
    }

    /// Validate an `mmap` request and return its [`MmapSpec`] (Linux
    /// `f_op->mmap`): backing kind (`PageCache`, `SharedAnon`, or
    /// `DriverPages`), additional `VmFlags`, and optional `VmHold`.
    /// Default: no mmap, `ENODEV` from `mmap(2)`.
    fn mmap(&self, _file: &File, _req: &MmapReq) -> Result<MmapSpec, KernelError> {
        Err(KernelError::NoDevice)
    }

    /// A mapping of the file in address space `mm` moved to `start`,
    /// `len` bytes, by mremap (Linux vm_ops->mremap, which has the vma's
    /// vm_mm), before its entries move, the mmap_lock held for writing;
    /// an error refuses the move. Default: any move.
    fn mremap(
        &self,
        _file: &File,
        _mm: &crate::mm::Mm,
        _start: u64,
        _len: u64,
    ) -> Result<(), KernelError> {
        Ok(())
    }

    /// Sync bytes [start, end] of the file and, unless `datasync`, its
    /// metadata, or with `datasync` only the metadata the data needs
    /// (Linux f_op->fsync); its writeback error since this file last
    /// looked is reported here too (file_check_and_advance_wb_err).
    /// Default nothing to sync (Linux noop_fsync).
    fn fsync(&self, file: &File, start: u64, end: u64, datasync: bool) -> Result<(), KernelError> {
        let _ = (file, start, end, datasync);
        Ok(())
    }

    /// A descriptor of the file is being closed (close, dup2 over it,
    /// close-on-exec, the closer's exit), in the closer's context (Linux
    /// f_op->flush): unlike `release`, on every close, not the last
    fn flush(&self, _file: &File) {}

    /// Release file (called when last reference is dropped)
    fn release(&self, _file: &File) -> Result<(), KernelError> {
        Ok(())
    }

    /// Put the file on (`on`) or take it off the object's SIGIO lists
    /// for descriptor `fd` (-1 at the last close), with
    /// `io::fasync::fasync_helper`, which keeps O_ASYNC (Linux
    /// f_op->fasync). None: the file has no fasync (F_SETFL drops
    /// O_ASYNC, FIOASYNC is ENOTTY).
    fn fasync(&self, _file: &File, _fd: i32, _on: bool) -> Option<Result<(), KernelError>> {
        None
    }

    /// Device/file-specific ioctl (Linux f_op->unlocked_ioctl), reached
    /// by `sys_ioctl` after the generic FIO* commands for files that are
    /// not block or character devices (e.g. sockets). Default: ENOTTY.
    fn ioctl(&self, _file: &File, _cmd: super::IoctlCmd, _arg: u64) -> Result<i64, KernelError> {
        Err(KernelError::NotTty)
    }

    /// Poll for events (like f_op->poll in Linux)
    ///
    /// Returns mask of ready events (POLLIN, POLLOUT, etc.).
    /// Implementation should:
    /// 1. Call pt.poll_wait() to register on wait queues
    /// 2. Return current ready events mask
    ///
    /// `'f` is the borrow of the file: `poll_wait` takes a queue
    /// borrowed for it, which is one that lives while the file does (a
    /// queue elsewhere goes through `poll_wait_owned`). An
    /// implementation that registers names `'f` as here; one that does
    /// not may leave every lifetime out.
    ///
    /// Default: regular files are always readable and writable.
    fn poll<'f>(&'f self, _file: &'f File, _pt: Option<&mut PollTable<'f>>) -> u16 {
        // Default for regular files - always ready
        DEFAULT_POLLMASK
    }

    /// Capability flags fixed onto `file.f_mode` at open (Linux `file->f_mode`
    /// bits set by `f_op` / `->open`: `CAN_POLL`, `CAN_ODIRECT`, `CAN_ASYNC_DIO`,
    /// `CAN_IOPOLL`, `NOWAIT`, ...).
    ///
    /// Default: `FMode::empty()` — notably **without** `FMode::CAN_POLL`,
    /// matching Linux `file_can_poll` where only files with a real `f_op->poll`
    /// are accepted by `epoll_ctl` (`EPERM` otherwise).
    fn f_mode(&self, _file: &File) -> FMode {
        FMode::empty()
    }

    /// Start O_DIRECT I/O of `io`'s pinned memory at `pos`, a read from
    /// the file or (`write`) a write to it, with the I/O flags `flags`
    /// (the request's whole: the file's and its RWF_* ones, APPEND as
    /// RWF_APPEND / RWF_NOAPPEND left it; Linux ki_flags) (Linux
    /// blkdev_direct_IO on an async kiocb): Ok(None) when queued
    /// (`io` completes later, from any context), Ok(Some(n)) when done at
    /// once (n bytes: nothing to do, the end of the file); an error means
    /// nothing was started (EAGAIN with RWF_NOWAIT where it would wait).
    /// Only called when `file.can_async_dio()`; `io` holds `file` until it
    /// completes (an implementation may drop its own references to the
    /// file's inode in `complete`, any context, knowing they are not the
    /// last).
    fn dio_submit(
        &self,
        _file: &File,
        _io: Arc<dyn crate::block::dio::AsyncIo>,
        _pos: u64,
        _write: bool,
        _flags: RwFlags,
    ) -> Result<Option<usize>, KernelError> {
        Err(KernelError::OperationNotSupported)
    }

    /// Reap polled I/O of the file once (Linux f_op->iopoll): whether
    /// anything ended. Default: nothing to poll.
    fn iopoll(&self, _file: &File) -> bool {
        false
    }
}

/// Open file description
///
/// This struct mirrors Linux's `struct file`. It holds references to:
/// - The dentry (f_path.dentry in Linux)
/// - The mount (f_path.mnt in Linux), a user of it while open
/// - File position and operations
pub struct File {
    /// Dentry this file was opened from
    pub dentry: DentryRef,

    /// Mount this file belongs to (Linux f_path.mnt): a reference, which
    /// makes the mount busy for umount
    mnt: Option<MountRef>,

    /// Current file position
    pos: AtomicU64,

    /// Serializes position updates of read/write/lseek/getdents on
    /// regular files and directories (Linux f_pos_lock, FMODE_ATOMIC_POS)
    f_pos_lock: sync::Mutex<()>,

    /// Open flags (protected by f_lock, like Linux)
    f_lock: Spinlock<u32>,

    /// The flags' I/O part (Linux f_iocb_flags, `RwFlags::from_file`):
    /// written under `f_lock` with the flags, read lock-free by each
    /// read and write (a racing F_SETFL may or may not apply to an I/O
    /// already started, as in Linux)
    f_iocb: AtomicU32,

    /// Open mode and capability bits fixed at open (Linux `file->f_mode`):
    /// access mode (`READ`/`WRITE`/`PATH`), `ATOMIC_POS`, and `FileOps::f_mode`
    /// capabilities (`CAN_POLL`, `CAN_ODIRECT`, `CAN_ASYNC_DIO`, `CAN_IOPOLL`, ...).
    f_mode: FMode,

    /// File operations
    pub f_op: &'static dyn FileOps,

    /// Optional override for the inode whose page cache backs this file
    /// (Linux `file->f_mapping->host`, e.g. `blkdev_open` binds a block device
    /// node to its bdev inode). When unset, [`File::mapping_inode`] falls back
    /// to `dentry.get_inode()`.
    f_mapping: spin::Once<InodeRef>,

    /// SIGIO owner (Linux f_owner), allocated on first use
    /// (`io::fasync`)
    pub(crate) f_owner: spin::Once<Arc<crate::io::fasync::FOwner>>,

    /// Write access to the file system while open for writing (Linux
    /// FMODE_WRITER): a read-only remount is EBUSY until it is released
    pub write_access: Option<super::superblock::WriteAccess>,
    /// The inode's write access (Linux FMODE_WRITER's get_write_access)
    pub i_write: Option<super::inode::InodeWrite>,

    /// Credentials of the opener (Linux file->f_cred): permission checks
    /// that must not be satisfied by whoever later uses the descriptor
    /// (confused deputy), e.g. netlink configuration requests
    pub f_cred: Arc<crate::task::Cred>,

    /// Per-open state of the file's filesystem (Linux private_data), set
    /// at most once, by `FileOps::open`
    pub private: spin::Once<Arc<dyn core::any::Any + Send + Sync>>,

    /// The epoll items watching this file (Linux f_ep), linked through
    /// their `fllink` (no allocation), removed at its last close (spin
    /// leaf)
    pub f_ep: Spinlock<crate::util::list::ArcList<crate::io::epoll::FlAdapter>>,

    /// The writeback errors of its mapping and filesystem it has seen
    /// (Linux f_wb_err, f_sb_err): sampled at open, advanced by fsync
    /// and syncfs under `f_lock`, read lock-free
    f_wb_err: AtomicU32,
    f_sb_err: AtomicU32,

    /// Queues the release on a task or the delayed list (Linux
    /// f_task_work / f_llist): on one list at a time, once
    f_task_work: CallbackHead,

    /// Bound character device resolved once at open (Linux `cdev_get` in
    /// `chrdev_open`): pinned for the lifetime of the open file so I/O,
    /// ioctl, poll, and mmap never re-query `CHARDEV_REGISTRY` and survive
    /// `unregister_chardev`. Dropped after `release()` and before `mod_ref`.
    pub(crate) f_cdev: Option<Arc<dyn CharDevice>>,

    /// Owning loadable module pinned across the lifetime of this open file
    /// (dropped last in `File::drop`, after `release()`, `private`, and `f_cdev`).
    pub(crate) mod_ref: Option<crate::module::ModuleRef>,
}

impl File {
    /// The file's mount is noexec (Linux path_noexec on f_path.mnt): the
    /// mount chosen when it was opened, in the opener's namespace, so a
    /// file passed to another namespace keeps it. A file with no mount
    /// (an internal object: pipe, memfd) is not noexec.
    pub fn noexec(&self) -> bool {
        self.mnt
            .as_ref()
            .is_some_and(|m| m.flags() & super::mount::MNT_NOEXEC != 0)
    }

    /// Its mount, borrowed (none for an internal file)
    pub fn mnt(&self) -> Option<&super::mount::MountRef> {
        self.mnt.as_ref()
    }

    /// The file's path (Linux f_path); a file with no mount (an internal
    /// object) is placed in the namespace's root mount
    pub fn f_path(&self) -> Option<super::Path> {
        match &self.mnt {
            Some(m) => Some(super::Path::new(m.clone(), self.dentry.clone())),
            None => super::Path::from_dentry(self.dentry.clone()),
        }
    }

    /// Write access to what the file is on, through its mount (Linux
    /// mnt_want_write_file); an internal file only checks its superblock
    pub fn want_write(&self) -> Result<super::superblock::WriteAccess, KernelError> {
        match (&self.mnt, self.dentry.get_inode()) {
            (Some(m), _) => m.want_write(),
            (None, Some(i)) => super::dac::want_write(&i),
            (None, None) => Ok(super::superblock::WriteAccess::none()),
        }
    }

    /// Sample its mapping's and filesystem's writeback errors: what came
    /// before (and was seen) is not this file's to report (Linux
    /// do_dentry_open; again after ->open, which may change the mapping:
    /// blkdev_open)
    pub fn sample_wb_err(&self) {
        if let Some(i) = self.mapping_inode() {
            self.f_wb_err
                .store(i.i_mapping().wb_err.sample(), Ordering::Relaxed);
        }
        if let Some(i) = self.dentry.get_inode()
            && let Some(sb) = i.superblock()
        {
            self.f_sb_err.store(sb.s_wb_err.sample(), Ordering::Relaxed);
        }
    }

    /// A writeback error of its mapping since it last looked, once
    /// (Linux file_check_and_advance_wb_err)
    pub fn check_and_advance_wb_err(&self) -> Result<(), KernelError> {
        let Some(i) = self.mapping_inode() else {
            return Ok(());
        };
        advance(&i.i_mapping().wb_err, &self.f_wb_err, &self.f_lock)
    }

    /// A writeback error of its filesystem since it last looked, once
    /// (Linux syncfs: errseq_check_and_advance of s_wb_err, f_sb_err)
    pub fn check_and_advance_sb_err(&self) -> Result<(), KernelError> {
        let Some(i) = self.dentry.get_inode() else {
            return Ok(());
        };
        let Some(sb) = i.superblock() else {
            return Ok(());
        };
        advance(&sb.s_wb_err, &self.f_sb_err, &self.f_lock)
    }

    /// The per-open state, if it is a `T`
    pub fn private_ref<T: core::any::Any>(&self) -> Option<&T> {
        self.private.get()?.downcast_ref::<T>()
    }

    /// Bound character device for a chrdev file (resolved once at open).
    #[inline]
    pub fn cdev(&self) -> Option<&Arc<dyn CharDevice>> {
        self.f_cdev.as_ref()
    }

    /// Bound character device downcast to concrete type `T`.
    #[inline]
    pub fn cdev_as<T: core::any::Any>(&self) -> Option<&T> {
        let any: &dyn core::any::Any = self.f_cdev.as_deref()?;
        any.downcast_ref::<T>()
    }

    /// A reference to the per-open state, if it is a `T`
    pub fn private_arc<T: core::any::Any + Send + Sync>(&self) -> Option<Arc<T>> {
        self.private.get()?.clone().downcast::<T>().ok()
    }

    /// Override the inode whose page cache backs this file (Linux setting
    /// `file->f_mapping` during `f_op->open`, e.g. `blkdev_open`). Set at most
    /// once during open.
    pub fn set_mapping(&self, inode: InodeRef) {
        self.f_mapping.call_once(|| inode);
    }

    /// The inode whose page cache holds the file's data (Linux
    /// `f_mapping->host`): the `f_mapping` override if set (e.g. a block
    /// device node's bdev inode), else the dentry's own inode.
    pub fn mapping_inode(&self) -> Option<InodeRef> {
        if let Some(m) = self.f_mapping.get() {
            return Some(m.clone());
        }
        self.get_inode()
    }

    /// Get the inode for this file
    pub fn get_inode(&self) -> Option<InodeRef> {
        self.dentry.get_inode()
    }

    /// Get current file position
    pub fn get_pos(&self) -> u64 {
        self.pos.load(Ordering::Relaxed)
    }

    /// Set file position
    pub fn set_pos(&self, pos: u64) {
        self.pos.store(pos, Ordering::Relaxed);
    }

    /// Take f_pos_lock for a position-based syscall (Linux fdget_pos):
    /// only regular files and directories need it (FMODE_ATOMIC_POS)
    pub fn pos_lock(&self) -> Option<sync::MutexGuard<'_, ()>> {
        self.f_mode
            .contains(FMode::ATOMIC_POS)
            .then(|| self.f_pos_lock.lock())
    }

    /// Advance the position by `n` bytes, the old one (Linux: `f_pos`
    /// updated with a plain store, under f_pos_lock for the files that
    /// take it (`pos_lock`), racy for the rest, as Linux's)
    pub fn advance_pos(&self, n: u64) -> u64 {
        let p = self.pos.load(Ordering::Relaxed);
        self.pos.store(p.wrapping_add(n), Ordering::Relaxed);
        p
    }

    /// Run `f` with the effective I/O offset: `at` for positioned I/O
    /// (`pread`/`pwrite`, leaving `f_pos` untouched), or the current `f_pos`
    /// when `at` is `None` (writing the updated `*pos` back on `Ok`).
    ///
    /// Callers in the syscall layer already hold `f_pos_lock` when `at` is
    /// `None`, so this does not re-acquire it.
    pub fn with_pos<R>(
        &self,
        at: Option<u64>,
        f: impl FnOnce(&mut u64) -> Result<R, KernelError>,
    ) -> Result<R, KernelError> {
        let mut pos = at.unwrap_or_else(|| self.get_pos());
        let r = f(&mut pos)?;
        if at.is_none() {
            self.set_pos(pos);
        }
        Ok(r)
    }

    /// Drop open-only flags before the file is shared (Linux
    /// do_dentry_open's f_flags strip)
    pub fn clear_flags(&mut self, f: u32) {
        *self.f_lock.get_mut() &= !f;
    }

    /// Get current flags
    pub fn get_flags(&self) -> u32 {
        *self.f_lock.lock()
    }

    /// Set the status flags F_SETFL may change (Linux SETFL_MASK:
    /// O_APPEND, O_NONBLOCK, O_DIRECT, O_NOATIME), the I/O flags with
    /// them under `f_lock` (Linux setfl)
    pub fn set_status_flags(&self, new_status: u32) {
        const SETFL_MASK: u32 =
            flags::O_APPEND | flags::O_NONBLOCK | flags::O_DIRECT | super::dac::O_NOATIME;
        let mut guard = self.f_lock.lock();
        *guard = (*guard & !SETFL_MASK) | (new_status & SETFL_MASK);
        self.f_iocb
            .store(RwFlags::from_file(*guard).bits(), Ordering::Relaxed);
    }

    /// Atomically update `O_NONBLOCK` on this open file description and return
    /// whether `O_NONBLOCK` was previously set (used by `mq_getsetattr`).
    pub fn swap_nonblock(&self, on: bool) -> bool {
        let mut guard = self.f_lock.lock();
        let was = (*guard & flags::O_NONBLOCK) != 0;
        if on {
            *guard |= flags::O_NONBLOCK;
        } else {
            *guard &= !flags::O_NONBLOCK;
        }
        self.f_iocb
            .store(RwFlags::from_file(*guard).bits(), Ordering::Relaxed);
        was
    }

    /// The file's I/O flags (Linux f_iocb_flags)
    #[inline]
    pub fn iocb_flags(&self) -> RwFlags {
        RwFlags::from_bits_retain(self.f_iocb.load(Ordering::Relaxed))
    }

    /// Resolve effective I/O flags for one read or write by combining this
    /// file's `f_iocb` flags with per-call `RWF_*` flags (Linux
    /// `init_sync_kiocb` + `kiocb_set_rw_flags`).
    #[inline]
    pub fn resolve_rw_flags(&self, call: RwFlags) -> RwFlags {
        RwFlags::resolve(self.iocb_flags(), call)
    }

    /// The open file's mode and capability flags (Linux `file->f_mode`).
    #[inline]
    pub fn f_mode(&self) -> FMode {
        self.f_mode
    }

    /// Mark this file as having completed `->open` (Linux `FMODE_OPENED`),
    /// enabling `f_op.release` when dropped.
    pub fn set_opened(&mut self) {
        self.f_mode |= FMode::OPENED;
    }

    /// Recompute `f_mode` before the file is shared (e.g. after `f_cdev` is
    /// bound or `->open` populates `file.private`).
    pub fn refresh_f_mode(&mut self) {
        let opened = self.f_mode & FMode::OPENED;
        let open_flags = *self.f_lock.get_mut();
        let base = FMode::from_open_flags(open_flags, &self.dentry);
        self.f_mode = if base.contains(FMode::PATH) {
            base
        } else {
            base | self.ops_mode() | opened
        };
    }

    /// What its operations add to the mode: their capabilities,
    /// [`FMode::LSEEK`] if they seek, [`FMode::PREAD`] and
    /// [`FMode::PWRITE`] unless they are a stream's
    fn ops_mode(&self) -> FMode {
        let mut m = self.f_op.f_mode(self);
        m.set(FMode::LSEEK, self.f_op.seekable(self));
        m.set(FMode::PREAD | FMode::PWRITE, self.f_op.positional(self));
        m
    }

    /// Clear specific `FMode` capability bits before the file is shared
    /// (e.g. `shmem_file_setup` leaving `CAN_ODIRECT` unset on a memfd until
    /// reopened through `/proc/self/fd`).
    pub fn clear_f_mode(&mut self, bits: FMode) {
        self.f_mode.remove(bits);
    }

    /// File has a real `poll` implementation and may be added to epoll
    /// (Linux `file_can_poll`).
    #[inline]
    pub fn can_poll(&self) -> bool {
        self.f_mode.contains(FMode::CAN_POLL)
    }

    /// O_DIRECT may be set on the file (Linux FMODE_CAN_ODIRECT)
    #[inline]
    pub fn can_odirect(&self) -> bool {
        self.f_mode.contains(FMode::CAN_ODIRECT)
    }

    /// O_DIRECT I/O on this file can be submitted asynchronously (`dio_submit`).
    #[inline]
    pub fn can_async_dio(&self) -> bool {
        self.f_mode.contains(FMode::CAN_ASYNC_DIO)
    }

    /// Polled I/O on this file can be reaped via `iopoll`.
    #[inline]
    pub fn can_iopoll(&self) -> bool {
        self.f_mode.contains(FMode::CAN_IOPOLL)
    }

    /// A path-only (O_PATH) file (Linux FMODE_PATH): it names a place
    /// in the tree, for *at() calls, fstat, fchdir, dup; every other use
    /// of the descriptor is EBADF
    #[inline]
    pub fn is_path(&self) -> bool {
        self.f_mode.contains(FMode::PATH)
    }

    /// Check if file is readable
    #[inline]
    pub fn is_readable(&self) -> bool {
        self.f_mode.contains(FMode::READ)
    }

    /// Check if file is writable
    #[inline]
    pub fn is_writable(&self) -> bool {
        self.f_mode.contains(FMode::WRITE)
    }

    /// Check if this is a directory
    pub fn is_dir(&self) -> bool {
        self.get_inode().map(|i| i.mode().is_dir()).unwrap_or(false)
    }

    /// Get the file operations
    pub fn ops(&self) -> &'static dyn FileOps {
        self.f_op
    }

    /// The file's flags under `f_lock` (Linux filp->f_lock), for
    /// `io::fasync::fasync_helper`, which sets or clears O_ASYNC with the
    /// list change under it, so the flag means "on a fasync list" (Linux
    /// fasync_insert_entry / fasync_remove_entry)
    pub(crate) fn f_lock(&self) -> crate::sync::SpinlockGuard<'_, u32> {
        self.f_lock.lock()
    }

    /// Turn O_ASYNC on or off for descriptor `fd` (F_SETFL, FIOASYNC)
    /// through `->fasync`: None if the file has none
    pub fn fasync(&self, fd: i32, on: bool) -> Option<Result<(), KernelError>> {
        self.f_op.fasync(self, fd, on)
    }

    /// Read from file
    pub fn read(&self, buf: &mut [u8]) -> Result<usize, KernelError> {
        self.read_iter(&mut IovDest::kernel(buf), None, self.iocb_flags())
    }

    /// Read into `to` at `at` (None: the file position, which advances)
    /// (Linux vfs_read / vfs_iter_read). `flags` must be resolved via
    /// [`File::resolve_rw_flags`] or [`File::iocb_flags`].
    pub fn read_iter(
        &self,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        flags: RwFlags,
    ) -> Result<usize, KernelError> {
        if !self.is_readable() {
            return Err(KernelError::PermissionDenied);
        }
        debug_assert!(!flags.contains(RwFlags::NOAPPEND));
        let want = !to.is_empty();
        let r = self.f_op.read_iter(self, to, at, flags);
        // A regular file read asking for data (Linux filemap_read)
        if want && let Some(i) = self.get_inode().filter(|i| i.mode().is_file()) {
            self.accessed(&i);
        }
        r
    }

    /// An access of the file's data (Linux file_accessed): its atime,
    /// unless opened O_NOATIME or reached without a mount
    pub fn accessed(&self, inode: &Inode) {
        if self.get_flags() & super::dac::O_NOATIME != 0 {
            return;
        }
        if let Some(m) = &self.mnt {
            inode.touch_atime(m);
        }
    }

    /// Write at the file position
    pub fn write(&self, buf: &[u8]) -> Result<usize, KernelError> {
        self.write_at(buf, None, self.iocb_flags())
    }

    /// Positioned read - read at given offset without modifying file position
    pub fn pread(&self, buf: &mut [u8], offset: u64) -> Result<usize, KernelError> {
        self.read_iter(&mut IovDest::kernel(buf), Some(offset), self.iocb_flags())
    }

    /// Positioned write (the file position is not used or changed)
    pub fn pwrite(&self, buf: &[u8], offset: u64) -> Result<usize, KernelError> {
        self.write_at(buf, Some(offset), self.iocb_flags())
    }

    /// Write `buf` at `at` (None: the file position, which advances);
    /// see [`File::write_iter`].
    fn write_at(&self, buf: &[u8], at: Option<u64>, flags: RwFlags) -> Result<usize, KernelError> {
        self.write_iter(&mut IovSource::kernel(buf), at, flags)
    }

    /// Write `from` through `f_op->write_iter` (Linux `vfs_write`).
    /// `flags` must be resolved via [`File::resolve_rw_flags`] or
    /// [`File::iocb_flags`] (carrying the effective `RwFlags::APPEND` bit).
    /// Does not acquire `i_rwsem`; regular storage filesystems use
    /// [`generic_file_write_iter`] so virtual filesystems (`tracefs`,
    /// `kernfs`, `procfs`, `cgroupfs`, `debugfs`) do not nest subsystem
    /// locks under `i_rwsem`.
    pub fn write_iter(
        &self,
        from: &mut IovSource<'_>,
        at: Option<u64>,
        flags: RwFlags,
    ) -> Result<usize, KernelError> {
        if !self.is_writable() {
            return Err(KernelError::PermissionDenied);
        }
        debug_assert!(!flags.contains(RwFlags::NOAPPEND));
        self.f_op.write_iter(self, from, at, flags)
    }

    /// Seek
    pub fn lseek(&self, offset: i64, whence: i32) -> Result<u64, KernelError> {
        self.f_op.llseek(self, offset, whence)
    }

    /// Read directory entries; the caller holds the directory's i_rwsem
    pub fn readdir(&self, ctx: &mut DirContext<'_>) -> Result<(), KernelError> {
        if !self.is_dir() {
            return Err(KernelError::NotDirectory);
        }
        // Linux iterate_dir, under the directory's lock: a removed
        // directory is ENOENT and its file system is not asked
        let inode = self.get_inode().ok_or(KernelError::NotFound)?;
        if inode.is_dead() {
            return Err(KernelError::NotFound);
        }
        let r = self.f_op.readdir(self, ctx);
        self.accessed(&inode);
        r
    }

    /// Poll for events
    ///
    /// Returns mask of ready events (POLLIN, POLLOUT, etc.). A consumer
    /// that registers polls through `io::poll::PollCaller`, which makes
    /// the table; `None` reads the events alone
    pub fn poll<'f>(&'f self, pt: Option<&mut PollTable<'f>>) -> u16 {
        self.f_op.poll(self, pt)
    }
}

/// Check `seq` against the file's `since` and advance it (lock-free when
/// nothing changed, else under the file's `f_lock`: Linux
/// file_check_and_advance_wb_err)
fn advance(
    seq: &crate::util::errseq::ErrSeq,
    since: &AtomicU32,
    lock: &Spinlock<u32>,
) -> Result<(), KernelError> {
    if seq.check(since.load(Ordering::Relaxed)).is_none() {
        return Ok(());
    }
    let _g = lock.lock();
    let mut s = since.load(Ordering::Relaxed);
    let e = seq.check_and_advance(&mut s);
    since.store(s, Ordering::Relaxed);
    e.map_or(Ok(()), Err)
}

impl File {
    /// Release the open file description (Linux __fput): its last
    /// reference went, in a context that may sleep with nothing held
    fn __fput(&self) {
        // Leave every epoll first, while the wait queues the items are
        // registered on still exist (Linux __fput -> eventpoll_release)
        if !self.f_ep.lock().is_empty() {
            crate::io::epoll::eventpoll_release(self);
        }
        // Off every SIGIO list (Linux __fput: ->fasync(-1, file, 0))
        if self.get_flags() & flags::O_ASYNC != 0 {
            let _ = self.f_op.fasync(self, -1, false);
        }
        // Call release on file operations only if open completed (Linux
        // `FMODE_OPENED` check in `__fput`), so a failed `->open` never
        // triggers `->release`.
        if self.f_mode.contains(FMode::OPENED) {
            let _ = self.f_op.release(self);
        }

        // The open file description is gone: its flock and OFD locks go (Linux
        // __fput -> locks_remove_file). POSIX locks are the closer's,
        // released at each close (fdtable `filp_close`), not here (this
        // may run in another process's context)
        super::flock::release_file_locks(self);
        super::posix_lock::release_ofd_locks(self);

        // A use of the mount ended: an MNT_EXPIRE mark goes (Linux
        // __fput's mntput)
        if let Some(ref mnt) = self.mnt {
            mnt.clear_expiry();
        }
    }

    /// Allocate a `FILP_CACHE` slot, initialize `File` in place (avoiding a
    /// ~450 B stack copy), run `init` on the unshared `File`, and publish its
    /// first reference count. On error from `init`, drops the `File` in place
    /// and returns the slab slot to `FILP_CACHE`.
    #[inline(never)]
    pub fn try_alloc_with(
        dentry: DentryRef,
        mnt: Option<MountRef>,
        flags: u32,
        f_op: &'static dyn FileOps,
        init: impl FnOnce(&mut File) -> Result<(), KernelError>,
    ) -> Result<FileRef, KernelError> {
        let obj = crate::mm::alloc::slab::FILP_CACHE.alloc().cast::<FileObj>();
        if obj.is_null() {
            return Err(KernelError::OutOfMemory);
        }
        // SAFETY: freshly allocated `FILP_CACHE` object; no reference names it.
        let slot = unsafe { (&raw mut (*obj).f).cast::<File>() };
        let f_cred = crate::task::current_cred_arc();
        let base_mode = FMode::from_open_flags(flags, &dentry);
        // SAFETY: `slot` is aligned and writable for `File`.
        unsafe {
            slot.write(File {
                dentry,
                mnt,
                pos: AtomicU64::new(0),
                f_pos_lock: sync::Mutex::new(()),
                f_ep: Spinlock::new(crate::util::list::ArcList::new()),
                f_lock: Spinlock::new(flags),
                f_iocb: AtomicU32::new(RwFlags::from_file(flags).bits()),
                f_mode: base_mode,
                f_op,
                f_mapping: spin::Once::new(),
                f_owner: spin::Once::new(),
                write_access: None,
                i_write: None,
                f_cred,
                private: spin::Once::new(),
                f_wb_err: AtomicU32::new(0),
                f_sb_err: AtomicU32::new(0),
                f_task_work: CallbackHead::new(____fput),
                f_cdev: None,
                mod_ref: None,
            });
        }
        // SAFETY: `slot` is now initialized and exclusively owned.
        let f_mut = unsafe { &mut *slot };
        if !base_mode.contains(FMode::PATH) {
            f_mut.f_mode |= f_mut.ops_mode();
        }
        f_mut.sample_wb_err();
        if let Err(e) = init(f_mut) {
            // SAFETY: `slot` is the initialized `File` in `obj`, an
            // object of `FILP_CACHE` this function allocated and has
            // not published: dropped, then freed, once
            unsafe {
                core::ptr::drop_in_place(slot);
                crate::mm::alloc::slab::FILP_CACHE.free(obj.cast());
            }
            return Err(e);
        }
        if !base_mode.contains(FMode::PATH) {
            f_mut.f_mode |= FMode::OPENED;
        }
        // SAFETY: `f_count` is constructed by `FileObj::ctor`; publish with Release.
        unsafe { (*obj).f_count.store(1, Ordering::Release) };
        // SAFETY: `obj` is non-null.
        Ok(FileRef(unsafe {
            core::ptr::NonNull::new_unchecked(obj.cast())
        }))
    }

    /// Shorthand for [`try_alloc_with`](Self::try_alloc_with) with no extra init.
    pub fn try_alloc(
        dentry: DentryRef,
        mnt: Option<MountRef>,
        flags: u32,
        f_op: &'static dyn FileOps,
    ) -> Result<FileRef, KernelError> {
        Self::try_alloc_with(dentry, mnt, flags, f_op, |_| Ok(()))
    }

    /// Allocate a file in `FILP_CACHE` whose shared state lives in `private`
    /// (Linux `alloc_file_pseudo` / `anon_inode_getfile` priv).
    pub fn try_alloc_anon(
        dentry: DentryRef,
        mnt: Option<MountRef>,
        flags: u32,
        f_op: &'static dyn FileOps,
        private: Arc<dyn core::any::Any + Send + Sync>,
    ) -> Result<FileRef, KernelError> {
        Self::try_alloc_with(dentry, mnt, flags, f_op, |f| {
            f.private.call_once(|| private);
            f.refresh_f_mode();
            Ok(())
        })
    }
}

/// A file is released when it goes: by its last `fput` for one in the
/// file cache (`release`, which drops it there), or if `init` fails in
/// `File::try_alloc_with` (dropped in place before publication).
/// Linux __fput's tail too: what the file holds goes before its dentry
/// and mount (the fields' own drops, in order), so none holds its
/// inode past the mount: the filesystem's per-open data (freed by
/// ->release there), then put_file_access (the inode's write access,
/// then the mount's)
impl Drop for File {
    fn drop(&mut self) {
        self.__fput();
        drop(core::mem::take(&mut self.private));
        drop(core::mem::take(&mut self.f_mapping));
        drop(self.i_write.take());
        drop(self.write_access.take());
        drop(self.f_cdev.take());
        drop(self.mod_ref.take());
    }
}

/// An object of the file cache (Linux struct file in filp_cache): the
/// file, then its count (Linux f_ref), which is type-stable: the cache
/// is SLAB_TYPESAFE_BY_RCU, so from the slab's construction until a
/// grace period after the object is freed, it is a count, written only
/// atomically, 0 while the object holds no live file. A descriptor
/// table's RCU reader that loaded a file's address may try for a count
/// however soon that file is released, freed and its memory reused
/// (`RcuRef::get_rcu`); it touches nothing else.
#[repr(C)]
pub struct FileObj {
    /// The file while one lives here; free, the cache's link word at
    /// its start (`FREEPTR`, Linux f_freeptr)
    f: core::mem::MaybeUninit<File>,
    f_count: AtomicUsize,
}

impl FileObj {
    /// Where a free object keeps the cache's link (Linux
    /// kmem_cache_args.freeptr_offset): in `f`, never the count
    pub const FREEPTR: usize = core::mem::offset_of!(FileObj, f);

    /// Construct a fresh object of the cache (Linux kmem_cache ctor):
    /// its count, 0
    ///
    /// # Safety
    /// `obj` is a fresh object of the file cache, reached by no one else.
    pub unsafe fn ctor(obj: *mut u8) {
        let o = obj.cast::<FileObj>();
        // SAFETY: the caller's contract
        unsafe { (&raw mut (*o).f_count).write(AtomicUsize::new(0)) };
    }
}

/// The count of the file object at `p` (Linux file->f_ref)
///
/// # Safety
/// `p` is the address of an object of the file cache whose slab cannot
/// have gone back to the page allocator while the result lives: a file
/// with a reference, or one the caller's RCU read section began to reach
/// while it was one (`FileObj`'s type-stable count).
unsafe fn f_count<'a>(p: *const File) -> &'a AtomicUsize {
    // SAFETY: the caller's contract: the object's count is constructed
    // and stays a count; nothing else of it is borrowed
    unsafe { &(*p.cast::<FileObj>()).f_count }
}

/// A counted reference to an open file (Linux a `struct file *` holding
/// f_ref): descriptors, mappings, in-flight messages and requests. A
/// clone takes one (get_file); the last one's drop releases the file
/// (`fput`). A holder that must not keep the file open (an epoll item)
/// keeps its address and takes a reference with `FileRef::try_get`
/// (Linux epi_fget); a descriptor table's reader takes one from the
/// file's address under RCU (`RcuRef::get_rcu`, Linux file_ref_get in
/// __fget_files_rcu).
///
/// # Invariants
/// Holds one count of the `f_count` of a file in the file cache
/// (`FileObj`); while it is not 0 the file lives there, and the last
/// count's put owns its release.
pub struct FileRef(core::ptr::NonNull<File>);

// SAFETY: it shares a `File` (Send + Sync) and owns a count, atomic;
// the release it may own runs anywhere
unsafe impl Send for FileRef {}
// SAFETY: as above
unsafe impl Sync for FileRef {}

impl FileRef {
    /// A reference to the file at `p` unless its last one went (Linux
    /// file_ref_get, epi_fget): possibly to a newer file in the same
    /// memory, if that one was released, freed and reused, which the
    /// caller tells apart if it must (as `RcuRef::get_rcu`'s callers do)
    ///
    /// # Safety
    /// `p` is a file's address (`FileRef::as_ptr`) whose memory cannot
    /// have gone back to the page allocator: a file not yet freed (its
    /// release cannot finish meanwhile), or one the caller's RCU read
    /// section began to reach while it was not.
    pub unsafe fn try_get(p: *const File) -> Option<FileRef> {
        // SAFETY: the caller's contract
        let c = unsafe { f_count(p) };
        // INVARIANT: a count taken from a nonzero one: a file lives there
        // SAFETY: a file's address, not null
        refcount::inc_not_zero(c)
            .then(|| FileRef(unsafe { core::ptr::NonNull::new_unchecked(p.cast_mut()) }))
    }

    /// Its count
    fn count(&self) -> &AtomicUsize {
        // SAFETY: this reference keeps the file in the cache (type
        // invariant)
        unsafe { f_count(self.0.as_ptr()) }
    }

    /// The file's address (its identity)
    pub fn as_ptr(this: &Self) -> *const File {
        this.0.as_ptr()
    }

    /// Both are the same open file
    pub fn ptr_eq(a: &Self, b: &Self) -> bool {
        a.0 == b.0
    }

    /// Drop the reference (Linux file_ref_put): the release's owner if
    /// it was the last
    fn put(self) -> Option<Last> {
        let me = ManuallyDrop::new(self);
        // Every other holder's use comes before the release
        if !refcount::dec_and_test(me.count()) {
            return None;
        }
        // INVARIANT: the last count went: no reference is left, and a
        // reader's `try_get` fails from now on
        Some(Last(me.0))
    }
}

/// The references to `f`'s file, `f` included (Linux file_count): a
/// snapshot, exact only while nothing can take or put one (the AF_UNIX
/// collector, under unix_gc_lock)
pub fn file_count(f: &FileRef) -> usize {
    f.count().load(Ordering::Acquire)
}

/// A file whose last reference went, owned by its release (`release`)
///
/// # Invariants
/// A file in the file cache whose count is 0, released once, by
/// whoever holds this.
struct Last(core::ptr::NonNull<File>);

impl Last {
    fn as_ptr(&self) -> *const File {
        self.0.as_ptr()
    }
}

impl core::ops::Deref for Last {
    type Target = File;
    fn deref(&self) -> &File {
        // SAFETY: a file in the cache, not yet released (type invariant)
        unsafe { self.0.as_ref() }
    }
}

// SAFETY: a `FileRef` leaks its count as the file's address and is
// rebuilt from it once; files live in the SLAB_TYPESAFE_BY_RCU file
// cache, whose objects' counts are type-stable (`FileObj`) until a
// grace period after they are freed; `get_rcu` touches only that count
// and takes one only from a nonzero count, which a file reusing the
// memory sets after its fields (Release, `File::try_alloc_with`); the release's
// drop of the fields borrows `f` alone, never the count
unsafe impl crate::util::rcuslots::RcuRef for FileRef {
    type Target = File;

    fn into_raw(self) -> *const File {
        ManuallyDrop::new(self).0.as_ptr()
    }

    unsafe fn from_raw(p: *const File) -> Self {
        // SAFETY: from `into_raw` (the caller), so not null; its count is
        // taken back once
        FileRef(unsafe { core::ptr::NonNull::new_unchecked(p.cast_mut()) })
    }

    unsafe fn get_rcu(p: *const File) -> Option<Self> {
        // SAFETY: the caller's: type-stable memory (as `try_get` needs)
        unsafe { FileRef::try_get(p) }
    }
}

impl Clone for FileRef {
    /// Another reference (Linux get_file)
    fn clone(&self) -> Self {
        refcount::inc(self.count());
        // INVARIANT: one more count of a live file
        FileRef(self.0)
    }
}

impl core::ops::Deref for FileRef {
    type Target = File;
    fn deref(&self) -> &File {
        // SAFETY: the file lives while this reference holds its count
        // (type invariant)
        unsafe { self.0.as_ref() }
    }
}

impl Drop for FileRef {
    /// fput: the last reference queues the release
    fn drop(&mut self) {
        // INVARIANT: the count moves to the copy, which `put` consumes;
        // `self` is not used again
        if let Some(f) = FileRef(self.0).put() {
            fput_deferred(f);
        }
    }
}

/// Writes denied to a file's inode while a program runs from it or
/// loads it (Linux exe_file_deny_write_access on a `struct file`,
/// exe_file_allow_write_access before its fput). It holds the file,
/// so the file's mount, and with it the superblock, outlives the
/// inode it keeps: as in Linux, no inode in use outlives every mount
/// of its filesystem. The address space's executable (Linux
/// mm->exe_file) is one.
pub struct DenyWrite {
    /// Let go first, as Linux allows writes before the fput
    inode: Option<InodeRef>,
    file: FileRef,
}

impl DenyWrite {
    /// Deny writes to `file`'s inode: ETXTBSY while it is open for
    /// writing
    pub fn new(file: &FileRef) -> Result<Self, KernelError> {
        let inode = file.get_inode();
        if let Some(i) = &inode {
            i.deny_write()?;
        }
        Ok(Self {
            inode,
            file: file.clone(),
        })
    }

    /// The file
    pub fn file(&self) -> &FileRef {
        &self.file
    }
}

/// fork's copy of the address space denies writes again (Linux
/// dup_mm_exe_file)
impl Clone for DenyWrite {
    fn clone(&self) -> Self {
        if let Some(i) = &self.inode {
            i.deny_write_again();
        }
        Self {
            inode: self.inode.clone(),
            file: self.file.clone(),
        }
    }
}

impl Drop for DenyWrite {
    fn drop(&mut self) {
        if let Some(i) = &self.inode {
            i.allow_write();
        }
    }
}

/// close(2)'s drop (Linux fput_close_sync): the last reference releases
/// the file before returning, so the close is complete when the call
/// returns (a pipe's reader sees EOF, a socket is gone). The caller
/// holds no lock.
pub fn fput_close_sync(f: FileRef) {
    if let Some(f) = f.put() {
        release(f);
    }
}

/// Release a file whose last reference went (Linux __fput: its drop),
/// then free it (file_free)
fn release(f: Last) {
    crate::sync::might_sleep();
    let p = f.as_ptr().cast_mut();
    // SAFETY: the file's one owner (`Last`): no reference is left, and
    // readers that may still hold its address touch only its count,
    // outside the file; dropped once, as `f` is consumed
    unsafe { core::ptr::drop_in_place(p) };
    // SAFETY: a file from `FILP_CACHE` (every `File` is), dropped just
    // above and owned by no one else
    unsafe { file_free(p) };
}

/// Give a released file's memory back to the file cache (Linux
/// file_free: kmem_cache_free(filp_cache)), to be reused at once: its
/// count stays 0 there (type-stable), so an RCU reader that loaded its
/// address finds no file to count until a new one is put there
///
/// # Safety
/// `p` came from `FILP_CACHE`, its `File` has been dropped, and it is
/// freed once.
unsafe fn file_free(p: *mut File) {
    // SAFETY: an object of `FILP_CACHE`, freed once (the caller's
    // contract)
    unsafe { crate::mm::alloc::slab::FILP_CACHE.free(p.cast()) };
}

/// Queue the release of `f` (Linux __fput_deferred)
fn fput_deferred(f: Last) {
    let me = crate::task::current::current();
    let p = f.as_ptr();
    if !crate::sync::in_interrupt() && !me.is_kthread() {
        // SAFETY: `p` is live; its head is on no list (it is queued once,
        // by the last reference's drop); the task's list keeps the
        // reference until `____fput`
        if unsafe { task_work_add(&me, &raw const (*p).f_task_work, Twa::Resume) }.is_ok() {
            return;
        }
        // Past exit_task_work: the delayed list takes it
    }
    let first = {
        let mut l = DELAYED_FPUT.lock();
        let first = l.is_empty();
        // SAFETY: as above; the delayed list keeps the reference until
        // `delayed_fput`
        unsafe { l.push_back(&raw const (*p).f_task_work) };
        first
    };
    if first && let Some(w) = DELAYED_FPUT_WORK.get() {
        // One tick later (Linux schedule_delayed_work(.., 1)): files
        // dropped together are released together
        SYSTEM_WQ.queue_delayed_work(w.clone(), 1);
    }
}

/// The release callback of a file queued by `fput_deferred` (Linux
/// ____fput)
///
/// # Safety
/// `cb` is the `f_task_work` of a file whose release (`Last`) was handed
/// to the list it came off.
unsafe fn ____fput(cb: *const CallbackHead) {
    // SAFETY: caller guarantees `cb` is `File.f_task_work` and transfers
    // ownership of the file's final release (`Last`).
    let f = unsafe { CallbackHead::owner::<File>(cb, core::mem::offset_of!(File, f_task_work)) };
    // INVARIANT: the release the list held
    release(Last(f));
}

/// Files whose release waits for the system workqueue (Linux
/// delayed_fput_list): their `f_task_work` heads, each holding its
/// file's `Arc`. IrqSpinlock leaf: added to from any context.
static DELAYED_FPUT: IrqSpinlock<List<CbAdapter>> = IrqSpinlock::new(List::new());

/// The work item that drains `DELAYED_FPUT` (Linux delayed_fput_work),
/// made by `files_init`
static DELAYED_FPUT_WORK: spin::Once<Arc<IrqSpinlock<DelayedWork>>> = spin::Once::new();

/// Held across a drain of `DELAYED_FPUT`, so a flush waits for one in
/// progress (Linux flush_delayed_work in flush_delayed_fput); sleeping,
/// taken with nothing held
static DELAYED_FPUT_RUN: crate::sync::Mutex<()> = crate::sync::Mutex::new(());

/// Release the files on the delayed list (Linux delayed_fput): those
/// there now; ones their releases drop are queued again
fn delayed_fput() {
    let _run = DELAYED_FPUT_RUN.lock();
    let mut l = core::mem::replace(&mut *DELAYED_FPUT.lock(), List::new());
    while let Some(cb) = l.pop_front() {
        // SAFETY: taken off the delayed list, which held its reference
        unsafe { CallbackHead::run(cb) };
    }
}

/// Release every file waiting on the delayed list, and wait for a drain
/// under way (Linux flush_delayed_fput)
pub fn flush_delayed_fput() {
    delayed_fput();
}

/// Make the delayed list's work item (Linux files_init, from
/// vfs_caches_init): before any file is opened
pub fn files_init() {
    let w = DELAYED_FPUT_WORK.call_once(|| {
        crate::util::kalloc::arc_nofail(IrqSpinlock::new(DelayedWork::new(delayed_fput)))
    });
    // Releases queued before the work existed found none to schedule
    if !DELAYED_FPUT.lock().is_empty() {
        SYSTEM_WQ.queue_delayed_work(w.clone(), 1);
    }
}

/// The write must be synchronous (Linux iocb_is_dsync): IOCB_DSYNC
/// (O_DSYNC, O_SYNC, RWF_DSYNC, RWF_SYNC), or the inode holding its
/// data IS_SYNC (f_mapping->host: a block device node's is the bdev
/// inode, whatever the mount of the node)
fn iocb_is_dsync(file: &File, flags: RwFlags) -> bool {
    flags.contains(RwFlags::DSYNC) || file.mapping_inode().is_some_and(|i| i.is_sync())
}

/// After a write of `n` bytes at `pos` of `file` with I/O flags
/// `flags`: for a synchronous one (`iocb_is_dsync`) those bytes reach
/// the storage before the write returns, with all the metadata for
/// IOCB_SYNC (O_SYNC, RWF_SYNC) and only what the data needs otherwise
/// (datasync), and an error doing so is the write's (Linux
/// generic_write_sync: vfs_fsync_range over them)
pub fn generic_write_sync(
    file: &File,
    pos: u64,
    n: usize,
    flags: RwFlags,
) -> Result<usize, KernelError> {
    if n > 0 && iocb_is_dsync(file, flags) {
        let end = pos.saturating_add(n as u64 - 1);
        let datasync = !flags.contains(RwFlags::SYNC);
        crate::fs::pageio::sync::vfs_fsync_range(file, pos, end, datasync)?;
    }
    Ok(n)
}

/// The operations of a path-only (O_PATH) file (Linux do_dentry_open's
/// empty_fops): none, as no I/O reaches it
pub struct EmptyFileOps;

impl FileOps for EmptyFileOps {}

pub static EMPTY_FOPS: EmptyFileOps = EmptyFileOps;

/// Default `i_fop` for inodes that cannot be opened directly (Linux
/// `no_open_fops`: pseudo inodes, symlinks, sockets): `ENXIO` on open.
pub struct NoOpenFileOps;

impl FileOps for NoOpenFileOps {
    fn open(&self, _file: &File) -> Result<(), KernelError> {
        Err(KernelError::NoDeviceOrAddress)
    }
}

pub static NO_OPEN_FOPS: NoOpenFileOps = NoOpenFileOps;

/// Generic regular-file write under `inode.i_rwsem` (Linux
/// `generic_file_write_iter`). Enforces `IS_SWAPFILE`, `O_APPEND` /
/// `RWF_APPEND`, zero-length short-circuit, `RLIMIT_FSIZE` / `s_maxbytes`,
/// and `file_modified` (set-id bits + mtime/ctime) while holding exclusive
/// `i_rwsem`, advances file position for non-positional writes, drops
/// `i_rwsem`, then runs `generic_write_sync`.
pub fn generic_file_write_iter(
    file: &File,
    from: &mut IovSource<'_>,
    at: Option<u64>,
    flags: RwFlags,
    write_body: impl FnOnce(&InodeRef, &mut IovSource<'_>, u64) -> Result<usize, KernelError>,
) -> Result<usize, KernelError> {
    let inode = file.get_inode().ok_or(KernelError::BadFd)?;
    let append = flags.contains(RwFlags::APPEND);
    let lock = if flags.contains(RwFlags::STACKED) {
        inode.lock_nested(2)
    } else {
        inode.lock()
    };
    let (pos, n) = (|| {
        // An active swap file (Linux generic_write_checks:
        // IS_SWAPFILE), checked under i_rwsem: swapon sets it there
        if inode.is_swapfile() {
            return Err(KernelError::TextBusy);
        }
        let pos = if append {
            let end = inode.get_size();
            if at.is_none() {
                file.set_pos(end);
            }
            end
        } else {
            at.unwrap_or_else(|| file.get_pos())
        };
        // A zero-length write checks nothing (Linux: count 0 returns
        // before generic_write_checks)
        if from.is_empty() {
            return Ok((pos, 0));
        }
        from.truncate(inode.write_limit(pos, from.len())?);
        // file_modified: set-id bits go unless CAP_FSETID, then
        // mtime and ctime, before the data
        super::dac::remove_privs(&inode);
        inode.file_update_time();
        let n = write_body(&inode, from, pos)?;
        if at.is_none() {
            file.advance_pos(n as u64);
        }
        Ok((pos, n))
    })()?;
    drop(lock);
    // After i_rwsem is released
    generic_write_sync(file, pos, n, flags)
}

// Character Device File Operations

use crate::fs::chardev::CharDevice;

/// Character device file operations.
///
/// Routes VFS file operations to the `CharDevice` bound onto `file.f_cdev`
/// once at open (Linux `chrdev_open`), without re-querying `CHARDEV_REGISTRY`.
pub struct CharDevFileOps;

impl CharDevFileOps {
    /// The device bound to `file` at open (ENXIO if unbound)
    #[inline]
    fn dev(file: &File) -> Result<&dyn CharDevice, KernelError> {
        file.cdev()
            .map(Arc::as_ref)
            .ok_or(KernelError::NoDeviceOrAddress)
    }
}

impl FileOps for CharDevFileOps {
    fn open(&self, file: &File) -> Result<(), KernelError> {
        Self::dev(file)?.open(file)
    }

    fn release(&self, file: &File) -> Result<(), KernelError> {
        if let Ok(d) = Self::dev(file) {
            d.release(file);
        }
        Ok(())
    }

    fn mmap(&self, file: &File, req: &MmapReq) -> Result<MmapSpec, KernelError> {
        Self::dev(file)?.mmap(file, req)
    }

    /// Positioned I/O only for a positional device (else ESPIPE from
    /// pread), no RWF_NOWAIT
    fn read_iter(
        &self,
        file: &File,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        flags: RwFlags,
    ) -> Result<usize, KernelError> {
        let dev = Self::dev(file)?;
        if (at.is_some() && !dev.positional()) || flags.nowait() {
            return Err(KernelError::OperationNotSupported);
        }
        dev.read(file, to)
    }

    /// As read_iter (ESPIPE from pwrite for a stream)
    fn write_iter(
        &self,
        file: &File,
        from: &mut IovSource<'_>,
        at: Option<u64>,
        flags: RwFlags,
    ) -> Result<usize, KernelError> {
        let dev = Self::dev(file)?;
        if (at.is_some() && !dev.positional()) || flags.nowait() {
            return Err(KernelError::OperationNotSupported);
        }
        dev.write(file, from)
    }

    /// The device's (Linux: ESPIPE without f_op->llseek)
    fn llseek(&self, file: &File, offset: i64, whence: i32) -> Result<u64, KernelError> {
        Self::dev(file)?.llseek(file, offset, whence)
    }

    fn seekable(&self, file: &File) -> bool {
        Self::dev(file).is_ok_and(|d| d.seekable())
    }

    fn positional(&self, file: &File) -> bool {
        Self::dev(file).is_ok_and(|d| d.positional())
    }

    fn ioctl(&self, file: &File, cmd: super::IoctlCmd, arg: u64) -> Result<i64, KernelError> {
        Self::dev(file)?.ioctl(file, cmd, arg)
    }

    fn fasync(&self, file: &File, fd: i32, on: bool) -> Option<Result<(), KernelError>> {
        match Self::dev(file) {
            Ok(d) => d.fasync(file, fd, on),
            Err(e) => Some(Err(e)),
        }
    }

    fn poll<'f>(&'f self, file: &'f File, pt: Option<&mut PollTable<'f>>) -> u16 {
        match Self::dev(file) {
            Ok(d) => d.poll(file, pt),
            Err(_) => POLLHUP | POLLERR,
        }
    }

    fn f_mode(&self, file: &File) -> FMode {
        if Self::dev(file).is_ok_and(|d| d.can_poll()) {
            FMode::CAN_POLL
        } else {
            FMode::empty()
        }
    }
}

/// Static character device file ops
pub static CHAR_FILE_OPS: CharDevFileOps = CharDevFileOps;

// Generic Page-Cache File Operations

/// A descriptor of `file` in the table whose lock-owner identity is
/// `owner` was closed (Linux filp_flush): that owner's POSIX locks on
/// the inode go, then the file's own flush
pub fn filp_flush(file: &File, owner: u64) {
    // A path-only file holds no locks of the closer's (Linux filp_flush
    // skips locks_remove_posix for FMODE_PATH)
    if !file.is_path() {
        crate::fs::posix_lock::release_posix_locks_on_close(file, owner);
    }
    file.f_op.flush(file);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::dentry::Dentry;
    use crate::fs::inode::{Inode, InodeMode, NULL_INODE_OPS, Timespec};

    struct DefaultFops;
    impl FileOps for DefaultFops {}
    static DEFAULT_FOPS: DefaultFops = DefaultFops;

    struct PollableFops;
    impl FileOps for PollableFops {
        fn f_mode(&self, _file: &File) -> FMode {
            FMode::CAN_POLL
        }
    }
    static POLLABLE_FOPS: PollableFops = PollableFops;

    fn test_inode(ino: u64, mode: InodeMode, f_op: Option<&'static dyn FileOps>) -> InodeRef {
        let mut init = Inode::new(ino, mode, 0, 0, 0, Timespec::ZERO, None, &NULL_INODE_OPS);
        if let Some(op) = f_op {
            init = init.with_fop(op);
        }
        Inode::alloc(init).unwrap()
    }

    /// Default `FileOps` does not opt into `FMode::CAN_POLL` (Linux
    /// `file_can_poll`), while an explicit `f_mode` opt-in sets it on `File`.
    #[test]
    fn default_fops_cannot_poll_and_opt_in_sets_can_poll() {
        let inode = test_inode(1, InodeMode::regular(0o644), Some(&DEFAULT_FOPS));
        let dentry = DentryRef::new(Dentry::new_root(inode, alloc::sync::Weak::new())).unwrap();

        let default_file =
            File::try_alloc(dentry.clone(), None, flags::O_RDWR, &DEFAULT_FOPS).unwrap();
        assert!(!default_file.f_mode().contains(FMode::CAN_POLL));
        assert!(!default_file.can_poll());
        assert!(default_file.is_readable());
        assert!(default_file.is_writable());

        let poll_file = File::try_alloc(dentry, None, flags::O_RDONLY, &POLLABLE_FOPS).unwrap();
        assert!(poll_file.f_mode().contains(FMode::CAN_POLL));
        assert!(poll_file.can_poll());
        assert!(poll_file.is_readable());
        assert!(!poll_file.is_writable());
    }

    /// Per-inode `i_fop` dispatches directly without `sb.fs_type.file_ops`:
    /// custom `with_fop`, special-inode defaults, and `NO_OPEN_FOPS` fallback.
    #[test]
    fn inode_i_fop_dispatch_without_sb_file_ops() {
        let custom = test_inode(10, InodeMode::regular(0o644), Some(&POLLABLE_FOPS));
        assert!((custom.i_fop() as &dyn core::any::Any).is::<PollableFops>());

        let default_reg = test_inode(11, InodeMode::regular(0o644), None);
        assert!((default_reg.i_fop() as &dyn core::any::Any).is::<NoOpenFileOps>());

        let fifo = test_inode(12, InodeMode::fifo(0o600), None);
        assert!((fifo.i_fop() as &dyn core::any::Any).is::<crate::io::pipe::PipeFileOps>());

        let chr = test_inode(13, InodeMode::chardev(0o600), None);
        assert!((chr.i_fop() as &dyn core::any::Any).is::<CharDevFileOps>());

        let blk = test_inode(14, InodeMode::blockdev(0o600), None);
        assert!(
            (blk.i_fop() as &dyn core::any::Any)
                .is::<crate::fs::pageio::blkdev_ops::BlockFileOps>()
        );
    }

    /// `File::mapping_inode` returns the dentry inode by default and returns
    /// the `f_mapping` override cleanly without downcasting `File::private`.
    #[test]
    fn file_mapping_inode_uses_f_mapping_override() {
        let node_inode = test_inode(20, InodeMode::blockdev(0o600), None);
        let bdev_inode = test_inode(21, InodeMode::blockdev(0o600), None);
        let dentry = DentryRef::new(Dentry::new_root(
            node_inode.clone(),
            alloc::sync::Weak::new(),
        ))
        .unwrap();

        let file = File::try_alloc(dentry, None, flags::O_RDWR, &DEFAULT_FOPS).unwrap();
        assert!(InodeRef::ptr_eq(
            &file.mapping_inode().unwrap(),
            &node_inode
        ));

        file.set_mapping(bdev_inode.clone());
        assert!(InodeRef::ptr_eq(
            &file.mapping_inode().unwrap(),
            &bdev_inode
        ));
        assert!(InodeRef::ptr_eq(&file.get_inode().unwrap(), &node_inode));
    }

    /// `RwFlags::resolve` merges file-level `O_APPEND` with per-call
    /// `RWF_APPEND` / `RWF_NOAPPEND` and strips `NOAPPEND`.
    #[test]
    fn rw_flags_resolve_append_and_noappend() {
        assert!(RwFlags::resolve(RwFlags::APPEND, RwFlags::empty()).contains(RwFlags::APPEND));
        assert!(RwFlags::resolve(RwFlags::empty(), RwFlags::APPEND).contains(RwFlags::APPEND));
        let cleared = RwFlags::resolve(RwFlags::APPEND | RwFlags::DIRECT, RwFlags::NOAPPEND);
        assert!(!cleared.contains(RwFlags::APPEND));
        assert!(!cleared.contains(RwFlags::NOAPPEND));
        assert!(cleared.contains(RwFlags::DIRECT));
    }

    /// `CharDevFileOps` dispatches through `File.f_cdev` bound at open rather
    /// than querying `CHARDEV_REGISTRY`, so I/O continues to work even after
    /// the device is unregistered from the registry.
    #[test]
    fn chardev_file_ops_uses_bound_cdev_after_unregister() {
        use crate::chrdev::mem::NullCharDevice;
        use crate::fs::chardev::{DevId, register_chardev, unregister_chardev};

        let devt = DevId::new(240, 7);
        let dev: Arc<dyn CharDevice> = Arc::new(NullCharDevice);
        register_chardev(devt, dev.clone()).unwrap();

        let inode = Inode::alloc(Inode::new_device(
            30,
            InodeMode::chardev(0o666),
            0,
            0,
            devt,
            Timespec::ZERO,
            None,
            &NULL_INODE_OPS,
        ))
        .unwrap();
        let dentry = DentryRef::new(Dentry::new_root(inode, alloc::sync::Weak::new())).unwrap();

        let file = File::try_alloc_with(dentry, None, flags::O_RDWR, &CHAR_FILE_OPS, |f| {
            f.f_cdev = Some(dev);
            f.f_op.open(f)?;
            f.refresh_f_mode();
            Ok(())
        })
        .unwrap();

        // Unregister from the global registry; open file must still work via `f_cdev`.
        assert!(unregister_chardev(devt).is_some());
        assert!(file.cdev_as::<NullCharDevice>().is_some());
        assert!(file.f_op.positional(&file));
        let mut buf = [0u8; 4];
        let mut dst = IovDest::kernel(&mut buf);
        assert_eq!(
            file.f_op.read_iter(&file, &mut dst, None, RwFlags::empty()),
            Ok(0)
        );
        let mut src = IovSource::kernel(b"hello");
        assert_eq!(
            file.f_op
                .write_iter(&file, &mut src, None, RwFlags::empty()),
            Ok(5)
        );
    }

    /// Failed `try_alloc_with` init before `set_opened` must NOT invoke
    /// `FileOps::release`, whereas failure after `set_opened` (matching Linux
    /// `FMODE_OPENED` before `O_DIRECT` check) MUST invoke `release`.
    #[test]
    fn failed_open_respects_fmode_opened_for_release() {
        static RELEASES: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
        struct TrackReleaseOps;
        impl FileOps for TrackReleaseOps {
            fn release(&self, _file: &File) -> Result<(), KernelError> {
                RELEASES.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
        }
        static OPS: TrackReleaseOps = TrackReleaseOps;

        let inode = test_inode(31, InodeMode::regular(0o644), Some(&OPS));
        let dentry = DentryRef::new(Dentry::new_root(inode, alloc::sync::Weak::new())).unwrap();

        let before = RELEASES.load(Ordering::Relaxed);
        assert!(
            File::try_alloc_with(dentry.clone(), None, flags::O_RDONLY, &OPS, |_| {
                Err(KernelError::Busy)
            })
            .is_err()
        );
        assert_eq!(
            RELEASES.load(Ordering::Relaxed),
            before,
            "release must not run when open failed before FMode::OPENED"
        );

        assert!(
            File::try_alloc_with(dentry.clone(), None, flags::O_RDONLY, &OPS, |f| {
                f.set_opened();
                Err(KernelError::InvalidArgument)
            })
            .is_err()
        );
        assert_eq!(
            RELEASES.load(Ordering::Relaxed),
            before + 1,
            "release must run when failure occurs after FMode::OPENED"
        );

        let f = File::try_alloc(dentry, None, flags::O_RDONLY, &OPS).unwrap();
        assert!(f.f_mode().contains(FMode::OPENED));
        fput_close_sync(f);
        assert_eq!(RELEASES.load(Ordering::Relaxed), before + 2);
    }
}
