//! BPF file descriptor integration
//!
//! This module provides file descriptor support for BPF objects (maps and programs).
//! BPF objects are exposed as file descriptors to userspace, allowing them to be
//! managed with standard fd operations (close, dup, etc.).

use crate::util::kalloc::try_arc;
use alloc::sync::Arc;

use super::map::BpfMap;
use super::prog::BpfProg;
use crate::fs::file::{File, FileOps, flags};
use crate::fs::filesystems::anon_inodes::anon_inode_getfile;
use crate::io::poll::{POLLERR, PollTable};
use crate::task::Fd;
use crate::task::fdtable::fget;
use crate::util::error::KernelError;

// BPF Map File Operations

/// File operations for BPF maps
struct BpfMapFileOps;

static BPF_MAP_FOPS: BpfMapFileOps = BpfMapFileOps;

impl FileOps for BpfMapFileOps {
    fn seekable(&self, _file: &File) -> bool {
        false
    }

    fn positional(&self, _file: &File) -> bool {
        false
    }

    fn can_splice_read(&self, _file: &File) -> bool {
        false
    }

    fn can_splice_write(&self, _file: &File) -> bool {
        false
    }

    fn f_mode(&self, _file: &File) -> crate::fs::FMode {
        crate::fs::FMode::CAN_POLL
    }

    /// No map type here has a map_poll (ring buffers do): EPOLLERR
    /// (Linux bpf_map_poll)
    fn poll(&self, _file: &File, _pt: Option<&mut PollTable<'_>>) -> u16 {
        POLLERR
    }

    fn release(&self, _file: &File) -> Result<(), KernelError> {
        // Map is dropped when Arc refcount reaches 0
        Ok(())
    }
}

// BPF Program File Operations

/// A BPF program fd's private data
struct BpfProgFile {
    /// The underlying BPF program
    prog: Arc<BpfProg>,
    /// Program type
    prog_type: u32,
}

/// File operations for BPF programs
struct BpfProgFileOps;

static BPF_PROG_FOPS: BpfProgFileOps = BpfProgFileOps;

impl FileOps for BpfProgFileOps {
    fn seekable(&self, _file: &File) -> bool {
        false
    }

    fn positional(&self, _file: &File) -> bool {
        false
    }

    fn can_splice_read(&self, _file: &File) -> bool {
        false
    }

    fn can_splice_write(&self, _file: &File) -> bool {
        false
    }

    fn release(&self, _file: &File) -> Result<(), KernelError> {
        // Program is dropped when Arc refcount reaches 0
        Ok(())
    }
}

// File Descriptor Creation

/// Create a file descriptor for a BPF map (Linux `bpf_map_new_fd`: `O_CLOEXEC`).
pub fn create_bpf_map_fd(map: Arc<BpfMap>) -> Result<Fd, KernelError> {
    let file = anon_inode_getfile("bpf-map", &BPF_MAP_FOPS, map, flags::O_RDWR)?;

    crate::task::fdtable::fd_install(file, crate::task::FD_CLOEXEC)
}

/// Create a file descriptor for a BPF program (Linux `bpf_prog_new_fd`: `O_CLOEXEC`).
pub fn create_bpf_prog_fd(prog: Arc<BpfProg>, prog_type: u32) -> Result<Fd, KernelError> {
    let private = try_arc(BpfProgFile { prog, prog_type })?;

    let file = anon_inode_getfile("bpf-prog", &BPF_PROG_FOPS, private, flags::O_RDWR)?;

    crate::task::fdtable::fd_install(file, crate::task::FD_CLOEXEC)
}

// File Descriptor Extraction

/// Resolved BPF object behind a single `fget(fd)` lookup (capture-once for
/// `BPF_OBJ_GET_INFO_BY_FD`).
pub enum BpfFdObj {
    Map(Arc<BpfMap>),
    Prog(Arc<BpfProg>, u32),
}

/// Resolve a BPF map or program from `fd` in a single `fget` (`EBADF` if
/// closed, `EINVAL` if open fd is neither a BPF map nor a BPF program).
pub fn get_bpf_obj_from_fd(fd: Fd) -> Result<BpfFdObj, KernelError> {
    let file = fget(fd)?;

    if let Some(map) = file.private_arc::<BpfMap>() {
        return Ok(BpfFdObj::Map(map));
    }
    if let Some(p) = file.private_ref::<BpfProgFile>() {
        return Ok(BpfFdObj::Prog(Arc::clone(&p.prog), p.prog_type));
    }
    Err(KernelError::InvalidArgument)
}

/// Get a BPF map from a file descriptor (Linux `__bpf_map_get`:
/// `EBADF` if `fd` is not open, `EINVAL` if it is not a BPF map fd).
pub fn get_bpf_map_from_fd(fd: Fd) -> Result<Arc<BpfMap>, KernelError> {
    let file = fget(fd)?;

    file.private_arc::<BpfMap>()
        .ok_or(KernelError::InvalidArgument)
}

/// Get BPF program info from a file descriptor (Linux `bpf_prog_get_type_dev`:
/// `EBADF` if `fd` is not open, `EINVAL` if it is not a BPF program fd).
pub fn get_bpf_prog_info_from_fd(fd: Fd) -> Result<(Arc<BpfProg>, u32), KernelError> {
    let file = fget(fd)?;

    file.private_ref::<BpfProgFile>()
        .map(|p| (Arc::clone(&p.prog), p.prog_type))
        .ok_or(KernelError::InvalidArgument)
}
