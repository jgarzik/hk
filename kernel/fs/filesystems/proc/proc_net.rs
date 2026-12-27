//! `/proc/<pid>/net` and `/proc/<pid>/task/<tid>/net` (Linux `fs/proc/proc_net.c`).
//!
//! Each shows the network namespace of the task whose directory it is
//! (Linux `get_proc_task_net`: the task's `nsproxy`, under `task_lock`);
//! `/proc/net` is the symlink `"self/net"`. A file found there is bound to
//! that namespace and never stays cached (`d_revalidate` returns `false`),
//! so a walk after `setns` finds the new namespace; an open pins the
//! namespace while it is alive (`maybe_get`, else `ENXIO`) and every read
//! generates from it via [`SeqFile`].

use alloc::sync::Arc;
use alloc::vec::Vec;

use super::pde::emit_dots;
use super::{ProcPid, ProcfsInodeData, pid, pid_ino, proc_setattr, set_data, task_nsproxy};
use crate::fs::KernelError;
use crate::fs::dentry::LookupBits;
use crate::fs::file::{DirContext, DirEntry, File, FileOps, RwFlags};
use crate::fs::inode::{
    FileType, Found, Iattr, Inode, InodeMode, InodeOps, InodeRef, current_time,
};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::fs::seq_file::{SeqBuf, SeqFile, try_generate};
use crate::net::{NetNamespace, NetRef};
use crate::task::tasklist::TaskRef;
use crate::util::kalloc::try_arc;

/// A `/proc/<pid>/net` file's content generator for a network namespace.
pub type NetGen = fn(&NetNamespace, &mut SeqBuf) -> Result<(), KernelError>;

/// The files of a `/proc/<pid>/net` directory (read-only).
const NET_FILES: [(&str, NetGen); 21] = [
    ("arp", crate::net::inet::arp::proc_net_arp),
    ("dev", crate::net::proc::proc_net_dev),
    ("fib_trie", crate::net::proc::proc_net_fib_trie),
    ("fib_triestat", crate::net::proc::proc_net_fib_triestat),
    ("icmp", crate::net::inet::ping::proc_net_icmp),
    ("if_inet6", crate::net::inet6::proc::proc_net_if_inet6),
    ("ipv6_route", crate::net::inet6::proc::proc_net_ipv6_route),
    ("netstat", crate::net::proc::proc_net_netstat),
    ("packet", crate::net::packet::proc_net_packet),
    ("raw", crate::net::inet::raw::proc_net_raw),
    ("raw6", crate::net::inet::raw::proc_net_raw6),
    ("route", crate::net::proc::proc_net_route),
    ("snmp", crate::net::proc::proc_net_snmp),
    ("snmp6", crate::net::inet6::proc::proc_net_snmp6),
    ("sockstat", crate::net::proc::proc_net_sockstat),
    ("sockstat6", crate::net::inet6::proc::proc_net_sockstat6),
    ("tcp", crate::net::tcp::info::proc_net_tcp),
    ("tcp6", crate::net::tcp::info::proc_net_tcp6),
    ("udp", crate::net::udp::proc_net_udp),
    ("udp6", crate::net::udp::proc_net_udp6),
    ("unix", crate::net::unix::proc_net_unix),
];

/// Inode slot of `/proc/<pid>/net`, and base slot of its files.
pub(super) const NET_DIR_INO: u32 = 130;
const NET_FILE_INO: u64 = 131;

/// Task `t`'s network namespace (Linux `get_proc_task_net`).
fn task_net(t: &TaskRef) -> Option<Arc<NetNamespace>> {
    task_nsproxy(t).map(|ns| Arc::clone(ns.net_ns.passive()))
}

fn dir_pid(inode: &Inode) -> Option<&ProcPid> {
    inode.data::<ProcfsInodeData>()?.pid_ref()
}

/// Per-open state for a `/proc/<pid>/net/*` file: active netns ref + [`SeqFile`].
struct NetOpen {
    net: NetRef,
    seq: SeqFile,
}

/// Inode operations for `/proc/<pid>/net`.
pub(super) struct NetDirIops;

impl InodeOps for NetDirIops {
    fn lookup(&self, dir: &Inode, name: &[u8], _flags: LookupBits) -> Result<Found, KernelError> {
        let name = core::str::from_utf8(name).map_err(|_| KernelError::NotFound)?;
        let p = dir_pid(dir).ok_or(KernelError::Io)?;
        let t = p.task().ok_or(KernelError::NotFound)?;
        let net = task_net(&t).ok_or(KernelError::NotFound)?;
        let (i, &(_, generator)) = NET_FILES
            .iter()
            .enumerate()
            .find(|(_, (n, _))| *n == name)
            .ok_or(KernelError::NotFound)?;
        let sb = dir.superblock().ok_or(KernelError::Io)?;
        let inode = Inode::alloc(
            Inode::new(
                pid_ino(t.tid(), NET_FILE_INO + i as u64),
                InodeMode::regular(0o444),
                0,
                0,
                0,
                current_time(),
                Some(sb),
                &NET_FILE_IOPS,
            )
            .with_fop(&NET_FILE_FOPS),
        )?;
        set_data(&inode, ProcfsInodeData::NetFile { net, generator })?;
        pid::pid_update_inode(&inode);
        Ok(Found::positive(inode))
    }

    fn setattr(&self, inode: &InodeRef, attr: &Iattr) -> Result<(), KernelError> {
        proc_setattr(inode, attr)
    }
}

pub(super) static NET_DIR_IOPS: NetDirIops = NetDirIops;

/// File operations for `/proc/<pid>/net`.
pub(super) struct NetDirFops;

impl FileOps for NetDirFops {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    fn read_iter(
        &self,
        _file: &File,
        _to: &mut IovDest<'_>,
        _at: Option<u64>,
        _rw: RwFlags,
    ) -> Result<usize, KernelError> {
        Err(KernelError::IsDirectory)
    }

    fn readdir(&self, file: &File, ctx: &mut DirContext<'_>) -> Result<(), KernelError> {
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;
        let p = dir_pid(&inode).ok_or(KernelError::NotDirectory)?;
        let t = p.task().ok_or(KernelError::NotFound)?;
        if !emit_dots(file, &inode, ctx) {
            return Ok(());
        }
        if task_net(&t).is_none() {
            return Err(KernelError::InvalidArgument);
        }
        for (i, (name, _)) in NET_FILES.iter().enumerate() {
            let e = DirEntry {
                ino: pid_ino(t.tid(), NET_FILE_INO + i as u64),
                file_type: FileType::Regular,
                name: Vec::from(name.as_bytes()),
            };
            if !ctx.emit(e) {
                break;
            }
        }
        Ok(())
    }
}

pub(super) static NET_DIR_FOPS: NetDirFops = NetDirFops;

/// Inode operations for `/proc/<pid>/net/*` files.
struct NetFileIops;

impl InodeOps for NetFileIops {
    fn lookup(&self, _dir: &Inode, _name: &[u8], _flags: LookupBits) -> Result<Found, KernelError> {
        Err(KernelError::NotDirectory)
    }

    fn setattr(&self, inode: &InodeRef, attr: &Iattr) -> Result<(), KernelError> {
        proc_setattr(inode, attr)
    }
}

static NET_FILE_IOPS: NetFileIops = NetFileIops;

/// File operations for `/proc/<pid>/net/*` files.
struct NetFileFops;

impl FileOps for NetFileFops {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    /// PDE/net files fail `mmap` with `EIO` (Linux `pde_mmap`).
    fn mmap(
        &self,
        _file: &File,
        _req: &crate::fs::MmapReq,
    ) -> Result<crate::fs::MmapSpec, KernelError> {
        Err(KernelError::Io)
    }

    fn f_mode(&self, _file: &File) -> crate::fs::FMode {
        crate::fs::FMode::CAN_POLL
    }

    fn open(&self, file: &File) -> Result<(), KernelError> {
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;
        let Some(ProcfsInodeData::NetFile { net, .. }) = inode.data::<ProcfsInodeData>() else {
            return Err(KernelError::Io);
        };
        // Pin the network namespace while the file is open (Linux `seq_open_net`: `ENXIO`).
        let active = net.maybe_get().ok_or(KernelError::NoDeviceOrAddress)?;
        let open = try_arc(NetOpen {
            net: active,
            seq: SeqFile::new(),
        })?;
        file.private.call_once(|| open);
        Ok(())
    }

    fn read_iter(
        &self,
        file: &File,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        rw: RwFlags,
    ) -> Result<usize, KernelError> {
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;
        let Some(ProcfsInodeData::NetFile { generator, .. }) = inode.data::<ProcfsInodeData>()
        else {
            return Err(KernelError::Io);
        };
        let open = file
            .private_arc::<NetOpen>()
            .ok_or(KernelError::NoDeviceOrAddress)?;
        open.seq.read_iter(file, to, at, rw, || {
            try_generate(|m| generator(&open.net, m))
        })
    }

    fn write_iter(
        &self,
        _file: &File,
        from: &mut IovSource<'_>,
        _at: Option<u64>,
        rw: RwFlags,
    ) -> Result<usize, KernelError> {
        if rw.nowait() {
            return Err(KernelError::OperationNotSupported);
        }
        if from.is_empty() {
            return Ok(0);
        }
        Err(KernelError::Io)
    }
}

static NET_FILE_FOPS: NetFileFops = NetFileFops;
