//! `/proc/sys` and `/proc/sys/net` (Linux `fs/proc/proc_sysctl.c` with
//! `net/sysctl_net.c`'s `net_sysctl_root`).
//!
//! Global sysctls live in the PDE tree under `/proc/sys` and instantiate with
//! [`SYSCTL_FILE_IOPS`] / [`SYSCTL_FILE_FOPS`]. Network sysctls are per
//! namespace: `/proc/sys/net` resolves into the looking-up task's network
//! namespace, and every entry below it is bound to that namespace. A cached
//! dentry matches only lookups by a task in that namespace (`compare` ->
//! `sysctl_is_seen`), and becomes invalid once its namespace starts
//! unregistering.

use alloc::borrow::Cow;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use super::pde::emit_dots;
use super::{ProcInodeOps, ProcIops, ProcfsInodeData, set_data};
use crate::fs::KernelError;
use crate::fs::dentry::{Dentry, LookupBits};
use crate::fs::file::{DirContext, DirEntry, File, FileOps, RwFlags, WRITE_CHUNK};
use crate::fs::inode::{FileType, Found, Inode, InodeMode, InodeRef, current_time};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::fs::seq_file::copy_slice_at;
use crate::net::core::sysctl::{
    CtlRef, DevDir, NetCtlEntry, Sel, dev_dirs, dyn_registered, registered,
};
use crate::net::{NetNamespace, NetRef};
use crate::sysctl::{Entry, Perm};
use crate::task::Cred;

/// Base offset for dynamically allocated `/proc/sys/net/*` inodes, disjoint
/// from registered PDEs (`< 1 << 60`) and `pid_ino` (`1 << 62`).
const SYSCTL_NET_INO_BASE: u64 = 1 << 60;

/// Inode private data for `/proc/sys` files and `/proc/sys/net` directories.
pub enum SysctlData {
    /// A `/proc/sys` file (global or bound to a network namespace).
    File(Entry),
    /// A `/proc/sys/net` directory (`net: None` for the root `/proc/sys/net`).
    Dir {
        dir: Cow<'static, str>,
        net: Option<NetDir>,
        sel: Option<Sel>,
    },
}

impl SysctlData {
    /// Network namespace id for `d_compare` (Linux `proc_sys_compare`).
    pub(super) fn net_id(&self) -> Option<u64> {
        match self {
            Self::File(ctl) => ctl.ns_id(),
            Self::Dir { net, .. } => net.as_ref().map(|n| n.id),
        }
    }

    /// True once the entry's network namespace or device is tearing down.
    pub(super) fn unregistering(&self) -> bool {
        match self {
            Self::File(ctl) => ctl.unregistering(),
            Self::Dir {
                net: Some(n), sel, ..
            } => n.unregistering() || sel.as_ref().is_some_and(Sel::gone),
            Self::Dir { net: None, .. } => false,
        }
    }

    fn perm(&self) -> Perm {
        match self {
            Self::File(ctl) => ctl.perm(),
            Self::Dir { net: Some(_), .. } => Perm::with_cap(0o555, crate::task::CAP_NET_ADMIN),
            Self::Dir { net: None, .. } => Perm::global(0o555),
        }
    }
}

/// The network namespace a `/proc/sys/net` directory belongs to.
#[derive(Clone)]
pub struct NetDir {
    net: Weak<NetNamespace>,
    pub id: u64,
    set: Arc<crate::net::core::sysctl::SysctlSet>,
}

impl NetDir {
    fn of(net: &Arc<NetNamespace>) -> Self {
        Self {
            net: Arc::downgrade(net),
            id: net.id,
            set: net.sysctls.clone(),
        }
    }

    /// Pin the namespace, or `ENOENT` once it is unregistering.
    fn grab(&self) -> Result<NetRef, KernelError> {
        if self.unregistering() {
            return Err(KernelError::NotFound);
        }
        self.net
            .upgrade()
            .and_then(|n| n.maybe_get())
            .ok_or(KernelError::NotFound)
    }

    /// The namespace's teardown started (flag read, no reference taken).
    pub fn unregistering(&self) -> bool {
        self.set.unregistering()
    }
}

/// Linux `proc_sys_permission`: a `/proc/sys` file is never executable, then
/// `sysctl_perm` (no capability override of the mode). Lock-free and RCU-safe.
fn sysctl_permission(
    inode: crate::fs::inode::PermInode<'_>,
    cred: &Cred,
    mask: u32,
) -> Result<(), KernelError> {
    let Some(ProcfsInodeData::Sysctl(s)) = inode.data::<ProcfsInodeData>() else {
        return Err(if inode.is_rcu() {
            KernelError::NoChild
        } else {
            KernelError::Io
        });
    };
    if mask & crate::fs::MAY_EXEC != 0 && inode.mode().is_file() {
        return Err(KernelError::PermissionDenied);
    }
    crate::sysctl::permission(s.perm(), cred, mask)
}

/// An entry of a sysctl directory.
#[derive(Clone)]
enum Child {
    File(CtlRef),
    /// A subdirectory, by its path below `/proc/sys`.
    Dir(Cow<'static, str>),
    /// One name of a per-device directory (`all`, `default`, or a device).
    DevDir(&'static DevDir, Sel),
}

fn dev_dir(path: &str) -> Option<&'static DevDir> {
    dev_dirs().find(|d| d.path == path)
}

fn dev_files(dir: &str, sel: &Sel) -> BTreeMap<String, Child> {
    let mut m = BTreeMap::new();
    let Some(d) = dev_dir(dir) else {
        return m;
    };
    let dflt = matches!(sel, Sel::Default);
    for c in d.ctls.iter().filter(|c| dflt || !c.default_only) {
        m.insert(
            String::from(c.name),
            Child::File(CtlRef::Dev(c, sel.clone())),
        );
    }
    m
}

fn children(net: Option<&NetNamespace>, dir: &str, sel: Option<&Sel>) -> BTreeMap<String, Child> {
    if let Some(sel) = sel {
        return dev_files(dir, sel);
    }
    let mut m = BTreeMap::new();
    let paths = registered(net)
        .map(|c| (c.path, Some(c)))
        .chain(dev_dirs().map(|d| (d.path, None)));
    for (path, ctl) in paths {
        let Some(rest) = path.strip_prefix(dir).and_then(|r| r.strip_prefix('/')) else {
            continue;
        };
        let child = match (rest.split_once('/'), ctl) {
            (None, Some(c)) => (rest, Child::File(CtlRef::Net(c))),
            (split, _) => {
                let name = split.map_or(rest, |(n, _)| n);
                (
                    name,
                    Child::Dir(Cow::Borrowed(&path[..dir.len() + 1 + name.len()])),
                )
            }
        };
        m.entry(String::from(child.0)).or_insert(child.1);
    }
    for dyn_ctl in dyn_registered() {
        let Some(rest) = dyn_ctl
            .path
            .strip_prefix(dir)
            .and_then(|r| r.strip_prefix('/'))
        else {
            continue;
        };
        match rest.split_once('/') {
            None => {
                m.entry(String::from(rest))
                    .or_insert(Child::File(CtlRef::Dyn(dyn_ctl)));
            }
            Some((name, _)) => {
                let sub = String::from(&dyn_ctl.path[..dir.len() + 1 + name.len()]);
                m.entry(String::from(name))
                    .or_insert(Child::Dir(Cow::Owned(sub)));
            }
        }
    }
    if let (Some(net), Some(d)) = (net, dev_dir(dir)) {
        dev_names(net, d, &mut m);
    }
    m
}

fn dev_names(net: &NetNamespace, d: &'static DevDir, m: &mut BTreeMap<String, Child>) {
    for &(name, all) in (d.fixed)(net) {
        let sel = if all { Sel::All } else { Sel::Default };
        m.insert(String::from(name), Child::DevDir(d, sel));
    }
    for dev in net.devices() {
        let Some(reg) = (d.dev_reg)(&dev) else {
            continue;
        };
        let name = reg.name.clone();
        let sel = Sel::Dev {
            dev: Arc::downgrade(&dev),
            reg,
        };
        m.entry(name).or_insert(Child::DevDir(d, sel));
    }
}

fn current_net_id() -> u64 {
    crate::task::current::current()
        .nsproxy()
        .map_or_else(|| crate::net::init_net().id, |p| p.net_ns.id)
}

fn lookup_entry(
    parent: &Inode,
    dir: &str,
    net: Option<&NetDir>,
    sel: Option<&Sel>,
    name: &str,
) -> Result<InodeRef, KernelError> {
    let (net, nd) = match net {
        None => {
            if !matches!(children(None, dir, None).get(name), Some(Child::Dir(_))) {
                return Err(KernelError::NotFound);
            }
            let n = crate::net::current_net_ns();
            let nd = NetDir::of(n.passive());
            (n, nd)
        }
        Some(nd) => (nd.grab()?, nd.clone()),
    };
    if sel.is_some_and(Sel::gone) {
        return Err(KernelError::NotFound);
    }
    let child = children(Some(&net), dir, sel)
        .remove(name)
        .ok_or(KernelError::NotFound)?;
    make_inode(parent, &net, nd, child)
}

fn make_inode(
    parent: &Inode,
    net: &NetRef,
    nd: NetDir,
    child: Child,
) -> Result<InodeRef, KernelError> {
    let sb = parent.superblock().ok_or(KernelError::Io)?;
    let ino = SYSCTL_NET_INO_BASE + sb.alloc_ino();
    let inode = match child {
        Child::File(ctl) => {
            let i = Inode::alloc(
                Inode::new(
                    ino,
                    InodeMode::regular(ctl.mode_in(net)),
                    0,
                    0,
                    0,
                    current_time(),
                    Some(sb),
                    &SYSCTL_FILE_IOPS,
                )
                .with_fop(&SYSCTL_FILE_FOPS),
            )?;
            set_data(
                &i,
                ProcfsInodeData::Sysctl(SysctlData::File(NetCtlEntry::entry(ctl, net.passive())?)),
            )?;
            i
        }
        Child::Dir(path) => {
            let i = Inode::alloc(
                Inode::new(
                    ino,
                    InodeMode::directory(0o555),
                    0,
                    0,
                    0,
                    current_time(),
                    Some(sb),
                    &SYSCTL_DIR_IOPS,
                )
                .with_fop(&SYSCTL_DIR_FOPS),
            )?;
            set_data(
                &i,
                ProcfsInodeData::Sysctl(SysctlData::Dir {
                    dir: path,
                    net: Some(nd),
                    sel: None,
                }),
            )?;
            i
        }
        Child::DevDir(d, sel) => {
            let i = Inode::alloc(
                Inode::new(
                    ino,
                    InodeMode::directory(0o555),
                    0,
                    0,
                    0,
                    current_time(),
                    Some(sb),
                    &SYSCTL_DIR_IOPS,
                )
                .with_fop(&SYSCTL_DIR_FOPS),
            )?;
            set_data(
                &i,
                ProcfsInodeData::Sysctl(SysctlData::Dir {
                    dir: Cow::Borrowed(d.path),
                    net: Some(nd),
                    sel: Some(sel),
                }),
            )?;
            i
        }
    };
    if let Some(uid) = net.user_ns.to_kuid(0) {
        inode.set_uid(uid);
    }
    if let Some(gid) = net.user_ns.to_kgid(0) {
        inode.set_gid(gid);
    }
    Ok(inode)
}

fn fill_cache(
    file: &File,
    inode: &Inode,
    dir: &str,
    net: Option<&NetDir>,
    sel: Option<&Sel>,
    name: &str,
) -> Result<Option<(u64, FileType)>, KernelError> {
    let parent = &file.dentry;
    let child = match parent.lookup_child(name.as_bytes()) {
        Some(c) if !c.is_negative() => c,
        _ => {
            let Ok(i) = lookup_entry(inode, dir, net, sel, name) else {
                return Ok(None);
            };
            let d = Dentry::prealloc(parent, name.as_bytes())?;
            Dentry::add(parent, d, Some(i))
        }
    };
    Ok(child.get_inode().map(|i| {
        let t = i.mode().file_type().unwrap_or(FileType::Regular);
        (i.ino, t)
    }))
}

/// procfs's `d_compare` (Linux `proc_sys_compare`): a cached child of a
/// namespace's sysctl tree matches only lookups by a task in that namespace.
pub(super) fn compare(c: &Dentry, stored: &[u8], name: &[u8]) -> bool {
    if stored != name {
        return false;
    }
    let g = crate::sync::rcu::read_lock();
    let Some(inode) = c.d_inode_rcu(&g) else {
        return false;
    };
    let net = inode
        .data::<ProcfsInodeData>()
        .and_then(ProcfsInodeData::net_id);
    net.is_none_or(|id| id == current_net_id())
}

// Sysctl InodeOps and FileOps

/// Inode operations for `/proc/sys/net` directories.
pub(super) struct SysctlDirIops;

impl ProcInodeOps for SysctlDirIops {
    fn lookup(&self, dir: &Inode, name: &[u8], _flags: LookupBits) -> Result<Found, KernelError> {
        let name = core::str::from_utf8(name).map_err(|_| KernelError::NotFound)?;
        let Some(ProcfsInodeData::Sysctl(SysctlData::Dir {
            dir: path,
            net,
            sel,
        })) = dir.data::<ProcfsInodeData>()
        else {
            return Err(KernelError::Io);
        };
        Ok(Found::positive(lookup_entry(
            dir,
            path,
            net.as_ref(),
            sel.as_ref(),
            name,
        )?))
    }

    fn permission(
        &self,
        inode: crate::fs::inode::PermInode<'_>,
        cred: &Cred,
        mask: u32,
    ) -> Result<(), KernelError> {
        sysctl_permission(inode, cred, mask)
    }
}

pub(super) static SYSCTL_DIR_IOPS: ProcIops<SysctlDirIops> = ProcIops(SysctlDirIops);

/// File operations for `/proc/sys/net` directories.
pub(super) struct SysctlDirFops;

impl FileOps for SysctlDirFops {
    fn readdir(&self, file: &File, ctx: &mut DirContext<'_>) -> Result<(), KernelError> {
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;
        let Some(ProcfsInodeData::Sysctl(SysctlData::Dir {
            dir: path,
            net,
            sel,
        })) = inode.data::<ProcfsInodeData>()
        else {
            return Err(KernelError::NotDirectory);
        };
        if !emit_dots(file, &inode, ctx) {
            return Ok(());
        }
        let names: Vec<String> = match net {
            None => children(None, path, None).into_keys().collect(),
            Some(nd) => children(Some(&*nd.grab()?), path, sel.as_ref())
                .into_keys()
                .collect(),
        };
        for name in names {
            let Some((ino, file_type)) =
                fill_cache(file, &inode, path, net.as_ref(), sel.as_ref(), &name)?
            else {
                continue;
            };
            let e = DirEntry {
                ino,
                file_type,
                name: Vec::from(name.as_bytes()),
            };
            if !ctx.emit(e) {
                break;
            }
        }
        Ok(())
    }
}

pub(super) static SYSCTL_DIR_FOPS: SysctlDirFops = SysctlDirFops;

/// Inode operations for `/proc/sys` files (global and per-netns).
pub(super) struct SysctlFileIops;

impl ProcInodeOps for SysctlFileIops {
    fn permission(
        &self,
        inode: crate::fs::inode::PermInode<'_>,
        cred: &Cred,
        mask: u32,
    ) -> Result<(), KernelError> {
        sysctl_permission(inode, cred, mask)
    }
}

pub(super) static SYSCTL_FILE_IOPS: ProcIops<SysctlFileIops> = ProcIops(SysctlFileIops);

/// File operations for `/proc/sys` files (global and per-netns).
pub(super) struct SysctlFileFops;

impl FileOps for SysctlFileFops {
    fn f_mode(&self, _file: &File) -> crate::fs::FMode {
        crate::fs::FMode::CAN_POLL
    }

    fn open(&self, file: &File) -> Result<(), KernelError> {
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;
        let Some(ProcfsInodeData::Sysctl(SysctlData::File(ctl))) = inode.data::<ProcfsInodeData>()
        else {
            return Err(KernelError::Io);
        };
        crate::sysctl::open(ctl)
    }

    fn read_iter(
        &self,
        file: &File,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        rw: RwFlags,
    ) -> Result<usize, KernelError> {
        if rw.nowait() {
            return Err(KernelError::OperationNotSupported);
        }
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;
        let Some(ProcfsInodeData::Sysctl(SysctlData::File(ctl))) = inode.data::<ProcfsInodeData>()
        else {
            return Err(KernelError::Io);
        };
        file.with_pos(at, |pos| {
            crate::sysctl::call_check(ctl, false)?;
            if *pos != 0 && !ctl.is_text() {
                return Ok(0);
            }
            let content = crate::sysctl::read(ctl)?;
            let n = copy_slice_at(&content, to, *pos)?;
            *pos += n as u64;
            Ok(n)
        })
    }

    fn write_iter(
        &self,
        file: &File,
        from: &mut IovSource<'_>,
        at: Option<u64>,
        rw: RwFlags,
    ) -> Result<usize, KernelError> {
        if rw.nowait() {
            return Err(KernelError::OperationNotSupported);
        }
        if from.is_empty() {
            return Ok(0);
        }
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;
        let Some(ProcfsInodeData::Sysctl(SysctlData::File(ctl))) = inode.data::<ProcfsInodeData>()
        else {
            return Err(KernelError::Io);
        };
        crate::sysctl::call_check(ctl, true)?;
        let mut buf = crate::util::kmem::try_vec(from.len().min(WRITE_CHUNK), 0u8)?;
        from.copy_from_full(&mut buf)?;
        file.with_pos(at, |pos| {
            let n = crate::sysctl::write(ctl, &buf, *pos)?;
            *pos += n as u64;
            Ok(n)
        })
    }
}

pub(super) static SYSCTL_FILE_FOPS: SysctlFileFops = SysctlFileFops;
