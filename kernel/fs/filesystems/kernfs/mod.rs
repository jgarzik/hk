//! kernfs: the in-memory tree behind sysfs (Linux fs/kernfs)
//!
//! A `KNode` is a directory, a text or binary attribute, or a symlink. Nodes live
//! independently of any mount: subsystems build the tree from early
//! boot on, and each sysfs mount shows it through `vfs.rs`, which makes
//! inodes on lookup.
//!
//! Children are kept in (hash, namespace, name) order (Linux
//! kernfs_name_hash): the hash is the readdir position, so a directory
//! listing resumes correctly while entries come and go. A node tagged
//! with a network namespace (nonzero `ns`: net devices and their class
//! links) is seen only through mounts of that namespace; one name may
//! exist once per namespace (Linux KERNFS_NS).
//!
//! Attribute show/store and a binary attribute's open hook run under an
//! active reference (Linux
//! kernfs_get_active), never under a tree lock. Removal deactivates the
//! whole subtree first, waits for in-flight operations to drain (Linux
//! kernfs_drain), then drops the attributes' operations (a node kept by
//! a stale dentry or open file no longer pins the object behind them,
//! as Linux kernfs nodes do not pin their kobject) and unlinks it;
//! operations on files opened before fail with ENODEV.
//!
//! ## Locking
//!
//! - `KERNFS_RWSEM` (sleeping `RwSem`, Linux kernfs_rwsem): held for
//!   write while adding, removing or renaming nodes, for read while
//!   building a symlink target path. Never held across show/store.
//! - `KNode.children` (sleeping `RwSem`; Linux keeps the children's
//!   rbtree under kernfs_rwsem): taken alone for lookups and listings,
//!   or under `KERNFS_RWSEM` for changes; thread context only.
//! - `KNode.parent` and `KNode.name` (spin `SpinRwLock`, leaf): written only
//!   under `KERNFS_RWSEM` (write) when linked, unlinked, or renamed. `KNode.ns`
//!   is an `AtomicU64` updated under `KERNFS_RWSEM` (write) on `rename_ns`.
//! - `AttrNode.ops` (spin `SpinRwLock`, leaf): read to clone the operations
//!   under an active reference; cleared once, after the drain.
//! - `KNode.active`: incremented lock-free by `get_active` (CAS, refused
//!   once negative); the deactivation bias is added only under the
//!   rwsem (write), once per node. Drain waits on `KNode.drain` with no
//!   lock held, woken when the count reaches the bias.

pub mod sysfs;
pub mod vfs;

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering};

use crate::fs::seq_file::SeqBuf;
use crate::sync::RwSem;
use crate::sync::SpinRwLock;
use crate::sync::waitqueue::WaitQueue;
use crate::util::error::KernelError;
use crate::util::hash::hash_64;
use crate::util::kalloc::{arc_nofail, try_arc};

/// Serializes changes to the tree's shape
static KERNFS_RWSEM: RwSem<()> = RwSem::new(());

/// Largest show() output and store() input (Linux PAGE_SIZE)
pub const ATTR_MAX: usize = crate::mm::PAGE_SIZE as usize;

/// Active count bias of a deactivated node (Linux KN_DEACTIVATED_BIAS)
const DEACTIVATED: i32 = i32::MIN / 2;

/// Next inode number (Linux kernfs IDR; 1 is the root)
static NEXT_INO: AtomicU64 = AtomicU64::new(1);

/// A text attribute (Linux sysfs_ops show/store)
pub trait Attr: Send + Sync {
    /// Produce the whole value (at most [`Attr::max_show_len`] bytes are kept,
    /// unbounded when `None`); run again with a larger buffer if a write did
    /// not fit
    fn show(&self, out: &mut SeqBuf) -> Result<(), KernelError>;

    /// Consume one write: bytes accepted
    fn store(&self, data: &[u8]) -> Result<usize, KernelError> {
        let _ = data;
        Err(KernelError::Io)
    }

    /// Consume one write with access to the owning `KNode` (for callbacks that
    /// must break active protection before acquiring a subsystem lock such as
    /// `CGROUP_MUTEX`, matching Linux `cgroup_kn_lock_live`). Defaults to
    /// [`Attr::store`].
    fn store_node(&self, _kn: &KNode, data: &[u8]) -> Result<usize, KernelError> {
        self.store(data)
    }

    /// The longest write the file takes, whole or not at all (Linux
    /// kernfs_ops.atomic_write_len: E2BIG past it); 0 for a file whose
    /// longer writes are cut to `ATTR_MAX` and reported short (sysfs)
    fn atomic_write_len(&self) -> usize {
        0
    }

    /// Largest `show()` output kept (Linux `sysfs_kf_seq_show` caps sysfs
    /// attributes at `ATTR_MAX - 1`; `None` for unbounded seq_files such as
    /// cgroup control files, Linux `cgroup_seqfile_show`).
    fn max_show_len(&self) -> Option<usize> {
        Some(ATTR_MAX - 1)
    }
}

/// Syscall operations on a kernfs hierarchy (Linux `struct kernfs_syscall_ops`).
///
/// Attached to a [`KernfsRoot`]: sysfs has none (`mkdir`/`rmdir` return
/// `EPERM`), while cgroup2 provides `mkdir`/`rmdir` (and option handling).
pub trait SyscallOps: Send + Sync {
    /// Create a child directory under `parent` (Linux `mkdir`).
    fn mkdir(&self, parent: &Arc<KNode>, name: &[u8], mode: u16) -> Result<(), KernelError> {
        let _ = (parent, name, mode);
        Err(KernelError::NotPermitted)
    }

    /// Remove directory `kn` (Linux `rmdir`). Called with an active reference
    /// held on `kn`; implementations that call `kn.remove()` must break active
    /// protection first.
    fn rmdir(&self, kn: &Arc<KNode>) -> Result<(), KernelError> {
        let _ = kn;
        Err(KernelError::NotPermitted)
    }

    /// Show filesystem mount options in `/proc/mounts` (Linux `show_options`).
    fn show_options(&self, sb: &crate::fs::superblock::SuperBlock, out: &mut Vec<u8>) {
        let _ = (sb, out);
    }

    /// Reconfigure mount options on remount (Linux `remount_fs`).
    fn remount(
        &self,
        sb: &crate::fs::superblock::SuperBlock,
        ro: bool,
        data: &[u8],
    ) -> Result<(), KernelError> {
        let _ = (sb, ro, data);
        Ok(())
    }
}

/// Root of a kernfs hierarchy (Linux `struct kernfs_root`).
pub struct KernfsRoot {
    /// Root directory node of this hierarchy.
    pub kn: Arc<KNode>,
    /// Optional syscall operations (`mkdir`, `rmdir`, `show_options`, `remount`).
    pub syscall_ops: Option<&'static dyn SyscallOps>,
}

impl KernfsRoot {
    /// Create a new kernfs hierarchy root (boot-time infallible).
    pub fn new(syscall_ops: Option<&'static dyn SyscallOps>) -> Arc<Self> {
        arc_nofail(Self {
            kn: KNode::new_root(),
            syscall_ops,
        })
    }

    /// Create a new kernfs hierarchy root with private data attached to its
    /// root `KNode` (Linux `kernfs_create_root` with `priv`, boot-time
    /// infallible).
    pub fn new_with_priv(
        syscall_ops: Option<&'static dyn SyscallOps>,
        priv_data: Arc<dyn core::any::Any + Send + Sync>,
    ) -> Arc<Self> {
        arc_nofail(Self {
            kn: KNode::new_root_priv(priv_data),
            syscall_ops,
        })
    }
}

/// A binary attribute (Linux bin_attribute): raw reads and writes at an
/// offset below `size` (any offset if 0), no show() buffering
pub trait BinAttr: Send + Sync {
    /// st_size; 0: no limit (Linux sysfs_kf_bin_read)
    fn size(&self) -> u64;

    fn read(&self, off: u64, buf: &mut [u8]) -> Result<usize, KernelError>;

    fn write(&self, off: u64, data: &[u8]) -> Result<usize, KernelError> {
        let _ = (off, data);
        Err(KernelError::Io)
    }

    /// An open of the file (Linux kernfs_ops->open), under an active
    /// reference: `writable` for an open for writing, `flags` its
    /// open(2) flags (O_TRUNC still set)
    fn open(&self, writable: bool, flags: u32) -> Result<(), KernelError> {
        let _ = (writable, flags);
        Ok(())
    }
}

/// Read-only attribute from a closure
struct ShowFn<F>(F);

impl<F: Fn(&mut SeqBuf) + Send + Sync> Attr for ShowFn<F> {
    fn show(&self, out: &mut SeqBuf) -> Result<(), KernelError> {
        (self.0)(out);
        Ok(())
    }
}

/// Read-only attribute showing `f()`
pub fn show(f: impl Fn(&mut SeqBuf) + Send + Sync + 'static) -> Arc<dyn Attr> {
    arc_nofail(ShowFn(f))
}

/// An attribute node's state
pub struct AttrNode {
    /// None once the node is removed
    ops: SpinRwLock<Option<Arc<dyn Attr>>>,
    /// Bumped by `notify` (Linux kernfs_open_node.event)
    event: AtomicU32,
    /// Pollers of `event`
    poll: WaitQueue,
}

impl AttrNode {
    /// The operations, while the node is not removed (call under an
    /// active reference)
    pub fn ops(&self) -> Option<Arc<dyn Attr>> {
        self.ops.read().clone()
    }
}

/// A binary attribute node's operations (Linux kernfs_ops of a bin
/// attribute): revoked at removal, so a node a dentry or open file
/// keeps holds no device object
pub struct BinNode {
    /// None once the node is removed
    ops: SpinRwLock<Option<Arc<dyn BinAttr>>>,
}

impl BinNode {
    /// The operations, while the node is not removed
    pub fn ops(&self) -> Option<Arc<dyn BinAttr>> {
        self.ops.read().clone()
    }
}

/// A child's key: (name hash, namespace tag, name)
type Key = (u32, u64, Vec<u8>);

/// A directory's entries by key
pub type Children = RwSem<BTreeMap<Key, Arc<KNode>>>;

pub enum Kind {
    Dir(Children),
    Attr(AttrNode),
    Bin(BinNode),
    /// Symlink to a node (Linux holds a reference; a link outliving its
    /// target reads as ENOENT)
    Link(Weak<KNode>),
}

/// Attributes set on a node by chmod, chown or utimes (Linux struct
/// kernfs_iattrs), as the VFS's [`crate::fs::inode::Iattr`]: every
/// inode made for the node starts from them.
pub use crate::fs::inode::Iattr;

/// A kernfs node (Linux struct kernfs_node)
pub struct KNode {
    /// Node name; written only under `KERNFS_RWSEM` (write) on `rename_ns`.
    /// Stored as `Arc<[u8]>` so readers clone the handle under the spin lock
    /// without allocating.
    name: SpinRwLock<Arc<[u8]>>,
    parent: SpinRwLock<Weak<KNode>>,
    /// Permission bits
    pub mode: u16,
    pub ino: u64,
    /// Namespace tag (0: untagged, visible in every mount); updated only under
    /// `KERNFS_RWSEM` (write) on `rename_ns`
    ns: AtomicU64,
    pub kind: Kind,
    /// A permanently empty directory, something mounts on (Linux
    /// KERNFS_EMPTY_DIR): nothing is added under it
    pub empty: bool,
    /// In-flight operations, plus `DEACTIVATED` once removal starts
    active: AtomicI32,
    /// Removal waits here for `active` to drain
    drain: WaitQueue,
    /// What chmod/chown/utimes set (None: the defaults)
    pub iattr: crate::sync::Spinlock<Option<Iattr>>,
    /// A directory's revision (Linux kernfs_node dir.rev): bumped as a
    /// child is linked or unlinked (kernfs_inc_rev), under
    /// `KERNFS_RWSEM` write and the children's lock; a negative dentry
    /// in it is valid while it stands (kernfs_dir_changed)
    rev: AtomicU64,
    /// Optional immutable private data (Linux `kernfs_node.priv`).
    /// Callers owning a strong `Arc<KNode>` should store a `Weak` inside
    /// `priv_data` to avoid reference cycles.
    priv_data: Option<Arc<dyn core::any::Any + Send + Sync>>,
}

/// Linux kernfs_name_hash (init_name_hash of the namespace,
/// partial_name_hash per byte, end_name_hash): positions 0, 1 and
/// i32::MAX are reserved
fn name_hash(name: &[u8], ns: u64) -> u32 {
    let h = name.iter().fold(ns, |h, &b| {
        let c = u64::from(b);
        h.wrapping_add(c << 4).wrapping_add(c >> 4).wrapping_mul(11)
    });
    let h = hash_64(h, 32) & 0x7fff_ffff;
    if h < 2 {
        h + 2
    } else if h >= i32::MAX as u32 {
        i32::MAX as u32 - 1
    } else {
        h
    }
}

fn key(name: &[u8], ns: u64) -> Key {
    (name_hash(name, ns), ns, name.to_vec())
}

/// An active reference: the node is not removed while it is held
pub struct Active<'a>(&'a KNode);

impl Drop for Active<'_> {
    fn drop(&mut self) {
        let v = self.0.active.fetch_sub(1, Ordering::AcqRel) - 1;
        if v == DEACTIVATED {
            self.0.drain.wake_all();
        }
    }
}

/// Temporarily releases the current thread's active reference on a `KNode` so a
/// sysfs attribute's `store` callback can synchronously remove its own device
/// without deadlocking in [`KNode::remove`] (Linux
/// `kernfs_break_active_protection` / `kernfs_unbreak_active_protection`).
pub struct ActiveBreak<'a>(&'a KNode);

impl Drop for ActiveBreak<'_> {
    fn drop(&mut self) {
        self.0.active.fetch_add(1, Ordering::AcqRel);
    }
}

/// Owned variant of [`ActiveBreak`] holding an `Arc<KNode>` (for FFI / `.ko`
/// modules that return an opaque break guard across the C ABI).
pub struct OwnedActiveBreak(Arc<KNode>);

impl OwnedActiveBreak {
    /// The break as a pointer, for `from_raw`; allocates nothing
    pub fn into_raw(self) -> *const KNode {
        Arc::as_ptr(&core::mem::ManuallyDrop::new(self).0)
    }

    /// # Safety
    /// `raw` came from `into_raw` and was not given back yet.
    pub unsafe fn from_raw(raw: *const KNode) -> Self {
        // SAFETY: `into_raw` kept the reference, as the caller warrants
        Self(unsafe { Arc::from_raw(raw) })
    }
}

impl Drop for OwnedActiveBreak {
    fn drop(&mut self) {
        self.0.active.fetch_add(1, Ordering::AcqRel);
    }
}

impl KNode {
    /// Break active protection for the current thread (caller must already hold
    /// an [`Active`] reference via a kernfs `show`/`store` callback).
    pub fn break_active_protection(&self) -> ActiveBreak<'_> {
        let v = self.active.fetch_sub(1, Ordering::AcqRel) - 1;
        if v == DEACTIVATED {
            self.drain.wake_all();
        }
        ActiveBreak(self)
    }

    /// Owned variant of [`break_active_protection`](Self::break_active_protection).
    pub fn break_active_protection_owned(self: &Arc<Self>) -> OwnedActiveBreak {
        let v = self.active.fetch_sub(1, Ordering::AcqRel) - 1;
        if v == DEACTIVATED {
            self.drain.wake_all();
        }
        OwnedActiveBreak(self.clone())
    }
}

impl KNode {
    fn new(name: &[u8], mode: u16, kind: Kind) -> Self {
        Self::new_ns(name, mode, kind, 0)
    }

    fn new_ns(name: &[u8], mode: u16, kind: Kind, ns: u64) -> Self {
        Self::new_full(name, mode, kind, ns, None)
    }

    fn new_full(
        name: &[u8],
        mode: u16,
        kind: Kind,
        ns: u64,
        priv_data: Option<Arc<dyn core::any::Any + Send + Sync>>,
    ) -> Self {
        Self {
            name: SpinRwLock::new(Arc::from(name)),
            parent: SpinRwLock::new(Weak::new()),
            mode,
            ino: NEXT_INO.fetch_add(1, Ordering::Relaxed),
            ns: AtomicU64::new(ns),
            kind,
            empty: false,
            active: AtomicI32::new(0),
            drain: WaitQueue::new(),
            iattr: crate::sync::Spinlock::new(None),
            rev: AtomicU64::new(0),
            priv_data,
        }
    }

    /// A new root directory
    pub fn new_root() -> Arc<Self> {
        arc_nofail(Self::new(
            b"",
            0o755,
            Kind::Dir(RwSem::new(BTreeMap::new())),
        ))
    }

    /// A new root directory with private data attached (Linux `kernfs_node.priv`)
    fn new_root_priv(priv_data: Arc<dyn core::any::Any + Send + Sync>) -> Arc<Self> {
        arc_nofail(Self::new_full(
            b"",
            0o755,
            Kind::Dir(RwSem::new(BTreeMap::new())),
            0,
            Some(priv_data),
        ))
    }

    /// Attach initial UID/GID to an unpublished node's `iattr` before linking
    /// it into its parent (Linux `cgroup_kn_set_ugid`). Leaves `iattr` as
    /// `None` for root (`0:0`).
    fn with_ugid(mut self, uid: u32, gid: u32) -> Self {
        if uid != 0 || gid != 0 {
            *self.iattr.get_mut() = Some(Iattr {
                uid: Some(uid),
                gid: Some(gid),
                ..Iattr::default()
            });
        }
        self
    }

    /// Owner `(uid, gid)` recorded on this node (`(0, 0)` if unset).
    pub fn ugid(&self) -> (u32, u32) {
        let slot = self.iattr.lock();
        match *slot {
            Some(a) => (a.uid.unwrap_or(0), a.gid.unwrap_or(0)),
            None => (0, 0),
        }
    }

    /// Effective `(uid, gid, perm)` for DAC checks (`iattr` overrides `mode`).
    pub fn dac_attrs(&self) -> (u32, u32, u16) {
        let slot = self.iattr.lock();
        match *slot {
            Some(a) => (
                a.uid.unwrap_or(0),
                a.gid.unwrap_or(0),
                a.mode.map_or(self.mode, |m| m & 0o7777),
            ),
            None => (0, 0, self.mode & 0o7777),
        }
    }

    /// Borrow typed private data attached to this node (Linux `kernfs_node.priv`).
    pub fn priv_data<T: core::any::Any + Send + Sync>(&self) -> Option<&T> {
        self.priv_data.as_deref()?.downcast_ref::<T>()
    }

    pub fn name(&self) -> Vec<u8> {
        let n = self.name_arc();
        n.to_vec()
    }

    /// Cheap lock-free-allocation handle to the current node name
    pub fn name_arc(&self) -> Arc<[u8]> {
        self.name.read().clone()
    }

    /// Compare node name against `other` without allocating
    pub fn name_eq(&self, other: &[u8]) -> bool {
        &**self.name.read() == other
    }

    /// Namespace tag (0: untagged, visible in every mount)
    pub fn ns(&self) -> u64 {
        self.ns.load(Ordering::Acquire)
    }

    pub fn parent(&self) -> Option<Arc<KNode>> {
        self.parent.read().upgrade()
    }

    pub fn is_dir(&self) -> bool {
        matches!(self.kind, Kind::Dir(_))
    }

    /// Removal started (Linux !kernfs_active)
    pub fn removed(&self) -> bool {
        self.active.load(Ordering::Acquire) < 0
    }

    /// Take an active reference; None once removal started
    pub fn get_active(&self) -> Option<Active<'_>> {
        let mut v = self.active.load(Ordering::Acquire);
        loop {
            if v < 0 {
                return None;
            }
            match self
                .active
                .compare_exchange_weak(v, v + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Some(Active(self)),
                Err(cur) => v = cur,
            }
        }
    }

    fn children(&self) -> Option<&Children> {
        match &self.kind {
            Kind::Dir(c) => Some(c),
            _ => None,
        }
    }

    /// Child `name`
    pub fn find(&self, name: &[u8]) -> Option<Arc<KNode>> {
        self.find_ns(name, 0)
    }

    /// Child `name` as a mount of namespace `ns` sees it: tagged with
    /// `ns`, else untagged
    pub fn find_ns(&self, name: &[u8], ns: u64) -> Option<Arc<KNode>> {
        self.find_rev(name, ns).0
    }

    /// [`KNode::find_ns`] and this directory's revision, read under the
    /// same hold of the children's lock (Linux kernfs_iop_lookup's
    /// kernfs_find_ns and kernfs_set_rev under kernfs_rwsem)
    pub fn find_rev(&self, name: &[u8], ns: u64) -> (Option<Arc<KNode>>, u64) {
        let Some(c) = self.children() else {
            return (None, 0);
        };
        let c = c.read();
        let rev = self.rev();
        if ns != 0
            && let Some(n) = c.get(&key(name, ns))
        {
            return (Some(n.clone()), rev);
        }
        (c.get(&key(name, 0)).cloned(), rev)
    }

    /// The directory's revision (Linux dir.rev)
    pub fn rev(&self) -> u64 {
        self.rev.load(Ordering::Acquire)
    }

    /// A child was linked or unlinked (Linux kernfs_inc_rev), under the
    /// children's lock held for writing: single writer (Rule 10).
    fn inc_rev(&self) {
        let next = self.rev.load(Ordering::Relaxed).wrapping_add(1);
        self.rev.store(next, Ordering::Release);
    }

    /// Children a mount of namespace `ns` sees, from readdir position
    /// `pos` on, as (position, node)
    pub fn list_from(&self, pos: u32, ns: u64) -> Vec<(u32, Arc<KNode>)> {
        let Some(c) = self.children() else {
            return Vec::new();
        };
        c.read()
            .range((pos, 0, Vec::new())..)
            .filter(|(_, n)| {
                let nns = n.ns();
                nns == 0 || nns == ns
            })
            .map(|((h, _, _), n)| (*h, n.clone()))
            .collect()
    }

    /// No children at all, of any namespace
    pub fn is_empty(&self) -> bool {
        self.children().is_none_or(|c| c.read().is_empty())
    }

    /// Child directories a mount of `ns` sees (st_nlink = this + 2)
    pub fn subdirs(&self, ns: u64) -> u32 {
        self.children().map_or(0, |c| {
            c.read()
                .values()
                .filter(|n| {
                    let nns = n.ns();
                    n.is_dir() && (nns == 0 || nns == ns)
                })
                .count() as u32
        })
    }

    fn add(self: &Arc<Self>, child: Arc<KNode>) -> Result<Arc<KNode>, KernelError> {
        let _w = KERNFS_RWSEM.write();
        if self.removed() {
            return Err(KernelError::NotFound);
        }
        if self.empty {
            return Err(KernelError::InvalidArgument);
        }
        let c = self.children().ok_or(KernelError::NotDirectory)?;
        let cname = child.name_arc();
        let k = key(&cname, child.ns());
        let mut map = c.write();
        if map.contains_key(&k) {
            return Err(KernelError::AlreadyExists);
        }
        *child.parent.write() = Arc::downgrade(self);
        map.insert(k, child.clone());
        // Linux kernfs_link_sibling's caller: kernfs_inc_rev(parent)
        self.inc_rev();
        Ok(child)
    }

    /// New directory `name` (EEXIST if taken)
    pub fn create_dir(self: &Arc<Self>, name: &[u8], mode: u16) -> Result<Arc<KNode>, KernelError> {
        self.create_dir_ns(name, mode, 0)
    }

    /// New directory `name` with private data and initial owner `(uid, gid)`
    /// set before linking into `self` (Linux `kernfs_create_dir_ns` +
    /// `cgroup_kn_set_ugid`).
    pub fn create_dir_priv(
        self: &Arc<Self>,
        name: &[u8],
        mode: u16,
        uid: u32,
        gid: u32,
        priv_data: Arc<dyn core::any::Any + Send + Sync>,
    ) -> Result<Arc<KNode>, KernelError> {
        let kind = Kind::Dir(RwSem::new(BTreeMap::new()));
        self.add(try_arc(
            Self::new_full(name, mode, kind, 0, Some(priv_data)).with_ugid(uid, gid),
        )?)
    }

    /// New permanently empty directory `name`, r-x for all (Linux
    /// kernfs_create_empty_dir)
    pub fn create_empty_dir(self: &Arc<Self>, name: &[u8]) -> Result<Arc<KNode>, KernelError> {
        let kind = Kind::Dir(RwSem::new(BTreeMap::new()));
        let mut kn = Self::new(name, 0o555, kind);
        kn.empty = true;
        self.add(try_arc(kn)?)
    }

    /// New directory `name` tagged with namespace `ns`
    pub fn create_dir_ns(
        self: &Arc<Self>,
        name: &[u8],
        mode: u16,
        ns: u64,
    ) -> Result<Arc<KNode>, KernelError> {
        let kind = Kind::Dir(RwSem::new(BTreeMap::new()));
        self.add(try_arc(Self::new_ns(name, mode, kind, ns))?)
    }

    /// New attribute `name` with permission bits `mode`
    pub fn create_file(
        self: &Arc<Self>,
        name: &[u8],
        mode: u16,
        ops: Arc<dyn Attr>,
    ) -> Result<Arc<KNode>, KernelError> {
        self.create_file_ugid(name, mode, 0, 0, ops)
    }

    /// New attribute `name` with permission bits `mode` and initial owner
    /// `(uid, gid)` set before linking into `self` (Linux `cgroup_add_file` +
    /// `cgroup_kn_set_ugid`).
    pub fn create_file_ugid(
        self: &Arc<Self>,
        name: &[u8],
        mode: u16,
        uid: u32,
        gid: u32,
        ops: Arc<dyn Attr>,
    ) -> Result<Arc<KNode>, KernelError> {
        let a = AttrNode {
            ops: SpinRwLock::new(Some(ops)),
            event: AtomicU32::new(0),
            poll: WaitQueue::new(),
        };
        self.add(try_arc(
            Self::new(name, mode, Kind::Attr(a)).with_ugid(uid, gid),
        )?)
    }

    /// New binary attribute `name`
    pub fn create_bin(
        self: &Arc<Self>,
        name: &[u8],
        mode: u16,
        ops: Arc<dyn BinAttr>,
    ) -> Result<Arc<KNode>, KernelError> {
        let b = BinNode {
            ops: SpinRwLock::new(Some(ops)),
        };
        self.add(try_arc(Self::new(name, mode, Kind::Bin(b)))?)
    }

    /// New symlink `name` -> `target`
    pub fn create_link(
        self: &Arc<Self>,
        name: &[u8],
        target: &Arc<KNode>,
    ) -> Result<Arc<KNode>, KernelError> {
        self.create_link_ns(name, target, 0)
    }

    /// New symlink `name` -> `target` tagged with namespace `ns`
    pub fn create_link_ns(
        self: &Arc<Self>,
        name: &[u8],
        target: &Arc<KNode>,
        ns: u64,
    ) -> Result<Arc<KNode>, KernelError> {
        let kind = Kind::Link(Arc::downgrade(target));
        self.add(try_arc(Self::new_ns(name, 0o777, kind, ns))?)
    }

    /// The subtree rooted here, parents first
    fn subtree(self: &Arc<Self>) -> Vec<Arc<KNode>> {
        let mut out = alloc::vec![self.clone()];
        let mut i = 0;
        while i < out.len() {
            if let Some(c) = out[i].children() {
                let kids: Vec<_> = c.read().values().cloned().collect();
                out.extend(kids);
            }
            i += 1;
        }
        out
    }

    /// Remove the node and everything below it (Linux __kernfs_remove):
    /// under the rwsem the subtree is deactivated (no node can be added
    /// below a deactivated one, and a node another remover already
    /// deactivated keeps its single bias); the rwsem is dropped to wait
    /// until every node's active references drain, which every remover
    /// waits for; then the node is unlinked
    pub fn remove(self: &Arc<Self>) {
        let nodes = {
            let _w = KERNFS_RWSEM.write();
            let nodes = self.subtree();
            for n in &nodes {
                if n.active.load(Ordering::Acquire) >= 0 {
                    n.active.fetch_add(DEACTIVATED, Ordering::AcqRel);
                }
            }
            nodes
        };
        for n in &nodes {
            n.drain
                .wait_event(|| n.active.load(Ordering::Acquire) == DEACTIVATED);
            // Dropped outside the lock: they may own the object
            match &n.kind {
                Kind::Attr(a) => {
                    let old = a.ops.write().take();
                    drop(old);
                }
                Kind::Bin(b) => {
                    let old = b.ops.write().take();
                    drop(old);
                }
                _ => {}
            }
        }
        let _w = KERNFS_RWSEM.write();
        let Some(p) = self.parent() else { return };
        if let Some(c) = p.children() {
            let sname = self.name_arc();
            let k = key(&sname, self.ns());
            let mut map = c.write();
            if map.get(&k).is_some_and(|n| Arc::ptr_eq(n, self)) {
                map.remove(&k);
                // Linux kernfs_unlink_sibling: kernfs_inc_rev(parent)
                p.inc_rev();
            }
        }
        *self.parent.write() = Weak::new();
    }

    /// Rename `self` and/or change its namespace tag within its parent
    /// directory (Linux `kernfs_rename_ns`).
    pub fn rename_ns(self: &Arc<Self>, new_name: &[u8], new_ns: u64) -> Result<(), KernelError> {
        let _w = KERNFS_RWSEM.write();
        if self.removed() {
            return Err(KernelError::NotFound);
        }
        let parent = self.parent().ok_or(KernelError::InvalidArgument)?;
        let c = parent.children().ok_or(KernelError::NotDirectory)?;
        let old_name = self.name_arc();
        let old_k = key(&old_name, self.ns());
        let new_k = key(new_name, new_ns);
        if old_k == new_k {
            return Ok(());
        }
        let new_arc: Arc<[u8]> = Arc::from(new_name);
        let mut map = c.write();
        if map.contains_key(&new_k) {
            return Err(KernelError::AlreadyExists);
        }
        if !map.get(&old_k).is_some_and(|n| Arc::ptr_eq(n, self)) {
            return Err(KernelError::NotFound);
        }
        map.remove(&old_k);
        let old_arc = core::mem::replace(&mut *self.name.write(), new_arc);
        self.ns.store(new_ns, Ordering::Release);
        map.insert(new_k, Arc::clone(self));
        parent.inc_rev();
        drop(map);
        drop(old_arc);
        Ok(())
    }

    /// Remove child `name` if present (Linux kernfs_remove_by_name)
    pub fn remove_child(&self, name: &[u8]) {
        self.remove_child_ns(name, 0);
    }

    /// Remove child `name` tagged with `ns`
    pub fn remove_child_ns(&self, name: &[u8], ns: u64) {
        let n = self
            .children()
            .and_then(|c| c.read().get(&key(name, ns)).cloned());
        if let Some(n) = n {
            n.remove();
        }
    }

    /// Ancestors from the root's child down to `self`
    fn chain(self: &Arc<Self>) -> Vec<Arc<KNode>> {
        let mut v = Vec::new();
        let mut cur = Some(self.clone());
        while let Some(n) = cur {
            cur = n.parent();
            if cur.is_some() {
                v.push(n);
            }
        }
        v.reverse();
        v
    }

    /// Path below the root, "/"-separated with a leading "/"
    pub fn path(self: &Arc<Self>) -> Vec<u8> {
        let mut p = Vec::new();
        for n in self.chain() {
            p.push(b'/');
            let nname = n.name_arc();
            p.extend_from_slice(&nname);
        }
        p
    }

    /// Relative target of a symlink in directory `self` pointing at
    /// `target` (Linux kernfs_get_target_path: "../" up to the common
    /// ancestor, then down)
    pub fn rel_path(self: &Arc<Self>, target: &Arc<KNode>) -> Vec<u8> {
        let _r = KERNFS_RWSEM.read();
        let from = self.chain();
        let to = target.chain();
        let common = from
            .iter()
            .zip(&to)
            .take_while(|(a, b)| Arc::ptr_eq(a, b))
            .count()
            // A strict ancestor of the target: a link to a directory
            // above it names that directory ("../../../virtio0")
            .min(to.len().saturating_sub(1));
        let mut p = Vec::new();
        for _ in common..from.len() {
            p.extend_from_slice(b"../");
        }
        for (i, n) in to[common..].iter().enumerate() {
            if i > 0 {
                p.push(b'/');
            }
            let nname = n.name_arc();
            p.extend_from_slice(&nname);
        }
        p
    }

    /// Wake pollers of an attribute (Linux sysfs_notify / kernfs_notify)
    pub fn notify(&self) {
        if let Kind::Attr(a) = &self.kind {
            a.event.fetch_add(1, Ordering::AcqRel);
            a.poll.wake_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Probe;

    impl BinAttr for Probe {
        fn size(&self) -> u64 {
            4
        }

        fn read(&self, _off: u64, _buf: &mut [u8]) -> Result<usize, KernelError> {
            Ok(0)
        }
    }

    /// Linux kernfs_drain, then the ops are gone: a removed binary
    /// attribute no longer holds its object, though the node lives on
    #[test]
    fn removed_bin_drops_ops() {
        let root = KNode::new_root();
        let ops: Arc<dyn BinAttr> = Arc::new(Probe);
        let kn = root.create_bin(b"config", 0o644, ops.clone()).unwrap();
        assert_eq!(Arc::strong_count(&ops), 2);
        kn.remove();
        assert_eq!(Arc::strong_count(&ops), 1);
        match &kn.kind {
            Kind::Bin(b) => assert!(b.ops().is_none()),
            _ => panic!("not a bin attribute"),
        }
    }

    /// A break that went through a pointer lets a remover by, then counts
    /// again, and keeps no reference to the node
    #[test]
    fn break_as_a_pointer() {
        let root = KNode::new_root();
        let kn = root.create_bin(b"delete", 0o200, Arc::new(Probe)).unwrap();
        let refs = Arc::strong_count(&kn);
        let active = kn.get_active().unwrap();
        let raw = kn.break_active_protection_owned().into_raw();
        kn.remove();
        // SAFETY: from `into_raw`, given back once
        drop(unsafe { OwnedActiveBreak::from_raw(raw) });
        assert!(kn.get_active().is_none());
        drop(active);
        assert_eq!(kn.active.load(Ordering::Acquire), DEACTIVATED);
        assert!(Arc::strong_count(&kn) < refs);
    }
}
