//! Devices (Linux drivers/base/core.c)
//!
//! A `Device` is a directory under /sys/devices: below its parent, or
//! for a class device without one below `virtual/<class>`; a class
//! device with a non-class parent sits in the parent's `<class>` glue
//! directory (Linux get_device_parent). `device_add` creates its
//! `uevent` and `dev` attributes, the `subsystem`/`device` links, the
//! class link, `/sys/dev/{char,block}/M:m` and the devtmpfs node, adds
//! a bus device to its bus, sends the "add" uevent and probes it; `del`
//! unbinds it and sends "remove" first.
//!
//! ## Locking
//!
//! `Device.lock` (sleeping Mutex, Linux device_lock) is held across
//! probe and release; the driver and its state are spin leaves read
//! without it. A bus's device list is a klist (`util::klist`, a spin
//! leaf, walked while devices come and go) and `DEVICES_LIST` an
//! intrusive spin-leaf list: nothing allocates under either. sysfs
//! changes take kernfs's locks (doc/LOCKING.md 3.3).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicU64, Ordering};

use spin::Once;

use core::any::Any;

use super::bus::BusType;
use super::class::Class;
use super::driver::{Bound, Driver};
use crate::fs::KernelError;
use crate::fs::chardev::DevId;
use crate::fs::filesystems::kernfs::sysfs;
use crate::fs::filesystems::kernfs::{self, Attr, KNode};
use crate::fs::seq_file::SeqBuf;
use crate::sync::Mutex;
use crate::sync::{SpinRwLock, Spinlock};
use crate::util::kalloc::try_arc;
use hk_abi::hash::{FNV1A_64_INIT, fnv1a_64};

static DEVICES: Once<Arc<KNode>> = Once::new();
static DEV_CHAR: Once<Arc<KNode>> = Once::new();
static DEV_BLOCK: Once<Arc<KNode>> = Once::new();
static VIRTUAL: Once<Arc<KNode>> = Once::new();

/// Linux devices_init: /sys/devices, /sys/dev/{block,char}
pub fn devices_init() {
    DEVICES.call_once(|| sysfs::top_dir(b"devices"));
    let dev = sysfs::top_dir(b"dev");
    DEV_BLOCK.call_once(|| dev.create_dir(b"block", 0o755).expect("/sys/dev/block"));
    DEV_CHAR.call_once(|| dev.create_dir(b"char", 0o755).expect("/sys/dev/char"));
}

fn devices_dir() -> &'static Arc<KNode> {
    DEVICES.get().expect("driver_init")
}

/// /sys/devices/virtual (Linux virtual_device_parent)
fn virtual_dir() -> &'static Arc<KNode> {
    VIRTUAL.call_once(|| {
        devices_dir()
            .create_dir(b"virtual", 0o755)
            .expect("/sys/devices/virtual")
    })
}

/// Directory `name` below `parent`, made if missing
fn dir_in(parent: &Arc<KNode>, name: &[u8]) -> Result<Arc<KNode>, KernelError> {
    match parent.create_dir(name, 0o755) {
        Err(KernelError::AlreadyExists) => parent.find(name).ok_or(KernelError::NotFound),
        r => r,
    }
}

/// A device node's name below /dev and its mode (0: devtmpfs default)
pub struct DevNode {
    pub name: String,
    pub mode: u16,
}

/// Serializes glue directories' creation and removal (Linux gdp_mutex;
/// sleeping, before KERNFS_RWSEM)
static GLUE: Mutex<()> = Mutex::new(());

/// The parts of a device `add` registered
#[derive(Clone, Copy, Default)]
struct Added {
    dir: bool,
    class_link: bool,
    sys_dev: bool,
    devnode: bool,
    bus: bool,
    listed: bool,
    announced: bool,
}

/// Bus-specific data of a device (Linux: the structure embedding it)
pub type DevData = Arc<dyn Any + Send + Sync>;

/// Dynamic devnode callback for loadable `.ko` drivers.
pub type DevnodeDynFn = Box<dyn Fn(&Arc<Device>) -> Option<DevNode> + Send + Sync>;

/// Dynamic attribute creation callback for loadable `.ko` drivers.
pub type AttrsDynFn = Box<dyn FnOnce(&Arc<Device>) -> Result<(), KernelError>>;

/// What `device_create` registers
#[derive(Default)]
pub struct DeviceInfo<'a> {
    pub name: String,
    pub parent: Option<&'a Arc<Device>>,
    pub bus: Option<Arc<BusType>>,
    pub class: Option<Arc<Class>>,
    pub devt: Option<DevId>,
    /// Optional devtmpfs node naming/mode callback (Linux `device_type.devnode`;
    /// overrides `class.devnode` when set, e.g. `usb_device` -> `bus/usb/BBB/DDD`)
    pub devnode: Option<fn(&Device) -> Option<DevNode>>,
    /// Dynamic devnode callback (for loadable `.ko` drivers)
    pub devnode_dyn: Option<DevnodeDynFn>,
    /// DEVTYPE (Linux device_type.name)
    pub devtype: Option<&'static str>,
    /// Owned DEVTYPE (for loadable `.ko` drivers, freed on `Device` drop)
    pub devtype_owned: Option<String>,
    pub data: Option<DevData>,
    /// Adds the device's attributes before it is announced (Linux
    /// dev->groups and the bus's dev_groups)
    pub attrs: Option<AttrsFn>,
    /// Dynamic attribute creation callback (for loadable `.ko` drivers)
    pub attrs_dyn: Option<AttrsDynFn>,
    /// Network namespace tag of its directory and class link (0: none;
    /// Linux kobject namespace of net devices)
    pub ns: u64,
    /// The directory it goes in when it has no parent device (Linux
    /// dev->kobj.parent set directly: a system subsystem's root below
    /// /sys/devices/system)
    pub dir: Option<Arc<KNode>>,
}

/// Creates a device's attribute files
pub type AttrsFn = fn(&Arc<Device>) -> Result<(), KernelError>;

impl DeviceInfo<'_> {
    /// A device `name` with nothing else set
    pub fn named(name: &str) -> Self {
        Self {
            name: name.into(),
            ..Default::default()
        }
    }
}

/// Every registered device, parents before children (Linux
/// devices_kset list, linked through `Device.kset_link`)
static DEVICES_LIST: Spinlock<crate::util::list::ArcList<DevKset>> =
    Spinlock::new(crate::util::list::ArcList::new());

/// A device (Linux struct device)
pub struct Device {
    name: SpinRwLock<Arc<str>>,
    /// Depth in the device hierarchy (0 for root devices), used to give
    /// `Device.lock` a per-bus/class/depth lockdep class so parent->child
    /// locking across subsystem locks (RTNL, Disk.open_mutex, USB/SCSI)
    /// does not alias into a single class.
    depth: u8,
    pub devt: Option<DevId>,
    devnode_fn: Option<fn(&Device) -> Option<DevNode>>,
    devnode_dyn: Option<DevnodeDynFn>,
    pub devtype: Option<&'static str>,
    devtype_owned: Option<String>,
    data: Option<DevData>,
    attrs: Option<AttrsFn>,
    /// Network namespace tag (0: none); updated on `rename_ns`
    ns: AtomicU64,
    /// Explicit directory to go in (no parent device)
    dir: Option<Arc<KNode>>,
    kobj: Once<Arc<KNode>>,
    /// Linux device_lock, guarding "deleted" (Linux p->dead): a dead
    /// device is not bound again
    pub lock: Mutex<bool>,
    /// What `add` registered so far, for `del` and failure unwinding
    added: Spinlock<Added>,
    /// The bound driver's state (Linux drvdata). Declared before `driver`,
    /// `bus`, `class`, and `parent` (and `devnode_dyn` / `data` above) so
    /// `.ko` destructors run while owning `Arc<Module>` references remain
    /// alive.
    bound: Spinlock<Option<Arc<dyn Bound>>>,
    driver: SpinRwLock<Option<Arc<Driver>>>,
    pub bus: Option<Arc<BusType>>,
    pub class: Option<Arc<Class>>,
    parent: Option<Arc<Device>>,
    /// On its bus's device klist (Linux p->knode_bus)
    pub(super) knode_bus: crate::util::klist::KlistNode,
    /// On `DEVICES_LIST` (Linux kobj.entry in devices_kset)
    kset_link: crate::util::list::Link,
}

crate::klist_adapter!(pub DevBus, Device, knode_bus);
crate::adapter!(DevKset, Device, kset_link);

/// The `uevent` attribute: the device's environment (Linux
/// uevent_show); a write sends a synthetic event (uevent_store)
struct UeventAttr(Weak<Device>);

impl Attr for UeventAttr {
    fn show(&self, out: &mut SeqBuf) -> Result<(), KernelError> {
        if let Some(d) = self.0.upgrade() {
            for kv in d.uevent_env() {
                let _ = out.write_bytes(&kv);
                let _ = out.write_bytes(b"\n");
            }
        }
        Ok(())
    }

    fn store(&self, data: &[u8]) -> Result<usize, KernelError> {
        let d = self.0.upgrade().ok_or(KernelError::NoDevice)?;
        super::uevent::synth_uevent(&d, data)?;
        Ok(data.len())
    }
}

impl Device {
    pub fn name(&self) -> Arc<str> {
        self.name.read().clone()
    }

    pub fn ns(&self) -> u64 {
        self.ns.load(Ordering::Acquire)
    }

    /// Emit a `"remove"` uevent in `self`'s current namespace (Linux
    /// `kobject_uevent(KOBJ_REMOVE)` prior to cross-namespace move).
    pub fn uevent_remove(self: &Arc<Self>) {
        if self.kobj.get().is_some() {
            super::uevent::uevent(self, super::uevent::Action::Remove);
        }
    }

    /// Rename `self` and/or move it to namespace tag `new_ns` (Linux
    /// `device_rename` + `kobject_move`): renames the sysfs directory and
    /// class symlink and updates `name`/`ns`. Same-namespace renames send
    /// `"move"` with `DEVPATH_OLD`; cross-namespace moves send `"add"` in
    /// the target namespace (the caller emits `"remove"` in the old
    /// namespace first via [`uevent_remove`](Self::uevent_remove)).
    pub fn rename_ns(self: &Arc<Self>, new_name: &str, new_ns: u64) -> Result<(), KernelError> {
        let Some(dir) = self.kobj.get() else {
            return Err(KernelError::NoDevice);
        };
        let old_name = self.name();
        let old_ns = self.ns();
        let old_path = dir.path();

        dir.rename_ns(new_name.as_bytes(), new_ns)?;

        if let Some(ref c) = self.class
            && let Some(cdir) = c.try_dir()
            && let Some(link) = cdir.find_ns(old_name.as_bytes(), old_ns)
            && let Err(e) = link.rename_ns(new_name.as_bytes(), new_ns)
        {
            let _ = dir.rename_ns(old_name.as_bytes(), old_ns);
            return Err(e);
        }

        let new_arc: Arc<str> = Arc::from(new_name);
        let prev = core::mem::replace(&mut *self.name.write(), new_arc);
        self.ns.store(new_ns, Ordering::Release);
        drop(prev);

        if new_ns != old_ns {
            super::uevent::uevent(self, super::uevent::Action::Add);
        } else {
            let devpath_old = [b"DEVPATH_OLD=".as_slice(), &old_path].concat();
            super::uevent::uevent_env(self, super::uevent::Action::Move, &[devpath_old]);
        }
        Ok(())
    }

    pub fn parent(&self) -> Option<&Arc<Device>> {
        self.parent.as_ref()
    }

    /// The device's sysfs directory (registered devices only)
    pub fn kobj(&self) -> &Arc<KNode> {
        self.kobj.get().expect("device registered")
    }

    /// Path below /sys (DEVPATH)
    pub fn devpath(&self) -> Vec<u8> {
        self.kobj().path()
    }

    /// devtmpfs name and mode (Linux device_get_devnode)
    pub fn devnode(self: &Arc<Self>) -> DevNode {
        if let Some(f) = self.devnode_fn
            && let Some(n) = f(self)
        {
            return n;
        }
        if let Some(ref f) = self.devnode_dyn
            && let Some(n) = f(self)
        {
            return n;
        }
        if let Some(ref c) = self.class
            && let Some(n) = c.devnode(self)
        {
            return n;
        }
        DevNode {
            name: self.name().replace('!', "/"),
            mode: 0,
        }
    }

    /// DEVTYPE string (static or owned).
    pub fn devtype_str(&self) -> Option<&str> {
        self.devtype.or(self.devtype_owned.as_deref())
    }

    /// SUBSYSTEM of its uevents: the bus, else the class (Linux
    /// dev_uevent_name)
    pub fn subsystem(&self) -> Option<&str> {
        self.bus
            .as_deref()
            .map(|b| &*b.name)
            .or_else(|| self.class.as_deref().map(|c| &*c.name))
    }

    /// The bus-specific data, if it is a `T`
    pub fn data<T: 'static>(&self) -> Option<&T> {
        self.data.as_ref()?.downcast_ref::<T>()
    }

    /// The bus-specific data as a shared `T`
    pub fn data_arc<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        self.data.clone()?.downcast::<T>().ok()
    }

    pub fn driver(&self) -> Option<Arc<Driver>> {
        self.driver.read().clone()
    }

    pub(super) fn set_driver(&self, d: Option<Arc<Driver>>) {
        let prev = core::mem::replace(&mut *self.driver.write(), d);
        drop(prev);
    }

    /// Install or take the bound driver's state
    pub(super) fn set_bound(&self, b: Option<Arc<dyn Bound>>) -> Option<Arc<dyn Bound>> {
        core::mem::replace(&mut *self.bound.lock(), b)
    }

    /// The bound driver's state (Linux dev_get_drvdata)
    pub fn drvdata(&self) -> Option<Arc<dyn Bound>> {
        self.bound.lock().clone()
    }

    fn is_blk(&self) -> bool {
        self.class.as_deref().is_some_and(|c| c.blk)
    }

    /// Environment of the device's uevents (Linux dev_uevent)
    pub fn uevent_env(self: &Arc<Self>) -> Vec<Vec<u8>> {
        let mut env = Vec::new();
        let mut kv = |args: core::fmt::Arguments<'_>| {
            let mut s = String::new();
            let _ = s.write_fmt(args);
            env.push(s.into_bytes());
        };
        if let Some(dt) = self.devt {
            kv(format_args!("MAJOR={}", dt.major()));
            kv(format_args!("MINOR={}", dt.minor()));
            let n = self.devnode();
            kv(format_args!("DEVNAME={}", n.name));
            if n.mode != 0 {
                kv(format_args!("DEVMODE=0{:o}", n.mode));
            }
        }
        if let Some(t) = self.devtype_str() {
            kv(format_args!("DEVTYPE={}", t));
        }
        if let Some(d) = self.driver() {
            kv(format_args!("DRIVER={}", d.name));
        }
        if let Some(ref b) = self.bus {
            b.uevent(self, &mut env);
        }
        if let Some(ref c) = self.class {
            c.uevent(self, &mut env);
        }
        env
    }

    /// Add attribute `name` to the device's directory
    pub fn create_file(
        &self,
        name: &[u8],
        mode: u16,
        attr: Arc<dyn Attr>,
    ) -> Result<Arc<KNode>, KernelError> {
        self.kobj().create_file(name, mode, attr)
    }

    /// Where the device's directory goes (Linux get_device_parent)
    fn parent_dir(&self) -> Result<Arc<KNode>, KernelError> {
        if let Some(d) = &self.dir {
            return Ok(d.clone());
        }
        match (&self.class, &self.parent) {
            (Some(c), None) => dir_in(virtual_dir(), c.name.as_bytes()),
            (Some(c), Some(p)) if p.class.is_none() => dir_in(p.kobj(), c.name.as_bytes()),
            (_, Some(p)) => Ok(p.kobj().clone()),
            (None, None) => Ok(devices_dir().clone()),
        }
    }

    fn sys_dev_dir(&self) -> &'static Arc<KNode> {
        if self.is_blk() {
            DEV_BLOCK.get().expect("driver_init")
        } else {
            DEV_CHAR.get().expect("driver_init")
        }
    }

    /// Linux device_add: each step it completes is recorded, so a
    /// failure undoes exactly those (Linux's error unwinding)
    fn add(self: &Arc<Self>, attrs_dyn: Option<AttrsDynFn>) -> Result<(), KernelError> {
        let name = self.name();
        let ns = self.ns();
        let dir = {
            // Glue directories are found or made, and the device's made
            // in one, under GLUE (Linux gdp_mutex)
            let _g = GLUE.lock();
            self.parent_dir()?
                .create_dir_ns(name.as_bytes(), 0o755, ns)?
        };
        self.kobj.call_once(|| dir.clone());
        self.added.lock().dir = true;
        dir.create_file(b"uevent", 0o644, try_arc(UeventAttr(Arc::downgrade(self)))?)?;
        if let Some(ref c) = self.class {
            let cdir = c.try_dir().ok_or(KernelError::NoDevice)?;
            dir.create_link(b"subsystem", &cdir)?;
            cdir.create_link_ns(name.as_bytes(), &dir, ns)?;
            self.added.lock().class_link = true;
            if let Some(p) = &self.parent {
                dir.create_link(b"device", p.kobj())?;
            }
        }
        if let Some(dt) = self.devt {
            dir.create_file(
                b"dev",
                0o444,
                kernfs::show(move |o| {
                    let _ = writeln!(o, "{}:{}", dt.major(), dt.minor());
                }),
            )?;
            let mm = alloc::format!("{}:{}", dt.major(), dt.minor());
            self.sys_dev_dir().create_link(mm.as_bytes(), &dir)?;
            self.added.lock().sys_dev = true;
            let n = self.devnode();
            let mode = if n.mode != 0 { n.mode } else { 0o600 };
            crate::fs::filesystems::ramfs::devtmpfs::device_add(&n.name, dt, self.is_blk(), mode);
            self.added.lock().devnode = true;
        }
        if let Some(f) = self.attrs {
            f(self)?;
        }
        if let Some(f) = attrs_dyn {
            f(self)?;
        }
        if let Some(ref b) = self.bus {
            b.add_device(self)?;
            self.added.lock().bus = true;
        }
        DEVICES_LIST.lock().push_back(self.clone());
        self.added.lock().listed = true;
        super::uevent::uevent(self, super::uevent::Action::Add);
        self.added.lock().announced = true;
        if self.bus.as_deref().is_some_and(|b| b.autoprobe()) {
            super::dd::device_attach(self);
        }
        Ok(())
    }

    /// Linux device_del: marked dead (no new binding), off its bus's
    /// list, unbound, announced gone, then its entries removed
    pub fn del(self: &Arc<Self>) {
        *self.lock.lock() = true;
        let added = *self.added.lock();
        if added.bus
            && let Some(ref b) = self.bus
        {
            // Release driver BEFORE removing `self` from `b.devices` so any concurrent
            // `Driver::unregister` still sees `self` on the bus and serializes on
            // `self.lock` before unbinding completes.
            super::dd::device_release_driver(self);
            b.remove_device(self);
            self.added.lock().bus = false;
        }
        if added.announced {
            super::uevent::uevent(self, super::uevent::Action::Remove);
        }
        self.undo();
    }

    /// Remove what `add` made (per `added`), the directory last
    fn undo(self: &Arc<Self>) {
        let a = core::mem::take(&mut *self.added.lock());
        if a.listed {
            let gone = {
                let mut l = DEVICES_LIST.lock();
                // `kset_link` is used only by DEVICES_LIST, so a linked
                // device is on it (device_shutdown may have taken it)
                // SAFETY: as just said
                self.kset_link
                    .is_linked()
                    .then(|| unsafe { l.remove(self) })
            };
            drop(gone);
        }
        if a.bus
            && let Some(ref b) = self.bus
        {
            b.remove_device(self);
        }
        if let Some(dt) = self.devt {
            if a.devnode {
                crate::fs::filesystems::ramfs::devtmpfs::device_del(&self.devnode().name);
            }
            if a.sys_dev {
                let mm = alloc::format!("{}:{}", dt.major(), dt.minor());
                self.sys_dev_dir().remove_child(mm.as_bytes());
            }
        }
        if let Some(ref c) = self.class
            && a.class_link
            && let Some(cdir) = c.try_dir()
        {
            cdir.remove_child_ns(self.name().as_bytes(), self.ns());
        }
        if !a.dir {
            return;
        }
        let Some(dir) = self.kobj.get() else { return };
        let _g = GLUE.lock();
        let glue = dir.parent();
        dir.remove();
        // An emptied class glue directory goes too (cleanup_glue_dir)
        if let (Some(g), Some(c)) = (glue, &self.class)
            && g.name() == c.name.as_bytes()
            && g.is_empty()
        {
            g.remove();
        }
    }
}

/// Allocate the `Device` object in its own stack frame so the temporary
/// `Device` struct is popped before `Device::add` runs (which can probe
/// drivers and create child devices recursively, e.g. USB root hub ->
/// interface -> ports).
#[inline(never)]
fn alloc_device(info: DeviceInfo<'_>) -> Result<(Arc<Device>, Option<AttrsDynFn>), KernelError> {
    let attrs_dyn = info.attrs_dyn;
    let depth = info.parent.map_or(0, |p| p.depth.saturating_add(1));
    // The device lock's class: one per (depth, bus, class, type), the
    // names separated by bytes no name holds
    let lock_key = {
        let bus = info.bus.as_ref().map_or("", |b| &b.name);
        let class = info.class.as_ref().map_or("", |c| &c.name);
        let dt = info.devtype.or(info.devtype_owned.as_deref()).unwrap_or("");
        let mut h = FNV1A_64_INIT ^ u64::from(depth);
        for part in [bus.as_bytes(), &[0xff], class.as_bytes(), &[0xfe]] {
            h = fnv1a_64(h, part);
        }
        fnv1a_64(h, dt.as_bytes())
    };
    let d = try_arc(Device {
        name: SpinRwLock::new(Arc::from(info.name.as_str())),
        parent: info.parent.cloned(),
        depth,
        bus: info.bus,
        class: info.class,
        devt: info.devt,
        devnode_fn: info.devnode,
        devnode_dyn: info.devnode_dyn,
        devtype: info.devtype,
        devtype_owned: info.devtype_owned,
        data: info.data,
        attrs: info.attrs,
        ns: AtomicU64::new(info.ns),
        dir: info.dir,
        kobj: Once::new(),
        lock: Mutex::new_with_class(
            false,
            crate::sync::lockdep::Class::from_named("dev", lock_key),
        ),
        added: Spinlock::new(Added::default()),
        driver: SpinRwLock::new(None),
        bound: Spinlock::new(None),
        knode_bus: crate::util::klist::KlistNode::new(),
        kset_link: crate::util::list::Link::new(),
    })?;
    Ok((d, attrs_dyn))
}

/// Create and register a device (Linux device_create)
pub fn device_create(info: DeviceInfo<'_>) -> Result<Arc<Device>, KernelError> {
    let (d, attrs_dyn) = alloc_device(info)?;
    if let Err(e) = d.add(attrs_dyn) {
        d.undo();
        return Err(e);
    }
    Ok(d)
}

/// Quiesce every bound device before power-off, restart or halt, the
/// last registered first (Linux device_shutdown); runs once
pub fn device_shutdown() {
    // One at a time off the list's end, with it unlocked (Linux takes
    // devices_kset->list.prev, list_del_init, then shuts it down)
    loop {
        let Some(d) = DEVICES_LIST.lock().pop_back() else {
            break;
        };
        let b = d.bound.lock().clone();
        if let Some(b) = b {
            b.shutdown();
        }
        // The device stays registered: the machine goes down next
        core::mem::forget(d);
    }
}
