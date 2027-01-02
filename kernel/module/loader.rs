//! Module registry, lifecycle, dependency refcounting, `/proc/modules`, and
//! `/sys/module/<name>/` (Linux `kernel/module/main.c`, `procfs.c`, `sysfs.c`).
//!
//! Locking (doc/LOCKING.md 3.11 Modules):
//! - `MODULE_MUTEX`: sleeping `sync::Mutex<()>`, serializes `load_module`,
//!   `delete_module`, and `/proc/modules` iteration. Always dropped before
//!   invoking a module's `init()` or `exit()` so modules may take arbitrary
//!   subsystem locks (such as `FS_TYPES`) without lock-order inversions.
//! - `MODULES`: `sync::SpinRwLock<Vec<Arc<Module>>>`, leaf lock protecting
//!   the live module list (no heap allocation while held).
//! - `LOADING`: sleeping `sync::Mutex<Vec<(u64, Arc<Module>)>>`, maps currently
//!   executing `init()` task tid -> `Arc<Module>` for `hk_this_module_weak()`
//!   and `modparam_get()`.

use crate::fs::seq_file::SeqBuf;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, Ordering};

use spin::Once;

use crate::fs::filesystems::kernfs::{self, KNode};
use crate::sync::Mutex as SleepMutex;
use crate::sync::waitqueue::WaitQueue;
use crate::sync::{SpinRwLock, Spinlock};
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;
use crate::util::kmem;

use super::elf::{self, ExportedSym};
use super::kernel_ksymtab;
use super::mem::ModMemory;

/// Lifecycle state of a [`Module`] (Linux `enum module_state`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ModuleState {
    Live = 0,
    Coming = 1,
    Going = 2,
}

impl ModuleState {
    const fn proc_str(self) -> &'static str {
        match self {
            Self::Live => "Live",
            Self::Coming => "Loading",
            Self::Going => "Unloading",
        }
    }

    const fn initstate_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Coming => "coming",
            Self::Going => "going",
        }
    }
}

struct AtomicModuleState(AtomicU8);

impl AtomicModuleState {
    const fn new(state: ModuleState) -> Self {
        Self(AtomicU8::new(state as u8))
    }

    fn load(&self, ord: Ordering) -> ModuleState {
        match self.0.load(ord) {
            0 => ModuleState::Live,
            1 => ModuleState::Coming,
            2 => ModuleState::Going,
            _ => unreachable!("invalid ModuleState discriminant"),
        }
    }

    fn store(&self, state: ModuleState, ord: Ordering) {
        self.0.store(state as u8, ord);
    }
}

static MODULE_MUTEX: SleepMutex<()> = SleepMutex::new(());
static MODULES: SpinRwLock<Vec<Arc<Module>>> = SpinRwLock::new(Vec::new());
static MODULES_DISABLED: AtomicBool = AtomicBool::new(false);
static SYS_MODULE: Once<Arc<KNode>> = Once::new();
static LOADING: SleepMutex<Vec<(u64, Arc<Module>)>> = SleepMutex::new(Vec::new());

/// Initialize `/sys/module` (called from `main.rs` after `ksysfs::init()`).
pub fn init() {
    SYS_MODULE.call_once(|| crate::fs::filesystems::kernfs::sysfs::top_dir(b"module"));
    if let Err(e) =
        crate::fs::filesystems::proc::proc_create_single("modules", 0o444, None, proc_modules)
    {
        crate::printkln!("ERR: procfs: modules: {:?}", e);
    }
}

pub fn modules_disabled() -> bool {
    MODULES_DISABLED.load(Ordering::Relaxed)
}

pub fn set_modules_disabled() {
    MODULES_DISABLED.store(true, Ordering::Relaxed);
}

/// Sorted physical addresses of all frames belonging to loaded modules whose
/// direct-map aliases are sealed read-only (used by `swapper::selftest`).
pub fn direct_ro_frames() -> Vec<u64> {
    // Serialize against module load/unload with the sleeping mutex so we can
    // pre-size `frames` outside the `MODULES` spinlock (zero heap allocation
    // under `MODULES.read()`).
    let _guard = MODULE_MUTEX.lock();
    let count: usize = {
        let mods = MODULES.read();
        mods.iter()
            .map(|m| {
                m.mem.text.as_ref().map_or(0, |r| r.direct_ro_page_count())
                    + m.mem
                        .rodata
                        .as_ref()
                        .map_or(0, |r| r.direct_ro_page_count())
            })
            .sum()
    };
    let mut frames = Vec::with_capacity(count);
    {
        let mods = MODULES.read();
        for m in mods.iter() {
            if let Some(r) = &m.mem.text {
                r.push_direct_ro_frames(&mut frames);
            }
            if let Some(r) = &m.mem.rodata {
                r.push_direct_ro_frames(&mut frames);
            }
        }
    }
    frames.sort_unstable();
    frames
}

/// Check whether the current task may load or unload kernel modules
/// (Linux `may_init_module`). Checked once upfront at the syscall boundary
/// before reading userspace module images or names.
pub(super) fn may_init_module() -> Result<(), KernelError> {
    if !crate::task::capable(crate::task::CAP_SYS_MODULE) || modules_disabled() {
        return Err(KernelError::NotPermitted);
    }
    Ok(())
}

/// Result of resolving an exported symbol from kernel or a loaded module.
pub struct ResolvedSymbol {
    pub addr: usize,
    pub crc: u32,
    pub owner: Option<Arc<Module>>,
}

/// Look up a symbol in kernel `__ksymtab` first, then in live modules.
fn find_symbol(name: &str) -> Option<ResolvedSymbol> {
    for ks in kernel_ksymtab() {
        if ks.name_str() == name {
            return Some(ResolvedSymbol {
                addr: ks.addr as usize,
                crc: ks.crc,
                owner: None,
            });
        }
    }
    let mods = MODULES.read();
    for m in mods.iter() {
        if m.state.load(Ordering::Acquire) != ModuleState::Live {
            continue;
        }
        for sym in &m.exports {
            if sym.name == name {
                return Some(ResolvedSymbol {
                    addr: sym.addr,
                    crc: sym.crc,
                    owner: Some(m.clone()),
                });
            }
        }
    }
    None
}

/// A loaded kernel module (Linux `struct module`).
pub struct Module {
    pub name: String,
    args: String,
    state: AtomicModuleState,
    refcnt: AtomicI32,
    /// Woken when `refcnt` drops from 1 to 0 so failed-init rollback sleeps
    /// instead of spinning.
    refcnt_wq: WaitQueue,
    mem: ModMemory,
    /// RAII usage references pinning every dependency module until `self` drops.
    deps: Vec<ModuleRef>,
    exports: Vec<ExportedSym>,
    exit_fn: Option<extern "C" fn()>,
    sysfs_dir: Spinlock<Option<Arc<KNode>>>,
}

impl Module {
    fn state_str(&self) -> &'static str {
        self.state.load(Ordering::Acquire).proc_str()
    }

    fn initstate_str(&self) -> &'static str {
        self.state.load(Ordering::Acquire).initstate_str()
    }

    fn put_ref(&self) {
        if self.refcnt.fetch_sub(1, Ordering::AcqRel) == 1 {
            core::sync::atomic::fence(Ordering::SeqCst);
            self.refcnt_wq.wake_all();
        }
    }

    pub fn refcount(&self) -> i32 {
        self.refcnt.load(Ordering::Acquire)
    }

    pub fn size(&self) -> usize {
        self.mem.total_size()
    }
}

/// RAII module reference held by a mounted filesystem or dependent user
/// (Linux `try_module_get` / `module_put`).
pub struct ModuleRef(Arc<Module>);

impl ModuleRef {
    pub fn module(&self) -> &Arc<Module> {
        &self.0
    }

    /// The reference as a pointer, for `from_raw`; allocates nothing
    pub fn into_raw(self) -> *const Module {
        Arc::as_ptr(&core::mem::ManuallyDrop::new(self).0)
    }

    /// # Safety
    /// `raw` came from `into_raw` and was not given back yet.
    pub unsafe fn from_raw(raw: *const Module) -> Self {
        // SAFETY: `into_raw` kept the reference, as the caller warrants
        Self(unsafe { Arc::from_raw(raw) })
    }
}

impl Drop for ModuleRef {
    fn drop(&mut self) {
        self.0.put_ref();
    }
}

/// Take a usage reference on a module, also while its init runs: what that
/// registers is open to use at once; `None` if it is unloading or its init
/// failed (Linux try_module_get, module_is_live)
pub fn try_module_get(m: &Arc<Module>) -> Option<ModuleRef> {
    if m.state.load(Ordering::Acquire) == ModuleState::Going {
        return None;
    }
    // Full SeqCst Dekker ordering pairs with `delete_module`'s SeqCst
    // `state.store(ModuleState::Going)` + `refcnt.load(SeqCst)`.
    let prev = m.refcnt.fetch_add(1, Ordering::SeqCst);
    if prev < 0 || m.state.load(Ordering::SeqCst) == ModuleState::Going {
        m.put_ref();
        return None;
    }
    Some(ModuleRef(m.clone()))
}

/// `try_module_get` for a module that uses its symbols: not before its init
/// has ended (Linux strong_try_module_get)
fn strong_try_module_get(m: &Arc<Module>) -> Option<ModuleRef> {
    (m.state.load(Ordering::Acquire) == ModuleState::Live)
        .then(|| try_module_get(m))
        .flatten()
}

/// Return the module currently executing `init()` on the current task, if any.
pub(in crate::module) fn current_loading_module() -> Option<Arc<Module>> {
    let tid = crate::task::current::current_tid();
    LOADING
        .lock()
        .iter()
        .find(|(t, _)| *t == tid)
        .map(|(_, m)| m.clone())
}

fn create_sysfs(m: &Arc<Module>) {
    let Some(root) = SYS_MODULE.get() else {
        return;
    };
    let Ok(dir) = root.create_dir(m.name.as_bytes(), 0o755) else {
        return;
    };
    let weak: Weak<Module> = Arc::downgrade(m);
    let w1 = weak.clone();
    let _ = dir.create_file(
        b"initstate",
        0o444,
        kernfs::show(move |o| {
            if let Some(m) = w1.upgrade() {
                let _ = writeln!(o, "{}", m.initstate_str());
            }
        }),
    );
    let w2 = weak.clone();
    let _ = dir.create_file(
        b"refcnt",
        0o444,
        kernfs::show(move |o| {
            if let Some(m) = w2.upgrade() {
                let _ = writeln!(o, "{}", m.refcount());
            }
        }),
    );
    let _ = dir.create_file(
        b"coresize",
        0o444,
        kernfs::show(move |o| {
            if let Some(m) = weak.upgrade() {
                let _ = writeln!(o, "{}", m.size());
            }
        }),
    );
    let _ = dir.create_dir(b"holders", 0o755);
    // Add holder symlinks on each dependency's `holders/` directory.
    for dep in &m.deps {
        let dep_dir = dep.module().sysfs_dir.lock().clone();
        if let Some(dep_dir) = dep_dir
            && let Some(holders) = dep_dir.find(b"holders")
        {
            let _ = holders.create_link(m.name.as_bytes(), &dir);
        }
    }
    *m.sysfs_dir.lock() = Some(dir);
}

fn remove_sysfs(m: &Arc<Module>) {
    for dep in &m.deps {
        let dep_dir = dep.module().sysfs_dir.lock().clone();
        if let Some(dep_dir) = dep_dir
            && let Some(holders) = dep_dir.find(b"holders")
        {
            holders.remove_child(m.name.as_bytes());
        }
    }
    let dir = m.sysfs_dir.lock().take();
    if let Some(dir) = dir {
        dir.remove();
    }
}

/// Roll back a `ModuleState::Coming` module whose `init()` could not start or
/// returned a non-zero errno: mark `Going`, remove sysfs and registry entries
/// under `MODULE_MUTEX`, then sleep on `refcnt_wq` until transient users drain
/// followed by an RCU grace period.
fn rollback_coming_module(m: &Arc<Module>) {
    let lock = MODULE_MUTEX.lock();
    m.state.store(ModuleState::Going, Ordering::SeqCst);
    remove_sysfs(m);
    {
        let mut list = MODULES.write();
        if let Some(pos) = list.iter().position(|x| Arc::ptr_eq(x, m)) {
            list.remove(pos);
        }
    }
    drop(lock);
    m.refcnt_wq
        .wait_event(|| m.refcnt.load(Ordering::SeqCst) == 0);
    crate::sync::rcu::synchronize();
}

/// Load a `.ko` module from `elf_bytes` (Linux `load_module`).
///
/// Callers must check [`may_init_module`] before invoking this function.
pub fn load_module(elf_bytes: &[u8], uargs: &str, flags: u32) -> Result<(), KernelError> {
    if flags & !(super::MODULE_INIT_IGNORE_MODVERSIONS | super::MODULE_INIT_IGNORE_VERMAGIC) != 0 {
        return Err(KernelError::InvalidArgument);
    }

    let lock = MODULE_MUTEX.lock();

    let loaded = elf::load_elf(elf_bytes, flags, find_symbol)?;

    // Reject duplicate module names (Linux `add_unformed_module`: EEXIST).
    if MODULES.read().iter().any(|m| m.name == loaded.name) {
        return Err(KernelError::AlreadyExists);
    }

    // Hold a usage count on every dependency module.
    let mut dep_refs = Vec::new();
    kmem::try_reserve(&mut dep_refs, loaded.deps.len())?;
    for dep in &loaded.deps {
        let Some(r) = strong_try_module_get(dep) else {
            return Err(KernelError::Busy);
        };
        dep_refs.push(r);
    }

    let init_fn = loaded.init_fn;
    let m = try_arc(Module {
        name: loaded.name,
        args: String::from(uargs),
        state: AtomicModuleState::new(ModuleState::Coming),
        refcnt: AtomicI32::new(0),
        refcnt_wq: WaitQueue::new(),
        mem: loaded.mem,
        deps: dep_refs,
        exports: loaded.exports,
        exit_fn: loaded.exit_fn,
        sysfs_dir: Spinlock::new(None),
    })?;

    // Publish as COMING (grow backing Vec outside the spinlock via grow_locked).
    kmem::grow_locked(
        || MODULES.write(),
        |g| &mut **g,
        |mut list| {
            list.push(m.clone());
        },
    )?;
    create_sysfs(&m);

    // Drop `MODULE_MUTEX` before calling `mod->init()` so module init can take
    // subsystem locks (`FS_TYPES`, etc.) freely without lock-order inversions.
    drop(lock);

    let tid = crate::task::current::current_tid();
    if let Err(e) = kmem::grow_locked(
        || LOADING.lock(),
        |g| &mut **g,
        |mut l| {
            l.push((tid, m.clone()));
        },
    ) {
        // Never run `init_fn` unpinned (`current_loading_module() == None`):
        // roll back module registration and fail `load_module` with ENOMEM.
        rollback_coming_module(&m);
        return Err(e);
    }
    let init_rc = match init_fn {
        Some(f) => f(),
        None => 0,
    };
    {
        let mut l = LOADING.lock();
        if let Some(pos) = l.iter().position(|(t, _)| *t == tid) {
            l.swap_remove(pos);
        }
    }

    if init_rc != 0 {
        rollback_coming_module(&m);
        // Dropping `m` releases all `ModuleRef`s in `m.deps` and frees `ModMemory`.
        return Err(KernelError::from_errno(init_rc.unsigned_abs() as i32)
            .unwrap_or(KernelError::InvalidArgument));
    }

    let lock = MODULE_MUTEX.lock();
    m.state.store(ModuleState::Live, Ordering::Release);
    drop(lock);
    Ok(())
}

/// Unload a live module by name (Linux `delete_module(2)`).
///
/// Callers must check [`may_init_module`] before invoking this function.
pub fn delete_module(name: &str, _flags: u32) -> Result<(), KernelError> {
    if name.is_empty() || name.len() >= super::MODULE_NAME_LEN {
        return Err(KernelError::NotFound);
    }

    let mut lock = MODULE_MUTEX.lock();
    let target = {
        let list = MODULES.read();
        list.iter().find(|m| m.name == name).cloned()
    };
    let Some(m) = target else {
        return Err(KernelError::NotFound);
    };

    if m.state.load(Ordering::Acquire) != ModuleState::Live {
        return Err(KernelError::Busy);
    }
    if m.exit_fn.is_none() {
        return Err(KernelError::Busy);
    }
    if m.refcnt.load(Ordering::Acquire) != 0 {
        return Err(KernelError::WouldBlock);
    }

    // Transition LIVE -> GOING, then verify refcnt is still 0 (catches a
    // concurrent `try_module_get` that saw LIVE right before the store).
    m.state.store(ModuleState::Going, Ordering::SeqCst);
    if m.refcnt.load(Ordering::SeqCst) != 0 {
        m.state.store(ModuleState::Live, Ordering::Release);
        return Err(KernelError::WouldBlock);
    }

    let exit_fn = m.exit_fn;
    drop(lock);

    if let Some(f) = exit_fn {
        f();
    }

    lock = MODULE_MUTEX.lock();
    remove_sysfs(&m);
    {
        let mut list = MODULES.write();
        if let Some(pos) = list.iter().position(|x| Arc::ptr_eq(x, &m)) {
            list.remove(pos);
        }
    }
    drop(lock);
    // Wait an RCU grace period so any concurrent `MODULES` / RCU readers
    // finish releasing transient `Arc<Module>` references before returning.
    // Long-lived `owner: Arc<Module>` pins (e.g. an open hot-unplugged
    // chardev/tty) keep `ModMemory` mapped until their own release in thread
    // context, and `ModRegion::drop` performs zero heap allocations.
    crate::sync::rcu::synchronize();
    // Dropping `m` here drops `m.deps` (releasing dependency refcnts and Arcs)
    // and drops `ModMemory`, unmapping and freeing all regions.
    Ok(())
}

/// Generate `/proc/modules` content (Linux `kernel/module/procfs.c`):
/// `<name> <size> <refcnt> <holders|-> <Live|Loading|Unloading> 0x<addr>\n`
fn proc_modules(sf: &mut SeqBuf) -> Result<(), KernelError> {
    let _g = MODULE_MUTEX.lock();
    let count = MODULES.read().len();
    let mut snapshot = Vec::new();
    kmem::try_reserve(&mut snapshot, count)?;
    {
        let list = MODULES.read();
        for m in list.iter() {
            if snapshot.len() < snapshot.capacity() {
                snapshot.push(m.clone());
            }
        }
    }
    for m in &snapshot {
        let _ = write!(sf, "{} {} {} ", m.name, m.size(), m.refcount());
        let mut wrote_holder = false;
        for other in &snapshot {
            if other.deps.iter().any(|d| Arc::ptr_eq(d.module(), m)) {
                let _ = write!(sf, "{},", other.name);
                wrote_holder = true;
            }
        }
        if m.exit_fn.is_none() {
            let _ = write!(sf, "[permanent],");
            wrote_holder = true;
        }
        if !wrote_holder {
            let _ = write!(sf, "-");
        }
        let _ = writeln!(sf, " {} {:#x}", m.state_str(), m.mem.text_base());
    }
    Ok(())
}

/// Look up module parameter `param` for module `modname` (Linux `kernel/params.c`).
///
/// Checks `init_module(2)`/`finit_module(2)` `param_values` for the currently
/// loading module first (`<param>=<val>`), falling back to the kernel command
/// line (`<modname>.<param>=<val>`). Hyphens and underscores are equivalent.
pub fn modparam_get(modname: &str, param: &str) -> Option<String> {
    let tid = crate::task::current::current_tid();
    let loading_args = {
        let l = LOADING.lock();
        l.iter()
            .rev()
            .find(|(t, m)| *t == tid && crate::cmdline::param_name_eq(&m.name, modname))
            .map(|(_, m)| m.args.clone())
    };
    if let Some(args) = loading_args
        && let Some(v) = crate::cmdline::find_param(&args, None, param)
    {
        return Some(String::from(v));
    }
    crate::cmdline::module_param(modname, param).map(String::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_module_state_roundtrip_and_strings() {
        let st = AtomicModuleState::new(ModuleState::Coming);
        assert_eq!(st.load(Ordering::Acquire), ModuleState::Coming);
        assert_eq!(ModuleState::Coming.proc_str(), "Loading");
        assert_eq!(ModuleState::Coming.initstate_str(), "coming");

        st.store(ModuleState::Live, Ordering::Release);
        assert_eq!(st.load(Ordering::Acquire), ModuleState::Live);
        assert_eq!(ModuleState::Live.proc_str(), "Live");
        assert_eq!(ModuleState::Live.initstate_str(), "live");

        st.store(ModuleState::Going, Ordering::SeqCst);
        assert_eq!(st.load(Ordering::SeqCst), ModuleState::Going);
        assert_eq!(ModuleState::Going.proc_str(), "Unloading");
        assert_eq!(ModuleState::Going.initstate_str(), "going");
    }
}
