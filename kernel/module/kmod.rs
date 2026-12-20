//! Kernel module auto-loader (`request_module`, Linux `kernel/kmod.c`).
//!
//! Invokes `/sbin/modprobe -q -- <module_name>` (configurable via
//! `/proc/sys/kernel/modprobe`) through `task::umh::call_usermodehelper` when a
//! subsystem needs a module that is not yet loaded (e.g. `fs-vfat`, `fs-ext4`).

use alloc::string::String;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::sync::spin::Mutex as SpinMutex;
use crate::util::error::{KernelError, KernelResult};

/// Default modprobe helper path (Linux `CONFIG_MODPROBE_PATH`).
const DEFAULT_MODPROBE_PATH: &str = "/sbin/modprobe";

/// Maximum path length for `/proc/sys/kernel/modprobe` (Linux `KMOD_PATH_LEN`).
const KMOD_PATH_LEN: usize = 256;

/// Cap concurrent `request_module` invocations to prevent fork-bombs/recursion
/// (Linux `max_modprobes` / `kmod_concurrent_max`).
const MAX_KMOD_CONCURRENT: u32 = 16;

/// Fixed-buffer storage for `/proc/sys/kernel/modprobe` (copied onto the stack
/// under the spinlock so readers never allocate in atomic context).
struct ModprobeBuf {
    buf: [u8; KMOD_PATH_LEN],
    len: usize,
    set: bool,
}

impl ModprobeBuf {
    const fn new() -> Self {
        Self {
            buf: [0; KMOD_PATH_LEN],
            len: 0,
            set: false,
        }
    }
}

/// Configurable helper path (`/proc/sys/kernel/modprobe`), leaf spinlock.
static MODPROBE_PATH: SpinMutex<ModprobeBuf> = SpinMutex::new(ModprobeBuf::new());

/// Number of currently running `request_module` helpers.
static KMOD_CONCURRENT: AtomicU32 = AtomicU32::new(0);

/// Copy the current modprobe path into a stack buffer without allocating under the spinlock.
fn modprobe_path_snapshot() -> ([u8; KMOD_PATH_LEN], usize) {
    let g = MODPROBE_PATH.lock();
    if g.set {
        (g.buf, g.len)
    } else {
        let mut out = [0u8; KMOD_PATH_LEN];
        let def = DEFAULT_MODPROBE_PATH.as_bytes();
        out[..def.len()].copy_from_slice(def);
        (out, def.len())
    }
}

/// Return the current `/proc/sys/kernel/modprobe` path.
pub fn modprobe_path_show() -> String {
    let (buf, len) = modprobe_path_snapshot();
    String::from(core::str::from_utf8(&buf[..len]).unwrap_or(DEFAULT_MODPROBE_PATH))
}

/// Update `/proc/sys/kernel/modprobe` (empty string disables autoloading, as in Linux).
pub fn modprobe_path_store(val: &str) -> KernelResult<()> {
    if val.len() >= KMOD_PATH_LEN || val.bytes().any(|b| b == 0) {
        return Err(KernelError::InvalidArgument);
    }
    let mut g = MODPROBE_PATH.lock();
    g.buf[..val.len()].copy_from_slice(val.as_bytes());
    g.len = val.len();
    g.set = true;
    Ok(())
}

/// Validate a module/alias name passed to `request_module` (reject path
/// separators, NULs, leading `-`, or excessive length).
fn valid_module_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

/// Request that userspace load module or alias `name` via `/sbin/modprobe -q -- <name>`.
///
/// Returns `Ok(())` when the helper ran and exited with status 0, or an error
/// if autoloading is disabled, capped, or the helper failed.
pub fn request_module(name: &str) -> KernelResult<()> {
    if super::modules_disabled() || !valid_module_name(name) {
        return Err(KernelError::NotFound);
    }
    let (path_buf, path_len) = modprobe_path_snapshot();
    if path_len == 0 {
        return Err(KernelError::NotFound);
    }
    // Concurrency guard (atomically reserve a slot).
    let mut cur = KMOD_CONCURRENT.load(Ordering::Relaxed);
    loop {
        if cur >= MAX_KMOD_CONCURRENT {
            return Err(KernelError::OutOfMemory);
        }
        match KMOD_CONCURRENT.compare_exchange_weak(
            cur,
            cur + 1,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(v) => cur = v,
        }
    }
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            KMOD_CONCURRENT.fetch_sub(1, Ordering::Relaxed);
        }
    }
    let _guard = Guard;

    let path_b = &path_buf[..path_len];
    let argv: [&[u8]; 4] = [path_b, b"-q", b"--", name.as_bytes()];
    let envp: [&[u8]; 3] = [
        b"HOME=/",
        b"TERM=linux",
        b"PATH=/sbin:/usr/sbin:/bin:/usr/bin",
    ];
    let st = crate::task::umh::call_usermodehelper(path_b, &argv, &envp)?;
    if st == 0 {
        Ok(())
    } else {
        Err(KernelError::NotFound)
    }
}
