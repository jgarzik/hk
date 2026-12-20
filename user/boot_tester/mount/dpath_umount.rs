//! getcwd's name walk races a lazy unmount of the mount it climbs
//! through (Linux prepend_path under mount_lock and rename_lock, no
//! references taken).
//!
//! - DPATH_UMOUNT: a child process stands in a ramfs mounted at the
//!   bottom of a deep directory chain on vda1's vfat and loops getcwd,
//!   whose walk climbs out of the ramfs into the vfat mount; the parent
//!   meanwhile detaches the vfat mount (MNT_DETACH), so the last
//!   reference to it can go while a walk is inside it. Its teardown
//!   (releasing the block device) must not run inside the walk, which
//!   holds spin locks: a LOCKDEP boot reports it there. Every getcwd
//!   names the chain's directory, or (once detached) an unreachable
//!   path. Each round remounts both; at the end the chain is removed.

use crate::path::Path;
use core::ffi::CStr;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::harness::T;
use crate::helpers::{BlkDev, find_blkdev};
use crate::net::sk::now_ms;
use hk_syscall::Space;
use hk_syscall::{
    MAP_ANONYMOUS, MAP_SHARED, PROT_READ, PROT_WRITE, sys_chdir, sys_exit, sys_fork, sys_getcwd,
    sys_mkdir, sys_mount, sys_rmdir, sys_sched_yield, sys_umount2, sys_wait4,
};

/// Directories in the chain: enough that one walk takes long enough
/// for the unmount to land inside it
const DEPTH: usize = 1200;
const ROUNDS: u32 = 20;
/// getcwd calls per round
const CALLS: u32 = 200;
const MNT_DETACH: u64 = 2;
const DIR: &CStr = c"/tmp/dpm";

/// Shared between the two processes (written by one side each)
struct Sh {
    /// Round the walker is to run (parent)
    go: AtomicU32,
    /// Round the walker has entered the ramfs for (walker)
    ready: AtomicU32,
    /// Round the walker has finished (walker)
    done: AtomicU32,
    /// getcwd calls made (walker)
    calls: AtomicU32,
    /// getcwd results that were neither the chain's path nor an
    /// unreachable one (walker)
    bad: AtomicU32,
}

/// vda1's vfat, mounted at /tmp/dpm
fn mount_vfat(dev: &BlkDev) -> i64 {
    sys_mount(
        Some(&dev.path()),
        DIR,
        Some(c"vfat"),
        0,
        // A charset every Linux config has (its default may be absent)
        Some(c"iocharset=cp437"),
    )
}

/// Spin (yielding) until `f`, false after 10 s
fn wait(f: impl Fn() -> bool) -> bool {
    let t0 = now_ms();
    while !f() {
        if now_ms() - t0 > 10_000 {
            return false;
        }
        sys_sched_yield();
    }
    true
}

/// /tmp/dpm/d/d/.../d/c
fn chain() -> Path<{ 9 + 2 * DEPTH + 3 }> {
    bottom().with(b"/c")
}

/// The chain's bottom directory, without "/c"
fn bottom() -> Path<{ 9 + 2 * DEPTH + 3 }> {
    (0..DEPTH).fold(Path::new().with(b"/tmp/dpm"), |c, _| c.with(b"/d"))
}

pub fn run_tests() {
    let mut t = T::new(b"DPATH_UMOUNT");
    let Some(dev) = find_blkdev(b"vd", 32768) else {
        t.ok(b"no vda1", false, 0);
        t.done();
        return;
    };
    sys_mkdir(c"/tmp", 0o1777);
    sys_mkdir(DIR, 0o755);
    if !t.eq(b"mount", mount_vfat(&dev), 0) {
        t.done();
        return;
    }
    if build_chain(&mut t) {
        race(&mut t, &dev);
    }
    // The device is free again once every lazily detached mount's
    // teardown ran (the last one when its walker left)
    t.eq(b"remount", mount_vfat(&dev), 0);
    remove_chain(&mut t);
    sys_umount2(DIR, 0);
    sys_rmdir(DIR);
    t.done();
}

/// The chain under the vfat root, one level at a time
fn build_chain(t: &mut T) -> bool {
    sys_chdir(DIR);
    let mut ok = true;
    for _ in 0..DEPTH {
        if !t.eq(b"mkdir d", sys_mkdir(c"d", 0o755), 0) || !t.eq(b"chdir d", sys_chdir(c"d"), 0) {
            ok = false;
            break;
        }
    }
    ok = ok && t.eq(b"mkdir c", sys_mkdir(c"c", 0o755), 0);
    sys_chdir(c"/");
    ok
}

/// Remove what `build_chain` made, bottom up
fn remove_chain(t: &mut T) {
    if !t.eq(b"chdir bottom", sys_chdir(&bottom()), 0) {
        return;
    }
    t.eq(b"rmdir c", sys_rmdir(c"c"), 0);
    for _ in 0..DEPTH {
        sys_chdir(c"..");
        if !t.eq(b"rmdir d", sys_rmdir(c"d"), 0) {
            break;
        }
    }
    sys_chdir(c"/");
}

fn race(t: &mut T, dev: &BlkDev) {
    let mut vm = Space::new();
    let c = chain();
    let p = vm.mmap(
        0,
        4096,
        PROT_READ | PROT_WRITE,
        MAP_SHARED | MAP_ANONYMOUS,
        -1,
        0,
    );
    if !t.ok(b"mmap", p > 0, p) {
        return;
    }
    // SAFETY: a fresh shared zeroed page, larger than Sh; atomics only
    let sh = unsafe { &*(p as *const Sh) };
    let pid = sys_fork();
    if pid == 0 {
        walker(sh, &c);
    }
    for round in 1..=ROUNDS {
        if round > 1 && !t.eq(b"remount", mount_vfat(dev), 0) {
            break;
        }
        let r = sys_mount(Some(c"none"), &c, Some(c"ramfs"), 0, None);
        if !t.eq(b"mount ramfs", r, 0) {
            sys_umount2(DIR, 0);
            break;
        }
        // Counted before the walker starts: it may make all its calls
        // before this side runs again
        let base = sh.calls.load(Ordering::Acquire);
        sh.go.store(round, Ordering::Release);
        if !t.ok(
            b"walker ready",
            wait(|| sh.ready.load(Ordering::Acquire) == round),
            0,
        ) {
            break;
        }
        // Inside a batch of walks, detach the mount they climb through
        if !t.ok(
            b"walks under way",
            wait(|| sh.calls.load(Ordering::Acquire) >= base + 2),
            0,
        ) {
            break;
        }
        if !t.eq(b"umount2", sys_umount2(DIR, MNT_DETACH), 0) {
            break;
        }
        if !t.ok(
            b"walker done",
            wait(|| sh.done.load(Ordering::Acquire) == round),
            0,
        ) {
            break;
        }
    }
    // Stop the walker (a round past the last ends it)
    sh.go.store(ROUNDS + 1, Ordering::Release);
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    t.eq(b"walker status", i64::from(st), 0);
    t.eq(
        b"getcwd names",
        i64::from(sh.bad.load(Ordering::Acquire)),
        0,
    );
    vm.munmap(p as u64, 4096);
}

/// The child: each round, stand in the ramfs and walk out of it
fn walker(sh: &Sh, c: &CStr) -> ! {
    let mut buf = [0u8; 4096];
    let mut last = 0;
    loop {
        if !wait(|| sh.go.load(Ordering::Acquire) != last) {
            sys_exit(1);
        }
        last = sh.go.load(Ordering::Acquire);
        if last > ROUNDS {
            sys_exit(0);
        }
        sys_chdir(c);
        sh.ready.store(last, Ordering::Release);
        for _ in 0..CALLS {
            let r = sys_getcwd(&mut buf);
            // The full name until the detach, an unreachable one after
            let ok =
                r > 0 && (buf.starts_with(b"/tmp/dpm/d/d/") || buf.starts_with(b"(unreachable)"));
            if !ok {
                let b = sh.bad.load(Ordering::Relaxed);
                sh.bad.store(b + 1, Ordering::Release);
            }
            // The only writer: no read-modify-write needed
            let n = sh.calls.load(Ordering::Relaxed);
            sh.calls.store(n + 1, Ordering::Release);
        }
        sys_chdir(c"/");
        sh.done.store(last, Ordering::Release);
    }
}
