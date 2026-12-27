//! Allocation failure injection (Linux fail-nth, CONFIG_FAULT_INJECTION)
//!
//! For each syscall, /proc/self/fail-nth makes its 1st, 2nd, ...
//! allocation fail in turn until it completes without reaching one: every
//! ENOMEM path of the call runs. Each run must return (no panic, no hang)
//! and leave no descriptor behind. Skipped where the kernel has no
//! fail-nth (a Linux build without fault injection). failslab's
//! ignore-gfp-wait is N meanwhile (`Reach`), so GFP_KERNEL allocations
//! fail too (Linux's default skips them).
//!
//! - FAULT_INJECT_<CALL>: one line per syscall, with the paths it ran
//!   (among them the calls that gather tasks into a buffer the caller's
//!   task count sizes: PROC_READDIR, TASK_READDIR and CGROUP_PROCS, the
//!   last on a cgroup2 mount made for it)
//! - FAULT_INJECT_PRIO_PGRP: getpriority, setpriority and ioprio_get of
//!   a process group allocate nothing, so none can fail for memory
//! - FAULT_INJECT_EPOLL_ADD: an EPOLL_CTL_ADD without memory is ENOMEM
//!   and leaves nothing (the next add is no EEXIST); one that succeeds
//!   reports the file's events
//! - FAULT_INJECT_XATTR: setxattr/getxattr value buffers fail with
//!   ENOMEM (Linux kvmalloc), no panic
//! - FAULT_INJECT_AIO_POLL: an IOCB_CMD_POLL io_submit without memory
//!   for the request, its work or its wait entry is EAGAIN (Linux
//!   aio_get_req), at several failure points; the context goes on
//!   working and io_destroy does not wait for a request never made
//! - FAULT_INJECT_MUNMAP_SPLIT: munmap of the middle of a mapping
//!   without memory for the VMAs of its two splits is ENOMEM (Linux
//!   __split_vma) and unmaps nothing
//! - FAULT_INJECT_MAP_FIXED (hk only): a MAP_FIXED mmap, and a
//!   SHM_REMAP shmat, over the middle page of a mapping without memory
//!   for the new mapping or for splitting the old one is ENOMEM and
//!   the old pages are still there with their contents (Linux keeps
//!   them when the split fails and leaves a hole when the new VMA
//!   cannot be made, vms_abort_munmap_vmas)
//! - FAULT_INJECT_FAULT: a page fault whose allocation fails with
//!   memory to spare is retried: the write lands and nobody is killed
//!   (Linux pagefault_out_of_memory runs no OOM killer: the page
//!   allocator did, if memory was the reason)
//! - FAULT_INJECT_SHMAT: a shmat that fails for memory leaves the
//!   segment as it was: IPC_STAT shows no attach or detach time, no
//!   last pid and no attachment (Linux do_shmat: only shm_mmap, with
//!   the VMA made, stamps them)
//! - FAULT_INJECT_CGROUP_MKDIR: after each failed mkdir of a cgroup the
//!   name is still free (nothing half made)
//! - FAULT_INJECT_KNOBS: the debugfs knobs (failslab/ignore-gfp-wait,
//!   fail_page_alloc/{ignore-gfp-wait,ignore-gfp-highmem,min-order})
//!   read Linux's defaults and take writes; skipped without them

use crate::helpers::{print, print_num, println, skip};
use core::ffi::CStr;
use hk_syscall::{
    EpollEvent, O_CREAT, O_DIRECTORY, O_RDONLY, O_RDWR, sys_close, sys_epoll_create1,
    sys_epoll_ctl, sys_epoll_wait, sys_eventfd2, sys_exit, sys_fork, sys_getdents64,
    sys_inotify_init1, sys_lseek, sys_mkdir, sys_mount, sys_open, sys_pipe2, sys_read, sys_rmdir,
    sys_signalfd4, sys_socket, sys_socketpair, sys_timerfd_create, sys_umount2, sys_unlink,
    sys_wait4, sys_write,
};

/// Most failure points one call is tried with
const MAX_NTH: u32 = 400;

/// A name, the call, and what undoes its success
type Case = (&'static [u8], fn() -> i64, fn(i64));

pub fn run_tests() {
    knobs();
    let path = c"/proc/self/fail-nth";
    let fd = sys_open(path, O_RDWR, 0);
    if fd < 0 {
        skip(b"FAULT_INJECT", b"no /proc/self/fail-nth");
        return;
    }
    let fd = fd as i32;
    let reach = Reach::new(false);
    let calls: [Case; 14] = [
        (b"SOCKETPAIR", socketpair, close_pair),
        (b"SOCKET_INET", || sys_socket(2, 1, 0), close_one),
        (b"PIPE2", pipe2, close_pair),
        (b"EVENTFD", || sys_eventfd2(0, 0), close_one),
        (b"EPOLL", epoll, close_pair),
        (b"TIMERFD", || sys_timerfd_create(1, 0), close_one),
        (b"SIGNALFD", signalfd, close_one),
        (b"INOTIFY", || sys_inotify_init1(0), close_one),
        (b"CREAT", creat, close_one),
        (b"XATTR", xattr, |_| {}),
        (b"PROC_READDIR", || getdents(c"/proc"), |_| {}),
        (b"TASK_READDIR", || getdents(c"/proc/self/task"), |_| {}),
        (b"IO_SETUP", io_setup, io_destroy),
        (b"MMAP", mmap, |a| {
            // SAFETY: the mapping `mmap` just made, which nothing uses
            unsafe { hk_syscall::sys_munmap(a as u64, 3 * PAGE) };
        }),
    ];
    for (name, call, undo) in calls {
        run(fd, name, call, undo);
    }
    prio_pgrp(fd);
    run(fd, b"FORK", fork, |_| {});
    cgroup_procs(fd);
    epoll_add(fd);
    aio_poll(fd);
    aio_fsync(fd);
    munmap_split(fd);
    map_fixed(fd);
    fault_retry();
    shmat(fd);
    cgroup_mkdir(fd);
    set(fd, 0);
    drop(reach);
    sys_close(fd as u64);
}

/// mkdir in a cgroup2 mount with the 1st, 2nd, ... allocation failing:
/// after a failure, the same mkdir without injection succeeds (a leaked
/// cgroup would make it EEXIST)
fn cgroup_mkdir(fd: i32) {
    let mp = c"/tmp/cgfi";
    let d = c"/tmp/cgfi/x";
    sys_mkdir(c"/tmp", 0o1777);
    sys_mkdir(mp, 0o755);
    sys_mount(Some(c"none"), mp, Some(c"cgroup2"), 0, None);
    let mut nth = 1;
    let mut done = false;
    let mut leaked = 0;
    while nth <= MAX_NTH {
        set(fd, nth);
        let r = sys_mkdir(d, 0o755);
        let left = get(fd);
        set(fd, 0);
        if r != 0 && sys_mkdir(d, 0o755) != 0 {
            leaked = nth;
        }
        sys_rmdir(d);
        if left != 0 {
            done = true;
            break;
        }
        nth += 1;
    }
    sys_umount2(mp, 0);
    sys_rmdir(mp);
    print(b"FAULT_INJECT_CGROUP_MKDIR");
    if done && leaked == 0 {
        print(b":OK (");
        print_num(i64::from(nth - 1));
        println(b" failure points)");
    } else {
        print(b":FAIL done=");
        print_num(i64::from(done));
        print(b" leaked at ");
        print_num(i64::from(leaked));
        println(b"");
    }
}

/// Read directory `path` to its end: 0, or the first error
fn getdents(path: &CStr) -> i64 {
    let fd = sys_open(path, O_RDONLY | O_DIRECTORY, 0);
    if fd < 0 {
        return fd;
    }
    let mut b = [0u8; 1024];
    let mut r = sys_getdents64(fd as u64, &mut b[..]);
    while r > 0 {
        r = sys_getdents64(fd as u64, &mut b[..]);
    }
    sys_close(fd as u64);
    r
}

/// The process-group priority calls walk the group in place (Linux
/// do_each_pid_thread under tasklist_lock): with the next allocation
/// set to fail, each succeeds and that failure is still to come
fn prio_pgrp(fd: i32) {
    use hk_syscall::{IOPRIO_WHO_PGRP, PRIO_PGRP, sys_getpriority, sys_setpriority};
    // The group's nice now, set again: nothing changes
    let nice = 20 - sys_getpriority(PRIO_PGRP, 0);
    let calls: [(&[u8], &dyn Fn() -> i64); 3] = [
        (b"getpriority", &|| sys_getpriority(PRIO_PGRP, 0)),
        (b"setpriority", &|| {
            sys_setpriority(PRIO_PGRP, 0, nice as i32)
        }),
        (b"ioprio_get", &|| {
            hk_syscall::sys_ioprio_get(IOPRIO_WHO_PGRP, 0)
        }),
    ];
    for (name, call) in calls {
        set(fd, 1);
        let r = call();
        let left = get(fd);
        set(fd, 0);
        if r < 0 || left != 1 {
            print(b"FAULT_INJECT_PRIO_PGRP:FAIL ");
            print(name);
            print(b" returned ");
            print_num(r);
            print(b", fail-nth left ");
            print_num(i64::from(left));
            println(b"");
            return;
        }
    }
    println(b"FAULT_INJECT_PRIO_PGRP:OK");
}

/// The root cgroup's cgroup.procs, read on a cgroup2 mount made for it
fn cgroup_procs(fd: i32) {
    let mp = c"/tmp/cgfi";
    sys_mkdir(c"/tmp", 0o1777);
    sys_mkdir(mp, 0o755);
    sys_mount(Some(c"none"), mp, Some(c"cgroup2"), 0, None);
    run(fd, b"CGROUP_PROCS", read_procs, |_| {});
    sys_umount2(mp, 0);
    sys_rmdir(mp);
}

/// One read of /tmp/cgfi/cgroup.procs: 0, or the error
fn read_procs() -> i64 {
    let f = sys_open(c"/tmp/cgfi/cgroup.procs", O_RDONLY, 0);
    if f < 0 {
        return f;
    }
    let mut b = [0u8; 256];
    let r = sys_read(f as u64, &mut b);
    sys_close(f as u64);
    r.min(0)
}

/// Inject the 1st, 2nd, ... allocation failure into `call` until it gets
/// through; `undo` releases a success. Reports the failure points run.
fn run(fd: i32, name: &[u8], call: fn() -> i64, undo: fn(i64)) {
    let before = lowest_free_fd();
    let socks = unix_sockets();
    let mut nth = 1;
    let mut done = false;
    while nth <= MAX_NTH {
        set(fd, nth);
        let r = call();
        let left = get(fd);
        set(fd, 0);
        if r >= 0 {
            undo(r);
        }
        if left != 0 {
            // It finished before its nth allocation
            done = true;
            break;
        }
        nth += 1;
    }
    let after = lowest_free_fd();
    let socks_after = unix_sockets();
    print(b"FAULT_INJECT_");
    print(name);
    if done && before == after && socks == socks_after {
        print(b":OK (");
        print_num(i64::from(nth - 1));
        println(b" failure points)");
    } else {
        print(b":FAIL done=");
        print_num(i64::from(done));
        print(b" fds before ");
        print_num(before);
        print(b" after ");
        print_num(after);
        print(b", unix sockets before ");
        print_num(socks);
        print(b" after ");
        print_num(socks_after);
        println(b"");
    }
}

pub fn set(fd: i32, n: u32) {
    let mut b = [0u8; 12];
    let len = fmt_u32(n, &mut b);
    sys_lseek(fd, 0, 0);
    sys_write(fd as u64, &b[..len]);
}

pub fn get(fd: i32) -> u32 {
    let mut b = [0u8; 16];
    sys_lseek(fd, 0, 0);
    let n = sys_read(fd as u64, &mut b);
    b[..n.max(0) as usize]
        .iter()
        .take_while(|c| c.is_ascii_digit())
        .fold(0u32, |v, c| v * 10 + u32::from(c - b'0'))
}

fn fmt_u32(mut n: u32, out: &mut [u8; 12]) -> usize {
    let mut tmp = [0u8; 12];
    let mut i = 0;
    loop {
        tmp[i] = b'0' + (n % 10) as u8;
        i += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for j in 0..i {
        out[j] = tmp[i - 1 - j];
    }
    i
}

/// Lines of /proc/net/unix: a socket left behind shows as one more
fn unix_sockets() -> i64 {
    let fd = sys_open(c"/proc/net/unix", O_RDONLY, 0);
    if fd < 0 {
        return -1;
    }
    let mut lines = 0;
    let mut b = [0u8; 512];
    loop {
        let n = sys_read(fd as u64, &mut b);
        if n <= 0 {
            break;
        }
        lines += b[..n as usize].iter().filter(|&&c| c == b'\n').count() as i64;
    }
    sys_close(fd as u64);
    lines
}

/// The descriptor the next open gets: a leak shows as a higher one
fn lowest_free_fd() -> i64 {
    let fd = sys_open(c"/dev/null", O_RDONLY, 0);
    sys_close(fd as u64);
    fd
}

fn close_one(fd: i64) {
    sys_close(fd as u64);
}

/// Pairs come back packed as (a << 32) | b
fn close_pair(p: i64) {
    sys_close((p >> 32) as u64);
    sys_close((p & 0xffff_ffff) as u64);
}

fn pack(a: i32, b: i32) -> i64 {
    (i64::from(a) << 32) | i64::from(b as u32)
}

fn socketpair() -> i64 {
    let mut sv = [0i32; 2];
    let r = sys_socketpair(1, 1, 0, &mut sv);
    if r < 0 { r } else { pack(sv[0], sv[1]) }
}

fn pipe2() -> i64 {
    let mut p = [0i32; 2];
    let r = sys_pipe2(&mut p, 0);
    if r < 0 { r } else { pack(p[0], p[1]) }
}

/// An epoll instance watching an eventfd
fn epoll() -> i64 {
    let ep = sys_epoll_create1(0);
    if ep < 0 {
        return ep;
    }
    let efd = sys_eventfd2(0, 0);
    if efd < 0 {
        sys_close(ep as u64);
        return efd;
    }
    let ev = EpollEvent { events: 1, data: 0 };
    sys_epoll_ctl(ep as i32, 1, efd as i32, Some(&ev));
    pack(ep as i32, efd as i32)
}

/// EPOLL_CTL_ADD of a fresh eventfd with each allocation failing in
/// turn: ENOMEM and not watched, or watched and heard
fn epoll_add(fd: i32) {
    let mut t = crate::harness::T::new(b"FAULT_INJECT_EPOLL_ADD");
    let ep = sys_epoll_create1(0) as i32;
    let ev = EpollEvent { events: 1, data: 7 };
    let (mut nth, mut failed) = (1, 0);
    while nth <= MAX_NTH {
        let efd = sys_eventfd2(0, 0) as i32;
        set(fd, nth);
        let r = sys_epoll_ctl(ep, 1, efd, Some(&ev));
        let left = get(fd);
        set(fd, 0);
        if r == 0 {
            let mut got = [EpollEvent { events: 0, data: 0 }; 2];
            let one = 1u64.to_ne_bytes();
            sys_write(efd as u64, &one[..8]);
            t.eq(b"heard", sys_epoll_wait(ep, &mut got, 0), 1);
        } else {
            failed += 1;
            t.eq(b"refused", r, -12);
            t.eq(b"not watched", sys_epoll_ctl(ep, 2, efd, Some(&ev)), -2);
        }
        sys_close(efd as u64);
        if left != 0 {
            break;
        }
        nth += 1;
    }
    t.ok(b"ran through", nth <= MAX_NTH, i64::from(nth));
    t.ok(b"some failed", failed > 0, failed);
    sys_close(ep as u64);
    t.done();
}

fn signalfd() -> i64 {
    let mask: u64 = 1 << 9; // SIGUSR1
    sys_signalfd4(-1, &mask, 8, 0)
}

fn creat() -> i64 {
    let p = c"/tmp/fault_inject";
    let fd = sys_open(p, O_CREAT | O_RDWR, 0o600);
    sys_unlink(p);
    fd
}

use crate::helpers::PAGE;

/// Three pages of private anonymous memory: the address, or the error
fn mmap() -> i64 {
    use hk_syscall::{MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE};
    let (prot, flags) = (PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    hk_syscall::sys_mmap(0, 3 * PAGE, prot, flags, -1, 0)
}

/// munmap of the middle page of three, with the 1st, 2nd, ... allocation
/// failing: ENOMEM leaves all three mapped (mincore sees them), at
/// least once for each of the two VMAs the splits make
fn munmap_split(fd: i32) {
    use hk_syscall::{MAP_ANONYMOUS, MAP_FIXED_NOREPLACE, MAP_PRIVATE, PROT_READ, PROT_WRITE};
    const ENOMEM: i64 = -12;
    let mut t = crate::harness::T::new(b"FAULT_INJECT_MUNMAP_SPLIT");
    let base = mmap();
    if !t.ok(b"mmap", base > 0, base) {
        return t.done();
    }
    let base = base as u64;
    let mut vec = [0u8; 3];
    let (mut enomem, mut done) = (0, false);
    for nth in 1..=MAX_NTH {
        set(fd, nth);
        // SAFETY: the middle page of this test's mapping, used by nothing
        let r = unsafe { hk_syscall::sys_munmap(base + PAGE, PAGE) };
        let left = get(fd);
        set(fd, 0);
        if r == 0 {
            // The hole back, for the next round
            let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE;
            let m = hk_syscall::sys_mmap(base + PAGE, PAGE, PROT_READ | PROT_WRITE, flags, -1, 0);
            t.eq(b"hole mapped again", m, (base + PAGE) as i64);
        } else {
            enomem += i64::from(t.eq(b"munmap", r, ENOMEM));
            let m = hk_syscall::sys_mincore(base, 3 * PAGE, &mut vec);
            t.eq(b"still mapped", m, 0);
        }
        if left != 0 {
            done = true;
            break;
        }
    }
    t.ok(b"got through", done, 0);
    t.ok(b"ENOMEM failure points", enomem >= 2, enomem);
    // SAFETY: this test's mapping, used by nothing
    unsafe { hk_syscall::sys_munmap(base, 3 * PAGE) };
    t.done();
}

/// A MAP_FIXED mmap (then a SHM_REMAP shmat) over the middle page of
/// three, with the 1st, 2nd, ... allocation failing: ENOMEM leaves all
/// three mapped (mincore sees them) with what was written to them
fn map_fixed(fd: i32) {
    use hk_syscall::{
        IPC_CREAT, MAP_ANONYMOUS, MAP_FIXED, MAP_FIXED_NOREPLACE, MAP_PRIVATE, PROT_READ,
        PROT_WRITE, shm, sys_shmctl, sys_shmget,
    };
    const ENOMEM: i64 = -12;
    const SHM_REMAP: i32 = 0o40000;
    const MARK: u64 = 0x6d61_705f_6669_7865;
    let name = b"FAULT_INJECT_MAP_FIXED";
    if crate::helpers::host_mode() {
        skip(
            name,
            b"Linux leaves a hole where the new mapping could not be made",
        );
        return;
    }
    let mut t = crate::harness::T::new(name);
    let mut vm = hk_syscall::Space::new();
    let (prot, flags) = (PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    let base = vm.mmap(0, 3 * PAGE, prot, flags, -1, 0);
    let id = sys_shmget(0, PAGE as usize, IPC_CREAT | 0o600);
    if !t.ok(b"mmap", base > 0, base) || !t.ok(b"shmget", id >= 0, id) {
        return t.done();
    }
    let (base, id) = (base as u64, id as i32);
    let mid = base + PAGE;
    for shm_remap in [false, true] {
        let (mut failed, mut done) = (0, false);
        for nth in 1..=MAX_NTH {
            for i in 0..3 {
                vm.put::<u64>(base + i * PAGE, MARK + i);
            }
            set(fd, nth);
            let r = if shm_remap {
                vm.shmat(id, mid, SHM_REMAP)
            } else {
                vm.mmap(mid, PAGE, prot, flags | MAP_FIXED, -1, 0)
            };
            let left = get(fd);
            set(fd, 0);
            if r < 0 {
                failed += i64::from(t.eq(b"error", r, ENOMEM));
                let mut vec = [0u8; 3];
                let m = hk_syscall::sys_mincore(base, 3 * PAGE, &mut vec);
                if !t.eq(b"still mapped", m, 0) {
                    break;
                }
                for i in 0..3 {
                    let v = vm.get::<u64>(base + i * PAGE);
                    t.eq(b"contents kept", v as i64, (MARK + i) as i64);
                }
            } else {
                t.eq(b"mapped at", r, mid as i64);
                if shm_remap {
                    // Private memory again, for the next round
                    vm.shmdt(mid);
                    let m = vm.mmap(mid, PAGE, prot, flags | MAP_FIXED_NOREPLACE, -1, 0);
                    if !t.eq(b"hole mapped again", m, mid as i64) {
                        break;
                    }
                }
            }
            if left != 0 {
                done = true;
                break;
            }
        }
        t.ok(b"got through", done, 0);
        t.ok(b"ENOMEM failure points", failed >= 2, failed);
    }
    vm.munmap(base, 3 * PAGE);
    sys_shmctl(id, shm::IPC_RMID, 0);
    t.done();
}

/// Child: write to fresh pages, 2MB apart (each needs a page table
/// too), with the 1st, 2nd, ... allocation of the fault failing; exit
/// 0 if at least one fault met its failure and every write landed
fn fault_retry_child() -> u64 {
    use hk_syscall::{MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE};
    const STEP: u64 = 2 << 20;
    const ROUNDS: u64 = 8;
    let fd = sys_open(c"/proc/self/fail-nth", O_RDWR, 0);
    if fd < 0 {
        return 2;
    }
    let fd = fd as i32;
    let mut vm = hk_syscall::Space::new();
    let (prot, flags) = (PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    let base = vm.mmap(0, ROUNDS * STEP, prot, flags, -1, 0);
    if base < 0 {
        return 3;
    }
    let mut hit = 0;
    for i in 0..ROUNDS {
        let at = base as u64 + i * STEP;
        set(fd, 1 + i as u32);
        vm.put::<u8>(at, 0x40 + i as u8);
        hit += u64::from(get(fd) == 0);
        set(fd, 0);
        if vm.get::<u8>(at) != 0x40 + i as u8 {
            return 4;
        }
    }
    if hit == 0 { 5 } else { 0 }
}

fn fault_retry() {
    let mut t = crate::harness::T::new(b"FAULT_INJECT_FAULT");
    let pages = Reach::new(true);
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(fault_retry_child());
    }
    let mut st = 0i32;
    t.eq(b"wait", sys_wait4(pid, Some(&mut st), 0, None), pid);
    t.eq(b"child status (9: killed)", i64::from(st), 0);
    drop(pages);
    t.done();
}

/// shmat of a fresh segment with the 1st, 2nd, ... allocation failing:
/// ENOMEM, and IPC_STAT as before any attach each time
fn shmat(fd: i32) {
    use hk_syscall::{IPC_CREAT, shm, sys_shmctl, sys_shmget};
    const ENOMEM: i64 = -12;
    let mut t = crate::harness::T::new(b"FAULT_INJECT_SHMAT");
    let mut vm = hk_syscall::Space::new();
    let id = sys_shmget(0, PAGE as usize, IPC_CREAT | 0o600);
    if !t.ok(b"shmget", id >= 0, id) {
        return t.done();
    }
    let id = id as i32;
    let (mut failed, mut done) = (0, false);
    for nth in 1..=MAX_NTH {
        set(fd, nth);
        let a = vm.shmat(id, 0, 0);
        let left = get(fd);
        set(fd, 0);
        if a >= 0 {
            done = left != 0;
            vm.shmdt(a as u64);
            break;
        }
        failed += i64::from(t.eq(b"shmat", a, ENOMEM));
        // shmid64_ds in words: shm_atime, shm_dtime, shm_lpid (the
        // high half of its word), shm_nattch
        let mut ds = [0u64; 14];
        t.eq(b"stat", sys_shmctl(id, shm::IPC_STAT, &mut ds), 0);
        t.eq(b"atime after a failed shmat", ds[7] as i64, 0);
        t.eq(b"dtime after a failed shmat", ds[8] as i64, 0);
        t.eq(b"lpid after a failed shmat", (ds[10] >> 32) as i64, 0);
        t.eq(b"nattch after a failed shmat", ds[11] as i64, 0);
    }
    t.ok(b"got through", done, 0);
    t.ok(b"ENOMEM failure points", failed >= 1, failed);
    sys_shmctl(id, shm::IPC_RMID, 0);
    t.done();
}

/// io_setup of a small context: its id (a user address), or the error
fn io_setup() -> i64 {
    let mut id = 0u64;
    match hk_syscall::sys_io_setup(8, &mut id) {
        0 => id as i64,
        e => e,
    }
}

fn io_destroy(id: i64) {
    // SAFETY: the context `io_setup` just made; nothing uses its ring
    unsafe { hk_syscall::sys_io_destroy(id as u64) };
}

/// IOCB_CMD_POLL submitted with the 1st, 2nd, ... allocation failing:
/// the request, its work and its wait entry (one allocation in Linux,
/// aio_get_req) fail with EAGAIN, anything else with ENOMEM; a request
/// taken completes when the pipe is written, and so does one submitted
/// after all the failures
fn aio_poll(fd: i32) {
    const EAGAIN: i64 = -11;
    const ENOMEM: i64 = -12;
    const POLLIN: u64 = 1;
    let mut t = crate::harness::T::new(b"FAULT_INJECT_AIO_POLL");
    let id = io_setup();
    let mut p = [0i32; 2];
    if !t.ok(b"setup", id > 0 && sys_pipe2(&mut p, 0) == 0, id) {
        return t.done();
    }
    let ctx = id as u64;
    // The ring's header mapped before a fault can fail: a submit that
    // cannot read the context's id there is EINVAL (Linux lookup_ioctx)
    // SAFETY: the ring's first page is mapped at the context id
    let nr = unsafe { (ctx as *const u32).add(1).read_volatile() };
    t.ok(b"ring mapped", nr != 0, i64::from(nr));
    let cb = hk_syscall::Iocb::poll(p[0], POLLIN, 7);
    // Written, the pipe completes the poll taken; then it is drained
    let complete = |t: &mut crate::harness::T, why: &'static [u8]| {
        let mut ev = [hk_syscall::IoEvent::default(); 1];
        let mut b = [0u8; 1];
        sys_write(p[1] as u64, b"x");
        let n = hk_syscall::sys_io_getevents(ctx, 1, &mut ev, None);
        t.ok(why, n == 1 && ev[0].data == 7 && ev[0].res == 1, n);
        sys_read(p[0] as u64, &mut b);
    };
    let (mut again, mut done) = (0, false);
    for nth in 1..=MAX_NTH {
        set(fd, nth);
        let r = hk_syscall::sys_io_submit(ctx, &[&cb]);
        let left = get(fd);
        set(fd, 0);
        match r {
            1 => complete(&mut t, b"event of a taken request"),
            EAGAIN => again += 1,
            ENOMEM => {}
            _ => {
                t.eq(b"submit", r, EAGAIN);
            }
        }
        if left != 0 {
            done = true;
            break;
        }
    }
    t.ok(b"got through", done, 0);
    // At least the request, its work and its wait entry
    t.ok(b"EAGAIN failure points", again >= 4, again);
    t.eq(b"submit after", hk_syscall::sys_io_submit(ctx, &[&cb]), 1);
    complete(&mut t, b"event after");
    sys_close(p[0] as u64);
    sys_close(p[1] as u64);
    io_destroy(id);
    t.done();
}

/// IOCB_CMD_FSYNC submitted with the 1st, 2nd, ... allocation failing:
/// returns EAGAIN/ENOMEM cleanly without panicking, and completes normally
/// once injection is cleared.
fn aio_fsync(fd: i32) {
    const EAGAIN: i64 = -11;
    const ENOMEM: i64 = -12;
    let mut t = crate::harness::T::new(b"FAULT_INJECT_AIO_FSYNC");
    let id = io_setup();
    let f = sys_open(c"/tmp/fault_aio_fsync", O_CREAT | O_RDWR, 0o600);
    if !t.ok(b"setup", id > 0 && f >= 0, id) {
        if f >= 0 {
            sys_close(f as u64);
            sys_unlink(c"/tmp/fault_aio_fsync");
        }
        if id > 0 {
            io_destroy(id);
        }
        return t.done();
    }
    let ctx = id as u64;
    // SAFETY: the ring's first page is mapped at the context id
    let nr = unsafe { (ctx as *const u32).add(1).read_volatile() };
    t.ok(b"ring mapped", nr != 0, i64::from(nr));
    let cb = hk_syscall::Iocb::new(hk_syscall::IOCB_CMD_FSYNC, f as i32, 9);
    let reap = |t: &mut crate::harness::T, why: &'static [u8]| {
        let mut ev = [hk_syscall::IoEvent::default(); 1];
        let n = hk_syscall::sys_io_getevents(ctx, 1, &mut ev, None);
        t.ok(why, n == 1 && ev[0].data == 9 && ev[0].res == 0, n);
    };
    let (mut failed, mut done) = (0i64, false);
    for nth in 1..=MAX_NTH {
        set(fd, nth);
        let r = hk_syscall::sys_io_submit(ctx, &[&cb]);
        let left = get(fd);
        set(fd, 0);
        match r {
            1 => reap(&mut t, b"event of a taken fsync"),
            EAGAIN | ENOMEM => failed += 1,
            _ => {
                t.eq(b"submit", r, EAGAIN);
            }
        }
        if left != 0 {
            done = true;
            break;
        }
    }
    t.ok(b"got through", done, 0);
    t.ok(b"some failed", failed > 0, failed);
    t.eq(b"submit after", hk_syscall::sys_io_submit(ctx, &[&cb]), 1);
    reap(&mut t, b"event after");
    sys_close(f as u64);
    sys_unlink(c"/tmp/fault_aio_fsync");
    io_destroy(id);
    t.done();
}

/// fork; the child exits at once
fn fork() -> i64 {
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(0);
    }
    if pid > 0 {
        let mut st = 0;
        sys_wait4(pid, Some(&mut st), 0, None);
    }
    pid
}

/// setxattr then getxattr of a 64-byte user.* value on a scratch file
fn xattr() -> i64 {
    let p = c"/tmp/fault_xattr";
    let fd = sys_open(p, O_CREAT | O_RDWR, 0o600);
    sys_close(fd as u64);
    let v = [b'v'; 64];
    let r = hk_syscall::sys_setxattr(p, c"user.t", &v, 0);
    let mut b = [0u8; 64];
    let g = hk_syscall::sys_getxattr(p, c"user.t", &mut b);
    sys_unlink(p);
    if r < 0 { r } else { g.min(0) }
}

/// FAULT_INJECT_KNOBS: Linux's defaults (Y, Y, Y, 1), a bool written
/// as "N" and "on" read back as N and Y, min-order written in hex read
/// back in decimal (debugfs_create_bool / debugfs_create_u32); each
/// restored
fn knobs() {
    const N: &[u8] = b"FAULT_INJECT_KNOBS";
    let mut st = hk_syscall::Stat::default();
    let mounted = hk_syscall::sys_stat(KNOBS[0], &mut st) < 0
        && sys_mount(Some(c"debugfs"), DEBUGFS, Some(c"debugfs"), 0, None) == 0;
    let hm = c"/sys/kernel/debug/fail_page_alloc/ignore-gfp-highmem";
    let files: [(&CStr, &[u8]); 4] = [
        (KNOBS[0], b"Y\n"),
        (KNOBS[1], b"Y\n"),
        (hm, b"Y\n"),
        (KNOBS[2], b"1\n"),
    ];
    let mut why: Option<(&[u8], i64)> = None;
    for (i, (p, want)) in files.iter().enumerate() {
        let (b, n) = knob(p, b"");
        if n < 0 {
            if mounted {
                sys_umount2(DEBUGFS, 0);
            }
            // A host kernel may lack CONFIG_FAILSLAB / FAIL_PAGE_ALLOC;
            // hk always has them
            if crate::helpers::host_mode() {
                return skip(N, b"no fault-injection debugfs knobs");
            }
            why = Some((b"knob missing", i as i64));
            break;
        }
        if &b[..n as usize] != *want && why.is_none() {
            why = Some((b"default", i as i64));
        }
    }
    let steps: [(&CStr, &[u8], &[u8]); 3] = [
        (KNOBS[1], b"N", b"N\n"),
        (KNOBS[1], b"on", b"Y\n"),
        (KNOBS[2], b"0x2\n", b"2\n"),
    ];
    for (i, (p, w, want)) in steps.iter().enumerate() {
        let (old, n) = knob(p, w);
        let (b, m) = knob(p, &old[..n.max(0) as usize]);
        if &b[..m.max(0) as usize] != *want && why.is_none() {
            why = Some((b"written", i as i64));
        }
    }
    if mounted {
        sys_umount2(DEBUGFS, 0);
    }
    match why {
        Some((w, v)) => crate::harness::fail_why(N, w, v),
        None => crate::harness::pass(N),
    }
}

/// The debugfs knob files `Reach` sets
const KNOBS: [&CStr; 3] = [
    c"/sys/kernel/debug/failslab/ignore-gfp-wait",
    c"/sys/kernel/debug/fail_page_alloc/ignore-gfp-wait",
    c"/sys/kernel/debug/fail_page_alloc/min-order",
];
const DEBUGFS: &CStr = c"/sys/kernel/debug";

/// What fail-nth reaches, widened for a test (Linux's knobs by default
/// skip allocations that may sleep, and single pages): failslab's
/// ignore-gfp-wait N and, with `pages`, fail_page_alloc's ignore-gfp-wait
/// N and min-order 0, as Documentation/fault-injection's fail-nth
/// example sets them. debugfs is mounted at /sys/kernel/debug if it is
/// not. Dropping it restores the knobs (and unmounts what it mounted);
/// a kernel without them is left as it is.
pub struct Reach {
    saved: [([u8; 16], i64); 3],
    mounted: bool,
}

impl Reach {
    pub fn new(pages: bool) -> Self {
        let mut st = hk_syscall::Stat::default();
        let mounted = hk_syscall::sys_stat(KNOBS[0], &mut st) < 0
            && sys_mount(Some(c"debugfs"), DEBUGFS, Some(c"debugfs"), 0, None) == 0;
        let mut r = Self {
            saved: [([0; 16], -1); 3],
            mounted,
        };
        let want: [&[u8]; 3] = [b"N", b"N", b"0"];
        let n = if pages { 3 } else { 1 };
        for i in 0..n {
            r.saved[i] = knob(KNOBS[i], want[i]);
        }
        r
    }
}

impl Drop for Reach {
    fn drop(&mut self) {
        for (i, (b, n)) in self.saved.iter().enumerate() {
            if *n > 0 {
                knob(KNOBS[i], &b[..*n as usize]);
            }
        }
        if self.mounted {
            sys_umount2(DEBUGFS, 0);
        }
    }
}

/// Knob `path`'s old value and its length (-1 if it cannot be read),
/// `set` written to it (if not empty)
fn knob(path: &CStr, set: &[u8]) -> ([u8; 16], i64) {
    let mut b = [0u8; 16];
    let fd = sys_open(path, O_RDWR, 0);
    if fd < 0 {
        return (b, -1);
    }
    let fd = fd as i32;
    let n = sys_read(fd as u64, &mut b);
    if !set.is_empty() {
        sys_lseek(fd, 0, 0);
        sys_write(fd as u64, set);
    }
    sys_close(fd as u64);
    (b, n)
}
