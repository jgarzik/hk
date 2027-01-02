//! The pids controller charges a fork before the child exists, in the
//! child's target cgroup (Linux cgroup_can_fork / pids_try_charge).
//!
//! - PIDS_MAX_FORK: with pids.max=2 and one member, one fork succeeds
//!   and the next is EAGAIN.
//! - PIDS_INTO_CGROUP: clone3(CLONE_INTO_CGROUP) into a cgroup whose
//!   pids.max is 0 is EAGAIN, though the parent's own cgroup has room,
//!   and leaves pids.current at 0.
//! - PIDS_MAX_RACE: two members fork concurrently into pids.max=8 with
//!   three members already there: exactly five forks succeed (the charge
//!   is added and checked in one step; nothing passes the limit). The
//!   forkers start together once both exist; afterwards the cgroup is
//!   empty (rmdir works).
//! - PIDS_EXIT_REAP: children reaped the moment they exit leave their
//!   cgroup: pids.current is back to 0 and rmdir works (Linux
//!   cgroup_exit runs before exit_notify makes a task reapable).
//!
//!
//! cgroup_mutex and dead cgroups (Linux cgroup_kn_lock_live,
//! cgroup_destroy_locked):
//! - CGROUP_DEAD_ENODEV: after rmdir, a write to the cgroup's open
//!   cgroup.procs is ENODEV and clone3 into its open directory ENOENT.
//! - CGROUP_RMDIR_RACE: a child joining a cgroup while it is removed:
//!   either the join or the rmdir fails, never both succeed (an emptiness
//!   check and an attach cannot interleave).
//! - CGROUP_PROCS_TGID: writing a non-leader thread's tid to
//!   cgroup.procs moves its whole thread group, and cgroup.procs lists
//!   the process once (Linux: threadgroup migration under
//!   cgroup_threadgroup_rwsem).
//! - CGROUP_PROCS_EXITED_LEADER: a process whose main thread has exited
//!   is moved by its remaining thread: the exited leader is skipped
//!   (Linux: PF_EXITING), so once the process is gone the cgroup is
//!   empty (rmdir works) and its pids charge is back to 0.
//! - CGROUP_PROCS_PIDNS: a number written to cgroup.procs is the
//!   writer's (Linux cgroup_procs_write_start: find_task_by_vpid): pid 1
//!   of a new pid namespace writing "1" moves itself, not the global
//!   init. Afterwards the boot tester is put back in the root cgroup in
//!   case the wrong process was moved.
//! - CGROUP_PROCS_PIDNS_READ: the numbers read from cgroup.procs are
//!   the reader's too (Linux cgroup_procs_show: task_pid_vnr): a member
//!   its pid namespace does not number reads as 0.
//! - CGROUP_SUBTREE_CONTROL: a cgroup may enable for its children only a
//!   controller it has itself (ENOENT otherwise); an unknown token is
//!   EINVAL (Linux cgroup_subtree_control_write).
//!
//! - CGROUP_SUBTREE_EXIT_RACE: processes exit in a cgroup while its
//!   parent's cgroup.subtree_control turns pids on and off for it;
//!   afterwards pids.current counts exactly the processes left.
//!
//! - PIDS_EVENTS: a fork refused by a cgroup's pids.max counts in its
//!   pids.events.local and in pids.events there and above (not below):
//!   refused at the child, both count 1 in the child and the parent's
//!   pids.events 1; refused at the parent, only the parent's counters
//!   move (Linux 6.11+ pids_event; skipped on older hosts).
//! - CPU_MAX_RW: cpu.max reads back what was written ("max" keeps the
//!   period; out of Linux's bounds is EINVAL); on hk, while one process
//!   rewrites it with two values, a reader only ever sees one of them
//!   whole, never one's quota with the other's period (Linux
//!   cpu_max_show reads the two unlocked and may tear, so not there).
//!
//! - IO_MAX_DEV: io.max names a device as MAJ:MIN, a dev_t of 12 major
//!   and 20 minor bits; numbers past those widths name no disk: ENODEV
//!   (Linux blkg_conf_open_bdev: MKDEV cuts them off and no such disk is
//!   found), nothing is stored. A device that is not two numbers is
//!   EINVAL.
//!
//! - PIDS_MAX_BOUNDS: pids.max takes kstrtoll numbers (hex too) in
//!   0..PIDS_MAX (PID_MAX_LIMIT + 1): PID_MAX_LIMIT is the largest, one
//!   more or a negative number is EINVAL (Linux pids_max_write).
//!
//! - CGROUP_NAME_BYTES: a cgroup name that is not UTF-8 works and shows
//!   raw in /proc/self/cgroup; one with a newline is EINVAL.
//!
//! - CGROUP_NS_PATH: /proc/self/cgroup shows the path from the reader's
//!   cgroup namespace root (Linux cgroup_path_ns, kernfs_path_from_node):
//!   a namespace made in the root cgroup shows "/a" for /a; one rooted
//!   at /nb shows "/" there, "/d" for /nb/d, "/../nc" for its sibling
//!   /nc and "/.." for the root.
//!
//! - CGROUP_PROCS_LARGE: `cgroup.procs` of a cgroup whose output exceeds
//!   a page (`4096` bytes) is read in full without truncation (Linux
//!   `cgroup_seqfile_show`, unlike sysfs attributes capped at `PAGE_SIZE - 1`).
//!
//! Runs after cgroup.rs, which mounts cgroup2 at /sys/fs/cgroup and
//! enables +pids at the root.

use crate::path::Path;
use crate::thread::Thread;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering};

use crate::harness::report_step;
use hk_syscall::Map;
use hk_syscall::{
    CLONE_NEWPID, CLONE_VM, CloneArgs, FUTEX_WAIT, FUTEX_WAKE, MAP_ANONYMOUS, MAP_PRIVATE,
    MAP_SHARED, O_DIRECTORY, O_RDONLY, O_WRONLY, PROT_READ, PROT_WRITE, SIGCHLD, clone_on,
    sys_clone3, sys_close, sys_exit, sys_fork, sys_futex, sys_getpid, sys_mkdir, sys_open,
    sys_pause, sys_read, sys_rmdir, sys_sched_yield, sys_unshare, sys_wait4, sys_write,
};

const EAGAIN: i64 = -11;
const EINVAL: i64 = -22;
const ENODEV: i64 = -19;

pub fn run_tests() {
    report_step(b"PIDS_MAX_FORK", pids_max_fork());
    report_step(b"PIDS_INTO_CGROUP", pids_into_cgroup());
    report_step(b"PIDS_MAX_RACE", pids_max_race());
    report_step(b"PIDS_EXIT_REAP", pids_exit_reap());
    report_step(b"CGROUP_DEAD_ENODEV", cgroup_dead_enodev());
    report_step(b"CGROUP_RMDIR_RACE", cgroup_rmdir_race());
    report_step(b"CGROUP_PROCS_TGID", in_child(cgroup_procs_tgid));
    report_step(b"CGROUP_PROCS_EXITED_LEADER", procs_exited_leader());
    report_step(b"CGROUP_PROCS_PIDNS", procs_pidns());
    report_step(b"CGROUP_PROCS_PIDNS_READ", procs_pidns_read());
    report_step(b"CGROUP_SUBTREE_CONTROL", subtree_control());
    report_step(b"CGROUP_SUBTREE_EXIT_RACE", subtree_exit_race());
    // Hierarchical pids.events and pids.events.local: Linux 6.11
    // (3f26a885a068); CI's reference kernel may be older
    if crate::helpers::linux_at_least(6, 11) {
        report_step(b"PIDS_EVENTS", pids_events());
    } else {
        crate::helpers::skip(b"PIDS_EVENTS", b"Linux 6.11 pids events");
    }
    report_step(b"CPU_MAX_RW", cpu_max_rw());
    report_step(b"IO_MAX_DEV", io_max_dev());
    report_step(b"PIDS_MAX_BOUNDS", pids_max_bounds());
    report_step(b"CGROUP_NAME_BYTES", name_bytes());
    report_step(b"CGROUP_NS_PATH", ns_path());
    report_step(b"CGROUP_PROCS_LARGE", procs_large());
    report_step(b"CGROUP_HARDEN", cgroup_harden());
}

extern "C" fn large_procs_waiter(done_addr: u64) -> ! {
    // SAFETY: `done_addr` points to a shared `AtomicU32` kept mapped until the
    // parent reaps every child via `sys_wait4`.
    let done = unsafe { &*(done_addr as *const AtomicU32) };
    while done.load(Ordering::Acquire) == 0 {
        sys_futex(done, FUTEX_WAIT, 0, None, None, 0);
    }
    sys_exit(0);
}

fn decimal_digits(mut n: u64) -> usize {
    let mut d = 1;
    while n >= 10 {
        n /= 10;
        d += 1;
    }
    d
}

/// A cgroup whose `cgroup.procs` exceeds 4096 bytes reads whole without
/// truncation at `PAGE_SIZE - 1` (Linux `cgroup_seqfile_show`).
fn procs_large() -> i64 {
    const CG: &[u8] = b"pl_large";
    const MAX_PROCS: usize = 1100;
    const STACK_SZ: usize = 8192;
    const READ_CAP: usize = 16384;
    if sys_mkdir(&path(CG, b""), 0o755) != 0 {
        return 90;
    }
    let _ = write_file(CG, b"pids.max", b"max");
    let rc = in_child(|| {
        if !join(CG) {
            return 1;
        }
        let Ok(stacks) = Map::new(
            (MAX_PROCS * STACK_SZ) as u64,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        ) else {
            return 2;
        };
        let Ok(read_buf) = Map::new(
            READ_CAP as u64,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        ) else {
            return 3;
        };
        let done = AtomicU32::new(0);
        let my_pid = sys_getpid() as u64;
        let mut expected_bytes = decimal_digits(my_pid) + 1;
        let mut expected_sum = my_pid;
        let mut expected_count = 1usize;
        let mut pids = [0i64; MAX_PROCS];
        let mut spawned = 0usize;

        while expected_bytes <= 4096 + 512 && spawned < MAX_PROCS {
            let stack_top = stacks.addr() + ((spawned + 1) * STACK_SZ) as u64;
            // SAFETY: each child gets its own 8 KiB slice of `stacks`, does
            // not return, and only reads `done` before calling `sys_exit`.
            let cpid = unsafe {
                clone_on(
                    CLONE_VM | u64::from(SIGCHLD),
                    stack_top,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    large_procs_waiter,
                    core::ptr::from_ref(&done) as u64,
                )
            };
            if cpid <= 0 {
                break;
            }
            pids[spawned] = cpid;
            spawned += 1;
            expected_bytes += decimal_digits(cpid as u64) + 1;
            expected_sum += cpid as u64;
            expected_count += 1;
        }

        let mut err = 0i64;
        if expected_bytes <= 4096 {
            err = 4;
        } else {
            let fd = sys_open(&path(CG, b"cgroup.procs"), O_RDONLY, 0);
            if fd < 0 {
                err = 5;
            } else {
                // SAFETY: `read_buf` is an owned anonymous mapping of `READ_CAP` bytes.
                let buf = unsafe {
                    core::slice::from_raw_parts_mut(read_buf.addr() as *mut u8, READ_CAP)
                };
                let mut total = 0usize;
                loop {
                    let end = (total + 1024).min(READ_CAP);
                    if total == end {
                        err = 6;
                        break;
                    }
                    let n = sys_read(fd as u64, &mut buf[total..end]);
                    if n < 0 {
                        err = 7;
                        break;
                    }
                    if n == 0 {
                        break;
                    }
                    total += n as usize;
                }
                sys_close(fd as u64);

                if err == 0 {
                    if total <= 4096 || total != expected_bytes {
                        err = 8;
                    } else if buf[total - 1] != b'\n' {
                        err = 9;
                    } else {
                        let mut count = 0usize;
                        let mut sum = 0u64;
                        let mut bad = false;
                        for line in buf[..total].split(|&b| b == b'\n') {
                            if line.is_empty() {
                                continue;
                            }
                            let mut val = 0u64;
                            for &c in line {
                                if !c.is_ascii_digit() {
                                    bad = true;
                                    break;
                                }
                                val = val * 10 + u64::from(c - b'0');
                            }
                            if bad {
                                break;
                            }
                            count += 1;
                            sum += val;
                        }
                        if bad || count != expected_count || sum != expected_sum {
                            err = 10;
                        }
                    }
                }
            }
        }

        done.store(1, Ordering::Release);
        sys_futex(&done, FUTEX_WAKE, i32::MAX as u32, None, None, 0);
        for &cpid in &pids[..spawned] {
            let mut ws = 0;
            let _ = sys_wait4(cpid, Some(&mut ws), 0, None);
        }
        err
    });
    let rm = sys_rmdir(&path(CG, b""));
    if rc != 0 {
        rc
    } else if rm != 0 {
        91
    } else {
        0
    }
}

const CLONE_NEWCGROUP: u64 = 0x0200_0000;

/// Paths seen from a cgroup namespace (in children, which unshare it)
fn ns_path() -> i64 {
    for c in [&b"nsa"[..], b"nb", b"nb/d", b"nc"] {
        sys_mkdir(&path(c, b""), 0o755);
    }
    let rooted_at_root = in_child(|| {
        if sys_unshare(CLONE_NEWCGROUP) != 0 {
            1
        } else if !self_in(b"0::/\n") {
            2
        } else if !join(b"nsa") || !self_in(b"0::/nsa\n") {
            3
        } else {
            0
        }
    });
    let rooted_below = in_child(|| {
        let at = |c: &[u8], want: &[u8]| join(c) && self_in(want);
        if !join(b"nb") || sys_unshare(CLONE_NEWCGROUP) != 0 {
            1
        } else if !self_in(b"0::/\n") {
            2
        } else if !at(b"nb/d", b"0::/d\n") {
            3
        } else if !at(b"nc", b"0::/../nc\n") {
            4
        } else if !at(b"", b"0::/..\n") {
            5
        } else {
            0
        }
    });
    for c in [&b"nb/d"[..], b"nb", b"nc", b"nsa"] {
        remove_cgroup(c);
    }
    if rooted_at_root != 0 {
        rooted_at_root
    } else if rooted_below != 0 {
        10 + rooted_below
    } else {
        0
    }
}

/// A cgroup name is bytes (Linux kernfs): one that is not UTF-8 is
/// made, opened, joined and shown raw in /proc/self/cgroup, then
/// removed; a name with a newline is EINVAL (Linux cgroup_mkdir)
fn name_bytes() -> i64 {
    const C: &[u8] = b"nb\xff\x80";
    if sys_mkdir(&path(b"nb\nx", b""), 0o755) != EINVAL {
        remove_cgroup(b"nb\nx");
        return 1;
    }
    if sys_mkdir(&path(C, b""), 0o755) != 0 {
        return 2;
    }
    let fd = sys_open(&path(C, b""), O_RDONLY | O_DIRECTORY, 0);
    if fd < 0 {
        remove_cgroup(C);
        return 3;
    }
    sys_close(fd as u64);
    let step = in_child(|| {
        if !join(C) {
            1
        } else if !self_in(b"/nb\xff\x80\n") {
            2
        } else {
            0
        }
    });
    if step != 0 {
        remove_cgroup(C);
        return 3 + step;
    }
    if sys_rmdir(&path(C, b"")) != 0 {
        return 6;
    }
    0
}

/// In a child's new pid namespace, its init writes "1" to cgroup.procs
fn procs_pidns() -> i64 {
    const C: &[u8] = b"pl_ns";
    sys_mkdir(&path(C, b""), 0o755);
    let step = in_child(|| {
        if sys_unshare(CLONE_NEWPID) != 0 {
            return 1;
        }
        let pid = sys_fork();
        if pid == 0 {
            let step = if sys_getpid() != 1 {
                2
            } else if write_file(C, b"cgroup.procs", b"1") <= 0 {
                3
            } else if !self_in(b"/pl_ns\n") {
                4
            } else {
                0
            };
            sys_exit(step);
        }
        let mut ws = 0;
        sys_wait4(pid, Some(&mut ws), 0, None);
        if ws & 0x7f != 0 {
            5
        } else {
            i64::from(ws >> 8) & 0xff
        }
    });
    // Undo a move of the wrong process (the global init is this one)
    join(b"");
    remove_cgroup(C);
    step
}

/// A process joins a cgroup and makes a pid namespace for its child,
/// which inherits the cgroup: the child reads cgroup.procs as "1" for
/// itself and "0" for its parent, which its namespace does not number
fn procs_pidns_read() -> i64 {
    const C: &[u8] = b"pl_nsr";
    sys_mkdir(&path(C, b""), 0o755);
    let step = in_child(|| {
        if !join(C) {
            return 1;
        }
        if sys_unshare(CLONE_NEWPID) != 0 {
            return 2;
        }
        let pid = sys_fork();
        if pid == 0 {
            let step = if sys_getpid() != 1 {
                3
            } else if !zero_and_one() {
                4
            } else {
                0
            };
            sys_exit(step);
        }
        let mut ws = 0;
        sys_wait4(pid, Some(&mut ws), 0, None);
        if ws & 0x7f != 0 {
            6
        } else {
            i64::from(ws >> 8) & 0xff
        }
    });
    remove_cgroup(C);
    step
}

/// cgroup.procs of cgroup pl_nsr lists exactly "0" and "1", in any order
fn zero_and_one() -> bool {
    let mut d = [0u8; 32];
    let n = read_raw(b"pl_nsr", b"cgroup.procs", &mut d);
    n > 0 && matches!(&d[..n as usize], b"0\n1\n" | b"1\n0\n")
}

/// /proc/self/cgroup ends with `tail`
fn self_in(tail: &[u8]) -> bool {
    let fd = sys_open(c"/proc/self/cgroup", O_RDONLY, 0);
    if fd < 0 {
        return false;
    }
    let mut d = [0u8; 64];
    let n = sys_read(fd as u64, &mut d);
    sys_close(fd as u64);
    n > 0 && d[..n as usize].ends_with(tail)
}

fn pids_max_bounds() -> i64 {
    const C: &[u8] = b"pmb";
    if !make_cgroup(C, b"max") {
        return 1;
    }
    let step = (|| {
        if write_file(C, b"pids.max", b"4194304") < 0 || read_num(C, b"pids.max") != 4194304 {
            return 2;
        }
        if write_file(C, b"pids.max", b"4194305") != EINVAL {
            return 3;
        }
        if write_file(C, b"pids.max", b"-1") != EINVAL {
            return 4;
        }
        if write_file(C, b"pids.max", b"0x10") < 0 || read_num(C, b"pids.max") != 16 {
            return 5;
        }
        0
    })();
    remove_cgroup(C);
    step
}

/// The count in "max N" of `file` of cgroup `name`, -1 if unreadable
fn read_max_event(name: &[u8], file: &[u8]) -> i64 {
    let mut d = [0u8; 32];
    let n = read_raw(name, file, &mut d);
    let Some(rest) = d[..n.max(0) as usize].strip_prefix(b"max ") else {
        return -1;
    };
    let mut v = 0i64;
    for &c in rest.iter().take_while(|c| c.is_ascii_digit()) {
        v = v * 10 + i64::from(c - b'0');
    }
    v
}

/// clone3(CLONE_INTO_CGROUP) into `name`; the child exits at once.
/// The result (EAGAIN when refused)
fn clone_into(name: &[u8]) -> i64 {
    let fd = sys_open(&path(name, b""), O_RDONLY | O_DIRECTORY, 0);
    if fd < 0 {
        return fd;
    }
    let args = CloneArgs::new(0x2_0000_0000, 17).cgroup(fd as u64);
    let r = sys_clone3(&args, core::mem::size_of::<CloneArgs<'_>>());
    if r == 0 {
        sys_exit(0);
    }
    sys_close(fd as u64);
    if r > 0 {
        let mut ws = 0;
        sys_wait4(r, Some(&mut ws), 0, None);
    }
    r
}

fn pids_events() -> i64 {
    const P: &[u8] = b"pev";
    const C: &[u8] = b"pev/c";
    sys_mkdir(&path(P, b""), 0o755);
    write_file(P, b"cgroup.subtree_control", b"+pids");
    sys_mkdir(&path(C, b""), 0o755);
    let step = (|| {
        let ev = |cg, f| read_max_event(cg, f);
        if write_file(C, b"pids.max", b"0") < 0 {
            return 1;
        }
        if clone_into(C) != EAGAIN {
            return 2;
        }
        let got = [
            ev(C, b"pids.events"),
            ev(C, b"pids.events.local"),
            ev(P, b"pids.events"),
            ev(P, b"pids.events.local"),
        ];
        if got != [1, 1, 1, 0] {
            return 10 + got.iter().fold(0, |a, &x| a * 10 + x);
        }
        write_file(C, b"pids.max", b"max");
        write_file(P, b"pids.max", b"0");
        if clone_into(C) != EAGAIN {
            return 3;
        }
        let got = [
            ev(C, b"pids.events"),
            ev(C, b"pids.events.local"),
            ev(P, b"pids.events"),
            ev(P, b"pids.events.local"),
        ];
        if got != [1, 1, 2, 1] {
            return 100_000 + got.iter().fold(0, |a, &x| a * 10 + x);
        }
        0
    })();
    sys_rmdir(&path(C, b""));
    sys_rmdir(&path(P, b""));
    step
}

/// The whole of `file` of cgroup `name` in `d`; its length or -errno
fn read_raw(name: &[u8], file: &[u8], d: &mut [u8]) -> i64 {
    let fd = sys_open(&path(name, file), O_RDONLY, 0);
    if fd < 0 {
        return fd;
    }
    let n = sys_read(fd as u64, &mut *d);
    sys_close(fd as u64);
    n
}

fn cpu_max_rw() -> i64 {
    const CG: &[u8] = b"cpumax";
    const A: &[u8] = b"10000 20000\n";
    const B: &[u8] = b"30000 40000\n";
    if write_file(b"", b"cgroup.subtree_control", b"+cpu") < 0 {
        return 1;
    }
    sys_mkdir(&path(CG, b""), 0o755);
    let mut d = [0u8; 64];
    let step = (|| {
        if write_file(CG, b"cpu.max", b"50000 100000") < 0 {
            return 2;
        }
        let n = read_raw(CG, b"cpu.max", &mut d);
        if n < 0 || &d[..n as usize] != b"50000 100000\n" {
            return 3;
        }
        write_file(CG, b"cpu.max", b"max");
        let n = read_raw(CG, b"cpu.max", &mut d);
        if n < 0 || &d[..n as usize] != b"max 100000\n" {
            return 4;
        }
        // Linux tg_set_bandwidth bounds: EINVAL, nothing changed
        for bad in [&b"max 0"[..], b"0 100000", b"500 100000", b"max 2000000"] {
            if write_file(CG, b"cpu.max", bad) != EINVAL {
                return 6;
            }
        }
        let n = read_raw(CG, b"cpu.max", &mut d);
        if n < 0 || &d[..n as usize] != b"max 100000\n" {
            return 7;
        }
        write_file(CG, b"cpu.max", A);
        let pid = sys_fork();
        if pid == 0 {
            for i in 0..400 {
                write_file(CG, b"cpu.max", if i % 2 == 0 { B } else { A });
            }
            sys_exit(0);
        }
        let mut bad = 0;
        for _ in 0..400 {
            let n = read_raw(CG, b"cpu.max", &mut d);
            let got = &d[..n.max(0) as usize];
            if got != A && got != B && !crate::helpers::host_mode() {
                bad = 5;
            }
        }
        let mut st = 0;
        sys_wait4(pid, Some(&mut st), 0, None);
        bad
    })();
    write_file(CG, b"cpu.max", b"max 100000");
    sys_rmdir(&path(CG, b""));
    step
}

fn io_max_dev() -> i64 {
    const CG: &[u8] = b"iomax";
    if write_file(b"", b"cgroup.subtree_control", b"+io") < 0 {
        return 1;
    }
    sys_mkdir(&path(CG, b""), 0o755);
    let mut d = [0u8; 64];
    let step = (|| {
        // A major past 12 bits, a minor past 20, both, and a nonexistent valid MAJ:MIN
        for bad in [
            &b"4096:0 rbps=1048576"[..],
            b"4095:1048576 rbps=1048576",
            b"4294967295:4294967295 wiops=5",
            b"120:0 rbps=1048576",
        ] {
            if write_file(CG, b"io.max", bad) != ENODEV {
                return 2;
            }
        }
        if write_file(CG, b"io.max", b"sda rbps=1048576") != EINVAL {
            return 3;
        }
        // Nothing was stored
        if read_raw(CG, b"io.max", &mut d) != 0 {
            return 4;
        }
        0
    })();
    sys_rmdir(&path(CG, b""));
    step
}

/// /sys/fs/cgroup/<name>/<file>
fn path(name: &[u8], file: &[u8]) -> Path {
    // No trailing slash
    let sep: &[u8] = if file.is_empty() { b"" } else { b"/" };
    Path::new()
        .with(b"/sys/fs/cgroup/")
        .with(name)
        .with(sep)
        .with(file)
}

fn write_file(name: &[u8], file: &[u8], data: &[u8]) -> i64 {
    let fd = sys_open(&path(name, file), O_WRONLY, 0);
    if fd < 0 {
        return fd;
    }
    let r = sys_write(fd as u64, data);
    sys_close(fd as u64);
    r
}

fn read_num(name: &[u8], file: &[u8]) -> i64 {
    let fd = sys_open(&path(name, file), O_RDONLY, 0);
    if fd < 0 {
        return fd;
    }
    let mut d = [0u8; 32];
    let n = sys_read(fd as u64, &mut d);
    sys_close(fd as u64);
    let mut v = 0i64;
    for &c in &d[..n.max(0) as usize] {
        if !c.is_ascii_digit() {
            break;
        }
        v = v * 10 + i64::from(c - b'0');
    }
    v
}

/// A cgroup `name` with pids.max = `max`
fn make_cgroup(name: &[u8], max: &[u8]) -> bool {
    sys_mkdir(&path(name, b""), 0o755);
    write_file(name, b"pids.max", max) > 0
}

fn remove_cgroup(name: &[u8]) {
    sys_rmdir(&path(name, b""));
}

/// Move the calling process into `name`
fn join(name: &[u8]) -> bool {
    let mut d = [0u8; 12];
    let mut n = d.len();
    let mut v = sys_getpid() as u64;
    loop {
        n -= 1;
        d[n] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    write_file(name, b"cgroup.procs", &d[n..]) > 0
}

/// A child that sleeps until killed
fn sleeper() -> i64 {
    let pid = sys_fork();
    if pid == 0 {
        loop {
            sys_pause();
        }
    }
    pid
}

use crate::helpers::reap;

/// `f`'s verdict from a child
fn in_child(f: impl Fn() -> i64) -> i64 {
    let pid = sys_fork();
    if pid == 0 {
        // The whole process: f may have started threads
        hk_syscall::sys_exit_group(f() as u64);
    }
    let mut ws = 0;
    sys_wait4(pid, Some(&mut ws), 0, None);
    if ws & 0x7f != 0 {
        101
    } else {
        i64::from(ws >> 8) & 0xff
    }
}

fn pids_max_fork() -> i64 {
    let cg = b"pl_fork";
    if !make_cgroup(cg, b"2") {
        return 90;
    }
    let r = in_child(|| {
        if !join(cg) {
            return 1;
        }
        let a = sleeper();
        let b = sleeper();
        let verdict = if a <= 0 {
            2
        } else if b != EAGAIN {
            3
        } else {
            0
        };
        reap(a);
        reap(b);
        verdict
    });
    remove_cgroup(cg);
    r
}

fn pids_into_cgroup() -> i64 {
    let cg = b"pl_into";
    if !make_cgroup(cg, b"0") {
        return 90;
    }
    let fd = sys_open(&path(cg, b""), O_RDONLY | O_DIRECTORY, 0);
    if fd < 0 {
        remove_cgroup(cg);
        return 91;
    }
    let args = CloneArgs::new(0x2_0000_0000, 17).cgroup(fd as u64);
    let r = sys_clone3(&args, core::mem::size_of::<CloneArgs<'_>>());
    if r == 0 {
        sys_exit(0);
    }
    sys_close(fd as u64);
    let verdict = if r > 0 {
        let mut ws = 0;
        sys_wait4(r, Some(&mut ws), 0, None);
        1
    } else if r != EAGAIN {
        2
    } else if read_num(cg, b"pids.current") != 0 {
        3
    } else {
        0
    };
    remove_cgroup(cg);
    verdict
}

const RACE_MAX: i64 = 8;
const WNOHANG: i32 = 1;

/// Fork sleepers until EAGAIN, then wait for the other forker to be
/// done too (so no slot frees early), then reap: the count in `out[1+i]`
fn forker(i: usize, out: &[AtomicI32]) -> ! {
    // Both forkers exist before either forks (out[0]: go)
    while out[0].load(Ordering::Acquire) == 0 {
        sys_sched_yield();
    }
    let mut kids = [0i64; RACE_MAX as usize];
    let mut n = 0;
    loop {
        let p = sleeper();
        if p <= 0 {
            break;
        }
        if n < kids.len() {
            kids[n] = p;
        }
        n += 1;
    }
    out[1 + i].store(n as i32, Ordering::Release);
    out[3 + i].store(1, Ordering::Release);
    while out[3 + (1 - i)].load(Ordering::Acquire) == 0 {
        sys_sched_yield();
    }
    for &k in kids.iter().take(n.min(kids.len())) {
        reap(k);
    }
    sys_exit(0)
}

fn pids_max_race() -> i64 {
    let cg = b"pl_race";
    if !make_cgroup(cg, b"8") {
        return 90;
    }
    let flags = MAP_SHARED | MAP_ANONYMOUS;
    let Ok(map) = Map::new(4096, PROT_READ | PROT_WRITE, flags, -1, 0) else {
        remove_cgroup(cg);
        return 91;
    };
    let sh = map.ints(0, 5);
    let r = in_child(|| {
        // This process and its two forkers: three members
        if !join(cg) {
            return 1;
        }
        let f: [i64; 2] = core::array::from_fn(|i| {
            let pid = sys_fork();
            if pid == 0 {
                forker(i, sh);
            }
            pid
        });
        sh[0].store(1, Ordering::Release);
        for pid in f {
            let mut ws = 0;
            sys_wait4(pid, Some(&mut ws), 0, None);
        }
        if f.iter().any(|&p| p <= 0) {
            return 2;
        }
        let total =
            i64::from(sh[1].load(Ordering::Acquire)) + i64::from(sh[2].load(Ordering::Acquire));
        if total != RACE_MAX - 3 {
            return 10 + total;
        }
        0
    });
    map.unmap();
    if sys_rmdir(&path(cg, b"")) != 0 && r == 0 {
        return 3;
    }
    r
}

/// In a child that joined a fresh cgroup: children each exit at
/// once while the child polls wait4 for them (1000 times); then pids.current is 0 and the
/// cgroup can be removed
fn pids_exit_reap() -> i64 {
    let cg = b"pl_reap";
    if !make_cgroup(cg, b"max") {
        return 90;
    }
    let r = in_child(|| {
        if !join(cg) {
            return 1;
        }
        for _ in 0..1000 {
            let pid = sys_fork();
            if pid == 0 {
                sys_exit(0);
            }
            if pid < 0 {
                return 2;
            }
            // Polled, so a reap can come the moment it is a zombie
            let mut ws = 0;
            while sys_wait4(pid, Some(&mut ws), WNOHANG, None) == 0 {}
        }
        0
    });
    let cur = read_num(cg, b"pids.current");
    let rm = sys_rmdir(&path(cg, b""));
    if r != 0 {
        r
    } else if cur != 0 {
        10 + cur
    } else if rm != 0 {
        rm
    } else {
        0
    }
}

fn clone3_into(fd: i64) -> i64 {
    let args = CloneArgs::new(0x2_0000_0000, 17).cgroup(fd as u64);
    let r = sys_clone3(&args, core::mem::size_of::<CloneArgs<'_>>());
    if r == 0 {
        sys_exit(0);
    }
    if r > 0 {
        let mut ws = 0;
        sys_wait4(r, Some(&mut ws), 0, None);
    }
    r
}

fn cgroup_dead_enodev() -> i64 {
    let cg = b"pl_dead";
    if sys_mkdir(&path(cg, b""), 0o755) != 0 {
        return 90;
    }
    let procs = sys_open(&path(cg, b"cgroup.procs"), O_WRONLY, 0);
    let dir = sys_open(&path(cg, b""), O_RDONLY | O_DIRECTORY, 0);
    let rm = sys_rmdir(&path(cg, b""));
    let pid = b"1";
    let w = sys_write(procs as u64, &pid[..1]);
    let c = clone3_into(dir);
    sys_close(procs as u64);
    sys_close(dir as u64);
    if procs < 0 || dir < 0 || rm != 0 {
        return 1;
    }
    if w != -19 {
        return 2;
    }
    if c != -2 {
        return 3;
    }
    0
}

const RMDIR_ROUNDS: i32 = 200;

fn cgroup_rmdir_race() -> i64 {
    let cg = b"pl_rmrace";
    let flags = MAP_SHARED | MAP_ANONYMOUS;
    let Ok(map) = Map::new(4096, PROT_READ | PROT_WRITE, flags, -1, 0) else {
        return 90;
    };
    // [0]: round started, [1]: the child's join result, [2]: rmdir done
    let sh = map.ints(0, 3);
    let mut bad = 0;
    for round in 1..=RMDIR_ROUNDS {
        sys_mkdir(&path(cg, b""), 0o755);
        sh[1].store(0, Ordering::Relaxed);
        sh[2].store(0, Ordering::Relaxed);
        let child = sys_fork();
        if child == 0 {
            while sh[0].load(Ordering::Acquire) != round {
                sys_sched_yield();
            }
            sh[1].store(if join(cg) { 1 } else { -1 }, Ordering::Release);
            // Stay a member until the rmdir has run
            while sh[2].load(Ordering::Acquire) == 0 {
                sys_sched_yield();
            }
            sys_exit(0);
        }
        sh[0].store(round, Ordering::Release);
        let rm = sys_rmdir(&path(cg, b""));
        while sh[1].load(Ordering::Acquire) == 0 {
            sys_sched_yield();
        }
        let joined = sh[1].load(Ordering::Acquire) == 1;
        sh[2].store(1, Ordering::Release);
        let mut ws = 0;
        sys_wait4(child, Some(&mut ws), 0, None);
        if joined && rm == 0 {
            bad = i64::from(round);
            break;
        }
        if rm != 0 {
            sys_rmdir(&path(cg, b""));
        }
    }
    map.unmap();
    remove_cgroup(cg);
    bad
}

static THREAD: Thread = Thread::new();

extern "C" fn idle_thread(_: u64) -> ! {
    loop {
        sys_pause();
    }
}

/// "<file> of /proc/self/task/<tid>" names cgroup `pl_tg`
fn in_tg_cgroup(tid: i64) -> bool {
    let p: Path = Path::new()
        .with(b"/proc/self/task/")
        .with(tid)
        .with(b"/cgroup");
    let fd = sys_open(&p, O_RDONLY, 0);
    if fd < 0 {
        return false;
    }
    let mut b = [0u8; 64];
    let r = sys_read(fd as u64, &mut b);
    sys_close(fd as u64);
    r > 0 && b[..r as usize].ends_with(b"/pl_tg\n")
}

/// In a child: a second thread, then its tid written to cgroup.procs
fn cgroup_procs_tgid() -> i64 {
    let cg = b"pl_tg";
    sys_mkdir(&path(cg, b""), 0o755);
    let tid = THREAD.start(idle_thread, 0);
    if tid <= 0 {
        return 1;
    }
    let mut d = [0u8; 12];
    let mut k = d.len();
    let mut v = tid as u64;
    loop {
        k -= 1;
        d[k] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    if write_file(cg, b"cgroup.procs", &d[k..]) <= 0 {
        return 2;
    }
    if !in_tg_cgroup(sys_getpid()) || !in_tg_cgroup(tid) {
        return 3;
    }
    // One line, the process
    let fd = sys_open(&path(cg, b"cgroup.procs"), O_RDONLY, 0);
    let mut buf = [0u8; 64];
    let n = sys_read(fd as u64, &mut buf);
    sys_close(fd as u64);
    let lines = buf[..n.max(0) as usize]
        .iter()
        .filter(|&&c| c == b'\n')
        .count();
    if lines != 1 {
        return 4;
    }
    0
}

static THREAD2: Thread = Thread::new();
static LEADER: AtomicU64 = AtomicU64::new(0);

/// The remaining thread: wait for the leader's exit, move the process,
/// end it (exit status 0 if the write worked)
extern "C" fn mover_thread(_: u64) -> ! {
    let pid = LEADER.load(Ordering::Relaxed);
    let ts = hk_syscall::Timespec {
        tv_sec: 0,
        tv_nsec: 50_000_000,
    };
    hk_syscall::sys_nanosleep(&ts, None);
    let mut d = [0u8; 12];
    let mut k = d.len();
    let mut v = pid;
    loop {
        k -= 1;
        d[k] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    let ok = write_file(b"pl_lead", b"cgroup.procs", &d[k..]) > 0;
    hk_syscall::sys_exit_group(u64::from(!ok))
}

fn procs_exited_leader() -> i64 {
    let cg = b"pl_lead";
    if sys_mkdir(&path(cg, b""), 0o755) != 0 {
        return 90;
    }
    let pid = sys_fork();
    if pid == 0 {
        LEADER.store(sys_getpid() as u64, Ordering::Relaxed);
        THREAD2.start(mover_thread, 0);
        // The main thread alone ends
        sys_exit(0);
    }
    let mut ws = 0;
    sys_wait4(pid, Some(&mut ws), 0, None);
    let current = read_num(cg, b"pids.current");
    let rm = sys_rmdir(&path(cg, b""));
    if ws != 0 {
        return 1;
    }
    if current != 0 {
        return 10 + current;
    }
    if rm != 0 {
        return 2;
    }
    0
}

/// The forker of [`subtree_exit_race`], in cgroup `c`: batches of
/// children that exit at once, each batch reaped; then a byte to
/// `done` and a wait for `go` to close
fn exit_storm(c: &[u8], done: i32, go: i32) -> ! {
    const BATCHES: usize = 500;
    if !join(c) {
        sys_exit(1);
    }
    for _ in 0..BATCHES {
        let mut kids = [0i64; 4];
        for k in &mut kids {
            *k = sys_fork();
            if *k == 0 {
                sys_exit(0);
            }
        }
        for k in kids {
            if k > 0 {
                sys_wait4(k, None, 0, None);
            }
        }
    }
    sys_write(done as u64, b"x");
    let mut b = [0u8; 1];
    sys_read(go as u64, &mut b);
    sys_exit(0);
}

/// Members of sxr/c exit while sxr's cgroup.subtree_control turns pids
/// on and off for it, each change charging or uncharging every member
/// (Linux cgroup_update_dfl_csses, with exits held off by
/// cgroup_threadgroup_rwsem): once the exits are over and pids is on,
/// pids.current counts the one process left, in sxr/c and in sxr, and
/// nothing after it has gone
fn subtree_exit_race() -> i64 {
    const P: &[u8] = b"sxr";
    const C: &[u8] = b"sxr/c";
    let (mut done, mut go) = ([0i32; 2], [0i32; 2]);
    if hk_syscall::sys_pipe2(&mut done, hk_syscall::O_NONBLOCK) != 0
        || hk_syscall::sys_pipe2(&mut go, 0) != 0
    {
        return 90;
    }
    sys_mkdir(&path(P, b""), 0o755);
    sys_mkdir(&path(C, b""), 0o755);
    let pid = sys_fork();
    if pid == 0 {
        sys_close(done[0] as u64);
        sys_close(go[1] as u64);
        exit_storm(C, done[1], go[0]);
    }
    sys_close(done[1] as u64);
    sys_close(go[0] as u64);
    let ctl = |on: bool| {
        let v: &[u8] = if on { b"+pids" } else { b"-pids" };
        write_file(P, b"cgroup.subtree_control", v)
    };
    // Until the forker's byte (or its death: end of file)
    let mut b = [0u8; 1];
    let mut on = false;
    while sys_read(done[0] as u64, &mut b) == EAGAIN {
        on = !on;
        ctl(on);
        sys_sched_yield();
    }
    ctl(true);
    let alone = [read_num(C, b"pids.current"), read_num(P, b"pids.current")];
    sys_close(go[1] as u64);
    let mut ws = 0;
    sys_wait4(pid, Some(&mut ws), 0, None);
    let gone = [read_num(C, b"pids.current"), read_num(P, b"pids.current")];
    sys_close(done[0] as u64);
    ctl(false);
    remove_cgroup(C);
    remove_cgroup(P);
    if ws != 0 {
        return 1;
    }
    if alone == [1, 1] && gone == [0, 0] {
        return 0;
    }
    // pids.current of sxr/c and sxr, with the forker and without
    use crate::helpers::{print, print_num, println};
    print(b"CGROUP_SUBTREE_EXIT_RACE: pids.current");
    for v in alone.into_iter().chain(gone) {
        print(b" ");
        print_num(v);
    }
    println(b", want 1 1 0 0");
    2
}

/// pl_sub has pids (the root enables it) and nothing else
fn subtree_control() -> i64 {
    let cg = b"pl_sub";
    if sys_mkdir(&path(cg, b""), 0o755) != 0 {
        return 90;
    }
    let ok = write_file(cg, b"cgroup.subtree_control", b"+pids");
    let bogus = write_file(cg, b"cgroup.subtree_control", b"+bogus");
    let missing = write_file(cg, b"cgroup.subtree_control", b"+io");
    write_file(cg, b"cgroup.subtree_control", b"-pids");
    remove_cgroup(cg);
    if ok <= 0 {
        return 1;
    }
    if bogus != -22 {
        return 2;
    }
    if missing != -2 {
        return 3;
    }
    0
}

/// CGROUP_HARDEN: Ring 2 cgroup v2 invariants verified against Linux:
/// 1. No-internal-processes rule (EBUSY enabling subtree_control with tasks,
///    and EBUSY migrating or cloning into a non-root cgroup with subtree_control).
/// 2. Effective-CSS inheritance for pids on descendants without own CSS, plus
///    descendant charge transfer on +pids/-pids without double-counting.
/// 3. Zombie pids charge retained until reap (waitid WNOWAIT vs wait4).
/// 4. Conflicting "+pids -pids" -> EINVAL; non-root cgroup.controllers lists
///    only parent-enabled controllers.
/// 5. CLONE_INTO_CGROUP u64->i32 truncation check -> EINVAL, CLONE_INTO_CGROUP
///    | CLONE_NEWCGROUP roots namespace at target, and unprivileged delegation
///    checks reject escaping into `/` or migrating PID 1 (EACCES).
fn cgroup_harden() -> i64 {
    const EACCES: i64 = -13;
    const EBUSY: i64 = -16;
    const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;
    const CLONE_NEWCGROUP: u64 = 0x0200_0000;
    const P_PID: i32 = 1;
    const WEXITED: i32 = 4;
    const WNOWAIT: i32 = 0x0100_0000;

    let _ = write_file(b"", b"cgroup.subtree_control", b"+pids +memory");

    // 1. Conflicting +pids -pids -> EINVAL; non-root cgroup.controllers
    const P: &[u8] = b"r2_p";
    const C: &[u8] = b"r2_p/c";
    const D: &[u8] = b"r2_del";
    let _ = sys_rmdir(&path(C, b""));
    let _ = sys_rmdir(&path(P, b""));
    let _ = sys_rmdir(&path(D, b""));
    if sys_mkdir(&path(P, b""), 0o755) != 0 || sys_mkdir(&path(C, b""), 0o755) != 0 {
        return 1;
    }

    let step = (|| -> i64 {
        // "+pids -pids" in one write: last token wins on Linux, leaving pids disabled.
        if write_file(P, b"cgroup.subtree_control", b"+pids -pids") <= 0 {
            return 2;
        }
        // `c` has no parent-enabled controllers yet -> empty cgroup.controllers
        let mut cbuf = [0u8; 64];
        let n = read_raw(C, b"cgroup.controllers", &mut cbuf);
        if n < 0 || (n > 0 && &cbuf[..n as usize] != b"\n") {
            return 3;
        }

        // 2. No-internal-processes: non-root with domain controller (+memory)
        //    in subtree_control rejects cgroup.procs and CLONE_INTO_CGROUP
        //    with EBUSY (using memory rather than pids so Linux does not treat
        //    the empty cgroup as a potential threaded root).
        if write_file(P, b"cgroup.subtree_control", b"+memory") <= 0 {
            return 4;
        }
        let pid = sys_fork();
        if pid == 0 {
            if write_file(P, b"cgroup.procs", b"0") != EBUSY {
                sys_exit(5);
            }
            let fd = sys_open(&path(P, b""), O_RDONLY | O_DIRECTORY, 0);
            if fd < 0 {
                sys_exit(6);
            }
            let args = CloneArgs::new(CLONE_INTO_CGROUP, u64::from(SIGCHLD)).cgroup(fd as u64);
            let r = sys_clone3(&args, core::mem::size_of::<CloneArgs<'_>>());
            if r == 0 {
                sys_exit(0);
            }
            sys_close(fd as u64);
            if r != EBUSY {
                sys_exit(7);
            }
            // High bits set in args.cgroup must fail EINVAL, not truncate.
            let bad_args = CloneArgs::new(CLONE_INTO_CGROUP, u64::from(SIGCHLD))
                .cgroup((1u64 << 32) | (fd as u64));
            let r2 = sys_clone3(&bad_args, core::mem::size_of::<CloneArgs<'_>>());
            if r2 == 0 {
                sys_exit(0);
            }
            if r2 != EINVAL {
                sys_exit(8);
            }
            sys_exit(0);
        }
        let mut ws = 0;
        if pid < 0 || sys_wait4(pid, Some(&mut ws), 0, None) != pid || ws != 0 {
            return if ws != 0 {
                i64::from((ws >> 8) & 0xff)
            } else {
                9
            };
        }
        if write_file(P, b"cgroup.subtree_control", b"-memory") <= 0 {
            return 10;
        }

        // 3. No-internal-processes reverse: non-root with a live task rejects
        //    +memory in subtree_control with EBUSY.
        let pid = sys_fork();
        if pid == 0 {
            if write_file(P, b"cgroup.procs", b"0") <= 0 {
                sys_exit(11);
            }
            if write_file(P, b"cgroup.subtree_control", b"+memory") != EBUSY {
                sys_exit(12);
            }
            sys_exit(0);
        }
        ws = 0;
        if pid < 0 || sys_wait4(pid, Some(&mut ws), 0, None) != pid || ws != 0 {
            return if ws != 0 {
                i64::from((ws >> 8) & 0xff)
            } else {
                13
            };
        }

        // 4. Effective CSS on descendant `c` (when `p` has subtree_control == 0),
        //    zombie pids retention until reap, and +pids/-pids transfer without
        //    double-counting.
        if write_file(P, b"pids.max", b"2") <= 0 {
            return 14;
        }
        let pid = sys_fork();
        if pid == 0 {
            if write_file(C, b"cgroup.procs", b"0") <= 0 {
                sys_exit(15);
            }
            // Task in `c` is charged to effective CSS `p` -> p/pids.current == 1.
            if read_num(P, b"pids.current") != 1 {
                sys_exit(16);
            }
            // Enable +pids on `p` while live task sits in `c`: p stays 1, c becomes 1.
            if write_file(P, b"cgroup.subtree_control", b"+pids") <= 0 {
                sys_exit(17);
            }
            if read_num(P, b"pids.current") != 1 || read_num(C, b"pids.current") != 1 {
                sys_exit(18);
            }
            // Disable -pids on `p`: p still stays 1.
            if write_file(P, b"cgroup.subtree_control", b"-pids") <= 0 {
                sys_exit(19);
            }
            if read_num(P, b"pids.current") != 1 {
                sys_exit(20);
            }
            // Fork a grandchild that exits immediately -> zombie stays charged until reap!
            let gc = sys_fork();
            if gc == 0 {
                sys_exit(0);
            }
            if gc < 0 {
                sys_exit(21);
            }
            let mut si = hk_syscall::SigInfo::new(0, 0, 0, 0);
            if hk_syscall::sys_waitid(P_PID, gc as u64, Some(&mut si), WEXITED | WNOWAIT, None) != 0
            {
                sys_exit(22);
            }
            // Still a zombie (pids.current == 2 == pids.max), so another fork hits EAGAIN!
            if read_num(P, b"pids.current") != 2 {
                sys_exit(23);
            }
            let blocked = sys_fork();
            if blocked == 0 {
                sys_exit(0);
            }
            if blocked != EAGAIN {
                sys_exit(24);
            }
            // Reap the zombie -> pids.current drops to 1.
            let mut gws = 0;
            if sys_wait4(gc, Some(&mut gws), 0, None) != gc {
                sys_exit(25);
            }
            if read_num(P, b"pids.current") != 1 {
                sys_exit(26);
            }
            sys_exit(0);
        }
        ws = 0;
        if pid < 0 || sys_wait4(pid, Some(&mut ws), 0, None) != pid || ws != 0 {
            return if ws != 0 {
                i64::from((ws >> 8) & 0xff)
            } else {
                27
            };
        }
        let _ = write_file(P, b"pids.max", b"max");

        // 5. CLONE_INTO_CGROUP | CLONE_NEWCGROUP roots the new cgroup ns at `c`.
        let cfd = sys_open(&path(C, b""), O_RDONLY | O_DIRECTORY, 0);
        if cfd < 0 {
            return 30;
        }
        let args = CloneArgs::new(CLONE_INTO_CGROUP | CLONE_NEWCGROUP, u64::from(SIGCHLD))
            .cgroup(cfd as u64);
        let child = sys_clone3(&args, core::mem::size_of::<CloneArgs<'_>>());
        if child == 0 {
            let mut buf = [0u8; 64];
            let f = sys_open(c"/proc/self/cgroup", O_RDONLY, 0);
            let n = if f >= 0 {
                let r = sys_read(f as u64, &mut buf);
                sys_close(f as u64);
                r
            } else {
                -1
            };
            if n != 5 || &buf[..5] != b"0::/\n" {
                sys_exit(31);
            }
            sys_exit(0);
        }
        sys_close(cfd as u64);
        ws = 0;
        if child < 0 || sys_wait4(child, Some(&mut ws), 0, None) != child || ws != 0 {
            return if ws != 0 {
                i64::from((ws >> 8) & 0xff)
            } else {
                32
            };
        }

        // 6. Unprivileged delegation checks: owner of `r2_del` cannot migrate
        //    PID 1 into `r2_del` or escape into `/` via CLONE_INTO_CGROUP.
        if sys_mkdir(&path(D, b""), 0o755) != 0 {
            return 40;
        }
        let _ = hk_syscall::sys_chown(&path(D, b""), 1000, 1000);
        let _ = hk_syscall::sys_chown(&path(D, b"cgroup.procs"), 1000, 1000);
        let pid = sys_fork();
        if pid == 0 {
            if write_file(D, b"cgroup.procs", b"0") <= 0 {
                sys_exit(41);
            }
            if hk_syscall::sys_setgid(1000) != 0 || hk_syscall::sys_setuid(1000) != 0 {
                sys_exit(42);
            }
            if write_file(D, b"cgroup.procs", b"1") != EACCES {
                sys_exit(43);
            }
            let rfd = sys_open(c"/sys/fs/cgroup", O_RDONLY | O_DIRECTORY, 0);
            if rfd < 0 {
                sys_exit(44);
            }
            let args = CloneArgs::new(CLONE_INTO_CGROUP, u64::from(SIGCHLD)).cgroup(rfd as u64);
            let esc = sys_clone3(&args, core::mem::size_of::<CloneArgs<'_>>());
            if esc == 0 {
                sys_exit(0);
            }
            sys_close(rfd as u64);
            if esc != EACCES {
                sys_exit(45);
            }
            sys_exit(0);
        }
        ws = 0;
        if pid < 0 || sys_wait4(pid, Some(&mut ws), 0, None) != pid || ws != 0 {
            return if ws != 0 {
                i64::from((ws >> 8) & 0xff)
            } else {
                46
            };
        }
        0
    })();

    let _ = write_file(P, b"cgroup.subtree_control", b"-pids -memory");
    remove_cgroup(C);
    remove_cgroup(P);
    remove_cgroup(D);
    step
}
