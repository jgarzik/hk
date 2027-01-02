//! Namespace tests
//!
//! Tests for namespace-related syscalls:
//! - unshare(2) - create new namespace(s) for current process
//! - setns(2) - join existing namespace via file descriptor
//! - /proc/<pid>/ns/<type>: links reading "<type>:[<inum>]" (NS_LINK)
//! - PIDNS_UNSHARE_TWICE: a second unshare(CLONE_NEWPID) before a
//!   child entered the first new namespace is EINVAL (Linux
//!   copy_pid_ns), and an unshare that fails so changes no namespace

use crate::harness::{fail_num, pass};
use crate::helpers::{linux_at_least, print, print_num, println};
use crate::path::Path;
use core::ffi::CStr;
use hk_syscall::{
    CLONE_NEWNET, CLONE_NEWNS, CLONE_NEWPID, CLONE_NEWUSER, CLONE_NEWUTS, O_CREAT, O_RDONLY,
    O_WRONLY, Stat, UtsName, sys_chdir, sys_close, sys_exit, sys_fork, sys_getpid, sys_mkdir,
    sys_mount, sys_open, sys_pivot_root, sys_set_tid_address, sys_sethostname, sys_setns, sys_stat,
    sys_umount2, sys_uname, sys_unshare, sys_wait4,
};

const EINVAL: i64 = -22;
const MNT_DETACH: u64 = 2;

/// Run all namespace tests
pub fn run_tests() {
    println(b"[NAMESPACE TESTS]");
    test_unshare_noop();
    test_unshare_newuts();
    test_unshare_newnet();
    test_unshare_newpid();
    test_unshare_newuser();
    in_child(b"PIDNS_ENOSPC", pidns_depth);
    in_child(b"PIDNS_UNSHARE_TWICE", pidns_twice);
    in_child(b"PIDNS_SET_TID_ADDRESS", pidns_set_tid_address);
    test_unshare_newns();
    test_setns_ebadf();
    test_setns_uts();
    let r = ns_links();
    if r == 0 {
        pass(b"NS_LINK");
    } else {
        fail_num(b"NS_LINK:FAIL step ", i64::from(r));
    }
    test_pivot_root_enoent();
    test_pivot_root_enotdir();
    test_pivot_root_einval();
    in_child(b"PIVOT_ROOT_ROOTFS", pivot_rootfs);
    in_child(b"UMOUNT_ROOTFS_DETACH", umount_rootfs);
}

/// Run `f` in a child with a mount namespace of its own; its exit
/// status is the result (0 OK, else which step failed)
fn in_child(name: &[u8], f: fn() -> i32) {
    print(name);
    let pid = sys_fork();
    if pid == 0 {
        if sys_unshare(CLONE_NEWNS) != 0 {
            sys_exit(100);
        }
        sys_exit(f() as u64);
    }
    let mut ws: i32 = 0;
    if pid < 0 || sys_wait4(pid, Some(&mut ws), 0, None) != pid {
        fail_num(b":FAIL fork/wait ", pid);
        return;
    }
    let st = (ws >> 8) & 0xff;
    if ws & 0x7f == 0 && st == 0 {
        println(b":OK");
    } else {
        print(b":FAIL step ");
        print_num(if ws & 0x7f != 0 {
            -(i64::from(ws) & 0x7f)
        } else {
            i64::from(st)
        });
        println(b"");
    }
}

/// Did `want` come back: 0 when the initramfs has a parent (Linux 7.0+:
/// the rootfs is mounted on nullfs), else EINVAL ("absolute root")
fn rootfs_ret() -> i64 {
    if linux_at_least(7, 0) { 0 } else { EINVAL }
}

/// The switch_root of Linux 7.0's ramfs-rootfs-initramfs.rst, from the
/// initramfs: chdir to the new root, pivot_root(".", "."), unmount the
/// old root stacked on it. The new root's file is then at "/".
fn pivot_rootfs() -> i32 {
    let dir = c"/tmp/pivot_new";
    sys_mkdir(c"/tmp", 0o1777);
    sys_mkdir(dir, 0o755);
    if sys_mount(Some(c"none"), dir, Some(c"ramfs"), 0, None) != 0 {
        return 1;
    }
    let fd = sys_open(c"/tmp/pivot_new/marker", O_CREAT | O_WRONLY, 0o644);
    if fd < 0 {
        return 2;
    }
    sys_close(fd as u64);
    if sys_chdir(dir) != 0 {
        return 3;
    }
    let r = sys_pivot_root(c".", c".");
    if r != rootfs_ret() {
        return 4;
    }
    if r != 0 {
        return 0;
    }
    if sys_umount2(c".", MNT_DETACH) != 0 {
        return 5;
    }
    if !exists(c"/marker") {
        return 6;
    }
    // The old root is gone: nothing of the initramfs is left
    if exists(c"/tmp") {
        return 7;
    }
    0
}

fn exists(path: &CStr) -> bool {
    let mut st = Stat::default();
    sys_stat(path, &mut st) == 0
}

/// umount2("/", MNT_DETACH) takes the rootfs off its nullfs parent
/// (7.0+); the absolute root is EINVAL
fn umount_rootfs() -> i32 {
    if sys_umount2(c"/", MNT_DETACH) != rootfs_ret() {
        return 1;
    }
    // Root and cwd still hold the detached rootfs
    if !exists(c"/proc") {
        return 2;
    }
    0
}

/// Test: unshare(0) should succeed (no-op)
fn test_unshare_noop() {
    let ret = sys_unshare(0);
    if ret == 0 {
        pass(b"UNSHARE_NOOP");
    } else {
        fail_num(b"UNSHARE_NOOP:FAIL ret=", ret);
    }
}

/// Test: unshare(CLONE_NEWUTS) creates new UTS namespace
fn test_unshare_newuts() {
    let pid = sys_fork();
    if pid < 0 {
        fail_num(b"UNSHARE_NEWUTS:FAIL fork failed ", pid);
        return;
    }

    if pid == 0 {
        // Child: unshare UTS namespace
        let ret = sys_unshare(CLONE_NEWUTS);
        if ret != 0 {
            sys_exit(1);
        }

        // Set hostname in new namespace
        let new_name = b"nstest\0";
        let ret = sys_sethostname(&new_name[..6]);
        if ret != 0 {
            sys_exit(2);
        }

        // Verify hostname changed
        let mut uts = UtsName::default();
        let ret = sys_uname(&mut uts);
        if ret != 0 {
            sys_exit(3);
        }

        // Check if nodename starts with "nstest"
        if uts.nodename[0] == b'n'
            && uts.nodename[1] == b's'
            && uts.nodename[2] == b't'
            && uts.nodename[3] == b'e'
            && uts.nodename[4] == b's'
            && uts.nodename[5] == b't'
        {
            sys_exit(0);
        }
        sys_exit(4);
    } else {
        // Parent: wait for child
        let mut wstatus: i32 = 0;
        sys_wait4(pid, Some(&mut wstatus), 0, None);

        let exit_status = (wstatus >> 8) & 0xff;
        if exit_status == 0 {
            pass(b"UNSHARE_NEWUTS");
        } else {
            fail_num(b"UNSHARE_NEWUTS:FAIL exit_status=", i64::from(exit_status));
        }
    }
}

/// The number in "<type>:[<n>]", what readlink of `path`
/// gives for a namespace link of type `ty`; 0 if it is not that
fn ns_link(path: &CStr, ty: &[u8]) -> u64 {
    let mut b = [0u8; 64];
    let n = hk_syscall::sys_readlink(path, &mut b);
    if n <= 0 {
        return 0;
    }
    let s = &b[..n as usize];
    if s.len() < ty.len() + 3 || &s[..ty.len()] != ty || &s[ty.len()..ty.len() + 2] != b":[" {
        return 0;
    }
    if s[s.len() - 1] != b']' {
        return 0;
    }
    let mut v = 0u64;
    for &c in &s[ty.len() + 2..s.len() - 1] {
        if !c.is_ascii_digit() {
            return 0;
        }
        v = v * 10 + u64::from(c - b'0');
    }
    v
}

/// st_ino of what `path` leads to (0 on error) and whether `path`
/// itself is a symlink
fn ns_stat(path: &CStr) -> (u64, bool) {
    let mut st = Stat::default();
    let ino = if sys_stat(path, &mut st) == 0 {
        st.st_ino
    } else {
        0
    };
    let mut l = Stat::default();
    let link = hk_syscall::sys_lstat(path, &mut l) == 0 && l.st_mode & 0o170000 == 0o120000;
    (ino, link)
}

/// NS_LINK: /proc/<pid>/ns/<type> is a symlink reading "<type>:[<inum>]",
/// the inode number of the namespace (Linux ns_get_name), which is the
/// st_ino of the file it leads to; a child shares its parent's number
/// until it unshares, then has a new one, and the parent's stays
fn ns_links() -> i32 {
    let uts = c"/proc/self/ns/uts";
    let parent = ns_link(uts, b"uts");
    let (ino, link) = ns_stat(uts);
    if parent == 0 {
        return 1;
    }
    if ino != parent || !link {
        return 2;
    }
    let pid = ns_link(c"/proc/self/ns/pid", b"pid");
    if pid == 0 || pid == parent || ns_stat(c"/proc/self/ns/pid").0 != pid {
        return 3;
    }
    let c = sys_fork();
    if c == 0 {
        let same = ns_link(uts, b"uts") == parent;
        if sys_unshare(CLONE_NEWUTS) != 0 {
            sys_exit(10);
        }
        let mine = ns_link(uts, b"uts");
        let ok = [same, mine != 0 && mine != parent, ns_stat(uts).0 == mine];
        sys_exit(ok.iter().position(|o| !o).map_or(0, |i| 11 + i as u64));
    }
    let mut ws = 0;
    if c < 0 || sys_wait4(c, Some(&mut ws), 0, None) != c {
        return 4;
    }
    if ws != 0 {
        return (ws >> 8) & 0xff;
    }
    if ns_link(uts, b"uts") != parent {
        return 5;
    }
    0
}

/// Test: unshare(CLONE_NEWNET) creates new network namespace
fn test_unshare_newnet() {
    // Must fork first so unshare happens in child, not main boot_tester process
    // (otherwise subsequent tests lose network config)
    let pid = sys_fork();
    if pid < 0 {
        fail_num(b"UNSHARE_NEWNET:FAIL fork failed ", pid);
        return;
    }

    if pid == 0 {
        // Child: unshare network namespace
        let ret = sys_unshare(CLONE_NEWNET);
        if ret != 0 {
            sys_exit(1);
        }

        // Success - we created a new network namespace
        // The new namespace has only loopback device
        sys_exit(0);
    } else {
        // Parent: wait for child
        let mut wstatus: i32 = 0;
        sys_wait4(pid, Some(&mut wstatus), 0, None);

        let exit_status = (wstatus >> 8) & 0xff;
        if exit_status == 0 {
            pass(b"UNSHARE_NEWNET");
        } else {
            fail_num(b"UNSHARE_NEWNET:FAIL exit_status=", i64::from(exit_status));
        }
    }
}

/// Test: unshare(CLONE_NEWPID) creates new PID namespace
fn test_unshare_newpid() {
    let pid = sys_fork();
    if pid < 0 {
        fail_num(b"UNSHARE_NEWPID:FAIL fork failed ", pid);
        return;
    }

    if pid == 0 {
        // Child: just call unshare(CLONE_NEWPID) and exit
        // This tests that the syscall doesn't crash
        let ret = sys_unshare(CLONE_NEWPID);
        if ret == 0 {
            sys_exit(0);
        } else {
            sys_exit(1);
        }
    } else {
        // Parent: wait for child
        let mut wstatus: i32 = 0;
        sys_wait4(pid, Some(&mut wstatus), 0, None);

        let exit_status = (wstatus >> 8) & 0xff;
        if exit_status == 0 {
            pass(b"UNSHARE_NEWPID");
        } else {
            fail_num(b"UNSHARE_NEWPID:FAIL exit_status=", i64::from(exit_status));
        }
    }
}

/// set_tid_address(2) inside a non-root PID namespace must return the
/// caller's virtual TID in its own PID namespace (1 for namespace init).
fn pidns_set_tid_address() -> i32 {
    if sys_unshare(CLONE_NEWPID) != 0 {
        return 1;
    }
    let pid = sys_fork();
    if pid < 0 {
        return 2;
    }
    if pid == 0 {
        static WORD: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(0);
        let my_pid = sys_getpid();
        let tid = sys_set_tid_address(&WORD);
        if my_pid != 1 {
            sys_exit(3);
        }
        if tid != my_pid {
            sys_exit(4);
        }
        sys_exit(0);
    }
    let mut wstatus: i32 = 0;
    if sys_wait4(pid, Some(&mut wstatus), 0, None) != pid {
        return 5;
    }
    (wstatus >> 8) & 0xff
}

/// unshare(CLONE_NEWPID) nested past MAX_PID_NS_LEVEL (32) levels is
/// ENOSPC (Linux create_pid_namespace). Each level forks into the
/// namespace it made and passes the deepest one's exit status up.
fn pidns_depth() -> i32 {
    const ENOSPC: i64 = -28;
    for level in 0..40 {
        match sys_unshare(CLONE_NEWPID) {
            0 => {}
            ENOSPC if level == 32 => return 0,
            _ => return 1 + level,
        }
        let pid = sys_fork();
        if pid < 0 {
            return 50;
        }
        if pid > 0 {
            let mut ws: i32 = 0;
            if sys_wait4(pid, Some(&mut ws), 0, None) != pid || ws & 0x7f != 0 {
                return 51;
            }
            return (ws >> 8) & 0xff;
        }
    }
    52
}

/// The pid namespace a task's children get can be replaced only from
/// inside it: once unshare(CLONE_NEWPID) made one, a second (which
/// would leave the first with no init) is EINVAL (Linux copy_pid_ns:
/// task_active_pid_ns(current) != old_ns). A call that fails there
/// installs none of the namespaces it asked for, and the namespace
/// made first still gets its init.
fn pidns_twice() -> i32 {
    if sys_unshare(CLONE_NEWPID) != 0 {
        return 1;
    }
    if sys_unshare(CLONE_NEWPID) != EINVAL {
        return 2;
    }
    let before = ns_stat(c"/proc/self/ns/uts");
    if sys_unshare(CLONE_NEWUTS | CLONE_NEWPID) != EINVAL {
        return 3;
    }
    if !before.1 || ns_stat(c"/proc/self/ns/uts") != before {
        return 4;
    }
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(u64::from(sys_getpid() != 1));
    }
    let mut ws: i32 = 0;
    if pid < 0 || sys_wait4(pid, Some(&mut ws), 0, None) != pid {
        return 5;
    }
    if ws != 0 {
        return 6;
    }
    0
}

/// Test: unshare(CLONE_NEWUSER) creates new user namespace
fn test_unshare_newuser() {
    let pid = sys_fork();
    if pid < 0 {
        fail_num(b"UNSHARE_NEWUSER:FAIL fork failed ", pid);
        return;
    }

    if pid == 0 {
        // Child: unshare user namespace
        let ret = sys_unshare(CLONE_NEWUSER);
        if ret != 0 {
            print(b"UNSHARE_NEWUSER child: unshare failed ");
            print_num(ret);
            println(b"");
            sys_exit(1);
        }

        // Success - we created a new user namespace
        sys_exit(0);
    } else {
        // Parent: wait for child
        let mut wstatus: i32 = 0;
        sys_wait4(pid, Some(&mut wstatus), 0, None);

        let exit_status = (wstatus >> 8) & 0xff;
        if exit_status == 0 {
            pass(b"UNSHARE_NEWUSER");
        } else {
            fail_num(b"UNSHARE_NEWUSER:FAIL exit_status=", i64::from(exit_status));
        }
    }
}

/// Test: setns with invalid fd returns EBADF
fn test_setns_ebadf() {
    // Use an invalid file descriptor
    let ret = sys_setns(9999, 0);
    if ret == -9 {
        // -EBADF
        pass(b"SETNS_EBADF");
    } else {
        fail_num(b"SETNS_EBADF:FAIL ret=", ret);
    }
}

/// Test: setns to join UTS namespace via /proc/<pid>/ns/uts
fn test_setns_uts() {
    // Simpler test: open our own /proc/self/ns/uts and setns to it
    // This should be a no-op but verifies the mechanism works
    use hk_syscall::sys_getpid;

    let my_pid = sys_getpid();

    // Build path: /proc/<pid>/ns/uts
    let path: Path = Path::new().with(b"/proc/").with(my_pid).with(b"/ns/uts");

    // Try to open our own namespace file
    let fd = sys_open(&path, O_RDONLY, 0);
    if fd < 0 {
        print(b"SETNS_UTS:SKIP (cannot open ns file, ret=");
        print_num(fd);
        println(b")");
        return;
    }

    // Get hostname before
    let mut uts_before = UtsName::default();
    sys_uname(&mut uts_before);

    // Try setns to our own namespace (should be no-op)
    let ret = sys_setns(fd as i32, CLONE_NEWUTS as i32);
    sys_close(fd as u64);

    if ret != 0 {
        fail_num(b"SETNS_UTS:FAIL setns ret=", ret);
        return;
    }

    // Get hostname after
    let mut uts_after = UtsName::default();
    sys_uname(&mut uts_after);

    // Hostname should be the same (we joined our own namespace)
    let mut match_count = 0;
    for k in 0..10 {
        if uts_before.nodename[k] == uts_after.nodename[k] {
            match_count += 1;
        }
    }

    if match_count == 10 {
        pass(b"SETNS_UTS");
    } else {
        print(b"SETNS_UTS:FAIL hostname changed after setns to self, before[0]=");
        print_num(i64::from(uts_before.nodename[0]));
        print(b" after[0]=");
        print_num(i64::from(uts_after.nodename[0]));
        println(b"");
    }
}

/// Test: unshare(CLONE_NEWNS) creates new mount namespace
fn test_unshare_newns() {
    let pid = sys_fork();
    if pid < 0 {
        fail_num(b"UNSHARE_NEWNS:FAIL fork failed ", pid);
        return;
    }

    if pid == 0 {
        // Child: unshare mount namespace
        let ret = sys_unshare(CLONE_NEWNS);
        if ret != 0 {
            sys_exit(1);
        }

        // Success - we created a new mount namespace with cloned mount tree
        sys_exit(0);
    } else {
        // Parent: wait for child
        let mut wstatus: i32 = 0;
        sys_wait4(pid, Some(&mut wstatus), 0, None);

        let exit_status = (wstatus >> 8) & 0xff;
        if exit_status == 0 {
            pass(b"UNSHARE_NEWNS");
        } else {
            fail_num(b"UNSHARE_NEWNS:FAIL exit_status=", i64::from(exit_status));
        }
    }
}

/// Test: pivot_root with non-existent paths returns ENOENT
fn test_pivot_root_enoent() {
    let ret = sys_pivot_root(c"/nonexistent_path_for_pivot", c"/also_nonexistent");
    if ret == -2 {
        // ENOENT
        pass(b"PIVOT_ROOT_ENOENT");
    } else {
        fail_num(b"PIVOT_ROOT_ENOENT:FAIL ret=", ret);
    }
}

/// Test: pivot_root with non-directory returns ENOTDIR
fn test_pivot_root_enotdir() {
    // /dev/null is a character device, not a directory
    let ret = sys_pivot_root(c"/dev/null", c"/tmp");
    if ret == -20 {
        // ENOTDIR
        pass(b"PIVOT_ROOT_ENOTDIR");
    } else {
        fail_num(b"PIVOT_ROOT_ENOTDIR:FAIL ret=", ret);
    }
}

/// Test: pivot_root with valid directories that aren't mountpoints returns EINVAL
fn test_pivot_root_einval() {
    // /proc/sys is a directory but not a mount point: EINVAL. Not on
    // the root's mount, which is EBUSY first when the initramfs has a
    // parent (Linux 7.0+: rootfs mounted on nullfs, path_pivot_root)
    let ret = sys_pivot_root(c"/proc/sys", c"/proc/sys");
    if ret == -22 {
        // EINVAL (not a mountpoint)
        pass(b"PIVOT_ROOT_EINVAL");
    } else {
        fail_num(b"PIVOT_ROOT_EINVAL:FAIL ret=", ret);
    }
}
