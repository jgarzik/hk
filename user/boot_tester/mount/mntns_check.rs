//! Mount operations on another namespace's mounts (Linux check_mnt),
//! locked mounts of a namespace copied for another user namespace
//! (Linux lock_mnt_tree), and SO_PRIORITY above 6 with CAP_NET_RAW
//! alone (Linux sk_set_prio_allowed)
//!
//! A child that unshares its mount namespace and reaches a mount of the
//! parent's namespace through a directory fd opened before the unshare
//! gets EINVAL from MS_MOVE, MS_BIND, umount, remount and a new mount
//! on it; the parent's mount is untouched. A propagation change needs
//! only a mount in some namespace (Linux may_change_propagation).
//!
//! In a namespace copied with a new user namespace, a submount cannot
//! be unmounted or moved, nor its parent bound without it (EINVAL), and
//! a remount may not drop its read-only, nosuid or atime flags (EPERM);
//! a mount propagated into such a namespace is locked the same way.
//! A lazy umount of a tree holding a locked mount leaves it covered: a
//! walk from an fd on the unmounted tree still does not reach what it
//! hid (Linux 7.4 leave_cover; before, the locked mount stayed hung).

use crate::harness::{R, check, fail_num, pass, report_r};
use crate::helpers::{print, print_num, println};
use core::ffi::CStr;
use hk_syscall::{
    _LINUX_CAPABILITY_VERSION_3, AF_INET, CLONE_NEWNS, CLONE_NEWUSER, CapUserData, CapUserHeader,
    O_CREAT, O_DIRECTORY, O_RDONLY, O_RDWR, SOCK_DGRAM, Stat, sys_capset, sys_close, sys_exit,
    sys_fchdir, sys_fork, sys_fstatat, sys_mkdir, sys_mount, sys_open, sys_pipe, sys_read,
    sys_rmdir, sys_setsockopt, sys_socket, sys_umount2, sys_unshare, sys_wait4, sys_write,
};

const MS_RDONLY: u64 = 1;
const MS_NOSUID: u64 = 2;
const MS_NOATIME: u64 = 1024;
const MS_SHARED: u64 = 1 << 20;
const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const MS_REMOUNT: u64 = 32;
const MS_BIND: u64 = 4096;
const MS_MOVE: u64 = 8192;
const MS_PRIVATE: u64 = 1 << 18;
const MS_REC: u64 = 16384;
const MNT_DETACH: u64 = 2;
const EINVAL: i64 = -22;

pub fn run_tests() {
    test_foreign_mount();
    report_r(b"MNT_LOCKED_USERNS", locked_userns());
    report_r(b"MNT_LOCKED_PROPAGATED", locked_propagated());
    report_r(b"MNT_LOCKED_LAZY_COVER", in_child(cover_child));
    test_prio_net_raw();
}

/// A new mount (ramfs on both kernels) on `t`
fn ramfs(t: &CStr) -> i64 {
    sys_mount(Some(c"none"), t, Some(c"ramfs"), 0, None)
}

/// mount(2) with no source or type: remounts and propagation changes
fn remount(t: &CStr, flags: u64) -> i64 {
    sys_mount(None, t, None, flags, None)
}

/// The exit status of a child running `f`: the number of its first
/// failed check, 0 if all passed
fn in_child(f: fn() -> u8) -> R {
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(u64::from(f()));
    }
    check(b"fork", pid > 0, pid)?;
    let mut ws = 0i32;
    sys_wait4(pid, Some(&mut ws), 0, None);
    check(b"child step", ws == 0, i64::from(ws >> 8))
}

/// The first of `steps` that is false, numbered from 1; 0 if none
fn first_bad(steps: &[bool]) -> u8 {
    steps.iter().position(|ok| !ok).map_or(0, |i| i as u8 + 1)
}

/// A private namespace with /tmp/ml (ramfs) holding /tmp/ml/sub, a
/// read-only nosuid ramfs over a file `secret`, and an empty /tmp/ml/b
fn locked_setup() -> bool {
    if sys_unshare(CLONE_NEWNS) != 0 || remount(c"/", MS_REC | MS_PRIVATE) != 0 {
        return false;
    }
    sys_mkdir(c"/tmp/ml", 0o755);
    if ramfs(c"/tmp/ml") != 0 {
        return false;
    }
    sys_mkdir(c"/tmp/ml/sub", 0o755);
    sys_mkdir(c"/tmp/ml/b", 0o755);
    let fd = sys_open(c"/tmp/ml/sub/secret", O_RDWR | O_CREAT, 0o644);
    sys_close(fd as u64);
    fd >= 0
        && ramfs(c"/tmp/ml/sub") == 0
        && remount(c"/tmp/ml/sub", MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID) == 0
}

/// Child of MNT_LOCKED_USERNS (Linux copy_mnt_ns' lock_mnt_tree for a
/// copy owned by another user namespace)
fn locked_child() -> u8 {
    if !locked_setup() {
        return 100;
    }
    if sys_unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0 {
        return 101;
    }
    let sub = c"/tmp/ml/sub";
    let bind = MS_REMOUNT | MS_BIND;
    first_bad(&[
        // MNT_LOCKED: can_umount, lazy or not
        sys_umount2(sub, 0) == EINVAL,
        sys_umount2(sub, MNT_DETACH) == EINVAL,
        // MNT_LOCK_*: keeping every locked flag is fine
        remount(sub, bind | MS_RDONLY | MS_NOSUID) == 0,
        remount(sub, bind | MS_NOSUID) == EPERM,
        remount(sub, bind | MS_RDONLY) == EPERM,
        remount(sub, bind | MS_RDONLY | MS_NOSUID | MS_NOATIME) == EPERM,
        remount(sub, MS_REMOUNT | MS_NOSUID) == EPERM,
        // A lone bind would uncover the secret; a locked mount stays put
        sys_mount(Some(c"/tmp/ml"), c"/tmp/ml/b", None, MS_BIND, None) == EINVAL,
        sys_mount(Some(sub), c"/tmp/ml/b", None, MS_MOVE, None) == EINVAL,
        // What is mounted over a locked mount comes and goes freely
        ramfs(sub) == 0,
        sys_umount2(sub, 0) == 0,
        sys_umount2(sub, 0) == EINVAL,
    ])
}

/// Child of MNT_LOCKED_LAZY_COVER: a recursive bind of /tmp/ml copies
/// the locked /tmp/ml/sub (the copy's top is not locked); a lazy umount
/// of the copy takes both, and through an fd on the copy's root `sub`
/// is still a mount, not the directory holding `secret`
fn cover_child() -> u8 {
    if !locked_setup() {
        return 100;
    }
    if sys_unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0 {
        return 101;
    }
    let b = c"/tmp/ml/b";
    let bound = sys_mount(Some(c"/tmp/ml"), b, None, MS_BIND | MS_REC, None);
    if bound != 0 {
        return 102;
    }
    let fd = sys_open(b, O_RDONLY | O_DIRECTORY, 0) as i32;
    let mut st = Stat::default();
    first_bad(&[
        fd >= 0,
        sys_fstatat(fd, c"sub/secret", &mut st, 0) == ENOENT,
        sys_umount2(b, MNT_DETACH) == 0,
        sys_fstatat(fd, c"sub", &mut st, 0) == 0 && st.st_mode & 0o170000 == 0o040000,
        sys_fstatat(fd, c"sub/secret", &mut st, 0) == ENOENT,
    ])
}

/// A namespace copied with a new user namespace is locked: its
/// submounts stay, with the flags they had
fn locked_userns() -> R {
    in_child(locked_child)
}

/// Child of MNT_LOCKED_PROPAGATED: /tmp/mp is shared, a grandchild in a
/// new user namespace holds a slave copy; a tree bound under /tmp/mp
/// reaches the grandchild with its submount locked (Linux
/// attach_recursive_mnt: lock_mnt_tree across user namespaces)
fn propagated_child() -> u8 {
    if sys_unshare(CLONE_NEWNS) != 0 || remount(c"/", MS_REC | MS_PRIVATE) != 0 {
        return 100;
    }
    for d in [c"/tmp/mp", c"/tmp/mt"] {
        sys_mkdir(d, 0o755);
    }
    if ramfs(c"/tmp/mp") != 0 || remount(c"/tmp/mp", MS_SHARED) != 0 {
        return 101;
    }
    if ramfs(c"/tmp/mt") != 0 {
        return 102;
    }
    sys_mkdir(c"/tmp/mt/x", 0o755);
    sys_mkdir(c"/tmp/mp/t", 0o755);
    if ramfs(c"/tmp/mt/x") != 0 {
        return 103;
    }
    let (mut ready, mut go) = ([0i32; 2], [0i32; 2]);
    if sys_pipe(&mut ready) != 0 || sys_pipe(&mut go) != 0 {
        return 104;
    }
    let pid = sys_fork();
    if pid == 0 {
        let ok = sys_unshare(CLONE_NEWUSER | CLONE_NEWNS) == 0;
        sys_write(ready[1] as u64, &[u8::from(ok)]);
        let mut b = [0u8; 1];
        sys_read(go[0] as u64, &mut b);
        let code = first_bad(&[
            ok,
            sys_umount2(c"/tmp/mp/t/x", 0) == EINVAL,
            sys_umount2(c"/tmp/mp/t/x", MNT_DETACH) == EINVAL,
        ]);
        sys_exit(u64::from(code));
    }
    let mut b = [0u8; 1];
    sys_read(ready[0] as u64, &mut b);
    let bound = sys_mount(Some(c"/tmp/mt"), c"/tmp/mp/t", None, MS_BIND | MS_REC, None);
    sys_write(go[1] as u64, b"g");
    let mut ws = 0i32;
    sys_wait4(pid, Some(&mut ws), 0, None);
    if bound != 0 {
        return 105;
    }
    if ws != 0 {
        return 10 + (ws >> 8) as u8;
    }
    0
}

/// A tree propagated into a namespace of another user namespace has
/// its submounts locked there
fn locked_propagated() -> R {
    in_child(propagated_child)
}

/// Child: each foreign-mount operation must be EINVAL; exit status is a
/// bitmask of the ones that were not
fn foreign_child(fd: i32) -> ! {
    if sys_unshare(CLONE_NEWNS) != 0 {
        sys_exit(64);
    }
    // Keep the parent's tree out of reach of propagation either way
    sys_mount(Some(c"none"), c"/", None, MS_REC | MS_PRIVATE, None);
    if sys_fchdir(fd) != 0 {
        sys_exit(65);
    }
    let mut bad = 0;
    let dot = c".";
    let dst = c"/tmp/mntns_b";
    if sys_mount(Some(dot), dst, None, MS_MOVE, None) != EINVAL {
        bad |= 1;
    }
    if sys_mount(Some(dot), dst, None, MS_BIND, None) != EINVAL {
        bad |= 2;
    }
    if sys_mount(Some(c"none"), dot, Some(c"ramfs"), 0, None) != EINVAL {
        bad |= 4;
    }
    if sys_umount2(dot, MNT_DETACH) != EINVAL {
        bad |= 8;
    }
    if sys_mount(None, dot, None, MS_REMOUNT | MS_BIND | MS_RDONLY, None) != EINVAL {
        bad |= 16;
    }
    if sys_mount(None, dot, None, MS_REMOUNT | MS_RDONLY, None) != EINVAL {
        bad |= 32;
    }
    if sys_mount(None, dot, None, MS_PRIVATE, None) != 0 {
        bad |= 64;
    }
    sys_exit(bad);
}

fn test_foreign_mount() {
    sys_mkdir(c"/tmp/mntns_a", 0o755);
    sys_mkdir(c"/tmp/mntns_b", 0o755);
    let r = sys_mount(Some(c"none"), c"/tmp/mntns_a", Some(c"ramfs"), 0, None);
    if r != 0 {
        fail_num(b"MNTNS_FOREIGN:FAIL mount ", r);
        return;
    }
    let marker = sys_open(c"/tmp/mntns_a/marker", O_RDWR | O_CREAT, 0o644);
    sys_close(marker as u64);
    let fd = sys_open(c"/tmp/mntns_a", O_RDONLY | O_DIRECTORY, 0) as i32;
    let child = sys_fork();
    if child == 0 {
        foreign_child(fd);
    }
    sys_close(fd as u64);
    let mut status = 0i32;
    sys_wait4(child, Some(&mut status), 0, None);
    // The parent's mount is still there, with its file
    let still = sys_open(c"/tmp/mntns_a/marker", O_RDONLY, 0);
    if still >= 0 {
        sys_close(still as u64);
    }
    let gone = sys_umount2(c"/tmp/mntns_a", 0);
    sys_rmdir(c"/tmp/mntns_a");
    sys_rmdir(c"/tmp/mntns_b");
    if status == 0 && still >= 0 && gone == 0 {
        pass(b"MNTNS_FOREIGN");
    } else {
        print(b"MNTNS_FOREIGN:FAIL status=");
        print_num(status as i64);
        print(b" marker=");
        print_num(still);
        print(b" umount=");
        print_num(gone);
        println(b"");
    }
}

const CAP_NET_RAW: u32 = 13;

/// SO_PRIORITY 7 needs CAP_NET_RAW or CAP_NET_ADMIN: with NET_RAW alone
/// it succeeds, with neither it is EPERM
fn test_prio_net_raw() {
    let child = sys_fork();
    if child == 0 {
        let s = sys_socket(AF_INET, SOCK_DGRAM, 0) as i32;
        if !caps(1 << CAP_NET_RAW) {
            sys_exit(2);
        }
        if set_prio(s) != 0 {
            sys_exit(1);
        }
        if !caps(0) {
            sys_exit(2);
        }
        sys_exit(if set_prio(s) == -1 { 0 } else { 3 });
    }
    let mut status = 0i32;
    sys_wait4(child, Some(&mut status), 0, None);
    if status == 0 {
        pass(b"SO_PRIORITY_NET_RAW");
    } else {
        fail_num(b"SO_PRIORITY_NET_RAW:FAIL status=", status as i64);
    }
}

/// Effective and permitted capabilities become exactly `low` (caps 0..31)
fn caps(low: u32) -> bool {
    let hdr = CapUserHeader {
        version: _LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapUserData::default(); 2];
    data[0].effective = low;
    data[0].permitted = low;
    sys_capset(&hdr, &data) == 0
}

/// setsockopt(SO_PRIORITY, 7)
fn set_prio(s: i32) -> i64 {
    const SOL_SOCKET: i32 = 1;
    const SO_PRIORITY: i32 = 12;
    let prio = 7i32;
    sys_setsockopt(
        s,
        SOL_SOCKET,
        SO_PRIORITY,
        (&raw const prio).cast::<u8>(),
        4,
    )
}
