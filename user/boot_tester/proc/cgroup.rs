//! Cgroup tests
//!
//! Tests the cgroup v2 implementation by:
//! 1. Mounting cgroupfs at /sys/fs/cgroup
//! 2. Creating a child cgroup via mkdir
//! 3. Reading control files (cgroup.controllers, cgroup.procs)
//! 4. Reading /proc/self/cgroup
//! 5. Writing to control files (pids.max)
//! 6. Cleaning up with rmdir

use crate::harness::T;
use crate::helpers::{print, print_num, println};
use hk_syscall::{
    O_RDONLY, O_RDWR, Stat, sys_close, sys_mkdir, sys_mount, sys_open, sys_read, sys_rmdir,
    sys_stat, sys_umount2, sys_write,
};

/// Run all cgroup tests
pub fn run_tests() {
    println(b"=== Cgroup Test ===");
    test_mount_cgroupfs();
    test_proc_self_cgroup();
    test_create_cgroup();
    test_read_control_files();
    test_write_pids_max();
    test_cleanup_cgroup();
    two_mounts();
    println(b"=== Cgroup Test Complete ===");
}

/// CGROUPFS_TWO_MOUNTS: two cgroup2 mounts show the one hierarchy
/// (Linux cgrp_dfl_root) through one superblock (one st_dev): a name
/// that failed in one (a negative dentry,
/// kept while its directory's revision stands: kernfs_iop_lookup,
/// kernfs_dop_revalidate) is found once the other makes it, its control
/// files too; a cgroup removed through one is gone from the other
/// (kernfs_dop_revalidate: its node is no longer active), though that
/// one cached it
fn two_mounts() {
    let mut t = T::new(b"CGROUPFS_TWO_MOUNTS");
    let (a, b) = (c"/tmp/cga", c"/tmp/cgb");
    sys_mkdir(c"/tmp", 0o1777);
    sys_mkdir(a, 0o755);
    sys_mkdir(b, 0o755);
    let fs = c"cgroup2";
    let ra = sys_mount(Some(c"none"), a, Some(fs), 0, 0);
    let rb = sys_mount(Some(c"none"), b, Some(fs), 0, 0);
    if t.eq(b"mount a", ra, 0) && t.eq(b"mount b", rb, 0) {
        two_mounts_cases(&mut t);
    }
    sys_umount2(a, 0);
    sys_umount2(b, 0);
    sys_rmdir(a);
    sys_rmdir(b);
    t.done();
}

fn two_mounts_cases(t: &mut T) {
    const ENOENT: i64 = -2;
    // One superblock for both (Linux kernfs_get_tree: sget keyed on
    // the hierarchy's kernfs root), so one device number
    let (mut sa, mut sb) = (Stat::default(), Stat::default());
    let a = sys_stat(c"/tmp/cga", &mut sa);
    let b = sys_stat(c"/tmp/cgb", &mut sb);
    if t.eq(b"stat a", a, 0) && t.eq(b"stat b", b, 0) {
        t.ok(b"one st_dev", sa.st_dev == sb.st_dev, sb.st_dev as i64);
    }
    let mut st = Stat::default();
    let bx = c"/tmp/cgb/tm2";
    let bp = c"/tmp/cgb/tm2/cgroup.procs";
    sys_rmdir(c"/tmp/cga/tm2");
    t.eq(b"miss in b", sys_stat(bx, &mut st), ENOENT);
    t.eq(b"miss again", sys_stat(bx, &mut st), ENOENT);
    t.eq(b"mkdir in a", sys_mkdir(c"/tmp/cga/tm2", 0o755), 0);
    t.eq(b"found in b", sys_stat(bx, &mut st), 0);
    t.eq(b"its file in b", sys_stat(bp, &mut st), 0);
    t.eq(b"rmdir in a", sys_rmdir(c"/tmp/cga/tm2"), 0);
    t.eq(b"gone from b", sys_stat(bx, &mut st), ENOENT);
    t.eq(b"its file gone", sys_stat(bp, &mut st), ENOENT);
}

/// Mount cgroupfs at /sys/fs/cgroup (sysfs's mount point)
fn test_mount_cgroupfs() {
    let cgroup_path = c"/sys/fs/cgroup";

    // Mount cgroup2 filesystem
    let source = c"none";
    let fstype = c"cgroup2";
    let ret = sys_mount(Some(source), cgroup_path, Some(fstype), 0, 0);
    if ret < 0 && ret != -16 {
        // -16 is EBUSY (already mounted)
        print(b"ERROR: mount cgroup2 failed: ");
        print_num(ret);
    } else {
        println(b"Mounted cgroup2 at /sys/fs/cgroup");
    }
}

/// Read /proc/self/cgroup
fn test_proc_self_cgroup() {
    let path = c"/proc/self/cgroup";
    let fd = sys_open(path, O_RDONLY, 0);
    if fd < 0 {
        print(b"ERROR: open /proc/self/cgroup failed: ");
        print_num(fd);
        return;
    }

    print(b"Opened /proc/self/cgroup, fd=");
    print_num(fd);

    let mut buf = [0u8; 256];
    let n = sys_read(fd as u64, buf.as_mut_ptr(), buf.len() as u64);
    if n < 0 {
        print(b"ERROR: read /proc/self/cgroup failed: ");
        print_num(n);
    } else {
        print(b"Read ");
        print_num(n);
        print(b" bytes: ");
        sys_write(1, buf.as_ptr(), n as u64);
    }
    sys_close(fd as u64);
}

/// Create a child cgroup via mkdir
fn test_create_cgroup() {
    let test_cgroup = c"/sys/fs/cgroup/test_cgroup";
    let ret = sys_mkdir(test_cgroup, 0o755);
    if ret < 0 && ret != -17 {
        // EEXIST
        print(b"ERROR: mkdir test_cgroup failed: ");
        print_num(ret);
    } else {
        println(b"Created /sys/fs/cgroup/test_cgroup");
    }
}

/// Read control files
fn test_read_control_files() {
    // Read cgroup.controllers
    let controllers_path = c"/sys/fs/cgroup/cgroup.controllers";
    let fd = sys_open(controllers_path, O_RDONLY, 0);
    if fd < 0 {
        print(b"ERROR: open cgroup.controllers failed: ");
        print_num(fd);
    } else {
        print(b"cgroup.controllers: ");
        let mut buf = [0u8; 256];
        let n = sys_read(fd as u64, buf.as_mut_ptr(), buf.len() as u64);
        if n > 0 {
            sys_write(1, buf.as_ptr(), n as u64);
        } else {
            println(b"(empty)");
        }
        sys_close(fd as u64);
    }

    // Read cgroup.procs
    let procs_path = c"/sys/fs/cgroup/cgroup.procs";
    let fd = sys_open(procs_path, O_RDONLY, 0);
    if fd < 0 {
        print(b"ERROR: open cgroup.procs failed: ");
        print_num(fd);
    } else {
        print(b"cgroup.procs: ");
        let mut buf = [0u8; 256];
        let n = sys_read(fd as u64, buf.as_mut_ptr(), buf.len() as u64);
        if n > 0 {
            sys_write(1, buf.as_ptr(), n as u64);
        } else {
            println(b"(empty)");
        }
        sys_close(fd as u64);
    }

    // Read pids.max from test_cgroup
    let pids_max_path = c"/sys/fs/cgroup/test_cgroup/pids.max";
    let fd = sys_open(pids_max_path, O_RDONLY, 0);
    if fd < 0 {
        print(b"pids.max not available (expected if pids controller not enabled): ");
        print_num(fd);
    } else {
        print(b"test_cgroup/pids.max: ");
        let mut buf = [0u8; 64];
        let n = sys_read(fd as u64, buf.as_mut_ptr(), buf.len() as u64);
        if n > 0 {
            sys_write(1, buf.as_ptr(), n as u64);
        }
        sys_close(fd as u64);
    }
}

/// Write to pids.max
fn test_write_pids_max() {
    // First enable pids controller in subtree_control
    let subtree_control_path = c"/sys/fs/cgroup/cgroup.subtree_control";
    let fd = sys_open(subtree_control_path, O_RDWR, 0);
    if fd >= 0 {
        let enable_pids = b"+pids";
        let ret = sys_write(fd as u64, enable_pids.as_ptr(), enable_pids.len() as u64);
        if ret < 0 {
            print(b"Note: enabling pids controller returned: ");
            print_num(ret);
        } else {
            println(b"Enabled pids controller in subtree_control");
        }
        sys_close(fd as u64);
    }

    // Now try to write pids.max in test_cgroup
    let pids_max_path = c"/sys/fs/cgroup/test_cgroup/pids.max";
    let fd = sys_open(pids_max_path, O_RDWR, 0);
    if fd < 0 {
        print(b"Cannot open pids.max for writing: ");
        print_num(fd);
        return;
    }

    // Set pids.max to 100
    let limit = b"100";
    let ret = sys_write(fd as u64, limit.as_ptr(), limit.len() as u64);
    if ret < 0 {
        print(b"ERROR: write pids.max failed: ");
        print_num(ret);
    } else {
        println(b"Set pids.max=100");
    }
    sys_close(fd as u64);

    // Verify by reading back
    let fd = sys_open(pids_max_path, O_RDONLY, 0);
    if fd >= 0 {
        print(b"Verify pids.max: ");
        let mut buf = [0u8; 64];
        let n = sys_read(fd as u64, buf.as_mut_ptr(), buf.len() as u64);
        if n > 0 {
            sys_write(1, buf.as_ptr(), n as u64);
        }
        sys_close(fd as u64);
    }
}

/// Cleanup - remove test cgroup
fn test_cleanup_cgroup() {
    let test_cgroup = c"/sys/fs/cgroup/test_cgroup";
    let ret = sys_rmdir(test_cgroup);
    if ret < 0 {
        // May fail if cgroup is not empty or still in use
        print(b"Note: rmdir test_cgroup returned: ");
        print_num(ret);
    } else {
        println(b"Removed /sys/fs/cgroup/test_cgroup");
    }
}
