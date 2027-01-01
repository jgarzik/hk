//! Differential tests for loadable `overlay`, `sunrpc` (`rpc_pipefs`), and
//! `nfs` filesystem modules (hk and Linux).

use core::ffi::CStr;

use hk_syscall::{
    O_APPEND, O_CREAT, O_DIRECTORY, O_RDONLY, O_WRONLY, Stat, sys_close, sys_getdents64, sys_mkdir,
    sys_mount, sys_open, sys_rmdir, sys_stat, sys_umount2, sys_unlink, sys_write,
};

use crate::exec::busybox::contains;
use crate::harness::T;
use crate::helpers::{ensure_module, read_file};

const ENOENT: i64 = -2;

fn write_all(path: &CStr, data: &[u8]) -> i64 {
    let fd = sys_open(path, O_CREAT | O_WRONLY, 0o644);
    if fd < 0 {
        return fd;
    }
    let w = sys_write(fd as u64, data);
    sys_close(fd as u64);
    if w == data.len() as i64 { 0 } else { -1 }
}

fn dir_contains(dir: &CStr, want: &[u8]) -> bool {
    let fd = sys_open(dir, O_RDONLY | O_DIRECTORY, 0);
    if fd < 0 {
        return false;
    }
    let mut dbuf = [0u8; 2048];
    let mut found = false;
    loop {
        let r = sys_getdents64(fd as u64, &mut dbuf);
        if r <= 0 {
            break;
        }
        let mut off = 0usize;
        while off < r as usize {
            let reclen = u16::from_ne_bytes([dbuf[off + 16], dbuf[off + 17]]) as usize;
            if reclen == 0 {
                break;
            }
            let raw = &dbuf[off + 19..off + reclen];
            let nlen = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            if &raw[..nlen] == want {
                found = true;
            }
            off += reclen;
        }
    }
    sys_close(fd as u64);
    found
}

fn test_overlay() {
    let mut t = T::new(b"OVERLAY_BASIC");
    if !t.ok(b"modprobe overlay", ensure_module(c"overlay"), -1) {
        return t.done();
    }
    let mut st = Stat::default();
    t.eq(b"sys_module", sys_stat(c"/sys/module/overlay", &mut st), 0);

    let _ = sys_mkdir(c"/tmp/ovl_t", 0o755);
    let _ = sys_mkdir(c"/tmp/ovl_t/l1", 0o755);
    let _ = sys_mkdir(c"/tmp/ovl_t/l1/sub", 0o755);
    let _ = sys_mkdir(c"/tmp/ovl_t/l2", 0o755);
    let _ = sys_mkdir(c"/tmp/ovl_t/l2/sub", 0o755);
    let _ = sys_mkdir(c"/tmp/ovl_t/upper", 0o755);
    let _ = sys_mkdir(c"/tmp/ovl_t/work", 0o755);
    let _ = sys_mkdir(c"/tmp/ovl_t/merged", 0o755);

    t.eq(b"w_l1_a", write_all(c"/tmp/ovl_t/l1/a.txt", b"from-l1"), 0);
    t.eq(
        b"w_l1_only",
        write_all(c"/tmp/ovl_t/l1/only1.txt", b"from-l1-only"),
        0,
    );
    t.eq(b"w_l2_a", write_all(c"/tmp/ovl_t/l2/a.txt", b"from-l2"), 0);
    t.eq(b"w_l2_rm", write_all(c"/tmp/ovl_t/l2/rm.txt", b"rm-me"), 0);
    t.eq(b"w_sub1", write_all(c"/tmp/ovl_t/l1/sub/f1.txt", b"s1"), 0);
    t.eq(b"w_sub2", write_all(c"/tmp/ovl_t/l2/sub/f2.txt", b"s2"), 0);

    let opts =
        c"lowerdir=/tmp/ovl_t/l2:/tmp/ovl_t/l1,upperdir=/tmp/ovl_t/upper,workdir=/tmp/ovl_t/work";
    let mr = sys_mount(
        Some(c"overlay"),
        c"/tmp/ovl_t/merged",
        Some(c"overlay"),
        0,
        Some(opts),
    );
    if !t.eq(b"mount", mr, 0) {
        return t.done();
    }

    // Multi-lower precedence and merged directory listing.
    let mut buf = [0u8; 64];
    let n = read_file(c"/tmp/ovl_t/merged/a.txt", &mut buf);
    t.ok(b"lower_prec", n == 7 && &buf[..7] == b"from-l2", n);
    t.ok(
        b"readdir_a",
        dir_contains(c"/tmp/ovl_t/merged", b"a.txt"),
        0,
    );
    t.ok(
        b"readdir_only1",
        dir_contains(c"/tmp/ovl_t/merged", b"only1.txt"),
        0,
    );

    // Copy-up write modifies upper and leaves lower untouched.
    let fd = sys_open(c"/tmp/ovl_t/merged/only1.txt", O_WRONLY | O_APPEND, 0);
    if t.ok(b"open_copyup", fd >= 0, fd) {
        let w = sys_write(fd as u64, b"+up");
        sys_close(fd as u64);
        t.eq(b"write_copyup", w, 3);
    }
    let n = read_file(c"/tmp/ovl_t/merged/only1.txt", &mut buf);
    t.ok(
        b"merged_copyup",
        n == 15 && &buf[..15] == b"from-l1-only+up",
        n,
    );
    let n = read_file(c"/tmp/ovl_t/upper/only1.txt", &mut buf);
    t.ok(
        b"upper_copyup",
        n == 15 && &buf[..15] == b"from-l1-only+up",
        n,
    );
    let n = read_file(c"/tmp/ovl_t/l1/only1.txt", &mut buf);
    t.ok(b"lower_intact", n == 12 && &buf[..12] == b"from-l1-only", n);

    // Whiteout delete hides lower file without removing it from lower.
    t.eq(
        b"unlink_whiteout",
        sys_unlink(c"/tmp/ovl_t/merged/rm.txt"),
        0,
    );
    t.eq(
        b"whiteout_enoent",
        sys_stat(c"/tmp/ovl_t/merged/rm.txt", &mut st),
        ENOENT,
    );
    t.eq(
        b"lower_rm_kept",
        sys_stat(c"/tmp/ovl_t/l2/rm.txt", &mut st),
        0,
    );

    // Opaque directory replace hides old lower entries.
    t.eq(b"rm_sub_f1", sys_unlink(c"/tmp/ovl_t/merged/sub/f1.txt"), 0);
    t.eq(b"rm_sub_f2", sys_unlink(c"/tmp/ovl_t/merged/sub/f2.txt"), 0);
    t.eq(b"rmdir_sub", sys_rmdir(c"/tmp/ovl_t/merged/sub"), 0);
    t.eq(
        b"mkdir_opaque",
        sys_mkdir(c"/tmp/ovl_t/merged/sub", 0o755),
        0,
    );
    t.eq(
        b"opaque_hides_f1",
        sys_stat(c"/tmp/ovl_t/merged/sub/f1.txt", &mut st),
        ENOENT,
    );
    t.eq(
        b"opaque_new",
        write_all(c"/tmp/ovl_t/merged/sub/fresh.txt", b"fresh"),
        0,
    );
    let n = read_file(c"/tmp/ovl_t/merged/sub/fresh.txt", &mut buf);
    t.ok(b"opaque_read", n == 5 && &buf[..5] == b"fresh", n);

    t.eq(b"umount", sys_umount2(c"/tmp/ovl_t/merged", 0), 0);
    t.done();
}

fn test_sunrpc_and_nfs() {
    let mut t = T::new(b"SUNRPC_NFS_MOD");
    if !t.ok(b"modprobe sunrpc", ensure_module(c"sunrpc"), -1) {
        return t.done();
    }
    let mut st = Stat::default();
    t.eq(b"sys_sunrpc", sys_stat(c"/sys/module/sunrpc", &mut st), 0);

    let _ = sys_mkdir(c"/tmp/rpc_p", 0o755);
    let mr = sys_mount(Some(c"sunrpc"), c"/tmp/rpc_p", Some(c"rpc_pipefs"), 0, None);
    if t.eq(b"mount_rpc_pipefs", mr, 0) {
        t.eq(b"stat_rpc_pipefs", sys_stat(c"/tmp/rpc_p", &mut st), 0);
        t.ok(b"readdir_rpc_pipefs", dir_contains(c"/tmp/rpc_p", b"."), 0);
        t.eq(b"umount_rpc_pipefs", sys_umount2(c"/tmp/rpc_p", 0), 0);
    }
    let _ = sys_rmdir(c"/tmp/rpc_p");

    if t.ok(b"modprobe nfs", ensure_module(c"nfs"), -1) {
        t.eq(b"sys_nfs", sys_stat(c"/sys/module/nfs", &mut st), 0);
        let mut fbuf = [0u8; 4096];
        let n = read_file(c"/proc/filesystems", &mut fbuf);
        t.ok(
            b"proc_fs_nfs",
            n > 0 && contains(&fbuf[..n as usize], b"nfs"),
            n,
        );
    }
    t.done();
}

pub fn run_tests() {
    test_overlay();
    test_sunrpc_and_nfs();
}
