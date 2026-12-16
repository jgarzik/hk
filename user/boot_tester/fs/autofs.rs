//! Differential tests for Linux autofs v5 (`/dev/autofs`, direct & indirect
//! automounts, `AT_NO_AUTOMOUNT`, `AUTOFS_DEV_IOCTL_*`, `AUTOFS_IOC_*`).

use crate::helpers::{print, print_num};
use hk_syscall::*;

const AUTOFS_SUPER_MAGIC: u32 = 0x0187;
const AUTOFS_TYPE_DIRECT: u32 = 2;

const AUTOFS_PTYPE_MISSING_INDIRECT: i32 = 3;
const AUTOFS_PTYPE_MISSING_DIRECT: i32 = 5;

const AUTOFS_IOC_READY: u64 = 0x9360;
const AUTOFS_IOC_FAIL: u64 = 0x9361;
const AUTOFS_IOC_EXPIRE_MULTI: u64 = 0x4004_9366;
const AUTOFS_EXP_IMMEDIATE: u32 = 1;
const AUTOFS_PTYPE_EXPIRE_INDIRECT: i32 = 4;
const EACCES: i32 = 13;
const EXDEV: i32 = 18;
const RESOLVE_NO_XDEV: u64 = 0x01;

const AUTOFS_DEV_IOCTL_VERSION: u64 = 0xc018_9371;
const AUTOFS_DEV_IOCTL_PROTOVER: u64 = 0xc018_9372;
const AUTOFS_DEV_IOCTL_PROTOSUBVER: u64 = 0xc018_9373;
const AUTOFS_DEV_IOCTL_OPENMOUNT: u64 = 0xc018_9374;
const AUTOFS_DEV_IOCTL_CLOSEMOUNT: u64 = 0xc018_9375;
const AUTOFS_DEV_IOCTL_READY: u64 = 0xc018_9376;
const AUTOFS_DEV_IOCTL_FAIL: u64 = 0xc018_9377;
const AUTOFS_DEV_IOCTL_TIMEOUT: u64 = 0xc018_937a;
const AUTOFS_DEV_IOCTL_ASKUMOUNT: u64 = 0xc018_937d;
const AUTOFS_DEV_IOCTL_ISMOUNTPOINT: u64 = 0xc018_937e;

const ENOENT: i32 = 2;
const MNT_DETACH: u64 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
struct AutofsV5Packet {
    proto_version: i32,
    ptype: i32,
    wait_queue_token: u32,
    dev: u32,
    ino: u64,
    uid: u32,
    gid: u32,
    pid: u32,
    tgid: u32,
    len: u32,
    name: [u8; 256],
    _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct AutofsDevIoctlBuf {
    ver_major: u32,
    ver_minor: u32,
    size: u32,
    ioctlfd: i32,
    arg0: u32,
    arg1: u32,
    path: [u8; 128],
}

impl AutofsDevIoctlBuf {
    fn new(ioctlfd: i32, path: &[u8]) -> Self {
        let mut s = Self {
            ver_major: 1,
            ver_minor: 0,
            size: 24
                + if path.is_empty() {
                    0
                } else {
                    (path.len() + 1) as u32
                },
            ioctlfd,
            arg0: 0,
            arg1: 0,
            path: [0; 128],
        };
        if !path.is_empty() {
            let n = path.len().min(127);
            s.path[..n].copy_from_slice(&path[..n]);
            s.path[n] = 0;
        }
        s
    }
}

fn fail(name: &[u8], msg: &[u8], got: i64) {
    print(name);
    print(b":FAIL ");
    print(msg);
    print(b" got=");
    print_num(got);
    print(b"\n");
}

fn fmt_u32(mut v: u32, out: &mut [u8], pos: &mut usize) {
    let mut tmp = [0u8; 12];
    let mut n = 0usize;
    if v == 0 {
        tmp[0] = b'0';
        n = 1;
    } else {
        while v > 0 {
            tmp[n] = b'0' + (v % 10) as u8;
            v /= 10;
            n += 1;
        }
    }
    while n > 0 {
        n -= 1;
        if *pos < out.len() {
            out[*pos] = tmp[n];
            *pos += 1;
        }
    }
}

fn push_bytes(src: &[u8], out: &mut [u8], pos: &mut usize) {
    for &b in src {
        if *pos < out.len() {
            out[*pos] = b;
            *pos += 1;
        }
    }
}

fn build_autofs_opts(wfd: i32, pgrp: u32, kind: &[u8], out: &mut [u8; 128]) {
    let mut p = 0usize;
    push_bytes(b"fd=", out, &mut p);
    fmt_u32(wfd as u32, out, &mut p);
    push_bytes(b",pgrp=", out, &mut p);
    fmt_u32(pgrp, out, &mut p);
    push_bytes(b",minproto=5,maxproto=5,", out, &mut p);
    push_bytes(kind, out, &mut p);
    out[p] = 0;
}

fn read_exact(fd: i32, buf: &mut [u8]) -> i64 {
    let mut off = 0usize;
    while off < buf.len() {
        let r = sys_read(fd as u64, buf[off..].as_mut_ptr(), (buf.len() - off) as u64);
        if r == -4 {
            continue; // EINTR
        }
        if r <= 0 {
            return if r < 0 { r } else { -1 };
        }
        off += r as usize;
    }
    off as i64
}

fn ensure_autofs_loaded() -> i32 {
    let fd = sys_open(b"/dev/autofs\0".as_ptr(), O_RDONLY as u32, 0);
    if fd >= 0 {
        return fd as i32;
    }
    // Reference Linux builds autofs4 as a module (staged in /lib/modules/autofs4.ko).
    let kfd = sys_open(b"/lib/modules/autofs4.ko\0".as_ptr(), O_RDONLY as u32, 0);
    if kfd >= 0 {
        let _ = sys_finit_module(kfd as i32, b"\0".as_ptr(), 0);
        sys_close(kfd as u64);
    }
    sys_open(b"/dev/autofs\0".as_ptr(), O_RDONLY as u32, 0) as i32
}

fn wait_child(pid: i64) -> i32 {
    let mut st = 0i32;
    loop {
        let r = sys_wait4(pid, &mut st, 0, 0);
        if r == -4 {
            continue;
        }
        return if r == pid && (st & 0x7f) == 0 {
            (st >> 8) & 0xff
        } else {
            -1
        };
    }
}

pub fn run_tests() {
    // 1. /dev/autofs VERSION ioctl
    let devfd = ensure_autofs_loaded();
    if devfd < 0 {
        fail(b"AUTOFS_DEV", b"open_dev_autofs", devfd as i64);
        return;
    }
    let mut ver = AutofsDevIoctlBuf::new(-1, b"");
    let r = sys_ioctl(
        devfd,
        AUTOFS_DEV_IOCTL_VERSION,
        (&mut ver as *mut AutofsDevIoctlBuf) as u64,
    );
    if r != 0 || ver.ver_major != 1 || ver.ver_minor < 1 {
        sys_close(devfd as u64);
        fail(b"AUTOFS_DEV", b"version", r);
        return;
    }
    print(b"AUTOFS_DEV:OK\n");

    // Ensure daemon runs in its own process group so forked setsid() children
    // have a distinct pgrp (non-oz_mode).
    let my_pgrp = sys_getpgid(0) as u32;

    // 2. Direct automount + AT_NO_AUTOMOUNT + /dev/autofs ioctls + trigger/READY
    let _ = sys_mkdir(b"/tmp/auto_dir\0".as_ptr(), 0o755);
    let mut pipefd = [0i32; 2];
    if sys_pipe2(pipefd.as_mut_ptr(), 0) != 0 {
        sys_close(devfd as u64);
        fail(b"AUTOFS_DIRECT", b"pipe2", -1);
        return;
    }
    let mut opts = [0u8; 128];
    build_autofs_opts(pipefd[1], my_pgrp, b"direct", &mut opts);
    let r = sys_mount(
        b"hk-autofs\0".as_ptr(),
        b"/tmp/auto_dir\0".as_ptr(),
        b"autofs\0".as_ptr(),
        0,
        opts.as_ptr() as u64,
    );
    sys_close(pipefd[1] as u64);
    if r != 0 {
        sys_close(pipefd[0] as u64);
        sys_close(devfd as u64);
        fail(b"AUTOFS_DIRECT", b"mount", r);
        return;
    }

    // stat() must NOT trigger automount (AT_NO_AUTOMOUNT semantics) and returns st_dev.
    let mut st = Stat::default();
    let sr = sys_stat(b"/tmp/auto_dir\0".as_ptr(), &mut st);
    if sr != 0 {
        fail(b"AUTOFS_DIRECT", b"stat", sr);
        return;
    }
    let mut pfd_check = PollFd {
        fd: pipefd[0],
        events: POLLIN,
        revents: 0,
    };
    if sys_poll(&mut pfd_check, 1, 0) != 0 {
        fail(b"AUTOFS_DIRECT", b"stat_triggered_automount", 1);
        return;
    }

    // OPENMOUNT + PROTOVER + PROTOSUBVER + TIMEOUT + ISMOUNTPOINT + ASKUMOUNT
    let mut om = AutofsDevIoctlBuf::new(-1, b"/tmp/auto_dir");
    om.arg0 = st.st_dev as u32;
    let r = sys_ioctl(
        devfd,
        AUTOFS_DEV_IOCTL_OPENMOUNT,
        (&mut om as *mut AutofsDevIoctlBuf) as u64,
    );
    if r != 0 || om.ioctlfd < 0 {
        fail(b"AUTOFS_DIRECT", b"openmount", r);
        return;
    }
    let ioctlfd = om.ioctlfd;

    let mut pv = AutofsDevIoctlBuf::new(ioctlfd, b"");
    if sys_ioctl(
        devfd,
        AUTOFS_DEV_IOCTL_PROTOVER,
        (&mut pv as *mut AutofsDevIoctlBuf) as u64,
    ) != 0
        || pv.arg0 != 5
    {
        fail(b"AUTOFS_DIRECT", b"protover", pv.arg0 as i64);
        return;
    }

    let mut psv = AutofsDevIoctlBuf::new(ioctlfd, b"");
    if sys_ioctl(
        devfd,
        AUTOFS_DEV_IOCTL_PROTOSUBVER,
        (&mut psv as *mut AutofsDevIoctlBuf) as u64,
    ) != 0
        || psv.arg0 < 2
    {
        fail(b"AUTOFS_DIRECT", b"protosubver", psv.arg0 as i64);
        return;
    }

    let mut tmo = AutofsDevIoctlBuf::new(ioctlfd, b"");
    tmo.arg0 = 60;
    if sys_ioctl(
        devfd,
        AUTOFS_DEV_IOCTL_TIMEOUT,
        (&mut tmo as *mut AutofsDevIoctlBuf) as u64,
    ) != 0
    {
        fail(b"AUTOFS_DIRECT", b"timeout", -1);
        return;
    }

    let mut imp = AutofsDevIoctlBuf::new(-1, b"/tmp/auto_dir");
    imp.arg0 = AUTOFS_TYPE_DIRECT;
    let ir = sys_ioctl(
        devfd,
        AUTOFS_DEV_IOCTL_ISMOUNTPOINT,
        (&mut imp as *mut AutofsDevIoctlBuf) as u64,
    );
    if ir != 1 || imp.arg1 != AUTOFS_SUPER_MAGIC {
        fail(b"AUTOFS_DIRECT", b"ismountpoint", ir);
        return;
    }

    let mut ask = AutofsDevIoctlBuf::new(ioctlfd, b"");
    if sys_ioctl(
        devfd,
        AUTOFS_DEV_IOCTL_ASKUMOUNT,
        (&mut ask as *mut AutofsDevIoctlBuf) as u64,
    ) != 0
        || ask.arg0 != 1
    {
        fail(b"AUTOFS_DIRECT", b"askumount", ask.arg0 as i64);
        return;
    }

    // Fork a non-oz_mode child that accesses /tmp/auto_dir/sentinel.
    let pid = sys_fork();
    if pid == 0 {
        let _ = sys_setsid();
        let fd = sys_open(b"/tmp/auto_dir/sentinel\0".as_ptr(), O_RDONLY as u32, 0);
        if fd < 0 {
            sys_exit(10);
        }
        let mut buf = [0u8; 32];
        let n = sys_read(fd as u64, buf.as_mut_ptr(), buf.len() as u64);
        sys_close(fd as u64);
        if n == 16 && &buf[..16] == b"autofs-direct-ok" {
            sys_exit(0);
        }
        sys_exit(11);
    }

    let mut pkt_bytes = [0u8; core::mem::size_of::<AutofsV5Packet>()];
    let rd = read_exact(pipefd[0], &mut pkt_bytes);
    if rd != pkt_bytes.len() as i64 {
        fail(b"AUTOFS_DIRECT", b"read_pkt", rd);
        return;
    }
    let pkt: AutofsV5Packet = unsafe { core::ptr::read_unaligned(pkt_bytes.as_ptr().cast()) };
    if pkt.proto_version != 5
        || pkt.ptype != AUTOFS_PTYPE_MISSING_DIRECT
        || pkt.wait_queue_token == 0
    {
        fail(b"AUTOFS_DIRECT", b"bad_pkt", pkt.ptype as i64);
        return;
    }

    // Mount backing tmpfs on /tmp/auto_dir, populate sentinel, and notify READY.
    let mr = sys_mount(
        b"tmpfs\0".as_ptr(),
        b"/tmp/auto_dir\0".as_ptr(),
        b"tmpfs\0".as_ptr(),
        0,
        0,
    );
    if mr == 0 {
        let sfd = sys_open(
            b"/tmp/auto_dir/sentinel\0".as_ptr(),
            (O_CREAT | O_WRONLY | O_TRUNC) as u32,
            0o644,
        );
        if sfd >= 0 {
            sys_write(sfd as u64, b"autofs-direct-ok".as_ptr(), 16);
            sys_close(sfd as u64);
        }
    }
    let mut rdy = AutofsDevIoctlBuf::new(ioctlfd, b"");
    rdy.arg0 = pkt.wait_queue_token;
    let rr = sys_ioctl(
        devfd,
        AUTOFS_DEV_IOCTL_READY,
        (&mut rdy as *mut AutofsDevIoctlBuf) as u64,
    );
    let child_ec = wait_child(pid);

    let mut cm = AutofsDevIoctlBuf::new(ioctlfd, b"");
    let _ = sys_ioctl(
        devfd,
        AUTOFS_DEV_IOCTL_CLOSEMOUNT,
        (&mut cm as *mut AutofsDevIoctlBuf) as u64,
    );
    sys_close(pipefd[0] as u64);
    let _ = sys_umount2(b"/tmp/auto_dir\0".as_ptr(), MNT_DETACH);
    let _ = sys_umount2(b"/tmp/auto_dir\0".as_ptr(), MNT_DETACH);
    let _ = sys_rmdir(b"/tmp/auto_dir\0".as_ptr());

    if mr != 0 || rr != 0 || child_ec != 0 {
        fail(b"AUTOFS_DIRECT", b"trigger_ready", child_ec as i64);
        return;
    }
    print(b"AUTOFS_DIRECT:OK\n");

    // 3. Direct automount FAIL path (daemon replies FAIL -> waiter gets ENOENT)
    let _ = sys_mkdir(b"/tmp/auto_fail\0".as_ptr(), 0o755);
    let mut p2 = [0i32; 2];
    if sys_pipe2(p2.as_mut_ptr(), 0) != 0 {
        fail(b"AUTOFS_DIRECT_DENY", b"pipe2", -1);
        return;
    }
    build_autofs_opts(p2[1], my_pgrp, b"direct", &mut opts);
    let r = sys_mount(
        b"hk-autofs-fail\0".as_ptr(),
        b"/tmp/auto_fail\0".as_ptr(),
        b"autofs\0".as_ptr(),
        0,
        opts.as_ptr() as u64,
    );
    sys_close(p2[1] as u64);
    if r != 0 {
        sys_close(p2[0] as u64);
        fail(b"AUTOFS_DIRECT_DENY", b"mount", r);
        return;
    }
    let mut st2 = Stat::default();
    let _ = sys_stat(b"/tmp/auto_fail\0".as_ptr(), &mut st2);
    let mut om2 = AutofsDevIoctlBuf::new(-1, b"/tmp/auto_fail");
    om2.arg0 = st2.st_dev as u32;
    let _ = sys_ioctl(
        devfd,
        AUTOFS_DEV_IOCTL_OPENMOUNT,
        (&mut om2 as *mut AutofsDevIoctlBuf) as u64,
    );

    let pid2 = sys_fork();
    if pid2 == 0 {
        let _ = sys_setsid();
        let fd = sys_open(b"/tmp/auto_fail/nope\0".as_ptr(), O_RDONLY as u32, 0);
        sys_exit(if fd == -(ENOENT as i64) { 0 } else { 20 });
    }
    let rd2 = read_exact(p2[0], &mut pkt_bytes);
    let pkt2: AutofsV5Packet = unsafe { core::ptr::read_unaligned(pkt_bytes.as_ptr().cast()) };
    let mut fl = AutofsDevIoctlBuf::new(om2.ioctlfd, b"");
    fl.arg0 = pkt2.wait_queue_token;
    fl.arg1 = (-ENOENT) as u32;
    let _ = sys_ioctl(
        devfd,
        AUTOFS_DEV_IOCTL_FAIL,
        (&mut fl as *mut AutofsDevIoctlBuf) as u64,
    );
    let ec2 = wait_child(pid2);
    let mut cm2 = AutofsDevIoctlBuf::new(om2.ioctlfd, b"");
    let _ = sys_ioctl(
        devfd,
        AUTOFS_DEV_IOCTL_CLOSEMOUNT,
        (&mut cm2 as *mut AutofsDevIoctlBuf) as u64,
    );
    sys_close(p2[0] as u64);
    let _ = sys_umount2(b"/tmp/auto_fail\0".as_ptr(), MNT_DETACH);
    let _ = sys_rmdir(b"/tmp/auto_fail\0".as_ptr());
    if rd2 != pkt_bytes.len() as i64 || ec2 != 0 {
        fail(b"AUTOFS_DIRECT_DENY", b"fail_reply", ec2 as i64);
        return;
    }
    print(b"AUTOFS_DIRECT_DENY:OK\n");

    // 4. Indirect automount + AUTOFS_IOC_READY on root dir fd
    let _ = sys_mkdir(b"/tmp/auto_ind\0".as_ptr(), 0o755);
    let mut p3 = [0i32; 2];
    if sys_pipe2(p3.as_mut_ptr(), 0) != 0 {
        fail(b"AUTOFS_INDIRECT", b"pipe2", -1);
        return;
    }
    build_autofs_opts(p3[1], my_pgrp, b"indirect", &mut opts);
    let r = sys_mount(
        b"hk-autofs-ind\0".as_ptr(),
        b"/tmp/auto_ind\0".as_ptr(),
        b"autofs\0".as_ptr(),
        0,
        opts.as_ptr() as u64,
    );
    sys_close(p3[1] as u64);
    if r != 0 {
        sys_close(p3[0] as u64);
        fail(b"AUTOFS_INDIRECT", b"mount", r);
        return;
    }
    let dirfd = sys_open(
        b"/tmp/auto_ind\0".as_ptr(),
        (O_RDONLY | O_DIRECTORY) as u32,
        0,
    );
    if dirfd < 0 {
        fail(b"AUTOFS_INDIRECT", b"open_root", dirfd);
        return;
    }

    // Daemon creates a multi-mount subdir (/tmp/auto_ind/sub with a submount on
    // /tmp/auto_ind/sub/leaf so Linux v5 path_has_submounts("/tmp/auto_ind/sub")
    // is true and stepping into /tmp/auto_ind/sub does not trigger the daemon).
    let _ = sys_mkdir(b"/tmp/auto_ind/sub\0".as_ptr(), 0o755);
    let _ = sys_mkdir(b"/tmp/auto_ind/sub/leaf\0".as_ptr(), 0o755);
    let _ = sys_mount(
        b"tmpfs\0".as_ptr(),
        b"/tmp/auto_ind/sub/leaf\0".as_ptr(),
        b"tmpfs\0".as_ptr(),
        0,
        0,
    );

    let pid3 = sys_fork();
    if pid3 == 0 {
        let _ = sys_setsid();
        // Non-oz mkdir on indirect root must return EACCES without creating a phantom dir.
        if sys_mkdir(b"/tmp/auto_ind/no_perm\0".as_ptr(), 0o755) != -(EACCES as i64) {
            sys_exit(26);
        }
        // Miss below root (/tmp/auto_ind/sub/missing) must return ENOENT without triggering daemon.
        let mut lst = Stat::default();
        if sys_lstat(b"/tmp/auto_ind/sub/missing\0".as_ptr(), &mut lst) != -(ENOENT as i64) {
            sys_exit(27);
        }
        // RESOLVE_NO_XDEV: indirect root is not a managed transit point so
        // walking from sub -> ".." (root) succeeds, while stepping into root
        // child "sub" (DCACHE_MANAGE_TRANSIT) returns EXDEV on Linux.
        let subfd = sys_open(
            b"/tmp/auto_ind/sub\0".as_ptr(),
            (O_RDONLY | O_DIRECTORY) as u32,
            0,
        );
        if subfd < 0 {
            sys_exit(28);
        }
        let mut how = [0u8; 24];
        how[0..8].copy_from_slice(&((O_RDONLY | O_DIRECTORY) as u64).to_ne_bytes());
        how[16..24].copy_from_slice(&RESOLVE_NO_XDEV.to_ne_bytes());
        let xfd = sys_openat2(subfd as i32, b"..\0".as_ptr(), how.as_ptr(), how.len());
        sys_close(subfd as u64);
        if xfd < 0 {
            sys_exit(28);
        }
        sys_close(xfd as u64);
        if sys_openat2(dirfd as i32, b"sub\0".as_ptr(), how.as_ptr(), how.len()) != -(EXDEV as i64)
        {
            sys_exit(28);
        }
        // Linux follow_automount(): lstat on a missing indirect entry wakes the
        // daemon (negative trigger dentry); when the daemon replies FAIL, lstat
        // returns ENOENT without leaving a phantom directory.
        if sys_lstat(b"/tmp/auto_ind/ghost_none\0".as_ptr(), &mut lst) != -(ENOENT as i64) {
            sys_exit(29);
        }
        let fd = sys_open(b"/tmp/auto_ind/item/msg\0".as_ptr(), O_RDONLY as u32, 0);
        if fd < 0 {
            sys_exit(30);
        }
        let mut buf = [0u8; 32];
        let n = sys_read(fd as u64, buf.as_mut_ptr(), buf.len() as u64);
        sys_close(fd as u64);
        if n == 13 && &buf[..13] == b"autofs-ind-ok" {
            sys_exit(0);
        }
        sys_exit(31);
    }

    // 4a. Daemon fails the missing "ghost_none" lstat request.
    let rd_ghost = read_exact(p3[0], &mut pkt_bytes);
    let pkt_ghost: AutofsV5Packet = unsafe { core::ptr::read_unaligned(pkt_bytes.as_ptr().cast()) };
    let ghost_ok = rd_ghost == pkt_bytes.len() as i64
        && pkt_ghost.ptype == AUTOFS_PTYPE_MISSING_INDIRECT
        && pkt_ghost.len == 10
        && &pkt_ghost.name[..10] == b"ghost_none";
    let _ = sys_ioctl(
        dirfd as i32,
        AUTOFS_IOC_FAIL,
        pkt_ghost.wait_queue_token as u64,
    );

    // 4b. Daemon satisfies the "item" mount request.
    let rd3 = read_exact(p3[0], &mut pkt_bytes);
    let pkt3: AutofsV5Packet = unsafe { core::ptr::read_unaligned(pkt_bytes.as_ptr().cast()) };
    let name_ok =
        pkt3.ptype == AUTOFS_PTYPE_MISSING_INDIRECT && pkt3.len == 4 && &pkt3.name[..4] == b"item";
    if name_ok {
        let _ = sys_mkdir(b"/tmp/auto_ind/item\0".as_ptr(), 0o755);
        let _ = sys_mount(
            b"tmpfs\0".as_ptr(),
            b"/tmp/auto_ind/item\0".as_ptr(),
            b"tmpfs\0".as_ptr(),
            0,
            0,
        );
        let mfd = sys_open(
            b"/tmp/auto_ind/item/msg\0".as_ptr(),
            (O_CREAT | O_WRONLY | O_TRUNC) as u32,
            0o644,
        );
        if mfd >= 0 {
            sys_write(mfd as u64, b"autofs-ind-ok".as_ptr(), 13);
            sys_close(mfd as u64);
        }
    }
    let _ = sys_ioctl(dirfd as i32, AUTOFS_IOC_READY, pkt3.wait_queue_token as u64);
    let ec3 = wait_child(pid3);

    // Clean up /tmp/auto_ind/sub/leaf before testing indirect expire on "item".
    let _ = sys_umount2(b"/tmp/auto_ind/sub/leaf\0".as_ptr(), MNT_DETACH);
    let _ = sys_rmdir(b"/tmp/auto_ind/sub/leaf\0".as_ptr());
    let _ = sys_rmdir(b"/tmp/auto_ind/sub\0".as_ptr());

    // 4c. Immediate expire on indirect mount must send the mounted child's name ("item").
    let pid_exp = sys_fork();
    if pid_exp == 0 {
        let how: u32 = AUTOFS_EXP_IMMEDIATE;
        let er = sys_ioctl(
            dirfd as i32,
            AUTOFS_IOC_EXPIRE_MULTI,
            (&how as *const u32) as u64,
        );
        sys_exit(if er == 0 { 0 } else { 40 });
    }
    let rd_exp = read_exact(p3[0], &mut pkt_bytes);
    let pkt_exp: AutofsV5Packet = unsafe { core::ptr::read_unaligned(pkt_bytes.as_ptr().cast()) };
    let exp_ok = rd_exp == pkt_bytes.len() as i64
        && pkt_exp.ptype == AUTOFS_PTYPE_EXPIRE_INDIRECT
        && pkt_exp.len == 4
        && &pkt_exp.name[..4] == b"item";
    let _ = sys_umount2(b"/tmp/auto_ind/item\0".as_ptr(), MNT_DETACH);
    let _ = sys_ioctl(
        dirfd as i32,
        AUTOFS_IOC_READY,
        pkt_exp.wait_queue_token as u64,
    );
    let ec_exp = wait_child(pid_exp);

    sys_close(dirfd as u64);
    sys_close(p3[0] as u64);
    let _ = sys_umount2(b"/tmp/auto_ind\0".as_ptr(), MNT_DETACH);
    let _ = sys_rmdir(b"/tmp/auto_ind\0".as_ptr());
    sys_close(devfd as u64);

    if !ghost_ok || rd3 != pkt_bytes.len() as i64 || !name_ok || ec3 != 0 || !exp_ok || ec_exp != 0
    {
        fail(
            b"AUTOFS_INDIRECT",
            b"indirect_trigger",
            (ec3 as i64) * 100 + ec_exp as i64,
        );
        return;
    }
    print(b"AUTOFS_INDIRECT:OK\n");
}
