//! Differential tests for the Linux new mount API syscalls:
//! fsopen, fsconfig, fsmount, fspick, open_tree, move_mount, mount_setattr,
//! statmount, and listmount.

use crate::helpers::{print, print_num};
use hk_syscall::*;

const AT_FDCWD: i32 = -100;
const AT_EMPTY_PATH: u32 = 0x1000;

const FSOPEN_CLOEXEC: u32 = 0x1;
const FSPICK_CLOEXEC: u32 = 0x1;
const FSMOUNT_CLOEXEC: u32 = 0x1;
const OPEN_TREE_CLONE: u32 = 0x1;
const OPEN_TREE_CLOEXEC: u32 = 0o200_0000;

const FSCONFIG_SET_FLAG: u32 = 0;
const FSCONFIG_SET_STRING: u32 = 1;
const FSCONFIG_SET_FD: u32 = 5;
const FSCONFIG_CMD_CREATE: u32 = 6;
const FSCONFIG_CMD_RECONFIGURE: u32 = 7;

const MOVE_MOUNT_F_EMPTY_PATH: u32 = 0x0004;
const MOVE_MOUNT_BENEATH: u32 = 0x0200;

const MOUNT_ATTR_RDONLY: u64 = 0x01;
const MOUNT_ATTR_NOSUID: u64 = 0x02;
const MOUNT_ATTR_NODEV: u64 = 0x04;
const MOUNT_ATTR_NOEXEC: u64 = 0x08;

const STATMOUNT_SB_BASIC: u64 = 0x01;
const STATMOUNT_MNT_BASIC: u64 = 0x02;
const STATMOUNT_PROPAGATE_FROM: u64 = 0x04;
const STATMOUNT_MNT_ROOT: u64 = 0x08;
const STATMOUNT_MNT_POINT: u64 = 0x10;
const STATMOUNT_FS_TYPE: u64 = 0x20;
const LSMT_ROOT: u64 = u64::MAX;
const MS_SHARED: u64 = 1 << 20;

const EINVAL: i64 = -22;
const EROFS: i64 = -30;
const EOVERFLOW: i64 = -75;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MntIdReq {
    size: u32,
    spare: u32,
    mnt_id: u64,
    param: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct StatMountBuf {
    size: u32,
    __spare1: u32,
    mask: u64,
    sb_dev_major: u32,
    sb_dev_minor: u32,
    sb_magic: u64,
    sb_flags: u32,
    fs_type: u32,
    mnt_id: u64,
    mnt_parent_id: u64,
    mnt_id_old: u32,
    mnt_parent_id_old: u32,
    mnt_attr: u64,
    mnt_propagation: u64,
    mnt_peer_group: u64,
    mnt_master: u64,
    propagate_from: u64,
    mnt_root: u32,
    mnt_point: u32,
    __spare2: [u64; 50],
    str_buf: [u8; 512],
}

impl Default for StatMountBuf {
    fn default() -> Self {
        Self {
            size: 0,
            __spare1: 0,
            mask: 0,
            sb_dev_major: 0,
            sb_dev_minor: 0,
            sb_magic: 0,
            sb_flags: 0,
            fs_type: 0,
            mnt_id: 0,
            mnt_parent_id: 0,
            mnt_id_old: 0,
            mnt_parent_id_old: 0,
            mnt_attr: 0,
            mnt_propagation: 0,
            mnt_peer_group: 0,
            mnt_master: 0,
            propagate_from: 0,
            mnt_root: 0,
            mnt_point: 0,
            __spare2: [0; 50],
            str_buf: [0; 512],
        }
    }
}

fn cstr_at(buf: &[u8], off: u32) -> &[u8] {
    let start = off as usize;
    if start >= buf.len() {
        return b"";
    }
    let end = buf[start..]
        .iter()
        .position(|&b| b == 0)
        .map_or(buf.len(), |p| start + p);
    &buf[start..end]
}

fn fail(name: &[u8], msg: &[u8], got: i64) {
    print(name);
    print(b":FAIL ");
    print(msg);
    print(b" got=");
    print_num(got);
    print(b"\n");
}

fn create_tmpfs_mnt(src: &[u8], attr_flags: u32) -> Result<i32, i64> {
    let fc = sys_fsopen(b"tmpfs\0".as_ptr(), FSOPEN_CLOEXEC);
    if fc < 0 {
        return Err(fc);
    }
    let r = sys_fsconfig(
        fc as i32,
        FSCONFIG_SET_STRING,
        b"source\0".as_ptr(),
        src.as_ptr(),
        0,
    );
    if r < 0 {
        sys_close(fc as u64);
        return Err(r);
    }
    let r = sys_fsconfig(
        fc as i32,
        FSCONFIG_SET_STRING,
        b"size\0".as_ptr(),
        b"4194304\0".as_ptr(),
        0,
    );
    if r < 0 {
        sys_close(fc as u64);
        return Err(r);
    }
    let r = sys_fsconfig(
        fc as i32,
        FSCONFIG_CMD_CREATE,
        core::ptr::null(),
        core::ptr::null(),
        0,
    );
    if r < 0 {
        sys_close(fc as u64);
        return Err(r);
    }
    let mfd = sys_fsmount(fc as i32, FSMOUNT_CLOEXEC, attr_flags);
    sys_close(fc as u64);
    if mfd < 0 {
        return Err(mfd);
    }
    Ok(mfd as i32)
}

fn write_file(path: &[u8], data: &[u8]) -> i64 {
    let fd = sys_open(path.as_ptr(), (O_CREAT | O_WRONLY | O_TRUNC) as u32, 0o644);
    if fd < 0 {
        return fd;
    }
    let w = sys_write(fd as u64, data.as_ptr(), data.len() as u64);
    sys_close(fd as u64);
    w
}

fn read_file(path: &[u8], out: &mut [u8]) -> i64 {
    let fd = sys_open(path.as_ptr(), O_RDONLY as u32, 0);
    if fd < 0 {
        return fd;
    }
    let n = sys_read(fd as u64, out.as_mut_ptr(), out.len() as u64);
    sys_close(fd as u64);
    n
}

pub fn run_tests() {
    let _ = sys_mkdir(b"/tmp/mapi_a\0".as_ptr(), 0o755);
    let _ = sys_mkdir(b"/tmp/mapi_b\0".as_ptr(), 0o755);

    // 1. fsopen + fsconfig (incl. systemd bogus-option probe) + fsmount + mount_setattr(detached) + move_mount
    let fc = sys_fsopen(b"tmpfs\0".as_ptr(), FSOPEN_CLOEXEC);
    if fc < 0 {
        fail(b"MOUNT_API_FSOPEN", b"fsopen", fc);
        return;
    }
    let probe = sys_fsconfig(
        fc as i32,
        FSCONFIG_SET_FD,
        b"adefinitelynotexistingmountoption\0".as_ptr(),
        core::ptr::null(),
        fc as i32,
    );
    if probe != EINVAL {
        sys_close(fc as u64);
        fail(b"MOUNT_API_FSOPEN", b"bad_fd_opt", probe);
        return;
    }
    sys_close(fc as u64);

    let mfd = match create_tmpfs_mnt(b"hk-mapi\0", (MOUNT_ATTR_NODEV | MOUNT_ATTR_NOSUID) as u32) {
        Ok(fd) => fd,
        Err(e) => {
            fail(b"MOUNT_API_FSOPEN", b"create_tmpfs", e);
            return;
        }
    };

    // Set NOEXEC on the detached mount before attaching (exact systemd sequence).
    let attr = MountAttr {
        attr_set: MOUNT_ATTR_NOEXEC,
        ..MountAttr::default()
    };
    let r = sys_mount_setattr(
        mfd,
        b"\0".as_ptr(),
        AT_EMPTY_PATH,
        (&attr as *const MountAttr).cast::<u8>(),
        core::mem::size_of::<MountAttr>(),
    );
    if r != 0 {
        sys_close(mfd as u64);
        fail(b"MOUNT_API_FSOPEN", b"setattr_detached", r);
        return;
    }

    let r = sys_move_mount(
        mfd,
        b"\0".as_ptr(),
        AT_FDCWD,
        b"/tmp/mapi_a\0".as_ptr(),
        MOVE_MOUNT_F_EMPTY_PATH,
    );
    sys_close(mfd as u64);
    if r != 0 {
        fail(b"MOUNT_API_FSOPEN", b"move_mount", r);
        return;
    }

    if write_file(b"/tmp/mapi_a/hello\0", b"mount-api-ok") != 12 {
        fail(b"MOUNT_API_FSOPEN", b"write_file", -1);
        return;
    }
    let mut rbuf = [0u8; 32];
    let n = read_file(b"/tmp/mapi_a/hello\0", &mut rbuf);
    if n != 12 || &rbuf[..12] != b"mount-api-ok" {
        fail(b"MOUNT_API_FSOPEN", b"read_file", n);
        return;
    }
    print(b"MOUNT_API_FSOPEN:OK\n");

    // 2. fspick + FSCONFIG_CMD_RECONFIGURE (ro -> EROFS -> rw)
    let pfd = sys_fspick(AT_FDCWD, b"/tmp/mapi_a\0".as_ptr(), FSPICK_CLOEXEC);
    if pfd < 0 {
        fail(b"MOUNT_API_FSPICK", b"fspick", pfd);
        return;
    }
    let r = sys_fsconfig(
        pfd as i32,
        FSCONFIG_SET_FLAG,
        b"ro\0".as_ptr(),
        core::ptr::null(),
        0,
    );
    let r2 = sys_fsconfig(
        pfd as i32,
        FSCONFIG_CMD_RECONFIGURE,
        core::ptr::null(),
        core::ptr::null(),
        0,
    );
    if r != 0 || r2 != 0 {
        sys_close(pfd as u64);
        fail(
            b"MOUNT_API_FSPICK",
            b"reconf_ro",
            if r != 0 { r } else { r2 },
        );
        return;
    }
    let wr = write_file(b"/tmp/mapi_a/blocked\0", b"x");
    if wr != EROFS {
        sys_close(pfd as u64);
        fail(b"MOUNT_API_FSPICK", b"expected_erofs", wr);
        return;
    }
    let r = sys_fsconfig(
        pfd as i32,
        FSCONFIG_SET_FLAG,
        b"rw\0".as_ptr(),
        core::ptr::null(),
        0,
    );
    let r2 = sys_fsconfig(
        pfd as i32,
        FSCONFIG_CMD_RECONFIGURE,
        core::ptr::null(),
        core::ptr::null(),
        0,
    );
    sys_close(pfd as u64);
    if r != 0 || r2 != 0 {
        fail(
            b"MOUNT_API_FSPICK",
            b"reconf_rw",
            if r != 0 { r } else { r2 },
        );
        return;
    }
    if write_file(b"/tmp/mapi_a/rw_ok\0", b"ok") != 2 {
        fail(b"MOUNT_API_FSPICK", b"rw_after_reconf", -1);
        return;
    }
    print(b"MOUNT_API_FSPICK:OK\n");

    // 3. open_tree(OPEN_TREE_CLONE) + mount_setattr(RDONLY) + move_mount
    // First test an abandoned clone fd closes cleanly without attaching.
    let drop_fd = sys_open_tree(
        AT_FDCWD,
        b"/tmp/mapi_a\0".as_ptr(),
        OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC,
    );
    if drop_fd < 0 {
        fail(b"MOUNT_API_OPEN_TREE", b"clone_drop", drop_fd);
        return;
    }
    sys_close(drop_fd as u64);

    let cfd = sys_open_tree(
        AT_FDCWD,
        b"/tmp/mapi_a\0".as_ptr(),
        OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC,
    );
    if cfd < 0 {
        fail(b"MOUNT_API_OPEN_TREE", b"clone", cfd);
        return;
    }
    let ro_attr = MountAttr {
        attr_set: MOUNT_ATTR_RDONLY,
        ..MountAttr::default()
    };
    let r = sys_mount_setattr(
        cfd as i32,
        b"\0".as_ptr(),
        AT_EMPTY_PATH,
        (&ro_attr as *const MountAttr).cast::<u8>(),
        core::mem::size_of::<MountAttr>(),
    );
    if r != 0 {
        sys_close(cfd as u64);
        fail(b"MOUNT_API_OPEN_TREE", b"setattr_ro", r);
        return;
    }
    let r = sys_move_mount(
        cfd as i32,
        b"\0".as_ptr(),
        AT_FDCWD,
        b"/tmp/mapi_b\0".as_ptr(),
        MOVE_MOUNT_F_EMPTY_PATH,
    );
    sys_close(cfd as u64);
    if r != 0 {
        fail(b"MOUNT_API_OPEN_TREE", b"move_clone", r);
        return;
    }
    let n = read_file(b"/tmp/mapi_b/hello\0", &mut rbuf);
    if n != 12 || &rbuf[..12] != b"mount-api-ok" {
        fail(b"MOUNT_API_OPEN_TREE", b"read_clone", n);
        return;
    }
    let wr_ro = write_file(b"/tmp/mapi_b/nope\0", b"x");
    if wr_ro != EROFS {
        fail(b"MOUNT_API_OPEN_TREE", b"clone_erofs", wr_ro);
        return;
    }
    print(b"MOUNT_API_OPEN_TREE:OK\n");

    // 4. mount_setattr probe (-1, NULL, 0, NULL, 0), no-op short-circuit,
    // non-root EINVAL, attached ro toggle, and MS_SHARED group allocation.
    let probe = sys_mount_setattr(-1, core::ptr::null(), 0, core::ptr::null(), 0);
    if probe != EINVAL {
        fail(b"MOUNT_API_SETATTR", b"probe_einval", probe);
        return;
    }
    let noop = MountAttr::default();
    let r_noop = sys_mount_setattr(
        -1,
        b"/nonexistent_noop_path\0".as_ptr(),
        0,
        (&noop as *const MountAttr).cast::<u8>(),
        core::mem::size_of::<MountAttr>(),
    );
    if r_noop != 0 {
        fail(b"MOUNT_API_SETATTR", b"noop_shortcircuit", r_noop);
        return;
    }
    let _ = sys_mkdir(b"/tmp/mapi_a/not_a_mnt\0".as_ptr(), 0o755);
    let set_ro = MountAttr {
        attr_set: MOUNT_ATTR_RDONLY,
        ..MountAttr::default()
    };
    let r_sub = sys_mount_setattr(
        AT_FDCWD,
        b"/tmp/mapi_a/not_a_mnt\0".as_ptr(),
        0,
        (&set_ro as *const MountAttr).cast::<u8>(),
        core::mem::size_of::<MountAttr>(),
    );
    let _ = sys_rmdir(b"/tmp/mapi_a/not_a_mnt\0".as_ptr());
    if r_sub != EINVAL {
        fail(b"MOUNT_API_SETATTR", b"nonroot_einval", r_sub);
        return;
    }
    let clr_ro = MountAttr {
        attr_clr: MOUNT_ATTR_RDONLY,
        ..MountAttr::default()
    };
    let r = sys_mount_setattr(
        AT_FDCWD,
        b"/tmp/mapi_b\0".as_ptr(),
        0,
        (&clr_ro as *const MountAttr).cast::<u8>(),
        core::mem::size_of::<MountAttr>(),
    );
    if r != 0 {
        fail(b"MOUNT_API_SETATTR", b"clr_ro", r);
        return;
    }
    if write_file(b"/tmp/mapi_b/now_rw\0", b"ok") != 2 {
        fail(b"MOUNT_API_SETATTR", b"write_after_clr_ro", -1);
        return;
    }
    let make_shared = MountAttr {
        propagation: MS_SHARED,
        ..MountAttr::default()
    };
    let r_sh = sys_mount_setattr(
        AT_FDCWD,
        b"/tmp/mapi_a\0".as_ptr(),
        0,
        (&make_shared as *const MountAttr).cast::<u8>(),
        core::mem::size_of::<MountAttr>(),
    );
    if r_sh != 0 {
        fail(b"MOUNT_API_SETATTR", b"make_shared", r_sh);
        return;
    }
    print(b"MOUNT_API_SETATTR:OK\n");

    // 5. statmount + listmount (including EOVERFLOW check and verifying /tmp/mapi_a attrs)
    let mut ids = [0u64; 64];
    let lreq = MntIdReq {
        size: core::mem::size_of::<MntIdReq>() as u32,
        spare: 0,
        mnt_id: LSMT_ROOT,
        param: 0,
    };
    let cnt = sys_listmount(
        (&lreq as *const MntIdReq).cast::<u8>(),
        ids.as_mut_ptr(),
        ids.len(),
        0,
    );
    if cnt <= 0 {
        fail(b"MOUNT_API_STAT_LIST", b"listmount", cnt);
        return;
    }
    // Verify partial header query without strings succeeds, while requesting
    // string fields with no trailing string space returns EOVERFLOW.
    let sreq_small = MntIdReq {
        size: core::mem::size_of::<MntIdReq>() as u32,
        spare: 0,
        mnt_id: ids[0],
        param: STATMOUNT_MNT_BASIC,
    };
    let mut tiny = [0u8; 16];
    let ok_small = sys_statmount(
        (&sreq_small as *const MntIdReq).cast::<u8>(),
        tiny.as_mut_ptr(),
        tiny.len(),
        0,
    );
    if ok_small != 0 {
        fail(b"MOUNT_API_STAT_LIST", b"small_header", ok_small);
        return;
    }
    let sreq_str = MntIdReq {
        size: core::mem::size_of::<MntIdReq>() as u32,
        spare: 0,
        mnt_id: ids[0],
        param: STATMOUNT_MNT_POINT | STATMOUNT_FS_TYPE,
    };
    let mut hdr_only = [0u8; 512];
    let ov = sys_statmount(
        (&sreq_str as *const MntIdReq).cast::<u8>(),
        hdr_only.as_mut_ptr(),
        hdr_only.len(),
        0,
    );
    if ov != EOVERFLOW {
        fail(b"MOUNT_API_STAT_LIST", b"eoverflow", ov);
        return;
    }

    let mut found_a = false;
    for &id in &ids[..cnt as usize] {
        let sreq = MntIdReq {
            size: core::mem::size_of::<MntIdReq>() as u32,
            spare: 0,
            mnt_id: id,
            param: STATMOUNT_SB_BASIC
                | STATMOUNT_MNT_BASIC
                | STATMOUNT_PROPAGATE_FROM
                | STATMOUNT_MNT_ROOT
                | STATMOUNT_MNT_POINT
                | STATMOUNT_FS_TYPE,
        };
        let mut sm = StatMountBuf::default();
        let sr = sys_statmount(
            (&sreq as *const MntIdReq).cast::<u8>(),
            (&mut sm as *mut StatMountBuf).cast::<u8>(),
            core::mem::size_of::<StatMountBuf>(),
            0,
        );
        if sr != 0 {
            fail(b"MOUNT_API_STAT_LIST", b"statmount", sr);
            return;
        }
        let mp = cstr_at(&sm.str_buf, sm.mnt_point);
        let ft = cstr_at(&sm.str_buf, sm.fs_type);
        if mp == b"/tmp/mapi_a" {
            let want_attrs = MOUNT_ATTR_NODEV | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NOEXEC;
            if ft != b"tmpfs"
                || (sm.mnt_attr & want_attrs) != want_attrs
                || sm.mnt_id != id
                || (sm.mnt_propagation & MS_SHARED) == 0
                || sm.mnt_peer_group == 0
                || (sm.mask & STATMOUNT_PROPAGATE_FROM) == 0
            {
                fail(
                    b"MOUNT_API_STAT_LIST",
                    b"mapi_a_attrs",
                    sm.mnt_propagation as i64,
                );
                return;
            }
            found_a = true;
        }
    }
    if !found_a {
        // /tmp may itself be a separate mount (e.g. tmpfs on Linux); check recursively via listmount on children.
        for &cid in &ids[..cnt as usize] {
            let mut sub = [0u64; 32];
            let lsub = MntIdReq {
                size: core::mem::size_of::<MntIdReq>() as u32,
                spare: 0,
                mnt_id: cid,
                param: 0,
            };
            let sc = sys_listmount(
                (&lsub as *const MntIdReq).cast::<u8>(),
                sub.as_mut_ptr(),
                sub.len(),
                0,
            );
            if sc > 0 {
                for &sid in &sub[..sc as usize] {
                    let sreq = MntIdReq {
                        size: core::mem::size_of::<MntIdReq>() as u32,
                        spare: 0,
                        mnt_id: sid,
                        param: STATMOUNT_MNT_BASIC | STATMOUNT_MNT_POINT | STATMOUNT_FS_TYPE,
                    };
                    let mut sm = StatMountBuf::default();
                    if sys_statmount(
                        (&sreq as *const MntIdReq).cast::<u8>(),
                        (&mut sm as *mut StatMountBuf).cast::<u8>(),
                        core::mem::size_of::<StatMountBuf>(),
                        0,
                    ) == 0
                        && cstr_at(&sm.str_buf, sm.mnt_point) == b"/tmp/mapi_a"
                        && cstr_at(&sm.str_buf, sm.fs_type) == b"tmpfs"
                    {
                        found_a = true;
                    }
                }
            }
        }
    }
    if !found_a {
        fail(b"MOUNT_API_STAT_LIST", b"missing_mapi_a", cnt);
        return;
    }
    print(b"MOUNT_API_STAT_LIST:OK\n");

    // 6. MOVE_MOUNT_BENEATH: mount a top tmpfs on /tmp/mapi_a/sub (whose parent
    // is tmpfs /tmp/mapi_a, not rootfs), tuck a fresh tmpfs underneath it, then
    // umount the top mount to expose the beneath mount.
    let _ = sys_mkdir(b"/tmp/mapi_a/sub\0".as_ptr(), 0o755);
    let top_fd = match create_tmpfs_mnt(b"hk-top\0", 0) {
        Ok(fd) => fd,
        Err(e) => {
            fail(b"MOUNT_API_BENEATH", b"create_top", e);
            return;
        }
    };
    let r = sys_move_mount(
        top_fd,
        b"\0".as_ptr(),
        AT_FDCWD,
        b"/tmp/mapi_a/sub\0".as_ptr(),
        MOVE_MOUNT_F_EMPTY_PATH,
    );
    sys_close(top_fd as u64);
    if r != 0 {
        fail(b"MOUNT_API_BENEATH", b"mount_top", r);
        return;
    }
    if write_file(b"/tmp/mapi_a/sub/topfile\0", b"on-top") != 6 {
        fail(b"MOUNT_API_BENEATH", b"write_top", -1);
        return;
    }

    let ufd = match create_tmpfs_mnt(b"hk-under\0", 0) {
        Ok(fd) => fd,
        Err(e) => {
            fail(b"MOUNT_API_BENEATH", b"create_under", e);
            return;
        }
    };
    let ufile = sys_openat(
        ufd,
        b"under\0".as_ptr(),
        (O_CREAT | O_WRONLY | O_TRUNC) as u32,
        0o644,
    );
    if ufile >= 0 {
        sys_write(ufile as u64, b"beneath".as_ptr(), 7);
        sys_close(ufile as u64);
    } else {
        sys_close(ufd as u64);
        fail(b"MOUNT_API_BENEATH", b"openat_detached", ufile);
        return;
    }
    let r = sys_move_mount(
        ufd,
        b"\0".as_ptr(),
        AT_FDCWD,
        b"/tmp/mapi_a/sub\0".as_ptr(),
        MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_BENEATH,
    );
    sys_close(ufd as u64);
    if r != 0 {
        fail(b"MOUNT_API_BENEATH", b"move_beneath", r);
        return;
    }
    // Top mount is still /tmp/mapi_a/sub ("topfile" visible, "under" hidden).
    if read_file(b"/tmp/mapi_a/sub/topfile\0", &mut rbuf) != 6 {
        fail(b"MOUNT_API_BENEATH", b"top_still_visible", -1);
        return;
    }
    // Unmount top mount -> beneath mount becomes visible with "under".
    let u = sys_umount2(b"/tmp/mapi_a/sub\0".as_ptr(), 0);
    if u != 0 {
        fail(b"MOUNT_API_BENEATH", b"umount_top", u);
        return;
    }
    // Reject mounting beneath "/" (caller's root mount) and mounting beneath self.
    let bad_root_fd = match create_tmpfs_mnt(b"hk-bad-root\0", 0) {
        Ok(fd) => fd,
        Err(e) => {
            fail(b"MOUNT_API_BENEATH", b"create_bad_root", e);
            return;
        }
    };
    let r_root = sys_move_mount(
        bad_root_fd,
        b"\0".as_ptr(),
        AT_FDCWD,
        b"/\0".as_ptr(),
        MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_BENEATH,
    );
    sys_close(bad_root_fd as u64);
    if r_root != EINVAL {
        fail(b"MOUNT_API_BENEATH", b"beneath_root_einval", r_root);
        return;
    }
    let r_self = sys_move_mount(
        AT_FDCWD,
        b"/tmp/mapi_a/sub\0".as_ptr(),
        AT_FDCWD,
        b"/tmp/mapi_a/sub\0".as_ptr(),
        MOVE_MOUNT_BENEATH,
    );
    if r_self != EINVAL {
        fail(b"MOUNT_API_BENEATH", b"beneath_self_einval", r_self);
        return;
    }

    let n = read_file(b"/tmp/mapi_a/sub/under\0", &mut rbuf);
    if n != 7 || &rbuf[..7] != b"beneath" {
        fail(b"MOUNT_API_BENEATH", b"read_beneath", n);
        return;
    }
    print(b"MOUNT_API_BENEATH:OK\n");

    // Clean up all test mounts and directories.
    let _ = sys_umount2(b"/tmp/mapi_a/sub\0".as_ptr(), 0);
    let _ = sys_rmdir(b"/tmp/mapi_a/sub\0".as_ptr());
    let _ = sys_umount2(b"/tmp/mapi_b\0".as_ptr(), 0);
    let _ = sys_umount2(b"/tmp/mapi_a\0".as_ptr(), 0);
    let _ = sys_rmdir(b"/tmp/mapi_b\0".as_ptr());
    let _ = sys_rmdir(b"/tmp/mapi_a\0".as_ptr());
}
