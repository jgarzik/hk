//! File capabilities (`security.capability` xattr) and tmpfs
//! `security.*`/`trusted.*` xattr tests (Linux `security/commoncap.c`):
//! - `security.capability` v2/v3 validation, `CAP_SETFCAP` enforcement,
//!   and tmpfs `security.*`/`trusted.*` permissions and `listxattr`
//! - `execve` with v2 effective, v2 permitted-only, v3, inheritable,
//!   and mixed setuid-root + file-cap binaries
//! - `EPERM` when bounding set drops a forced effective capability
//! - suppression under `PR_SET_NO_NEW_PRIVS` and `MS_NOSUID`
//! - automatic stripping of `security.capability` on `write` and `chown`

use crate::harness::verdict_detail;
use hk_syscall::{
    _LINUX_CAPABILITY_VERSION_3, CapUserData, CapUserHeader, O_APPEND, O_CREAT, O_RDONLY, O_TRUNC,
    O_WRONLY, sys_capget, sys_capset, sys_chmod, sys_chown, sys_close, sys_execve, sys_exit,
    sys_fork, sys_getxattr, sys_listxattr, sys_mkdir, sys_mount, sys_open, sys_prctl, sys_read,
    sys_removexattr, sys_rmdir, sys_setresgid, sys_setresuid, sys_setxattr, sys_umount2,
    sys_unlink, sys_wait4, sys_write,
};

const UID: u32 = 1000;
const GID: u32 = 1000;
const CAP_NET_RAW: u32 = 13;
const CAP_NET_RAW_BIT: u32 = 1 << CAP_NET_RAW;
const PR_CAPBSET_DROP: i32 = 24;
const PR_SET_NO_NEW_PRIVS: i32 = 38;
const MS_NOSUID: u64 = 2;

const VFS_CAP_REVISION_2: u32 = 0x0200_0000;
const VFS_CAP_REVISION_3: u32 = 0x0300_0000;
const VFS_CAP_FLAGS_EFFECTIVE: u32 = 0x0000_0001;

const EPERM: i64 = -1;
const EINVAL: i64 = -22;
const ENODATA: i64 = -61;

const XATTR_CAPS: &[u8] = b"security.capability\0";
const DIR: &[u8] = b"/tmp/bt2_fcap\0";
const BIN_EFF: &[u8] = b"/tmp/bt2_fcap/eff\0";
const BIN_PERM: &[u8] = b"/tmp/bt2_fcap/perm\0";
const BIN_V3: &[u8] = b"/tmp/bt2_fcap/v3\0";
const BIN_INH: &[u8] = b"/tmp/bt2_fcap/inh\0";
const BIN_MIX: &[u8] = b"/tmp/bt2_fcap/mix\0";
const BIN_KILL: &[u8] = b"/tmp/bt2_fcap/kill\0";
const XATTR_FILE: &[u8] = b"/tmp/bt2_fcap/xattr\0";
const NO_DIR: &[u8] = b"/tmp/bt2_fcap_nosuid\0";
const NO_BIN: &[u8] = b"/tmp/bt2_fcap_nosuid/eff\0";

pub fn run_tests() {
    sys_mkdir(b"/tmp\0".as_ptr(), 0o1777);
    let setup = sys_mkdir(DIR.as_ptr(), 0o755) == 0
        && mount_tmpfs(DIR, 0) == 0
        && copy_exe(BIN_EFF, 0o755)
        && copy_exe(BIN_PERM, 0o755)
        && copy_exe(BIN_V3, 0o755)
        && copy_exe(BIN_INH, 0o755)
        && copy_exe(BIN_MIX, 0o4755)
        && copy_exe(BIN_KILL, 0o755)
        && set_fcap_v2(BIN_EFF, true, CAP_NET_RAW_BIT, 0) == 0
        && set_fcap_v2(BIN_PERM, false, CAP_NET_RAW_BIT, 0) == 0
        && set_fcap_v3(BIN_V3, true, CAP_NET_RAW_BIT, 0, 0) == 0
        && set_fcap_v2(BIN_INH, true, 0, CAP_NET_RAW_BIT) == 0
        && set_fcap_v2(BIN_MIX, true, CAP_NET_RAW_BIT, 0) == 0
        && set_fcap_v2(BIN_KILL, true, CAP_NET_RAW_BIT, 0) == 0;
    if !setup {
        verdict_detail(b"FCAP_SETUP", false, 1);
        cleanup();
        return;
    }

    let r = test_xattr_perm();
    verdict_detail(b"FCAP_XATTR_PERM", r == 0, r as i64);
    let r = run_as_user(BIN_EFF, b"fcap_eff\0", false, false);
    verdict_detail(b"FCAP_EXEC_EFF", r == 0, r as i64);
    let r = run_as_user(BIN_PERM, b"fcap_perm\0", false, false);
    verdict_detail(b"FCAP_EXEC_PERM_ONLY", r == 0, r as i64);
    let r = run_as_user(BIN_V3, b"fcap_eff\0", false, false);
    verdict_detail(b"FCAP_EXEC_V3", r == 0, r as i64);
    let r = run_as_user(BIN_INH, b"fcap_eff\0", false, true);
    verdict_detail(b"FCAP_EXEC_INHERITABLE", r == 0, r as i64);
    let r = run_as_user(BIN_MIX, b"fcap_suid_mix\0", false, false);
    verdict_detail(b"FCAP_EXEC_SUID_MIX", r == 0, r as i64);
    let r = test_bset_eperm();
    verdict_detail(b"FCAP_EXEC_BSET_EPERM", r == 0, r as i64);
    let r = test_nnp_and_nosuid();
    verdict_detail(b"FCAP_EXEC_NNP_NOSUID", r == 0, r as i64);
    let r = test_kill_on_write_and_chown();
    verdict_detail(b"FCAP_KILL_WRITE_CHOWN", r == 0, r as i64);
    cleanup();
}

fn v2_bytes(effective: bool, perm: u32, inh: u32) -> [u8; 20] {
    let mut b = [0u8; 20];
    let magic = VFS_CAP_REVISION_2
        | if effective {
            VFS_CAP_FLAGS_EFFECTIVE
        } else {
            0
        };
    b[0..4].copy_from_slice(&magic.to_le_bytes());
    b[4..8].copy_from_slice(&perm.to_le_bytes());
    b[8..12].copy_from_slice(&inh.to_le_bytes());
    b
}

fn v3_bytes(effective: bool, perm: u32, inh: u32, rootid: u32) -> [u8; 24] {
    let mut b = [0u8; 24];
    let magic = VFS_CAP_REVISION_3
        | if effective {
            VFS_CAP_FLAGS_EFFECTIVE
        } else {
            0
        };
    b[0..4].copy_from_slice(&magic.to_le_bytes());
    b[4..8].copy_from_slice(&perm.to_le_bytes());
    b[8..12].copy_from_slice(&inh.to_le_bytes());
    b[20..24].copy_from_slice(&rootid.to_le_bytes());
    b
}

fn set_fcap_v2(path: &[u8], effective: bool, perm: u32, inh: u32) -> i64 {
    let b = v2_bytes(effective, perm, inh);
    sys_setxattr(path.as_ptr(), XATTR_CAPS.as_ptr(), b.as_ptr(), b.len(), 0)
}

fn set_fcap_v3(path: &[u8], effective: bool, perm: u32, inh: u32, rootid: u32) -> i64 {
    let b = v3_bytes(effective, perm, inh, rootid);
    sys_setxattr(path.as_ptr(), XATTR_CAPS.as_ptr(), b.as_ptr(), b.len(), 0)
}

fn wait_exit(pid: i64) -> i32 {
    let mut st = 0i32;
    if pid < 0 || sys_wait4(pid, &mut st, 0, 0) != pid {
        return -1;
    }
    if st & 0x7f == 0 {
        ((st >> 8) & 0xff) as i32
    } else {
        -1
    }
}

fn exec_bt2(path: &[u8], mode: &[u8]) -> ! {
    let argv: [*const u8; 3] = [b"boot_tester2\0".as_ptr(), mode.as_ptr(), core::ptr::null()];
    let envp: [*const u8; 1] = [core::ptr::null()];
    let r = sys_execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr());
    sys_exit(0x80 | (-r) as u64 & 0x7f);
}

fn run_as_user(path: &[u8], mode: &[u8], nnp: bool, with_inh: bool) -> i32 {
    let pid = sys_fork();
    if pid == 0 {
        if with_inh {
            let mut hdr = CapUserHeader {
                version: _LINUX_CAPABILITY_VERSION_3,
                pid: 0,
            };
            let mut data = [CapUserData::default(); 2];
            if sys_capget(&mut hdr, data.as_mut_ptr()) != 0 {
                sys_exit(88);
            }
            data[0].inheritable |= CAP_NET_RAW_BIT;
            if sys_capset(&hdr, data.as_ptr()) != 0 {
                sys_exit(89);
            }
        }
        if sys_setresgid(GID, GID, GID) != 0 || sys_setresuid(UID, UID, UID) != 0 {
            sys_exit(90);
        }
        if nnp && sys_prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            sys_exit(91);
        }
        exec_bt2(path, mode);
    }
    wait_exit(pid)
}

fn contains_name(buf: &[u8], want: &[u8]) -> bool {
    buf.split(|&b| b == 0).any(|s| s == want)
}

fn test_xattr_perm() -> i32 {
    let fd = sys_open(XATTR_FILE.as_ptr(), O_WRONLY | O_CREAT | O_TRUNC, 0o666);
    if fd < 0 {
        return 1;
    }
    sys_close(fd as u64);

    // Malformed security.capability -> EINVAL (even as root)
    let bad = [0u8; 8];
    if sys_setxattr(
        XATTR_FILE.as_ptr(),
        XATTR_CAPS.as_ptr(),
        bad.as_ptr(),
        bad.len(),
        0,
    ) != EINVAL
    {
        return 2;
    }
    // v1 (12 bytes) is rejected on setxattr -> EINVAL
    let mut v1 = [0u8; 12];
    v1[0..4].copy_from_slice(&0x0100_0001u32.to_le_bytes());
    if sys_setxattr(
        XATTR_FILE.as_ptr(),
        XATTR_CAPS.as_ptr(),
        v1.as_ptr(),
        v1.len(),
        0,
    ) != EINVAL
    {
        return 3;
    }
    // Root can set security.test and trusted.test on tmpfs
    if sys_setxattr(
        XATTR_FILE.as_ptr(),
        b"security.test\0".as_ptr(),
        b"ok".as_ptr(),
        2,
        0,
    ) != 0
    {
        return 4;
    }
    if sys_setxattr(
        XATTR_FILE.as_ptr(),
        b"trusted.test\0".as_ptr(),
        b"secret".as_ptr(),
        6,
        0,
    ) != 0
    {
        return 5;
    }
    if set_fcap_v2(XATTR_FILE, true, CAP_NET_RAW_BIT, 0) != 0 {
        return 6;
    }
    // Root listxattr sees both security.test and trusted.test
    let mut list = [0u8; 256];
    let n = sys_listxattr(XATTR_FILE.as_ptr(), list.as_mut_ptr(), list.len());
    if n <= 0
        || !contains_name(&list[..n as usize], b"security.test")
        || !contains_name(&list[..n as usize], b"trusted.test")
    {
        return 7;
    }

    // Unprivileged checks in a child
    let pid = sys_fork();
    if pid == 0 {
        if sys_setresgid(GID, GID, GID) != 0 || sys_setresuid(UID, UID, UID) != 0 {
            sys_exit(10);
        }
        // Unprivileged set/remove of security.capability -> EPERM
        if set_fcap_v2(XATTR_FILE, true, CAP_NET_RAW_BIT, 0) != EPERM {
            sys_exit(11);
        }
        if sys_removexattr(XATTR_FILE.as_ptr(), XATTR_CAPS.as_ptr()) != EPERM {
            sys_exit(12);
        }
        // Unprivileged set of security.test / trusted.test -> EPERM
        if sys_setxattr(
            XATTR_FILE.as_ptr(),
            b"security.test\0".as_ptr(),
            b"no".as_ptr(),
            2,
            0,
        ) != EPERM
        {
            sys_exit(13);
        }
        if sys_setxattr(
            XATTR_FILE.as_ptr(),
            b"trusted.test\0".as_ptr(),
            b"no".as_ptr(),
            2,
            0,
        ) != EPERM
        {
            sys_exit(14);
        }
        // Unprivileged can read security.test and security.capability,
        // gets ENODATA for trusted.test, and listxattr omits trusted.test
        let mut val = [0u8; 32];
        if sys_getxattr(
            XATTR_FILE.as_ptr(),
            b"security.test\0".as_ptr(),
            val.as_mut_ptr(),
            val.len(),
        ) != 2
        {
            sys_exit(15);
        }
        if sys_getxattr(
            XATTR_FILE.as_ptr(),
            XATTR_CAPS.as_ptr(),
            val.as_mut_ptr(),
            val.len(),
        ) < 20
        {
            sys_exit(16);
        }
        if sys_getxattr(
            XATTR_FILE.as_ptr(),
            b"trusted.test\0".as_ptr(),
            val.as_mut_ptr(),
            val.len(),
        ) != ENODATA
        {
            sys_exit(17);
        }
        let mut ulist = [0u8; 256];
        let un = sys_listxattr(XATTR_FILE.as_ptr(), ulist.as_mut_ptr(), ulist.len());
        if un <= 0
            || !contains_name(&ulist[..un as usize], b"security.test")
            || contains_name(&ulist[..un as usize], b"trusted.test")
        {
            sys_exit(18);
        }
        sys_exit(0);
    }
    wait_exit(pid)
}

fn test_bset_eperm() -> i32 {
    let pid = sys_fork();
    if pid == 0 {
        if sys_prctl(PR_CAPBSET_DROP, u64::from(CAP_NET_RAW), 0, 0, 0) != 0 {
            sys_exit(90);
        }
        if sys_setresgid(GID, GID, GID) != 0 || sys_setresuid(UID, UID, UID) != 0 {
            sys_exit(91);
        }
        let argv: [*const u8; 3] = [
            b"boot_tester2\0".as_ptr(),
            b"fcap_eff\0".as_ptr(),
            core::ptr::null(),
        ];
        let envp: [*const u8; 1] = [core::ptr::null()];
        let r = sys_execve(BIN_EFF.as_ptr(), argv.as_ptr(), envp.as_ptr());
        sys_exit(if r == EPERM { 0 } else { 92 });
    }
    wait_exit(pid)
}

fn test_nnp_and_nosuid() -> i32 {
    // Under no_new_privs, fcap binary gets no caps (effective stays set,
    // so Linux sets AT_SECURE=1 while dumpable stays 1 -> iddowngraded)
    let r = run_as_user(BIN_EFF, b"iddowngraded\0", true, false);
    if r != 0 {
        return 10 + r;
    }
    // Under MS_NOSUID tmpfs, fcap binary gets no caps (idplain)
    if sys_mkdir(NO_DIR.as_ptr(), 0o755) != 0 {
        return 20;
    }
    if mount_tmpfs(NO_DIR, MS_NOSUID) != 0 {
        sys_rmdir(NO_DIR.as_ptr());
        return 21;
    }
    let rc = if copy_exe(NO_BIN, 0o755) && set_fcap_v2(NO_BIN, true, CAP_NET_RAW_BIT, 0) == 0 {
        run_as_user(NO_BIN, b"idplain\0", false, false)
    } else {
        22
    };
    sys_unlink(NO_BIN.as_ptr());
    sys_umount2(NO_DIR.as_ptr(), 0);
    sys_rmdir(NO_DIR.as_ptr());
    rc
}

fn test_kill_on_write_and_chown() -> i32 {
    // Write (even as root!) strips security.capability
    let fd = sys_open(BIN_KILL.as_ptr(), O_WRONLY | O_APPEND, 0);
    if fd < 0 {
        return 1;
    }
    let w = sys_write(fd as u64, b"x".as_ptr(), 1);
    sys_close(fd as u64);
    if w != 1 {
        return 2;
    }
    let mut buf = [0u8; 32];
    if sys_getxattr(BIN_KILL.as_ptr(), XATTR_CAPS.as_ptr(), buf.as_mut_ptr(), 32) != ENODATA {
        return 3;
    }
    // Re-apply fcap, then chown (even as root!) strips security.capability
    if set_fcap_v2(BIN_KILL, true, CAP_NET_RAW_BIT, 0) != 0 {
        return 4;
    }
    if sys_chown(BIN_KILL.as_ptr(), 0, 0) != 0 {
        return 5;
    }
    if sys_getxattr(BIN_KILL.as_ptr(), XATTR_CAPS.as_ptr(), buf.as_mut_ptr(), 32) != ENODATA {
        return 6;
    }
    0
}

fn copy_exe(path: &[u8], mode: u32) -> bool {
    let src = sys_open(b"/bin/boot_tester2\0".as_ptr(), O_RDONLY, 0);
    if src < 0 {
        return false;
    }
    let dst = sys_open(path.as_ptr(), O_WRONLY | O_CREAT | O_TRUNC, 0o755);
    if dst < 0 {
        sys_close(src as u64);
        return false;
    }
    let mut buf = [0u8; 4096];
    let mut ok = true;
    loop {
        let n = sys_read(src as u64, buf.as_mut_ptr(), buf.len() as u64);
        if n <= 0 {
            ok &= n == 0;
            break;
        }
        ok &= sys_write(dst as u64, buf.as_ptr(), n as u64) == n;
    }
    sys_close(src as u64);
    sys_close(dst as u64);
    ok && sys_chown(path.as_ptr(), 0, 0) == 0 && sys_chmod(path.as_ptr(), mode) == 0
}

fn mount_tmpfs(target: &[u8], flags: u64) -> i64 {
    sys_mount(
        b"none\0".as_ptr(),
        target.as_ptr(),
        b"tmpfs\0".as_ptr(),
        flags,
        0,
    )
}

fn cleanup() {
    for p in [
        BIN_EFF, BIN_PERM, BIN_V3, BIN_INH, BIN_MIX, BIN_KILL, XATTR_FILE,
    ] {
        sys_unlink(p.as_ptr());
    }
    sys_umount2(DIR.as_ptr(), 0);
    sys_rmdir(DIR.as_ptr());
}
