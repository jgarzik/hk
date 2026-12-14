//! Capability prctls and securebits tests (Linux `security/commoncap.c`):
//! - `PR_CAPBSET_READ` / `PR_CAPBSET_DROP` (bounds setuid-root exec)
//! - `PR_GET_SECUREBITS` / `PR_SET_SECUREBITS` (locking, `SECBIT_NOROOT`,
//!   `SECBIT_NO_SETUID_FIXUP`, `SECBIT_KEEP_CAPS_LOCKED`,
//!   `SECBIT_NO_CAP_AMBIENT_RAISE`)
//! - `PR_SET_KEEPCAPS` inherited on fork, cleared on exec
//! - `PR_CAP_AMBIENT` (`IS_SET`, `RAISE`, `LOWER`, `CLEAR_ALL`, preserved
//!   across plain exec, trimmed by `capset`, cleared on setuid exec)
//! - `capset` `CAP_SETPCAP` inheritable rules

use crate::harness::verdict_detail;
use hk_syscall::{
    _LINUX_CAPABILITY_VERSION_3, CapUserData, CapUserHeader, O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY,
    sys_capget, sys_capset, sys_chmod, sys_chown, sys_close, sys_execve, sys_exit, sys_fork,
    sys_mkdir, sys_mount, sys_open, sys_prctl, sys_read, sys_rmdir, sys_setresgid, sys_setresuid,
    sys_umount2, sys_unlink, sys_wait4, sys_write,
};

const PR_GET_KEEPCAPS: i32 = 7;
const PR_SET_KEEPCAPS: i32 = 8;
const PR_CAPBSET_READ: i32 = 23;
const PR_CAPBSET_DROP: i32 = 24;
const PR_GET_SECUREBITS: i32 = 27;
const PR_SET_SECUREBITS: i32 = 28;
const PR_CAP_AMBIENT: i32 = 47;
const PR_CAP_AMBIENT_IS_SET: u64 = 1;
const PR_CAP_AMBIENT_RAISE: u64 = 2;
const PR_CAP_AMBIENT_LOWER: u64 = 3;
const PR_CAP_AMBIENT_CLEAR_ALL: u64 = 4;

const SECBIT_NOROOT: u64 = 1 << 0;
const SECBIT_NOROOT_LOCKED: u64 = 1 << 1;
const SECBIT_NO_SETUID_FIXUP: u64 = 1 << 2;
const SECBIT_KEEP_CAPS: u64 = 1 << 4;
const SECBIT_KEEP_CAPS_LOCKED: u64 = 1 << 5;
const SECBIT_NO_CAP_AMBIENT_RAISE: u64 = 1 << 6;

const CAP_SETPCAP: u64 = 8;
const CAP_NET_RAW: u64 = 13;
const CAP_SYS_ADMIN: u64 = 21;
const EINVAL: i64 = -22;
const EPERM: i64 = -1;

const DIR: &[u8] = b"/tmp/bt2_cap\0";
const SUID: &[u8] = b"/tmp/bt2_cap/suid\0";

pub fn run_tests() {
    let r = in_child(test_capbset);
    verdict_detail(b"CAPBSET_READ_DROP", r == 0, r as i64);
    let r = in_child(test_securebits_locking);
    verdict_detail(b"SECUREBITS_LOCKING", r == 0, r as i64);
    let r = in_child(test_securebits_noroot);
    verdict_detail(b"SECUREBITS_NOROOT", r == 0, r as i64);
    let r = in_child(test_securebits_no_setuid_fixup);
    verdict_detail(b"SECUREBITS_NO_SETUID_FIXUP", r == 0, r as i64);
    let r = in_child(test_keepcaps_fork_exec);
    verdict_detail(b"KEEPCAPS_FORK_EXEC", r == 0, r as i64);
    let r = in_child(test_cap_ambient);
    verdict_detail(b"CAP_AMBIENT_LIFECYCLE", r == 0, r as i64);
    let r = in_child(test_capset_rules);
    verdict_detail(b"CAPSET_INHERITABLE_RULES", r == 0, r as i64);
}

fn in_child(f: fn() -> i32) -> i32 {
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(f() as u64);
    }
    wait_exit(pid)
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

fn get_caps() -> Option<[CapUserData; 2]> {
    let mut hdr = CapUserHeader {
        version: _LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapUserData::default(); 2];
    (sys_capget(&mut hdr, data.as_mut_ptr()) == 0).then_some(data)
}

fn set_caps(data: &[CapUserData; 2]) -> i64 {
    let hdr = CapUserHeader {
        version: _LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    sys_capset(&hdr, data.as_ptr())
}

fn make_suid_copy() -> bool {
    sys_mkdir(b"/tmp\0".as_ptr(), 0o1777);
    if sys_mkdir(DIR.as_ptr(), 0o755) != 0 {
        return false;
    }
    if sys_mount(b"none\0".as_ptr(), DIR.as_ptr(), b"ramfs\0".as_ptr(), 0, 0) != 0 {
        sys_rmdir(DIR.as_ptr());
        return false;
    }
    let src = sys_open(b"/bin/boot_tester2\0".as_ptr(), O_RDONLY, 0);
    if src < 0 {
        cleanup_suid();
        return false;
    }
    let dst = sys_open(SUID.as_ptr(), O_WRONLY | O_CREAT | O_TRUNC, 0o755);
    if dst < 0 {
        sys_close(src as u64);
        cleanup_suid();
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
    ok = ok && sys_chown(SUID.as_ptr(), 0, 0) == 0 && sys_chmod(SUID.as_ptr(), 0o4755) == 0;
    if !ok {
        cleanup_suid();
    }
    ok
}

fn cleanup_suid() {
    sys_unlink(SUID.as_ptr());
    sys_umount2(DIR.as_ptr(), 0);
    sys_rmdir(DIR.as_ptr());
}

fn test_capbset() -> i32 {
    if sys_prctl(PR_CAPBSET_READ, CAP_NET_RAW, 0, 0, 0) != 1 {
        return 1;
    }
    if sys_prctl(PR_CAPBSET_READ, 999, 0, 0, 0) != EINVAL {
        return 2;
    }
    if sys_prctl(PR_CAPBSET_DROP, 999, 0, 0, 0) != EINVAL {
        return 3;
    }
    if !make_suid_copy() {
        return 4;
    }
    let rc = in_child(|| {
        if sys_prctl(PR_CAPBSET_DROP, CAP_NET_RAW, 0, 0, 0) != 0 {
            return 10;
        }
        if sys_prctl(PR_CAPBSET_READ, CAP_NET_RAW, 0, 0, 0) != 0 {
            return 11;
        }
        // Unprivileged child cannot drop another cap from bset
        let sub = in_child(|| {
            if sys_setresgid(1000, 1000, 1000) != 0 || sys_setresuid(1000, 1000, 1000) != 0 {
                return 20;
            }
            if sys_prctl(PR_CAPBSET_READ, CAP_NET_RAW, 0, 0, 0) != 0 {
                return 21;
            }
            if sys_prctl(PR_CAPBSET_DROP, CAP_SYS_ADMIN, 0, 0, 0) != EPERM {
                return 22;
            }
            exec_bt2(SUID, b"capbsetdrop\0");
        });
        sub
    });
    cleanup_suid();
    rc
}

fn test_securebits_locking() -> i32 {
    if sys_prctl(PR_GET_SECUREBITS, 0, 0, 0, 0) != 0 {
        return 1;
    }
    // Unsupported high bit rejected with EPERM
    if sys_prctl(PR_SET_SECUREBITS, 1u64 << 30, 0, 0, 0) != EPERM {
        return 2;
    }
    // Lock KEEP_CAPS off + NOROOT on+locked
    let bits = SECBIT_NOROOT | SECBIT_NOROOT_LOCKED | SECBIT_KEEP_CAPS_LOCKED;
    if sys_prctl(PR_SET_SECUREBITS, bits, 0, 0, 0) != 0 {
        return 3;
    }
    if sys_prctl(PR_GET_SECUREBITS, 0, 0, 0, 0) != bits as i64 {
        return 4;
    }
    // Cannot change locked NOROOT or unlock it
    if sys_prctl(PR_SET_SECUREBITS, SECBIT_KEEP_CAPS_LOCKED, 0, 0, 0) != EPERM {
        return 5;
    }
    if sys_prctl(
        PR_SET_SECUREBITS,
        SECBIT_NOROOT_LOCKED | SECBIT_KEEP_CAPS_LOCKED,
        0,
        0,
        0,
    ) != EPERM
    {
        return 6;
    }
    // KEEP_CAPS_LOCKED blocks PR_SET_KEEPCAPS
    if sys_prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != EPERM {
        return 7;
    }
    // Unprivileged caller cannot call PR_SET_SECUREBITS
    if sys_setresgid(1000, 1000, 1000) != 0 || sys_setresuid(1000, 1000, 1000) != 0 {
        return 8;
    }
    if sys_prctl(PR_SET_SECUREBITS, bits | SECBIT_NO_SETUID_FIXUP, 0, 0, 0) != EPERM {
        return 9;
    }
    0
}

fn test_securebits_noroot() -> i32 {
    if sys_prctl(PR_SET_SECUREBITS, SECBIT_NOROOT, 0, 0, 0) != 0 {
        return 1;
    }
    exec_bt2(b"/bin/boot_tester2\0", b"capnoroot\0");
}

fn test_securebits_no_setuid_fixup() -> i32 {
    if sys_prctl(PR_SET_SECUREBITS, SECBIT_NO_SETUID_FIXUP, 0, 0, 0) != 0 {
        return 1;
    }
    if sys_setresgid(1000, 1000, 1000) != 0 || sys_setresuid(1000, 1000, 1000) != 0 {
        return 2;
    }
    let Some(caps) = get_caps() else {
        return 3;
    };
    if caps[0].effective == 0 || caps[0].permitted == 0 {
        return 4;
    }
    0
}

fn test_keepcaps_fork_exec() -> i32 {
    if sys_prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0 {
        return 1;
    }
    if sys_prctl(PR_GET_SECUREBITS, 0, 0, 0, 0) & (SECBIT_KEEP_CAPS as i64) == 0 {
        return 2;
    }
    in_child(|| {
        // Inherited across fork
        if sys_prctl(PR_GET_KEEPCAPS, 0, 0, 0, 0) != 1 {
            return 3;
        }
        if sys_setresgid(1000, 1000, 1000) != 0 || sys_setresuid(1000, 1000, 1000) != 0 {
            return 4;
        }
        exec_bt2(b"/bin/boot_tester2\0", b"idkeepcaps\0");
    })
}

fn test_cap_ambient() -> i32 {
    // Invalid args
    if sys_prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 1, 0, 0) != EINVAL {
        return 1;
    }
    if sys_prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, 999, 0, 0) != EINVAL {
        return 2;
    }
    if sys_prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, CAP_NET_RAW, 1, 0) != EINVAL {
        return 3;
    }
    if sys_prctl(PR_CAP_AMBIENT, 99, CAP_NET_RAW, 0, 0) != EINVAL {
        return 4;
    }
    // Raising without cap in inheritable fails with EPERM
    if sys_prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_NET_RAW, 0, 0) != EPERM {
        return 5;
    }
    // Keep CAP_NET_RAW across setresuid, put in inheritable, raise ambient
    if sys_prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0 {
        return 6;
    }
    if sys_setresgid(1000, 1000, 1000) != 0 || sys_setresuid(1000, 1000, 1000) != 0 {
        return 7;
    }
    let raw_bit = 1u32 << CAP_NET_RAW;
    let mut d = [CapUserData::default(); 2];
    d[0].permitted = raw_bit;
    d[0].inheritable = raw_bit;
    d[0].effective = raw_bit;
    if set_caps(&d) != 0 {
        return 8;
    }
    if sys_prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_NET_RAW, 0, 0) != 0 {
        return 9;
    }
    if sys_prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, CAP_NET_RAW, 0, 0) != 1 {
        return 10;
    }
    // Ambient survives plain exec as uid 1000
    let rc = in_child(|| exec_bt2(b"/bin/boot_tester2\0", b"capamb\0"));
    if rc != 0 {
        return 20 + rc;
    }
    // Dropping from inheritable via capset automatically clears ambient
    let mut d2 = d;
    d2[0].inheritable = 0;
    if set_caps(&d2) != 0 {
        return 11;
    }
    if sys_prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, CAP_NET_RAW, 0, 0) != 0 {
        return 12;
    }
    // Re-raise inheritable + ambient, then LOWER & CLEAR_ALL
    if set_caps(&d) != 0 {
        return 13;
    }
    if sys_prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_NET_RAW, 0, 0) != 0 {
        return 14;
    }
    if sys_prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_LOWER, CAP_NET_RAW, 0, 0) != 0 {
        return 15;
    }
    if sys_prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, CAP_NET_RAW, 0, 0) != 0 {
        return 16;
    }
    if sys_prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_NET_RAW, 0, 0) != 0 {
        return 17;
    }
    if sys_prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0 {
        return 18;
    }
    if sys_prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, CAP_NET_RAW, 0, 0) != 0 {
        return 19;
    }
    0
}

fn test_capset_rules() -> i32 {
    // Also test SECBIT_NO_CAP_AMBIENT_RAISE here while we still have CAP_SETPCAP
    let rc = in_child(|| {
        let mut d = get_caps().unwrap_or([CapUserData::default(); 2]);
        d[0].inheritable = 1u32 << CAP_NET_RAW;
        if set_caps(&d) != 0 {
            return 1;
        }
        if sys_prctl(PR_SET_SECUREBITS, SECBIT_NO_CAP_AMBIENT_RAISE, 0, 0, 0) != 0 {
            return 2;
        }
        if sys_prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_NET_RAW, 0, 0) != EPERM {
            return 3;
        }
        0
    });
    if rc != 0 {
        return 10 + rc;
    }

    // With CAP_SETPCAP, we can add a bset cap to inheritable even if not in permitted
    let Some(mut d) = get_caps() else {
        return 1;
    };
    let raw_bit = 1u32 << CAP_NET_RAW;
    let setpcap_bit = 1u32 << CAP_SETPCAP;
    d[0].permitted &= !raw_bit;
    d[0].effective &= !raw_bit;
    if set_caps(&d) != 0 {
        return 2;
    }
    // CAP_SETPCAP is still in effective, CAP_NET_RAW is in bset -> adding to pI succeeds
    d[0].inheritable |= raw_bit;
    if set_caps(&d) != 0 {
        return 3;
    }
    // Drop CAP_NET_RAW from pI and drop CAP_SETPCAP from effective -> adding to pI fails EPERM
    d[0].inheritable &= !raw_bit;
    d[0].effective &= !setpcap_bit;
    if set_caps(&d) != 0 {
        return 4;
    }
    d[0].inheritable |= raw_bit;
    if set_caps(&d) != EPERM {
        return 5;
    }
    0
}
