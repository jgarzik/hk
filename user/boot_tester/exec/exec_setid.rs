//! Set-id bits at exec (Linux `bprm_fill_uid`): a root-owned setuid
//! copy of boot_tester2 run as uid/gid 1000 comes up with euid 0, a
//! group-1234 setgid copy with egid 1234, and both together with both;
//! the same raise is suppressed on a `nosuid` mount, under
//! PR_SET_NO_NEW_PRIVS, and for a setuid script (the creds come from
//! the final binary, the interpreter, never the script file)
//!
//! `boot_tester2`'s id modes check the res ids, AT_SECURE and
//! dumpability and exit 0 only when all match; a failed exec exits
//! with the errno instead

use crate::harness::verdict_detail;
use hk_syscall::{
    _LINUX_CAPABILITY_VERSION_3, CapUserData, CapUserHeader, O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY,
    RLimit, sys_capget, sys_capset, sys_chmod, sys_chown, sys_clone, sys_close, sys_execve,
    sys_execveat, sys_exit, sys_fork, sys_mkdir, sys_mount, sys_open, sys_personality, sys_pipe2,
    sys_prctl, sys_ptrace, sys_read, sys_rmdir, sys_setresgid, sys_setresuid, sys_setrlimit,
    sys_umount2, sys_unlink, sys_unshare, sys_vfork, sys_wait4, sys_write,
};

const UID: u32 = 1000;
const GID: u32 = 1000;
const SGID: u32 = 1234;
const NONROOT_UID: u32 = 2000;
const PR_SET_PDEATHSIG: i32 = 1;
const PR_GET_DUMPABLE: i32 = 3;
const PR_SET_DUMPABLE: i32 = 4;
const PR_SET_KEEPCAPS: i32 = 8;
const PR_SET_NO_NEW_PRIVS: i32 = 38;
const MS_NOSUID: u64 = 2;
const CLONE_FS: u64 = 0x200;
const CLONE_NEWNS: u64 = 0x2_0000;
const SIGCHLD: u64 = 17;
const SIGTERM: u64 = 15;
const AT_EMPTY_PATH: i32 = 0x1000;
const PTRACE_TRACEME: i64 = 0;
const PTRACE_CONT: i64 = 7;
const PTRACE_ATTACH: i64 = 16;
const RLIMIT_STACK: u32 = 3;
const ADDR_NO_RANDOMIZE: u32 = 0x0004_0000;
const READ_IMPLIES_EXEC: u32 = 0x0040_0000;

const DIR: &[u8] = b"/tmp/bt2_exec\0";
const SUID: &[u8] = b"/tmp/bt2_exec/suid\0";
const SGID_BIN: &[u8] = b"/tmp/bt2_exec/sgid\0";
const BOTH: &[u8] = b"/tmp/bt2_exec/both\0";
const MANDLOCK: &[u8] = b"/tmp/bt2_exec/mandlock\0";
const NONROOT: &[u8] = b"/tmp/bt2_exec/nonroot\0";
const PLAIN: &[u8] = b"/tmp/bt2_exec/plain\0";
const SCRIPT: &[u8] = b"/tmp/bt2_exec/script\0";
const NO_DIR: &[u8] = b"/tmp/bt2_nosuid\0";
const NO_PROG: &[u8] = b"/tmp/bt2_nosuid/prog\0";

pub fn run_tests() {
    sys_mkdir(b"/tmp\0".as_ptr(), 0o1777);
    let setup = sys_mkdir(DIR.as_ptr(), 0o755) == 0
        && mount(DIR, 0) == 0
        && copy_exe(SUID, 0o4755, 0, 0)
        && copy_exe(SGID_BIN, 0o2755, 0, SGID)
        && copy_exe(BOTH, 0o6755, 0, SGID)
        && copy_exe(MANDLOCK, 0o2745, 0, SGID)
        && copy_exe(NONROOT, 0o4755, NONROOT_UID, 0)
        && copy_exe(PLAIN, 0o755, 0, 0)
        && write_script()
        && sys_chown(SCRIPT.as_ptr(), 0, 0) == 0
        && sys_chmod(SCRIPT.as_ptr(), 0o4755) == 0;
    if !setup {
        verdict_detail(b"EXEC_SETID_SETUP", false, 1);
        cleanup();
        return;
    }
    let root = run(SUID, b"idroot\0", false);
    verdict_detail(b"EXEC_SETID_ROOT", root == 0, root as i64);
    let group = run(SGID_BIN, b"idgroup\0", false);
    verdict_detail(b"EXEC_SETID_GROUP", group == 0, group as i64);
    let both = run(BOTH, b"idboth\0", false);
    verdict_detail(b"EXEC_SETID_BOTH", both == 0, both as i64);
    let mandlock = run(MANDLOCK, b"idplain\0", false);
    verdict_detail(b"EXEC_SETID_MANDLOCK", mandlock == 0, mandlock as i64);
    let nonroot = run(NONROOT, b"idnonroot\0", false);
    verdict_detail(b"EXEC_SETID_NONROOT", nonroot == 0, nonroot as i64);
    let nnp = run(SUID, b"idplain\0", true);
    verdict_detail(b"EXEC_SETID_NO_NEW_PRIVS", nnp == 0, nnp as i64);
    let script = run(SCRIPT, b"idplain\0", false);
    verdict_detail(b"EXEC_SETID_SCRIPT", script == 0, script as i64);
    let nosuid = nosuid_code();
    verdict_detail(b"EXEC_SETID_NOSUID", nosuid == 0, nosuid as i64);
    let plain_suid = plain_resets_saved_uid();
    verdict_detail(
        b"EXEC_PLAIN_RESETS_SUID",
        plain_suid == 0,
        plain_suid as i64,
    );
    let plain_caps = plain_drops_caps_and_keepcaps();
    verdict_detail(b"EXEC_PLAIN_DROPS_CAPS", plain_caps == 0, plain_caps as i64);
    let root_nnp = root_nnp_no_regain_caps();
    verdict_detail(b"EXEC_ROOT_NNP_CAPS", root_nnp == 0, root_nnp as i64);
    let clone_fs = clone_fs_suppresses_setid();
    verdict_detail(b"EXEC_SETID_CLONE_FS", clone_fs == 0, clone_fs as i64);
    let foreign = foreign_mnt_suppresses_setid();
    verdict_detail(b"EXEC_SETID_FOREIGN_MNT", foreign == 0, foreign as i64);
    let hardened = hardened_setid_exec();
    verdict_detail(b"EXEC_SETID_HARDENED", hardened == 0, hardened as i64);
    let ptr_unpriv = ptrace_unpriv_downgrades();
    verdict_detail(
        b"EXEC_SETID_PTRACE_UNPRIV",
        ptr_unpriv == 0,
        ptr_unpriv as i64,
    );
    let ptr_priv = ptrace_priv_preserves();
    verdict_detail(b"EXEC_SETID_PTRACE_PRIV", ptr_priv == 0, ptr_priv as i64);
    let vfork_ok = vfork_preserves_parent_dumpable();
    verdict_detail(b"EXEC_SETID_VFORK_DUMPABLE", vfork_ok == 0, vfork_ok as i64);
    cleanup();
}

/// `nosuid` mount: the setuid copy keeps the caller's ids
fn nosuid_code() -> i32 {
    if sys_mkdir(NO_DIR.as_ptr(), 0o755) != 0 {
        return 90;
    }
    if mount(NO_DIR, MS_NOSUID) != 0 {
        sys_rmdir(NO_DIR.as_ptr());
        return 91;
    }
    if !copy_exe(NO_PROG, 0o4755, 0, 0) {
        sys_umount2(NO_DIR.as_ptr(), 0);
        sys_rmdir(NO_DIR.as_ptr());
        return 92;
    }
    let code = run(NO_PROG, b"idplain\0", false);
    sys_unlink(NO_PROG.as_ptr());
    sys_umount2(NO_DIR.as_ptr(), 0);
    sys_rmdir(NO_DIR.as_ptr());
    code
}

/// Exit code of running `path` as uid/gid 1000 (the exec errno, +0x80,
/// if the exec itself fails; 90/91 if the id change or the prctl fails)
fn run(path: &[u8], mode: &[u8], no_new_privs: bool) -> i32 {
    let pid = sys_fork();
    if pid == 0 {
        if sys_setresgid(GID, GID, GID) != 0 || sys_setresuid(UID, UID, UID) != 0 {
            sys_exit(90);
        }
        if no_new_privs && sys_prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            sys_exit(91);
        }
        let argv: [*const u8; 3] = [b"boot_tester2\0".as_ptr(), mode.as_ptr(), core::ptr::null()];
        let envp: [*const u8; 1] = [core::ptr::null()];
        let r = sys_execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr());
        sys_exit(0x80 | (-r) as u64 & 0x7f);
    }
    let mut st = 0i32;
    if sys_wait4(pid, &mut st, 0, 0) != pid {
        return -1;
    }
    if st & 0x7f == 0 {
        ((st >> 8) & 0xff) as i32
    } else {
        -1
    }
}

/// Wait for `pid` and return its exit code (or -1 on signal/wait error)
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

/// Exec `path` with `boot_tester2 <mode>`
fn exec_mode(path: &[u8], mode: &[u8]) -> ! {
    let argv: [*const u8; 3] = [b"boot_tester2\0".as_ptr(), mode.as_ptr(), core::ptr::null()];
    let envp: [*const u8; 1] = [core::ptr::null()];
    let r = sys_execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr());
    sys_exit(0x80 | (-r) as u64 & 0x7f);
}

/// Plain exec must reset suid/sgid to euid/egid (no saved-uid leak)
fn plain_resets_saved_uid() -> i32 {
    let pid = sys_fork();
    if pid == 0 {
        // Real/effective 1000, saved 0: plain exec must clear saved 0
        if sys_setresgid(GID, GID, 0) != 0 || sys_setresuid(UID, UID, 0) != 0 {
            sys_exit(90);
        }
        exec_mode(PLAIN, b"idplain\0");
    }
    wait_exit(pid)
}

/// Plain exec as non-root with PR_SET_KEEPCAPS + kept caps must drop
/// non-ambient caps and clear PR_SET_KEEPCAPS
fn plain_drops_caps_and_keepcaps() -> i32 {
    let pid = sys_fork();
    if pid == 0 {
        if sys_prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0
            || sys_setresgid(GID, GID, GID) != 0
            || sys_setresuid(UID, UID, UID) != 0
        {
            sys_exit(90);
        }
        let mut hdr = CapUserHeader {
            version: _LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let mut data = [CapUserData::default(); 2];
        if sys_capget(&mut hdr, data.as_mut_ptr()) != 0 {
            sys_exit(91);
        }
        // Raise CAP_NET_RAW (bit 13) in effective while keeping permitted
        data[0].effective = data[0].permitted & (1 << 13);
        if sys_capset(&hdr, data.as_ptr()) != 0 {
            sys_exit(92);
        }
        exec_mode(PLAIN, b"idkeepcaps\0");
    }
    wait_exit(pid)
}

/// Root drops CAP_SYS_ADMIN, sets PR_SET_NO_NEW_PRIVS, and execs plain:
/// must NOT regain CAP_SYS_ADMIN
fn root_nnp_no_regain_caps() -> i32 {
    const CAP_SYS_ADMIN_BIT: u32 = 1 << 21;
    let pid = sys_fork();
    if pid == 0 {
        let mut hdr = CapUserHeader {
            version: _LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let mut data = [CapUserData::default(); 2];
        if sys_capget(&mut hdr, data.as_mut_ptr()) != 0 {
            sys_exit(90);
        }
        data[0].permitted &= !CAP_SYS_ADMIN_BIT;
        data[0].effective &= !CAP_SYS_ADMIN_BIT;
        if sys_capset(&hdr, data.as_ptr()) != 0 {
            sys_exit(91);
        }
        if sys_prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            sys_exit(92);
        }
        exec_mode(PLAIN, b"idrootnnp\0");
    }
    wait_exit(pid)
}

/// CLONE_FS sibling outside our thread group (`LSM_UNSAFE_SHARE`)
/// downgrades setuid-root exec back to uid 1000
fn clone_fs_suppresses_setid() -> i32 {
    let pid = sys_fork();
    if pid == 0 {
        if sys_setresgid(GID, GID, GID) != 0 || sys_setresuid(UID, UID, UID) != 0 {
            sys_exit(90);
        }
        let child = sys_clone(CLONE_FS | SIGCHLD, 0, 0, 0, 0);
        if child < 0 {
            sys_exit(91);
        }
        if child == 0 {
            exec_mode(SUID, b"iddowngraded\0");
        }
        // Parent stays alive sharing FsStruct until child finishes
        sys_exit(wait_exit(child) as u64);
    }
    wait_exit(pid)
}

/// Setuid binary opened before `unshare(CLONE_NEWNS)` is on a foreign
/// mount (`!check_mnt`): execveat(AT_EMPTY_PATH) must NOT elevate
fn foreign_mnt_suppresses_setid() -> i32 {
    let pid = sys_fork();
    if pid == 0 {
        let fd = sys_open(SUID.as_ptr(), O_RDONLY, 0);
        if fd < 0 {
            sys_exit(90);
        }
        if sys_unshare(CLONE_NEWNS) != 0 {
            sys_exit(91);
        }
        if sys_setresgid(GID, GID, GID) != 0 || sys_setresuid(UID, UID, UID) != 0 {
            sys_exit(92);
        }
        let argv: [*const u8; 3] = [
            b"boot_tester2\0".as_ptr(),
            b"idplain\0".as_ptr(),
            core::ptr::null(),
        ];
        let envp: [*const u8; 1] = [core::ptr::null()];
        let r = sys_execveat(
            fd as i32,
            b"\0".as_ptr(),
            argv.as_ptr(),
            envp.as_ptr(),
            AT_EMPTY_PATH,
        );
        sys_exit(0x80 | (-r) as u64 & 0x7f);
    }
    wait_exit(pid)
}

/// Setuid-root exec clears PER_CLEAR_ON_SETID, clamps RLIMIT_STACK to
/// 8 MiB, clears pdeath_signal and PR_SET_KEEPCAPS
fn hardened_setid_exec() -> i32 {
    let pid = sys_fork();
    if pid == 0 {
        let rl = RLimit {
            rlim_cur: 16 << 20,
            rlim_max: 16 << 20,
        };
        if sys_setrlimit(RLIMIT_STACK, &rl) != 0 {
            sys_exit(90);
        }
        if sys_setresgid(GID, GID, GID) != 0 || sys_setresuid(UID, UID, UID) != 0 {
            sys_exit(91);
        }
        if sys_personality(ADDR_NO_RANDOMIZE | READ_IMPLIES_EXEC) < 0 {
            sys_exit(92);
        }
        if sys_prctl(PR_SET_PDEATHSIG, SIGTERM, 0, 0, 0) != 0 {
            sys_exit(93);
        }
        if sys_prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0 {
            sys_exit(94);
        }
        exec_mode(SUID, b"idhardened\0");
    }
    wait_exit(pid)
}

/// PTRACE_TRACEME as uid 1000 under a root parent (CVE-2019-13272):
/// `ptracer_cred` is the tracee's uid-1000 cred (no CAP_SYS_PTRACE), so
/// setuid-root exec is downgraded to uid 1000, AT_SECURE=1, dumpable=1
fn ptrace_unpriv_downgrades() -> i32 {
    let pid = sys_fork();
    if pid == 0 {
        if sys_setresgid(GID, GID, GID) != 0 || sys_setresuid(UID, UID, UID) != 0 {
            sys_exit(90);
        }
        if sys_ptrace(PTRACE_TRACEME, 0, 0, 0) != 0 {
            sys_exit(91);
        }
        exec_mode(SUID, b"iddowngraded\0");
    }
    if pid < 0 {
        return -1;
    }
    loop {
        let mut st = 0i32;
        if sys_wait4(pid, &mut st, 0, 0) != pid {
            return -1;
        }
        if st & 0x7f == 0 {
            return ((st >> 8) & 0xff) as i32;
        }
        if st & 0xff == 0x7f {
            let sig = ((st >> 8) & 0xff) as u64;
            let deliver = if sig == 5 { 0 } else { sig };
            if sys_ptrace(PTRACE_CONT, pid, 0, deliver) != 0 {
                return -2;
            }
        } else {
            return -3;
        }
    }
}

/// Root parent with CAP_SYS_PTRACE attaches via PTRACE_ATTACH to a
/// uid-1000 child: `ptracer_cred` holds CAP_SYS_PTRACE, so setuid-root
/// exec keeps euid=0
fn ptrace_priv_preserves() -> i32 {
    let mut p = [0i32; 2];
    if sys_pipe2(p.as_mut_ptr(), 0) != 0 {
        return 90;
    }
    let pid = sys_fork();
    if pid == 0 {
        sys_close(p[1] as u64);
        if sys_setresgid(GID, GID, GID) != 0 || sys_setresuid(UID, UID, UID) != 0 {
            sys_exit(91);
        }
        let mut b = [0u8; 1];
        let _ = sys_read(p[0] as u64, b.as_mut_ptr(), 1);
        sys_close(p[0] as u64);
        exec_mode(SUID, b"idroot\0");
    }
    sys_close(p[0] as u64);
    if pid < 0 {
        sys_close(p[1] as u64);
        return -1;
    }
    // Wait until child has dropped to uid 1000 and is blocked on read,
    // or attach immediately — wait: PTRACE_ATTACH as root works either
    // way, and child drops uid before exec; write byte after attach!
    // Wait: if child hasn't dropped uid yet when we attach, setresuid
    // runs after PTRACE_CONT; that's fine because ptracer_cred is OUR
    // root cred (CAP_SYS_PTRACE)!
    if sys_ptrace(PTRACE_ATTACH, pid, 0, 0) != 0 {
        sys_close(p[1] as u64);
        return 92;
    }
    let mut st = 0i32;
    if sys_wait4(pid, &mut st, 0, 0) != pid || st & 0xff != 0x7f {
        sys_close(p[1] as u64);
        return 93;
    }
    let _ = sys_write(p[1] as u64, b"x".as_ptr(), 1);
    sys_close(p[1] as u64);
    if sys_ptrace(PTRACE_CONT, pid, 0, 0) != 0 {
        return 94;
    }
    loop {
        if sys_wait4(pid, &mut st, 0, 0) != pid {
            return -1;
        }
        if st & 0x7f == 0 {
            return ((st >> 8) & 0xff) as i32;
        }
        if st & 0xff == 0x7f {
            let sig = ((st >> 8) & 0xff) as u64;
            let deliver = if sig == 5 { 0 } else { sig };
            if sys_ptrace(PTRACE_CONT, pid, 0, deliver) != 0 {
                return -2;
            }
        } else {
            return -3;
        }
    }
}

/// vfork child execing a setuid-root binary must NOT clobber the vfork
/// parent's `mm.dumpable`
fn vfork_preserves_parent_dumpable() -> i32 {
    let pid = sys_fork();
    if pid == 0 {
        if sys_setresgid(GID, GID, GID) != 0 || sys_setresuid(UID, UID, UID) != 0 {
            sys_exit(90);
        }
        if sys_prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) != 0 {
            sys_exit(91);
        }
        let argv: [*const u8; 3] = [
            b"boot_tester2\0".as_ptr(),
            b"idroot\0".as_ptr(),
            core::ptr::null(),
        ];
        let envp: [*const u8; 1] = [core::ptr::null()];
        let v = sys_vfork();
        if v == 0 {
            let r = sys_execve(SUID.as_ptr(), argv.as_ptr(), envp.as_ptr());
            sys_exit(0x80 | (-r) as u64 & 0x7f);
        }
        let d = sys_prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);
        let child_rc = wait_exit(v);
        if child_rc != 0 {
            sys_exit(child_rc as u64);
        }
        sys_exit(if d == 1 { 0 } else { 92 });
    }
    wait_exit(pid)
}

/// Copy /bin/boot_tester2 to `path` owned by `uid:gid` with `mode`
/// (the chown precedes the chmod so no set-id bit is cleared after)
fn copy_exe(path: &[u8], mode: u32, uid: u32, gid: u32) -> bool {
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
    ok && sys_chown(path.as_ptr(), uid, gid) == 0 && sys_chmod(path.as_ptr(), mode) == 0
}

/// A setuid script whose interpreter is boot_tester2 in idplain mode
fn write_script() -> bool {
    let fd = sys_open(SCRIPT.as_ptr(), O_WRONLY | O_CREAT | O_TRUNC, 0o755);
    if fd < 0 {
        return false;
    }
    let body = b"#!/bin/boot_tester2 idplain\n";
    let ok = sys_write(fd as u64, body.as_ptr(), body.len() as u64) == body.len() as i64;
    sys_close(fd as u64);
    ok
}

fn mount(target: &[u8], flags: u64) -> i64 {
    sys_mount(
        b"none\0".as_ptr(),
        target.as_ptr(),
        b"ramfs\0".as_ptr(),
        flags,
        0,
    )
}

fn cleanup() {
    for p in [SUID, SGID_BIN, BOTH, MANDLOCK, NONROOT, PLAIN, SCRIPT] {
        sys_unlink(p.as_ptr());
    }
    sys_umount2(DIR.as_ptr(), 0);
    sys_rmdir(DIR.as_ptr());
}
