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
    O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY, sys_chmod, sys_chown, sys_close, sys_execve, sys_exit,
    sys_fork, sys_mkdir, sys_mount, sys_open, sys_prctl, sys_read, sys_rmdir, sys_setresgid,
    sys_setresuid, sys_umount2, sys_unlink, sys_wait4, sys_write,
};

const UID: u32 = 1000;
const GID: u32 = 1000;
const SGID: u32 = 1234;
const PR_SET_NO_NEW_PRIVS: i32 = 38;
const MS_NOSUID: u64 = 2;

const DIR: &[u8] = b"/tmp/bt2_exec\0";
const SUID: &[u8] = b"/tmp/bt2_exec/suid\0";
const SGID_BIN: &[u8] = b"/tmp/bt2_exec/sgid\0";
const BOTH: &[u8] = b"/tmp/bt2_exec/both\0";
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
    let nnp = run(SUID, b"idplain\0", true);
    verdict_detail(b"EXEC_SETID_NO_NEW_PRIVS", nnp == 0, nnp as i64);
    let script = run(SCRIPT, b"idplain\0", false);
    verdict_detail(b"EXEC_SETID_SCRIPT", script == 0, script as i64);
    let nosuid = nosuid_code();
    verdict_detail(b"EXEC_SETID_NOSUID", nosuid == 0, nosuid as i64);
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

/// Copy /bin/boot_tester2 to `path` owned by `uid:gid` with `mode`
/// (the chown precedes the chmod so no set-id bit is cleared after)
fn copy_exe(path: &[u8], mode: u32, uid: u32, gid: u32) -> bool {
    let src = sys_open(b"/bin/boot_tester2\0".as_ptr(), O_RDONLY, 0);
    let dst = sys_open(path.as_ptr(), O_WRONLY | O_CREAT | O_TRUNC, 0o755);
    if src < 0 || dst < 0 {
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
    for p in [SUID, SGID_BIN, BOTH, SCRIPT] {
        sys_unlink(p.as_ptr());
    }
    sys_umount2(DIR.as_ptr(), 0);
    sys_rmdir(DIR.as_ptr());
}
