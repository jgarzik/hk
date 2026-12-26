//! What a wait reports (run on hk and real Linux)
//!
//! - WAITID_UID: waitid's si_uid is the child's real uid, for a child
//!   that exited (CLD_EXITED) and for one in a ptrace stop (CLD_TRAPPED)
//! - WAIT4_INT_MIN: wait4 of pid INT_MIN is ESRCH (Linux kernel_wait4:
//!   its negation names no group), not ECHILD

use crate::harness::{R, check, report_r};
use hk_syscall::{
    P_PID, PTRACE_TRACEME, SYS_WAIT4, SigInfo, WEXITED, Zeroable, sys_exit, sys_fork, sys_getpid,
    sys_kill, sys_ptrace, sys_setresuid, sys_wait4, sys_waitid, syscall6,
};

const UID: u32 = 4321;
const CLD_EXITED: i32 = 1;
const CLD_TRAPPED: i32 = 4;
const WNOHANG: i32 = 1;
const WSTOPPED: i32 = 2;
const SIGKILL: u32 = 9;
const SIGSTOP: u32 = 19;
const ESRCH: i64 = -3;

pub fn run_tests() {
    report_r(b"WAITID_UID", waitid_uid());
    report_r(b"WAIT4_INT_MIN", wait4_int_min());
}

fn waitid_uid() -> R {
    let c = sys_fork();
    if c == 0 {
        sys_setresuid(UID, UID, UID);
        sys_exit(3);
    }
    let mut si = SigInfo::zeroed();
    let r = sys_waitid(P_PID, c as u64, Some(&mut si), WEXITED, None);
    check(b"waitid", r == 0, r)?;
    let exited = si.si_code == CLD_EXITED && si.si_status == 3;
    check(b"exited code", exited, i64::from(si.si_code))?;
    check(b"exited si_uid", si.si_uid == UID, i64::from(si.si_uid))?;

    let c = sys_fork();
    if c == 0 {
        sys_ptrace(PTRACE_TRACEME, 0, 0, 0);
        sys_setresuid(UID, UID, UID);
        sys_kill(sys_getpid(), SIGSTOP);
        sys_exit(0);
    }
    let mut si = SigInfo::zeroed();
    let r = sys_waitid(P_PID, c as u64, Some(&mut si), WSTOPPED, None);
    sys_kill(c, SIGKILL);
    sys_wait4(c, None, 0, None);
    check(b"trapped waitid", r == 0, r)?;
    check(
        b"trapped code",
        si.si_code == CLD_TRAPPED,
        i64::from(si.si_code),
    )?;
    check(b"trapped si_uid", si.si_uid == UID, i64::from(si.si_uid))
}

fn wait4_int_min() -> R {
    let pid = i64::from(i32::MIN).cast_unsigned();
    // SAFETY: numbers and NULL pointers only
    let r = unsafe { syscall6(SYS_WAIT4, pid, 0, WNOHANG as u64, 0, 0, 0) };
    check(b"wait4(INT_MIN)", r == ESRCH, r)
}
