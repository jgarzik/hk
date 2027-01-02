//! Seccomp syscall checking
//!
//! `secure_computing` runs at syscall entry (`entry::syscall_enter_from_user_mode`,
//! after a ptrace entry stop, like Linux syscall_trace_enter); its
//! decision comes from `check_syscall`.

use alloc::string::String;
use core::sync::atomic::{AtomicU32, Ordering};

use super::filter::SeccompFilter;
use super::{
    MAX_ERRNO, SECCOMP_MODE_DISABLED, SECCOMP_MODE_FILTER, SECCOMP_MODE_STRICT,
    SECCOMP_RET_ACTION_FULL, SECCOMP_RET_ALLOW, SECCOMP_RET_DATA, SECCOMP_RET_ERRNO,
    SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_THREAD, SECCOMP_RET_LOG, SECCOMP_RET_TRACE,
    SECCOMP_RET_TRAP, SECCOMP_RET_USER_NOTIF, SeccompData, current_audit_arch,
};
use crate::sysctl::Ctl;
use crate::util::error::KernelError;
use crate::util::ratelimit::{DEFAULT_RATELIMIT_BURST, DEFAULT_RATELIMIT_INTERVAL, RatelimitState};

// Bitmask for `/proc/sys/kernel/seccomp/actions_logged` (Linux SECCOMP_LOG_*)
const SECCOMP_LOG_KILL_PROCESS: u32 = 1 << 0;
const SECCOMP_LOG_KILL_THREAD: u32 = 1 << 1;
const SECCOMP_LOG_TRAP: u32 = 1 << 2;
const SECCOMP_LOG_ERRNO: u32 = 1 << 3;
const SECCOMP_LOG_USER_NOTIF: u32 = 1 << 4;
const SECCOMP_LOG_TRACE: u32 = 1 << 5;
const SECCOMP_LOG_LOG: u32 = 1 << 6;

const DEFAULT_ACTIONS_LOGGED: u32 = SECCOMP_LOG_KILL_PROCESS
    | SECCOMP_LOG_KILL_THREAD
    | SECCOMP_LOG_TRAP
    | SECCOMP_LOG_ERRNO
    | SECCOMP_LOG_USER_NOTIF
    | SECCOMP_LOG_TRACE
    | SECCOMP_LOG_LOG;

const LOG_ACTIONS: &[(&str, u32)] = &[
    ("kill_process", SECCOMP_LOG_KILL_PROCESS),
    ("kill_thread", SECCOMP_LOG_KILL_THREAD),
    ("trap", SECCOMP_LOG_TRAP),
    ("errno", SECCOMP_LOG_ERRNO),
    ("user_notif", SECCOMP_LOG_USER_NOTIF),
    ("trace", SECCOMP_LOG_TRACE),
    ("log", SECCOMP_LOG_LOG),
];

/// Enabled actions for `seccomp_log` (`/proc/sys/kernel/seccomp/actions_logged`).
static ACTIONS_LOGGED: AtomicU32 = AtomicU32::new(DEFAULT_ACTIONS_LOGGED);

/// Rate limit for seccomp audit log lines (10 messages per 5s).
static SECCOMP_LOG_RL: RatelimitState =
    RatelimitState::new(DEFAULT_RATELIMIT_INTERVAL, DEFAULT_RATELIMIT_BURST);

fn show_actions_avail() -> String {
    String::from("kill_process kill_thread trap errno user_notif trace log allow")
}

fn format_actions_logged(mask: u32) -> String {
    let mut out = String::new();
    for &(name, bit) in LOG_ACTIONS {
        if mask & bit != 0 {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(name);
        }
    }
    out
}

fn show_actions_logged() -> String {
    format_actions_logged(ACTIONS_LOGGED.load(Ordering::Relaxed))
}

fn parse_actions_logged(s: &str) -> Result<u32, KernelError> {
    let mut mask = 0u32;
    for tok in s.split_whitespace() {
        let Some(&(_, bit)) = LOG_ACTIONS.iter().find(|&&(name, _)| name == tok) else {
            return Err(KernelError::InvalidArgument);
        };
        mask |= bit;
    }
    Ok(mask)
}

fn store_actions_logged(s: &str) -> Result<(), KernelError> {
    let mask = parse_actions_logged(s)?;
    ACTIONS_LOGGED.store(mask, Ordering::Relaxed);
    Ok(())
}

/// `/proc/sys/kernel/seccomp/{actions_avail,actions_logged}` sysctl table.
pub const SECCOMP_CTLS: &[Ctl] = &[
    Ctl::text_ro("kernel/seccomp/actions_avail", show_actions_avail),
    Ctl::text(
        "kernel/seccomp/actions_logged",
        0o644,
        show_actions_logged,
        store_actions_logged,
    ),
];

/// What seccomp decides for one syscall (Linux __seccomp_filter,
/// __secure_computing_strict)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Run it
    Allow,
    /// Skip it, returning this (negative errno)
    Ret(i64),
    /// SECCOMP_RET_TRAP: a forced SIGSYS carrying the filter's 16 bits
    /// of data, the syscall skipped
    Trap(u32),
    /// SECCOMP_RET_TRACE: a tracer's PTRACE_EVENT_SECCOMP with the
    /// filter's 16 bits of data, else ENOSYS
    Trace(u32),
    /// SECCOMP_RET_KILL_THREAD: the thread exits by SIGSYS (the process,
    /// if it is the last thread)
    KillThread,
    /// SECCOMP_RET_KILL_PROCESS, and any action Linux does not know: the
    /// process dies by SIGSYS
    KillProcess,
    /// A strict-mode violation: the thread exits by SIGKILL
    Strict,
}

/// Evaluated seccomp decision: the verdict, raw action code, and whether
/// the winning filter carried `SECCOMP_FILTER_FLAG_LOG`.
struct Eval {
    verdict: Verdict,
    action: u32,
    log_req: bool,
}

/// Seccomp's decision on syscall `nr` (Linux seccomp_run_filters and
/// the action switch of __seccomp_filter)
#[cfg_attr(not(test), expect(dead_code, reason = "used by unit tests"))]
pub fn check_syscall(
    mode: u8,
    filter: Option<&SeccompFilter>,
    nr: u64,
    ip: u64,
    args: [u64; 6],
) -> Verdict {
    eval_syscall(mode, filter, nr, ip, args).verdict
}

fn eval_syscall(
    mode: u8,
    filter: Option<&SeccompFilter>,
    nr: u64,
    ip: u64,
    args: [u64; 6],
) -> Eval {
    match mode {
        SECCOMP_MODE_DISABLED => Eval {
            verdict: Verdict::Allow,
            action: SECCOMP_RET_ALLOW,
            log_req: false,
        },
        SECCOMP_MODE_STRICT => {
            // Check full 64-bit syscall number so upper bits (e.g. 1 << 32)
            // cannot alias onto SYS_read (0) in strict mode.
            if i32::try_from(nr)
                .ok()
                .is_some_and(|n| crate::arch::uapi::SECCOMP_STRICT.contains(&n))
            {
                Eval {
                    verdict: Verdict::Allow,
                    action: SECCOMP_RET_ALLOW,
                    log_req: false,
                }
            } else {
                Eval {
                    verdict: Verdict::Strict,
                    action: SECCOMP_RET_KILL_THREAD,
                    log_req: false,
                }
            }
        }
        SECCOMP_MODE_FILTER => {
            let Some(filter) = filter else {
                // Fail closed: FILTER mode without a filter is impossible
                // under the Release/Acquire install ordering.
                return Eval {
                    verdict: Verdict::KillProcess,
                    action: SECCOMP_RET_KILL_PROCESS,
                    log_req: false,
                };
            };
            if filter.cache_allows(nr) {
                return Eval {
                    verdict: Verdict::Allow,
                    action: SECCOMP_RET_ALLOW,
                    log_req: false,
                };
            }
            let data = SeccompData {
                nr: nr as i32,
                arch: current_audit_arch(),
                instruction_pointer: ip,
                args,
            };
            let (result, log_req) = filter.run(&data);
            Eval {
                verdict: verdict(result),
                action: result & SECCOMP_RET_ACTION_FULL,
                log_req,
            }
        }
        // Fail closed on any unexpected mode value.
        _ => Eval {
            verdict: Verdict::KillProcess,
            action: SECCOMP_RET_KILL_PROCESS,
            log_req: false,
        },
    }
}

/// Whether `action` should be logged given the `actions_logged` bitmask and
/// whether the winning filter carried `SECCOMP_FILTER_FLAG_LOG` (Linux
/// `seccomp_log`).
fn should_log(action: u32, log_req: bool, actions_logged: u32) -> bool {
    match action {
        SECCOMP_RET_ALLOW => false,
        SECCOMP_RET_KILL_THREAD => actions_logged & SECCOMP_LOG_KILL_THREAD != 0,
        SECCOMP_RET_LOG => actions_logged & SECCOMP_LOG_LOG != 0,
        SECCOMP_RET_TRAP => log_req && (actions_logged & SECCOMP_LOG_TRAP != 0),
        SECCOMP_RET_ERRNO => log_req && (actions_logged & SECCOMP_LOG_ERRNO != 0),
        SECCOMP_RET_USER_NOTIF => log_req && (actions_logged & SECCOMP_LOG_USER_NOTIF != 0),
        SECCOMP_RET_TRACE => log_req && (actions_logged & SECCOMP_LOG_TRACE != 0),
        // SECCOMP_RET_KILL_PROCESS and unknown actions (mapped to KILL_PROCESS).
        _ => actions_logged & SECCOMP_LOG_KILL_PROCESS != 0,
    }
}

/// Sanitize a NUL-terminated `comm` byte array into printable ASCII without
/// quotes or backslashes so untrusted `PR_SET_NAME` cannot forge log lines.
fn sanitize_comm(raw: &[u8; 16], out: &mut [u8; 16]) -> usize {
    let mut n = 0;
    for &b in raw {
        if b == 0 {
            break;
        }
        out[n] = if (0x20..=0x7e).contains(&b) && b != b'"' && b != b'\\' {
            b
        } else {
            b'?'
        };
        n += 1;
    }
    n
}

/// Emit a ratelimited audit record for a seccomp event (Linux `seccomp_log`).
fn seccomp_log(
    me: &crate::task::current::Cur,
    regs: &crate::arch::UserFrame,
    nr: u64,
    signr: i32,
    action: u32,
    log_req: bool,
) {
    let mask = ACTIONS_LOGGED.load(Ordering::Relaxed);
    if !should_log(action, log_req, mask) {
        return;
    }
    if !SECCOMP_LOG_RL.ratelimit("seccomp") {
        return;
    }
    let raw_comm = me.comm();
    let mut buf = [0u8; 16];
    let n = sanitize_comm(&raw_comm, &mut buf);
    let comm = core::str::from_utf8(&buf[..n]).unwrap_or("?");
    crate::printkln!(
        "audit: type=1326 seccomp: pid={} tid={} uid={} comm=\"{}\" sig={} arch={:#x} syscall={} ip={:#x} code={:#x}",
        me.pid,
        me.tid(),
        me.cred().uid,
        comm,
        signr,
        current_audit_arch(),
        nr as i32,
        regs.ip(),
        action,
    );
}

/// The verdict of filter result `result` (Linux __seccomp_filter: an
/// action it does not know kills the process)
fn verdict(result: u32) -> Verdict {
    match result & SECCOMP_RET_ACTION_FULL {
        SECCOMP_RET_ALLOW | SECCOMP_RET_LOG => Verdict::Allow,
        SECCOMP_RET_ERRNO => Verdict::Ret(-i64::from((result & SECCOMP_RET_DATA).min(MAX_ERRNO))),
        SECCOMP_RET_TRAP => Verdict::Trap(result & SECCOMP_RET_DATA),
        SECCOMP_RET_TRACE => Verdict::Trace(result & SECCOMP_RET_DATA),
        // No listener (hk has no seccomp user notification): ENOSYS,
        // the syscall skipped
        SECCOMP_RET_USER_NOTIF => Verdict::Ret(KernelError::NotImplemented.sysret()),
        SECCOMP_RET_KILL_THREAD => Verdict::KillThread,
        _ => Verdict::KillProcess,
    }
}

/// Seccomp at syscall entry (Linux __secure_computing): None to run the
/// syscall, Some(return value) to skip it. A kill verdict does not
/// return. Both mode and filter pointer are read lock-free (Linux
/// TIF_SECCOMP + READ_ONCE(current->seccomp.filter)).
pub fn secure_computing(regs: &crate::arch::UserFrame, nr: u64) -> Option<u64> {
    secure_computing_in(regs, nr, false)
}

/// [`secure_computing`]; `recheck`: the check after a tracer's
/// PTRACE_EVENT_SECCOMP stop, where a second RET_TRACE allows the
/// syscall (Linux __seccomp_filter's recheck_after_trace)
fn secure_computing_in(regs: &crate::arch::UserFrame, nr: u64, recheck: bool) -> Option<u64> {
    let me = crate::task::current::current();
    let mode = me.seccomp_mode();
    if mode == SECCOMP_MODE_DISABLED {
        return None;
    }
    let eval = {
        let filter = if mode == SECCOMP_MODE_FILTER {
            // SAFETY: `me` is the running task at syscall entry (before
            // `exit_seccomp`); any concurrent sibling TSYNC only installs a
            // descendant whose `prev` chain retains this filter, and the
            // borrow ends with `eval_syscall` before any action runs.
            unsafe { me.seccomp_filter.borrow_current() }
        } else {
            None
        };
        eval_syscall(mode, filter, nr, regs.ip(), regs.syscall_args())
    };
    match eval.verdict {
        Verdict::Allow => {
            if eval.action == SECCOMP_RET_LOG {
                seccomp_log(&me, regs, nr, 0, eval.action, eval.log_req);
            }
            None
        }
        Verdict::Trace(_) if recheck => None,
        Verdict::Trace(data) => {
            seccomp_log(&me, regs, nr, 0, eval.action, eval.log_req);
            trace(regs, data)
        }
        Verdict::Ret(e) => {
            seccomp_log(&me, regs, nr, 0, eval.action, eval.log_req);
            Some(e as u64)
        }
        Verdict::Trap(data) => {
            seccomp_log(
                &me,
                regs,
                nr,
                i32::from(crate::signal::SIGSYS),
                eval.action,
                eval.log_req,
            );
            // The handler sees the registers as at entry (Linux
            // syscall_rollback), and the syscall returns what they hold
            regs.syscall_rollback();
            force_sigsys(&me, regs, nr, data);
            Some(regs.ret())
        }
        Verdict::KillThread => {
            seccomp_log(
                &me,
                regs,
                nr,
                i32::from(crate::signal::SIGSYS),
                eval.action,
                eval.log_req,
            );
            kill(crate::signal::SIGSYS, true)
        }
        Verdict::KillProcess => {
            seccomp_log(
                &me,
                regs,
                nr,
                i32::from(crate::signal::SIGSYS),
                eval.action,
                eval.log_req,
            );
            kill(crate::signal::SIGSYS, false)
        }
        // Linux __secure_computing_strict: do_exit(SIGKILL), the thread
        // alone even if it is the last
        Verdict::Strict => {
            seccomp_log(
                &me,
                regs,
                nr,
                i32::from(crate::signal::SIGKILL),
                eval.action,
                false,
            );
            crate::task::exit::do_exit(i32::from(crate::signal::SIGKILL))
        }
    }
}

/// SECCOMP_RET_TRACE (Linux __seccomp_filter): ENOSYS unless a tracer
/// asked for PTRACE_EVENT_SECCOMP; then that stop, the data its
/// message, and the syscall as the tracer left it: skipped if killed
/// meanwhile or its number is now negative (returning what the tracer put in
/// the return register), else checked again with every register read
/// afresh
fn trace(regs: &crate::arch::UserFrame, data: u32) -> Option<u64> {
    use crate::task::ptrace::{PTRACE_EVENT_SECCOMP, ptrace_event, ptrace_event_enabled};
    if !ptrace_event_enabled(PTRACE_EVENT_SECCOMP) {
        return Some(KernelError::NotImplemented.sysret() as u64);
    }
    ptrace_event(PTRACE_EVENT_SECCOMP, u64::from(data));
    regs.sync_syscall_args();
    let nr = regs.syscall_nr();
    // Any negative number skips it (consistent with entry.rs PTRACE_SYSCALL)
    if crate::signal::fatal_signal_pending() || nr.cast_signed() < 0 {
        return Some(regs.ret());
    }
    secure_computing_in(regs, nr, true)
}

/// SIGSYS for syscall `nr` a filter trapped with `data` (Linux
/// force_sig_seccomp): SYS_SECCOMP, the data in si_errno, the calling
/// instruction, the syscall and its AUDIT_ARCH
fn force_sigsys(me: &crate::task::Task, regs: &crate::arch::UserFrame, nr: u64, data: u32) {
    use crate::signal::{SIGSYS, SigFields, SigInfo, si_code};
    let fields = SigFields::Sys {
        call_addr: regs.ip(),
        syscall: nr as i32,
        arch: super::current_audit_arch(),
    };
    let mut info = SigInfo::new(SIGSYS, si_code::SYS_SECCOMP, fields);
    info.errno = data as i32;
    crate::signal::force_sig_info(me, SIGSYS, info);
}

/// End the thread by `sig` (`thread`, while another has not started
/// exiting) or the whole process (Linux __seccomp_filter: do_exit(SIGSYS)
/// unless signal->live is 1, else force_sig_seccomp with the handler
/// reset so the process dies)
fn kill(sig: crate::signal::Signal, thread: bool) -> ! {
    let me = crate::task::current::current();
    let others = me.signal().is_some_and(|s| s.live() > 1);
    if thread && others {
        crate::task::exit::do_exit(sig.into())
    }
    crate::signal::do_group_exit(sig.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_mode_rejects_high_bits_neg_one_and_exit_group() {
        let allowed = crate::arch::uapi::SECCOMP_STRICT[0] as u64;
        assert_eq!(
            check_syscall(SECCOMP_MODE_STRICT, None, allowed, 0, [0; 6]),
            Verdict::Allow
        );
        // Upper 32 bits set must not alias onto an allowed strict syscall.
        assert_eq!(
            check_syscall(SECCOMP_MODE_STRICT, None, (1u64 << 32) | allowed, 0, [0; 6]),
            Verdict::Strict
        );
        assert_eq!(
            check_syscall(SECCOMP_MODE_STRICT, None, u64::MAX, 0, [0; 6]),
            Verdict::Strict
        );
        // Linux mode1_syscalls allows only read/write/_exit/rt_sigreturn.
        assert_eq!(crate::arch::uapi::SECCOMP_STRICT.len(), 4);
    }

    #[test]
    fn unknown_mode_fails_closed() {
        assert_eq!(check_syscall(99, None, 0, 0, [0; 6]), Verdict::KillProcess);
    }

    #[test]
    fn actions_logged_parse_and_should_log() {
        assert_eq!(parse_actions_logged("").unwrap(), 0);
        assert_eq!(
            parse_actions_logged("kill_process log errno").unwrap(),
            SECCOMP_LOG_KILL_PROCESS | SECCOMP_LOG_LOG | SECCOMP_LOG_ERRNO
        );
        // Writing "allow" or an unknown action is rejected with EINVAL.
        assert_eq!(
            parse_actions_logged("allow"),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            parse_actions_logged("log bogus"),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            format_actions_logged(DEFAULT_ACTIONS_LOGGED),
            "kill_process kill_thread trap errno user_notif trace log"
        );
        assert!(!should_log(SECCOMP_RET_ALLOW, true, DEFAULT_ACTIONS_LOGGED));
        assert!(should_log(SECCOMP_RET_LOG, false, DEFAULT_ACTIONS_LOGGED));
        assert!(!should_log(
            SECCOMP_RET_ERRNO,
            false,
            DEFAULT_ACTIONS_LOGGED
        ));
        assert!(should_log(SECCOMP_RET_ERRNO, true, DEFAULT_ACTIONS_LOGGED));
        assert!(should_log(
            SECCOMP_RET_KILL_PROCESS,
            false,
            DEFAULT_ACTIONS_LOGGED
        ));
        assert!(!should_log(SECCOMP_RET_LOG, true, 0));

        let mut out = [0u8; 16];
        let mut raw = [0u8; 16];
        raw[..7].copy_from_slice(b"a\nb\"\\c!");
        let n = sanitize_comm(&raw, &mut out);
        assert_eq!(&out[..n], b"a?b??c!");
    }
}
