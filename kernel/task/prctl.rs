//! Process control syscalls (`prctl`, `personality`)

use crate::uaccess::UserPtr;
use crate::util::error::{KernelError, KernelResult};
use crate::util::kalloc::try_arc;

use crate::task::prctl_ops::{
    PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, PR_CAP_AMBIENT_IS_SET, PR_CAP_AMBIENT_LOWER,
    PR_CAP_AMBIENT_RAISE, PR_CAPBSET_DROP, PR_CAPBSET_READ, PR_GET_CHILD_SUBREAPER,
    PR_GET_DUMPABLE, PR_GET_IO_FLUSHER, PR_GET_KEEPCAPS, PR_GET_NAME, PR_GET_NO_NEW_PRIVS,
    PR_GET_PDEATHSIG, PR_GET_SECCOMP, PR_GET_SECUREBITS, PR_GET_THP_DISABLE, PR_GET_TIMERSLACK,
    PR_GET_TSC, PR_SET_CHILD_SUBREAPER, PR_SET_DUMPABLE, PR_SET_IO_FLUSHER, PR_SET_KEEPCAPS,
    PR_SET_NAME, PR_SET_NO_NEW_PRIVS, PR_SET_PDEATHSIG, PR_SET_SECCOMP, PR_SET_SECUREBITS,
    PR_SET_THP_DISABLE, PR_SET_TIMERSLACK, PR_SET_TSC, PR_TSC_ENABLE, PR_TSC_SIGSEGV,
};

/// sys_prctl - Process/thread control operations
///
/// Provides various process/thread control operations. Unlike arch_prctl,
/// this syscall is portable across architectures.
///
/// Supported operations:
/// - PR_SET_PDEATHSIG (1): Set parent death signal (arg2 = signal, 0 to disable)
/// - PR_GET_PDEATHSIG (2): Get parent death signal (arg2 = int* for result)
/// - PR_SET_DUMPABLE (4): Set core dump flag (arg2 = 0, 1, or 2)
/// - PR_GET_DUMPABLE (3): Get core dump flag (returns value)
/// - PR_SET_KEEPCAPS (8): Keep capabilities across setuid (arg2 = 0 or 1)
/// - PR_GET_KEEPCAPS (7): Get keep_caps flag (returns 0 or 1)
/// - PR_SET_NAME (15): Set thread name (16-byte max, arg2 = char*)
/// - PR_GET_NAME (16): Get thread name (arg2 = char* buffer)
/// - PR_SET_TIMERSLACK (29): Set timer slack (arg2 = nanoseconds)
/// - PR_GET_TIMERSLACK (30): Get timer slack (returns nanoseconds)
/// - PR_SET_CHILD_SUBREAPER (36): Make process a subreaper (arg2 = 0 or 1)
/// - PR_GET_CHILD_SUBREAPER (37): Get subreaper flag (arg2 = int* for result)
/// - PR_SET_NO_NEW_PRIVS (38): Disable privilege escalation (arg2 = 1, irreversible)
/// - PR_GET_NO_NEW_PRIVS (39): Get no_new_privs flag (returns 0 or 1)
/// - PR_SET_IO_FLUSHER (57) / PR_GET_IO_FLUSHER (58): the I/O flusher
///   mark (CAP_SYS_RESOURCE)
///
/// Returns 0 on success, or the value for GET operations. arg2 is a
/// number or a user pointer, by option.
pub fn sys_prctl(option: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> KernelResult<i64> {
    use crate::task::current::current_tid;

    let tid = current_tid();
    let int_ptr = UserPtr::<i32>::new(arg2);

    match option {
        PR_SET_PDEATHSIG => {
            let sig = crate::signal::valid_signal(arg2).ok_or(KernelError::InvalidArgument)?;
            prctl_task_write(tid, |t| t.pdeath_signal = sig)
        }
        PR_GET_PDEATHSIG => {
            let sig = prctl_task_read(tid, |t| t.pdeath_signal)?;
            int_ptr.write(&sig.map_or(0, i32::from))?;
            Ok(0)
        }
        PR_SET_NAME => {
            let name = read_comm(arg2)?;
            super::current::current().task_lock().set_comm(name);
            Ok(0)
        }
        PR_GET_NAME => {
            let name = super::current::current().comm();
            crate::uaccess::copy_to_user(arg2, &name)?;
            Ok(0)
        }
        PR_SET_DUMPABLE | PR_GET_DUMPABLE => prctl_dumpable(option, arg2),
        PR_SET_NO_NEW_PRIVS => {
            if arg2 != 1 || arg3 != 0 || arg4 != 0 || arg5 != 0 {
                return Err(KernelError::InvalidArgument);
            }
            prctl_task_write(tid, |t| t.prctl.no_new_privs = true)
        }
        PR_GET_NO_NEW_PRIVS => {
            if arg2 != 0 || arg3 != 0 || arg4 != 0 || arg5 != 0 {
                return Err(KernelError::InvalidArgument);
            }
            prctl_task_read(tid, |t| i64::from(t.prctl.no_new_privs))
        }
        PR_SET_TIMERSLACK => {
            let slack = if arg2 == 0 { 50_000 } else { arg2 };
            prctl_task_write(tid, |t| t.prctl.timer_slack_ns = slack)
        }
        PR_GET_TIMERSLACK => prctl_task_read(tid, |t| t.prctl.timer_slack_ns as i64),
        PR_GET_SECCOMP => Ok(crate::seccomp::prctl_get_seccomp()),
        PR_SET_SECCOMP => crate::seccomp::prctl_set_seccomp(arg2, UserPtr::new(arg3)),
        PR_CAPBSET_READ | PR_CAPBSET_DROP | PR_GET_SECUREBITS | PR_SET_SECUREBITS
        | PR_GET_KEEPCAPS | PR_SET_KEEPCAPS | PR_CAP_AMBIENT => {
            cap_prctl(option, arg2, arg3, arg4, arg5)
        }
        PR_SET_CHILD_SUBREAPER | PR_GET_CHILD_SUBREAPER => prctl_subreaper(option, arg2, int_ptr),
        PR_GET_TSC | PR_SET_TSC if crate::arch::uapi::TSC_CTL => {
            prctl_tsc(tid, option, arg2, int_ptr)
        }
        PR_SET_THP_DISABLE => {
            if arg3 != 0 || arg4 != 0 || arg5 != 0 {
                return Err(KernelError::InvalidArgument);
            }
            prctl_task_write(tid, |t| t.prctl.thp_disable = arg2 != 0)
        }
        PR_GET_THP_DISABLE => {
            if arg2 != 0 || arg3 != 0 || arg4 != 0 || arg5 != 0 {
                return Err(KernelError::InvalidArgument);
            }
            prctl_task_read(tid, |t| i64::from(t.prctl.thp_disable))
        }
        PR_SET_IO_FLUSHER | PR_GET_IO_FLUSHER => io_flusher(option, arg2, arg3 | arg4 | arg5),
        _ => {
            crate::trace::compat::cmd("prctl", option);
            Err(KernelError::InvalidArgument)
        }
    }
}

fn prctl_task_read<R>(
    tid: super::Tid,
    f: impl FnOnce(&super::tasklist::TaskView<'_>) -> R,
) -> KernelResult<R> {
    let table = crate::task::tasklist::TASKLIST.read();
    let task = table.get(tid).ok_or(KernelError::NoProcess)?;
    Ok(f(&task))
}

fn prctl_task_write(
    tid: super::Tid,
    f: impl FnOnce(&mut super::tasklist::TaskViewMut<'_>),
) -> KernelResult<i64> {
    let mut table = crate::task::tasklist::TASKLIST.write();
    let mut task = table.get_mut(tid).ok_or(KernelError::NoProcess)?;
    f(&mut task);
    Ok(0)
}

fn prctl_dumpable(option: i32, arg2: u64) -> KernelResult<i64> {
    use crate::task::dumpable::{SUID_DUMP_DISABLE, SUID_DUMP_USER};
    let mm = crate::task::current::current()
        .mm()
        .ok_or(KernelError::NoProcess)?;
    if option == PR_GET_DUMPABLE {
        return Ok(i64::from(mm.dumpable()));
    }
    if arg2 != u64::from(SUID_DUMP_DISABLE) && arg2 != u64::from(SUID_DUMP_USER) {
        return Err(KernelError::InvalidArgument);
    }
    mm.set_dumpable(arg2 as u8);
    Ok(0)
}

fn prctl_subreaper(option: i32, arg2: u64, int_ptr: UserPtr<i32>) -> KernelResult<i64> {
    use crate::task::tasklist::TASKLIST;
    let sig = crate::signal::get_task_signal_struct(&crate::task::current::current())
        .ok_or(KernelError::NoProcess)?;
    if option == PR_SET_CHILD_SUBREAPER {
        sig.set_subreaper(&mut TASKLIST.write(), arg2 != 0);
    } else {
        let is_subreaper = sig.subreaper(&TASKLIST.read());
        int_ptr.write(&i32::from(is_subreaper))?;
    }
    Ok(0)
}

fn prctl_tsc(tid: super::Tid, option: i32, arg2: u64, int_ptr: UserPtr<i32>) -> KernelResult<i64> {
    if option == PR_GET_TSC {
        let mode = prctl_task_read(tid, |t| t.prctl.tsc_mode)?;
        int_ptr.write(&i32::from(mode))?;
        return Ok(0);
    }
    let mode = arg2 as i32;
    if mode != PR_TSC_ENABLE && mode != PR_TSC_SIGSEGV {
        return Err(KernelError::InvalidArgument);
    }
    // Stored only; CR4.TSD switching on context switch is not yet implemented
    // (see BUGS.md).
    prctl_task_write(tid, |t| t.prctl.tsc_mode = mode as u8)
}

/// Capability prctls (Linux `security/commoncap.c` `cap_task_prctl`):
/// `PR_CAPBSET_READ`/`DROP`, `PR_GET`/`SET_SECUREBITS`,
/// `PR_GET`/`SET_KEEPCAPS`, and `PR_CAP_AMBIENT`.
fn cap_prctl(option: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> KernelResult<i64> {
    use crate::task::securebits::{
        SECBIT_KEEP_CAPS, SECBIT_KEEP_CAPS_LOCKED, SECBIT_NO_CAP_AMBIENT_RAISE, SECURE_ALL_BITS,
        SECURE_ALL_LOCKS,
    };
    let old = super::current_cred();
    let valid_cap = |c: u64| u32::try_from(c).ok().filter(|&n| super::cap_valid(n));

    match option {
        PR_CAPBSET_READ => {
            let cap = valid_cap(arg2).ok_or(KernelError::InvalidArgument)?;
            Ok(i64::from(old.cap_bset.has(cap)))
        }
        PR_CAPBSET_DROP => {
            if !super::capable(super::CAP_SETPCAP) {
                return Err(KernelError::NotPermitted);
            }
            let cap = valid_cap(arg2).ok_or(KernelError::InvalidArgument)?;
            let mut new = old;
            new.cap_bset.drop(cap);
            super::commit_creds(try_arc(new)?);
            Ok(0)
        }
        PR_GET_SECUREBITS => Ok(i64::from(old.securebits)),
        PR_SET_SECUREBITS => {
            let allowed = u64::from(SECURE_ALL_LOCKS | SECURE_ALL_BITS);
            if arg2 & !allowed != 0 {
                return Err(KernelError::NotPermitted);
            }
            let req = arg2 as u32;
            let locked_changed =
                (((old.securebits & SECURE_ALL_LOCKS) >> 1) & (old.securebits ^ req)) != 0;
            let unlock_attempt = (old.securebits & SECURE_ALL_LOCKS & !req) != 0;
            if locked_changed || unlock_attempt || !super::capable(super::CAP_SETPCAP) {
                return Err(KernelError::NotPermitted);
            }
            let mut new = old;
            new.securebits = req;
            super::commit_creds(try_arc(new)?);
            Ok(0)
        }
        PR_GET_KEEPCAPS => Ok(i64::from(old.securebits & SECBIT_KEEP_CAPS != 0)),
        PR_SET_KEEPCAPS => {
            if arg2 > 1 {
                return Err(KernelError::InvalidArgument);
            }
            if old.securebits & SECBIT_KEEP_CAPS_LOCKED != 0 {
                return Err(KernelError::NotPermitted);
            }
            let mut new = old;
            if arg2 != 0 {
                new.securebits |= SECBIT_KEEP_CAPS;
            } else {
                new.securebits &= !SECBIT_KEEP_CAPS;
            }
            super::commit_creds(try_arc(new)?);
            Ok(0)
        }
        PR_CAP_AMBIENT => {
            if arg2 == PR_CAP_AMBIENT_CLEAR_ALL {
                if arg3 | arg4 | arg5 != 0 {
                    return Err(KernelError::InvalidArgument);
                }
                let mut new = old;
                new.cap_ambient = super::CAP_EMPTY_SET;
                super::commit_creds(try_arc(new)?);
                return Ok(0);
            }
            let cap = valid_cap(arg3).ok_or(KernelError::InvalidArgument)?;
            if arg4 | arg5 != 0 {
                return Err(KernelError::InvalidArgument);
            }
            match arg2 {
                PR_CAP_AMBIENT_IS_SET => Ok(i64::from(old.cap_ambient.has(cap))),
                PR_CAP_AMBIENT_RAISE => {
                    if !old.cap_permitted.has(cap)
                        || !old.cap_inheritable.has(cap)
                        || old.securebits & SECBIT_NO_CAP_AMBIENT_RAISE != 0
                    {
                        return Err(KernelError::NotPermitted);
                    }
                    let mut new = old;
                    new.cap_ambient.raise(cap);
                    super::commit_creds(try_arc(new)?);
                    Ok(0)
                }
                PR_CAP_AMBIENT_LOWER => {
                    let mut new = old;
                    new.cap_ambient.drop(cap);
                    super::commit_creds(try_arc(new)?);
                    Ok(0)
                }
                _ => Err(KernelError::InvalidArgument),
            }
        }
        _ => Err(KernelError::InvalidArgument),
    }
}

/// PR_SET_IO_FLUSHER / PR_GET_IO_FLUSHER (Linux prctl): the calling
/// thread's PF_MEMALLOC_NOIO | PF_LOCAL_THROTTLE; `rest` the other
/// arguments, which must be 0
fn io_flusher(option: i32, arg2: u64, rest: u64) -> KernelResult<i64> {
    use crate::task::pf::IO_FLUSHER;
    if !crate::task::capable(crate::task::CAP_SYS_RESOURCE) {
        return Err(KernelError::NotPermitted);
    }
    let me = crate::task::current::current();
    if option == PR_GET_IO_FLUSHER {
        if arg2 | rest != 0 {
            return Err(KernelError::InvalidArgument);
        }
        return Ok(i64::from(me.flags() & IO_FLUSHER == IO_FLUSHER));
    }
    match (arg2, rest) {
        (1, 0) => me.set_flag(IO_FLUSHER),
        (0, 0) => me.clear_flag(IO_FLUSHER),
        _ => return Err(KernelError::InvalidArgument),
    }
    Ok(0)
}

/// PR_SET_NAME's name: up to 16 bytes from `addr`, stopping at a NUL,
/// the last always NUL; EFAULT
fn read_comm(addr: u64) -> KernelResult<[u8; 16]> {
    let mut name = [0u8; 16];
    for (i, slot) in name.iter_mut().enumerate() {
        let p = UserPtr::<u8>::new(addr).offset(i);
        *slot = p.ok_or(KernelError::BadAddress)?.read()?;
        if *slot == 0 {
            break;
        }
    }
    name[15] = 0;
    Ok(name)
}

// =============================================================================
// personality syscall - Process execution domain
// =============================================================================

/// sys_personality - set process execution domain
///
/// The personality syscall controls various execution behaviors like
/// how the kernel reports certain system information. Used primarily
/// for running programs compiled for different ABIs.
///
/// # Arguments
/// * `personality` - New personality value, or 0xFFFFFFFF to query current
///
/// # Returns
/// * Previous personality value on success
///
/// # Linux ABI
/// If personality is 0xFFFFFFFF, returns current personality without changing it.
/// Otherwise, sets new personality and returns old value.
pub fn sys_personality(personality: u32) -> i64 {
    // Get current personality
    let old = super::current::get_current_personality();

    // If querying only, return current value
    if personality == 0xFFFFFFFF {
        return i64::from(old);
    }

    // Set new personality
    super::current::set_current_personality(personality);

    i64::from(old)
}
