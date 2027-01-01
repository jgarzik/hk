//! Process control syscalls (`prctl`, `personality`)

use self::prctl_ops::{
    PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, PR_CAP_AMBIENT_IS_SET, PR_CAP_AMBIENT_LOWER,
    PR_CAP_AMBIENT_RAISE, PR_CAPBSET_DROP, PR_CAPBSET_READ, PR_GET_CHILD_SUBREAPER,
    PR_GET_DUMPABLE, PR_GET_IO_FLUSHER, PR_GET_KEEPCAPS, PR_GET_NAME, PR_GET_NO_NEW_PRIVS,
    PR_GET_PDEATHSIG, PR_GET_SECCOMP, PR_GET_SECUREBITS, PR_GET_THP_DISABLE, PR_GET_TIMERSLACK,
    PR_GET_TSC, PR_SET_CHILD_SUBREAPER, PR_SET_DUMPABLE, PR_SET_IO_FLUSHER, PR_SET_KEEPCAPS,
    PR_SET_NAME, PR_SET_NO_NEW_PRIVS, PR_SET_PDEATHSIG, PR_SET_SECCOMP, PR_SET_SECUREBITS,
    PR_SET_THP_DISABLE, PR_SET_TIMERSLACK, PR_SET_TSC, PR_TSC_ENABLE, PR_TSC_SIGSEGV,
};
use crate::uaccess::UserPtr;
use crate::util::error::{KernelError, KernelResult};

/// prctl operation codes
pub(super) mod prctl_ops {
    /// Set parent death signal
    pub const PR_SET_PDEATHSIG: i32 = 1;
    /// Get parent death signal
    pub const PR_GET_PDEATHSIG: i32 = 2;
    /// Get dumpable flag
    pub const PR_GET_DUMPABLE: i32 = 3;
    /// Set dumpable flag
    pub const PR_SET_DUMPABLE: i32 = 4;
    /// Get keep capabilities flag
    pub const PR_GET_KEEPCAPS: i32 = 7;
    /// Set keep capabilities flag
    pub const PR_SET_KEEPCAPS: i32 = 8;
    /// Set process name (comm)
    pub const PR_SET_NAME: i32 = 15;
    /// Get process name (comm)
    pub const PR_GET_NAME: i32 = 16;
    /// Get seccomp mode
    pub const PR_GET_SECCOMP: i32 = 21;
    /// Set seccomp mode
    pub const PR_SET_SECCOMP: i32 = 22;
    /// Check if capability is in bounding set
    pub const PR_CAPBSET_READ: i32 = 23;
    /// Drop capability from bounding set
    pub const PR_CAPBSET_DROP: i32 = 24;
    /// Get TSC (timestamp counter) mode (x86-64 only)
    pub const PR_GET_TSC: i32 = 25;
    /// Set TSC mode (x86-64 only)
    pub const PR_SET_TSC: i32 = 26;
    /// Get capability securebits
    pub const PR_GET_SECUREBITS: i32 = 27;
    /// Set capability securebits
    pub const PR_SET_SECUREBITS: i32 = 28;
    /// Set timer slack value (nanoseconds)
    pub const PR_SET_TIMERSLACK: i32 = 29;
    /// Get timer slack value (nanoseconds)
    pub const PR_GET_TIMERSLACK: i32 = 30;
    /// Set child subreaper flag
    pub const PR_SET_CHILD_SUBREAPER: i32 = 36;
    /// Get child subreaper flag
    pub const PR_GET_CHILD_SUBREAPER: i32 = 37;
    /// Disable privilege escalation via setuid/setgid (irreversible)
    pub const PR_SET_NO_NEW_PRIVS: i32 = 38;
    /// Get no_new_privs flag
    pub const PR_GET_NO_NEW_PRIVS: i32 = 39;
    /// Disable transparent huge pages for this process
    pub const PR_SET_THP_DISABLE: i32 = 41;
    /// Get THP disable flag
    pub const PR_GET_THP_DISABLE: i32 = 42;
    /// Manipulate ambient capability set
    pub const PR_CAP_AMBIENT: i32 = 47;
    /// Check if capability is in ambient set
    pub const PR_CAP_AMBIENT_IS_SET: u64 = 1;
    /// Raise capability in ambient set
    pub const PR_CAP_AMBIENT_RAISE: u64 = 2;
    /// Lower capability in ambient set
    pub const PR_CAP_AMBIENT_LOWER: u64 = 3;
    /// Clear all ambient capabilities
    pub const PR_CAP_AMBIENT_CLEAR_ALL: u64 = 4;
    /// Mark the task an I/O flusher (PF_MEMALLOC_NOIO | PF_LOCAL_THROTTLE)
    pub const PR_SET_IO_FLUSHER: i32 = 57;
    /// Get the I/O flusher mark
    pub const PR_GET_IO_FLUSHER: i32 = 58;

    /// TSC mode: allow RDTSC instruction
    pub const PR_TSC_ENABLE: i32 = 1;
    /// TSC mode: SIGSEGV on RDTSC instruction
    pub const PR_TSC_SIGSEGV: i32 = 2;
}

/// Default timer slack in nanoseconds (Linux TASK_TIMER_SLACK: 50 us)
pub(super) const DEFAULT_TIMER_SLACK_NS: u64 = 50_000;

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
    let me = super::current::current();
    let int_ptr = UserPtr::<i32>::new(arg2);

    match option {
        PR_SET_PDEATHSIG => {
            let sig = crate::signal::valid_signal(arg2).ok_or(KernelError::InvalidArgument)?;
            me.set_pdeath_signal(sig);
            Ok(0)
        }
        PR_GET_PDEATHSIG => {
            let sig = me.pdeath_signal();
            int_ptr.write(&sig.map_or(0, i32::from))?;
            Ok(0)
        }
        PR_SET_NAME => {
            let name = read_comm(arg2)?;
            me.task_lock().set_comm(name);
            Ok(0)
        }
        PR_GET_NAME => {
            let name = me.comm();
            crate::uaccess::copy_to_user(arg2, &name)?;
            Ok(0)
        }
        PR_SET_DUMPABLE | PR_GET_DUMPABLE => prctl_dumpable(option, arg2),
        PR_SET_NO_NEW_PRIVS => {
            if arg2 != 1 || arg3 != 0 || arg4 != 0 || arg5 != 0 {
                return Err(KernelError::InvalidArgument);
            }
            me.set_no_new_privs();
            Ok(0)
        }
        PR_GET_NO_NEW_PRIVS => {
            if arg2 != 0 || arg3 != 0 || arg4 != 0 || arg5 != 0 {
                return Err(KernelError::InvalidArgument);
            }
            Ok(i64::from(me.no_new_privs()))
        }
        PR_SET_TIMERSLACK => {
            let slack = if arg2 == 0 {
                DEFAULT_TIMER_SLACK_NS
            } else {
                arg2
            };
            me.set_timer_slack_ns(slack);
            Ok(0)
        }
        PR_GET_TIMERSLACK => Ok(me.timer_slack_ns() as i64),
        PR_GET_SECCOMP => Ok(crate::seccomp::prctl_get_seccomp()),
        PR_SET_SECCOMP => crate::seccomp::prctl_set_seccomp(arg2, UserPtr::new(arg3)),
        PR_CAPBSET_READ | PR_CAPBSET_DROP | PR_GET_SECUREBITS | PR_SET_SECUREBITS
        | PR_GET_KEEPCAPS | PR_SET_KEEPCAPS | PR_CAP_AMBIENT => {
            cap_prctl(option, arg2, arg3, arg4, arg5)
        }
        PR_SET_CHILD_SUBREAPER | PR_GET_CHILD_SUBREAPER => prctl_subreaper(option, arg2, int_ptr),
        PR_GET_TSC | PR_SET_TSC if crate::arch::uapi::TSC_CTL => {
            prctl_tsc(&me, option, arg2, int_ptr)
        }
        PR_SET_THP_DISABLE => {
            if arg3 != 0 || arg4 != 0 || arg5 != 0 {
                return Err(KernelError::InvalidArgument);
            }
            me.set_thp_disable(arg2 != 0);
            Ok(0)
        }
        PR_GET_THP_DISABLE => {
            if arg2 != 0 || arg3 != 0 || arg4 != 0 || arg5 != 0 {
                return Err(KernelError::InvalidArgument);
            }
            Ok(i64::from(me.thp_disable()))
        }
        PR_SET_IO_FLUSHER | PR_GET_IO_FLUSHER => io_flusher(option, arg2, arg3 | arg4 | arg5),
        _ => {
            crate::trace::compat::cmd("prctl", option);
            Err(KernelError::InvalidArgument)
        }
    }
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
    let cur = crate::task::current::current();
    let sig = cur.signal().ok_or(KernelError::NoProcess)?;
    if option == PR_SET_CHILD_SUBREAPER {
        sig.set_subreaper(arg2 != 0);
    } else {
        let is_subreaper = sig.subreaper();
        int_ptr.write(&i32::from(is_subreaper))?;
    }
    Ok(0)
}

fn prctl_tsc(
    me: &super::current::Cur,
    option: i32,
    arg2: u64,
    int_ptr: UserPtr<i32>,
) -> KernelResult<i64> {
    if option == PR_GET_TSC {
        let mode = me.with_private(|p| p.tsc_mode);
        int_ptr.write(&i32::from(mode))?;
        return Ok(0);
    }
    let mode = arg2 as i32;
    if mode != PR_TSC_ENABLE && mode != PR_TSC_SIGSEGV {
        return Err(KernelError::InvalidArgument);
    }
    me.with_private_mut(|p| p.tsc_mode = mode as u8);
    crate::arch::set_tsc_mode(mode == PR_TSC_SIGSEGV);
    Ok(0)
}

/// Capability prctls (Linux `security/commoncap.c` `cap_task_prctl`):
/// `PR_CAPBSET_READ`/`DROP`, `PR_GET`/`SET_SECUREBITS`,
/// `PR_GET`/`SET_KEEPCAPS`, and `PR_CAP_AMBIENT`.
fn cap_prctl(option: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> KernelResult<i64> {
    use crate::task::Cap;
    use crate::task::securebits::{
        SECBIT_KEEP_CAPS, SECBIT_KEEP_CAPS_LOCKED, SECBIT_NO_CAP_AMBIENT_RAISE, SECURE_ALL_BITS,
        SECURE_ALL_LOCKS,
    };
    let valid_cap = |c: u64| u32::try_from(c).ok().and_then(Cap::from_u32);

    match option {
        PR_CAPBSET_READ => {
            let cap = valid_cap(arg2).ok_or(KernelError::InvalidArgument)?;
            Ok(i64::from(super::with_current_cred(|c| c.cap_bset.has(cap))))
        }
        PR_CAPBSET_DROP => {
            if !super::capable(super::CAP_SETPCAP) {
                return Err(KernelError::NotPermitted);
            }
            let cap = valid_cap(arg2).ok_or(KernelError::InvalidArgument)?;
            let mut new = super::prepare_creds()?;
            new.cap_bset.drop(cap);
            super::commit_creds(new);
            Ok(0)
        }
        PR_GET_SECUREBITS => Ok(i64::from(super::with_current_cred(|c| c.securebits))),
        PR_SET_SECUREBITS => {
            let allowed = u64::from(SECURE_ALL_LOCKS | SECURE_ALL_BITS);
            if arg2 & !allowed != 0 {
                return Err(KernelError::NotPermitted);
            }
            let req = arg2 as u32;
            let old_bits = super::with_current_cred(|c| c.securebits);
            let locked_changed = (((old_bits & SECURE_ALL_LOCKS) >> 1) & (old_bits ^ req)) != 0;
            let unlock_attempt = (old_bits & SECURE_ALL_LOCKS & !req) != 0;
            if locked_changed || unlock_attempt || !super::capable(super::CAP_SETPCAP) {
                return Err(KernelError::NotPermitted);
            }
            let mut new = super::prepare_creds()?;
            new.securebits = req;
            super::commit_creds(new);
            Ok(0)
        }
        PR_GET_KEEPCAPS => Ok(i64::from(super::with_current_cred(|c| {
            c.securebits & SECBIT_KEEP_CAPS != 0
        }))),
        PR_SET_KEEPCAPS => {
            if arg2 > 1 {
                return Err(KernelError::InvalidArgument);
            }
            if super::with_current_cred(|c| c.securebits & SECBIT_KEEP_CAPS_LOCKED != 0) {
                return Err(KernelError::NotPermitted);
            }
            let mut new = super::prepare_creds()?;
            if arg2 != 0 {
                new.securebits |= SECBIT_KEEP_CAPS;
            } else {
                new.securebits &= !SECBIT_KEEP_CAPS;
            }
            super::commit_creds(new);
            Ok(0)
        }
        PR_CAP_AMBIENT => {
            if arg2 == PR_CAP_AMBIENT_CLEAR_ALL {
                if arg3 | arg4 | arg5 != 0 {
                    return Err(KernelError::InvalidArgument);
                }
                let mut new = super::prepare_creds()?;
                new.cap_ambient = super::CAP_EMPTY_SET;
                super::commit_creds(new);
                return Ok(0);
            }
            let cap = valid_cap(arg3).ok_or(KernelError::InvalidArgument)?;
            if arg4 | arg5 != 0 {
                return Err(KernelError::InvalidArgument);
            }
            match arg2 {
                PR_CAP_AMBIENT_IS_SET => Ok(i64::from(super::with_current_cred(|c| {
                    c.cap_ambient.has(cap)
                }))),
                PR_CAP_AMBIENT_RAISE => {
                    let allowed = super::with_current_cred(|c| {
                        c.cap_permitted.has(cap)
                            && c.cap_inheritable.has(cap)
                            && c.securebits & SECBIT_NO_CAP_AMBIENT_RAISE == 0
                    });
                    if !allowed {
                        return Err(KernelError::NotPermitted);
                    }
                    let mut new = super::prepare_creds()?;
                    new.cap_ambient.raise(cap);
                    super::commit_creds(new);
                    Ok(0)
                }
                PR_CAP_AMBIENT_LOWER => {
                    let mut new = super::prepare_creds()?;
                    new.cap_ambient.drop(cap);
                    super::commit_creds(new);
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

// personality syscall - Process execution domain

/// sys_personality - set the process execution domain; returns the
/// previous value. 0xFFFFFFFF only queries it.
pub fn sys_personality(personality: u32) -> i64 {
    let old = super::current::get_current_personality();
    if personality == 0xFFFFFFFF {
        return i64::from(old);
    }
    super::current::set_current_personality(personality);

    i64::from(old)
}
