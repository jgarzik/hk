//! Exec-time signal state teardown (Linux `fs/exec.c`: `unshare_sighand`,
//! `flush_signal_handlers`, `begin_new_exec`).

use alloc::sync::Arc;

use crate::task::tasklist::TASKLIST;
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;

use super::{AltStack, SigGuard, SigHand, get_task_sighand, with_task_sig_group};

/// What an exec does to the caller's signals (Linux begin_new_exec):
/// a handler table shared with another process (CLONE_SIGHAND) is
/// copied first (unshare_sighand: ENOMEM), then caught signals go back
/// to SIG_DFL (flush_signal_handlers; ignored ones stay ignored), the
/// alternate stack is forgotten (sas_ss_sp and sas_ss_size 0, its
/// flags kept), and the process's
/// timer_create timers are deleted with their queued signals
/// (posixtimer_exec). Blocked and pending signals stay. The caller is
/// its process's only thread (after de_thread).
pub fn exec_signals() -> Result<(), KernelError> {
    let me = crate::task::current::current();
    let Some(old) = get_task_sighand(&me) else {
        return Ok(());
    };
    // Shared with another task (Linux unshare_sighand: sighand->count
    // above one)
    let shared = *old.users.access(&TASKLIST.read()) > 1;
    if shared {
        // Allocated before the locks (Linux unshare_sighand:
        // kmem_cache_alloc, then the actions copied under the old
        // siglock)
        let mut new = try_arc(SigHand::new())?;
        // The old reference goes after TASKLIST
        // Under TASKLIST's write lock and the old table's siglock
        // (Linux unshare_sighand)
        let mut table = TASKLIST.write();
        if table.view(&me).is_some()
            && let Some(prev) = me.sighand.get_protected(&table)
        {
            let mut g = SigGuard::lock(&prev);
            // Not shared yet: its actions are written without its lock
            Arc::get_mut(&mut new)
                .expect("a new table is unshared")
                .siglock
                .get_mut()
                .clone_from_slice(&g);
            new.get(&mut table);
            // Its group's list (the caller alone, after de_thread) is
            // the new table's from now on
            if let Some(s) = me.signal() {
                s.set_owner(&mut table, &mut g, &new);
            }
            // Its own state follows its table (Linux: task fields under
            // whichever siglock me->sighand names)
            me.sig.set_owner(&mut g, &new);
            prev.leave(&me, Some(new), &mut table, &g);
            drop(g);
            drop(table);
            drop(prev);
        }
    }
    if let Some(h) = get_task_sighand(&me) {
        h.flush_handlers();
    }
    if let Some(sig) = me.signal() {
        crate::time::posix_timer::exec_timers(sig);
    }
    let _gone = with_task_sig_group(&me, |s, group| {
        // No stack, its flags kept (Linux begin_new_exec zeroes
        // sas_ss_sp and sas_ss_size only)
        s.altstack = AltStack {
            ss_sp: 0,
            ss_size: 0,
            ..s.altstack
        };
        let shared = group.map(|p| p.flush_timers());
        (s.pending.flush_timers(), shared)
    });
    Ok(())
}
