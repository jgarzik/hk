//! RTNL: the network configuration lock (Linux `rtnl_mutex`, `rtnl_lock`,
//! `rtnl_unlock`).
//!
//! Every configuration change (link up/down and MTU, interface addresses,
//! routes) runs under RTNL, from netlink requests, SIOCS* ioctls or
//! kernel-internal configuration. Functions that require it take an
//! `&RtnlGuard`, so the requirement is checked at compile time. Device
//! lifecycle operations live in `net/core/dev.rs` (Linux `net/core/dev.c`).
//!
//! ## Locking
//!
//! `RTNL`: a sleeping `sync::Mutex<()>` (Linux `rtnl_mutex`), thread
//! context only, never taken from the receive path (softnet) or IRQ
//! context, and never while any spinlock is held. It is the OUTERMOST
//! network lock: RTNL -> device address lists -> FIB tables -> ARP ->
//! netlink socket queues. Holders may sleep (e.g. driver open/stop waiting
//! for NAPI) but never take a socket lock (`sk_lock`) and never wait for
//! packets. Read-only users (dumps, route lookups, /proc) do not take it.
//!
//! Releasing RTNL runs the unregistration todo list in `core/dev.rs`
//! (Linux `rtnl_unlock` -> `netdev_run_todo`): the devices unregistered
//! under that hold are waited for, with RTNL dropped, until only their
//! owner references them.

use crate::sync::{Mutex, MutexGuard};
use crate::util::error::KernelError;

static RTNL: Mutex<()> = Mutex::new(());

/// Proof that RTNL is held; dropping it releases RTNL and runs the
/// todo list (Linux `rtnl_unlock`).
pub struct RtnlGuard(Option<MutexGuard<'static, ()>>);

/// Take RTNL (Linux `rtnl_lock`).
pub fn lock() -> RtnlGuard {
    RtnlGuard(Some(RTNL.lock()))
}

/// Take RTNL, or give up for a signal (Linux `rtnl_lock_interruptible`).
pub fn lock_interruptible() -> Result<RtnlGuard, KernelError> {
    Ok(RtnlGuard(Some(RTNL.lock_interruptible()?)))
}

impl RtnlGuard {
    /// Release RTNL without running the todo list (Linux `__rtnl_unlock`).
    pub(super) fn unlock(mut self) {
        self.0 = None;
    }
}

impl Drop for RtnlGuard {
    /// Linux `rtnl_unlock` -> `netdev_run_todo`: the list is taken under
    /// RTNL, then RTNL is released and its devices are waited for.
    fn drop(&mut self) {
        let Some(g) = self.0.take() else { return };
        let todo = super::dev::take_todo();
        drop(g);
        if !todo.is_empty() {
            super::dev::netdev_run_todo(todo);
        }
    }
}
