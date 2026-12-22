//! Carrier changes put into effect (Linux net/core/link_watch.c)
//!
//! A driver reports its carrier from any context (`netif_carrier_on/off`).
//! What follows needs RTNL and may sleep, so the device is queued here
//! and a work item handles it: its operational state, then, if it is up,
//! NETDEV_CHANGE (nexthop objects, ARP entries) and RTM_NEWLINK. Events
//! are handled at most once a second, so that a flapping link cannot
//! flood the netlink sockets, except urgent ones (a device whose carrier
//! comes back, one stacked on another).
//!
//! `LW_EVENTS` is a leaf: the devices on it are referenced, and taken off
//! before they are handled. An unregistered device is taken off by the
//! todo wait (`clean_dev`, Linux netdev_run_todo), which its
//! reference would otherwise block.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::net::device::{LinkWatchList, NetDevice, flags};
use crate::net::inet::devconf::{self, ci};
use crate::net::rtnl::{self, RtnlGuard};
use crate::sync::IrqSpinlock;
use crate::task::percpu::{TICK_MS, get_ticks};
use crate::task::workqueue::{DelayedWork, SYSTEM_WQ};
use crate::util::list::ArcList;

/// Devices with a carrier change to handle (Linux lweventlist)
static LW_EVENTS: IrqSpinlock<ArcList<LinkWatchList>> = IrqSpinlock::new(ArcList::new());
/// Linux linkwatch_work; made by `init`, so that queueing it allocates
/// nothing
static WORK: spin::Once<Arc<IrqSpinlock<DelayedWork>>> = spin::Once::new();
/// The work is queued to run at once (Linux LW_URGENT)
static URGENT: AtomicBool = AtomicBool::new(false);
/// Tick from which events that are not urgent are handled (Linux
/// linkwatch_nextevent); written under RTNL
static NEXT_EVENT: AtomicU64 = AtomicU64::new(0);

const HZ: u64 = 1000 / TICK_MS;

/// Devices handled in one run (Linux MAX_DO_DEV_PER_LOOP), twice as many
/// when only urgent ones are
const MAX_DO_DEV: usize = 100;

/// Make the work item (boot, before the first device is registered)
pub fn init() {
    WORK.call_once(|| {
        crate::util::kalloc::arc_nofail(IrqSpinlock::new(DelayedWork::new(linkwatch_event)))
    });
}

/// Handled without waiting for the next second (Linux
/// linkwatch_urgent_event)
fn urgent_event(dev: &NetDevice) -> bool {
    dev.netif_running() && (dev.iflink() != dev.ifindex() || (dev.carrier_ok() && !dev.tx_active()))
}

/// `dev`'s carrier changed (Linux linkwatch_fire_event); any context,
/// allocates nothing
pub fn fire_event(dev: &Arc<NetDevice>) {
    let urgent = urgent_event(dev);
    if !dev.linkwatch_pending.swap(true, Ordering::SeqCst) {
        let mut l = LW_EVENTS.lock();
        if !dev.link_watch_list.is_linked() {
            l.push_back(Arc::clone(dev));
        }
    } else if !urgent {
        return;
    }
    schedule_work(urgent);
}

/// Linux linkwatch_schedule_work
fn schedule_work(urgent: bool) {
    if URGENT.load(Ordering::SeqCst) || (urgent && URGENT.swap(true, Ordering::SeqCst)) {
        return;
    }
    let Some(w) = WORK.get() else { return };
    if urgent {
        SYSTEM_WQ.mod_delayed_work(w, 0);
    } else {
        // An armed timer is left as it is
        let delay = NEXT_EVENT
            .load(Ordering::Relaxed)
            .saturating_sub(get_ticks());
        SYSTEM_WQ.queue_delayed_work(Arc::clone(w), delay);
    }
}

fn linkwatch_event() {
    let r = rtnl::lock();
    run_queue(&r, get_ticks() < NEXT_EVENT.load(Ordering::Relaxed));
}

/// Handle the devices queued so far, only the urgent ones if
/// `urgent_only`; the others are queued again (Linux
/// __linkwatch_run_queue)
pub fn run_queue(rtnl: &RtnlGuard, urgent_only: bool) {
    let mut budget = MAX_DO_DEV;
    if urgent_only {
        budget += MAX_DO_DEV;
    } else {
        NEXT_EVENT.store(get_ticks() + HZ, Ordering::Relaxed);
    }
    URGENT.store(false, Ordering::SeqCst);
    let queued = LW_EVENTS.lock().len();
    for _ in 0..queued {
        let Some(dev) = LW_EVENTS.lock().pop_front() else {
            break;
        };
        if budget == 0 || (urgent_only && !urgent_event(&dev)) {
            requeue(dev);
            continue;
        }
        do_dev(rtnl, &dev);
        budget -= 1;
    }
    let left = !LW_EVENTS.lock().is_empty();
    if left {
        schedule_work(false);
    }
}

fn requeue(dev: Arc<NetDevice>) {
    let mut l = LW_EVENTS.lock();
    if !dev.link_watch_list.is_linked() {
        l.push_back(dev);
    }
}

/// Take `dev` off the queue; true if it was on it (Linux
/// linkwatch_clean_dev)
pub fn clean_dev(dev: &Arc<NetDevice>) -> bool {
    let queued = {
        let mut l = LW_EVENTS.lock();
        l.remove_first(|d| core::ptr::eq(d, Arc::as_ptr(dev)))
    };
    queued.is_some()
}

/// Put a carrier change of `dev` still queued into effect now, so that
/// its state can be reported (Linux linkwatch_sync_dev)
pub fn sync_dev(rtnl: &RtnlGuard, dev: &Arc<NetDevice>) {
    if clean_dev(dev) {
        do_dev(rtnl, dev);
    }
}

/// Linux linkwatch_do_dev
fn do_dev(rtnl: &RtnlGuard, dev: &Arc<NetDevice>) {
    // From here on a change is a new event; the carrier is read after
    dev.linkwatch_pending.store(false, Ordering::SeqCst);
    dev.rfc2863_policy(rtnl);
    if dev.is_up() {
        // Linux dev_activate, dev_deactivate
        dev.set_tx_active(dev.carrier_ok());
        state_change(rtnl, dev);
    }
}

/// The carrier of a device that is up changed: NETDEV_CHANGE, then
/// RTM_NEWLINK (Linux netif_state_change)
fn state_change(rtnl: &RtnlGuard, dev: &Arc<NetDevice>) {
    let Some(net) = dev.net() else { return };
    // Linux arp_netdev_event / ndisc_netdev_event
    if !dev.carrier_ok() && devconf::andconf(&net, &dev.in_dev().cnf, ci::ARP_EVICT_NOCARRIER) {
        crate::net::inet::arp::arp_tbl().carrier_down(dev);
    }
    if !dev.carrier_ok()
        && dev
            .in6_dev()
            .cnf
            .get(crate::net::inet6::devconf::ci::NDISC_EVICT_NOCARRIER)
            != 0
        && let Some(tbl6) = crate::net::inet6::ndisc::nd_tbl_get()
    {
        tbl6.carrier_down(dev);
    }
    // Linux nh_netdev_event
    if dev.get_flags() & (flags::IFF_RUNNING | flags::IFF_LOWER_UP) == 0 {
        crate::net::inet::nexthop::nexthop_flush_dev(rtnl, &net, dev, false);
    }
    crate::net::netlink::rtnetlink::notify_link(&net, dev, 0);
}
