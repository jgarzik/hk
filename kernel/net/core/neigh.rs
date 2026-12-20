//! Generic neighbour subsystem (Linux net/core/neighbour.c)
//!
//! A `NeighTable` (Linux struct neigh_table, one per address family for
//! every namespace: `arp::arp_tbl`) maps (device, protocol address) to a
//! link-layer address with the Linux NUD state machine. Protocols plug
//! in through `NeighOps` (bucket hash, solicit, transmit with a
//! resolved address, report an undeliverable packet): ARP is the first
//! user; IPv6 neighbour discovery adds a second table with 16-byte keys.
//!
//! The state machine itself (`NState`) is pure (time in ms is passed in)
//! and unit-tested; the table wraps it with entries, per-entry timers,
//! bounded queues of packets waiting for resolution (`arp_queue`,
//! unres_qlen_bytes) and garbage collection (`gc_thresh1/2/3`).
//!
//! ## Structure (Linux's)
//!
//! - The hash is an RCU-published `NeighHash` of `RcuHList` chains
//!   (Linux tbl->nht, hash_heads): lookups walk a chain under
//!   `rcu::read_lock` and take a reference, allocating nothing. It
//!   doubles once entries outnumber its buckets (neigh_hash_grow,
//!   GFP_ATOMIC under the table lock; on failure the old one stays);
//!   the old table is freed after a grace period.
//! - An entry is allocated before the table lock is taken (neigh_alloc,
//!   GFP_ATOMIC: it is created from the receive and output paths), then
//!   hashed, put on its device's list (`NetDevice.neighbours`, Linux
//!   dev->neighbours) and, unless exempt (PERMANENT, loopback), on the
//!   table's gc list. All three hold a reference; an entry referenced
//!   only by them is "unused" (Linux refcnt == 1).
//! - Each entry has its own timer (`ArcTimer`, Linux neigh->timer with
//!   neigh_hold per arm), armed and deleted under the entry's lock.
//! - A per-table delayed work (neigh_periodic_work, every
//!   BASE_REACHABLE/2) frees stale unused entries; neigh_alloc runs a
//!   forced GC over the gc list when the table passes gc_thresh2/3.
//! - Dumps and /proc/net/arp walk the table under RCU into
//!   preallocated buffers (`NlBuf`, `SeqBuf`).
//! - Proxy entries (`phash`, `net::pneigh`) and the queue of proxied
//!   requests waiting for proxy_delay (`proxy`, with its `Alarm`;
//!   Linux tbl->proxy_queue, proxy_timer, pneigh_enqueue).
//! - Each entry runs on its device's parameters (`NeighParms`, Linux
//!   n->parms; `NeighOps::parms`); the table's are the defaults new
//!   devices copy.
//! - State changes are announced to RTNLGRP_NEIGH under the entry's
//!   lock (Linux __neigh_notify, GFP_ATOMIC), and an entry leaving the
//!   table with RTM_DELNEIGH (neigh_cleanup_and_release); the messages
//!   are built in `neigh_nl`. Proxy entries are in `pneigh`.
//!
//! ## Locking (thread context only; see doc/LOCKING.md)
//!
//! `NeighTable.lock` (`TblLocked`, Linux tbl->lock) -> `Neighbour.inner`
//! (Linux neigh->lock) -> the timer base (an `ArcTimer` armed or deleted
//! under `inner`). The table lock serializes the hash chains, the gc
//! list and every device's list (their writers borrow `TblLocked`). No
//! packet is transmitted, solicited or reported under either lock:
//! state changes return actions that run after the unlock. Notifications
//! are queued under `inner` (-> `NlSock.rxq`, as Linux sends them under
//! neigh->lock).

use crate::util::kalloc::{try_arc_gfp, with_gfp};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{
    AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed,
};

use crate::mm::page_alloc::Gfp;
use crate::sync::rcu::{self, RcuArc, RcuHead, RcuReadGuard};
use crate::sync::spin::Mutex;
use crate::sync::{IrqSpinlock, UniqueOwner};
use crate::task::workqueue::{DelayedWork, SYSTEM_WQ};
use crate::time::timer::{Alarm, ArcTimer};
use crate::util::list::{Link, OwnedList, Owner};
use crate::util::rcuhlist::{HNode, RcuHList};
use crate::util::rculist::RcuRef;

use crate::net::device::NetDevice;
use crate::net::skb::{SkBuff, SkbHead};
use crate::util::error::KernelError;

/// NUD states (Linux include/uapi/linux/neighbour.h)
pub mod nud {
    pub const NONE: u8 = 0x00;
    pub const INCOMPLETE: u8 = 0x01;
    pub const REACHABLE: u8 = 0x02;
    pub const STALE: u8 = 0x04;
    pub const DELAY: u8 = 0x08;
    pub const PROBE: u8 = 0x10;
    pub const FAILED: u8 = 0x20;
    pub const NOARP: u8 = 0x40;
    pub const PERMANENT: u8 = 0x80;
    /// A usable link-layer address
    pub const VALID: u8 = PERMANENT | NOARP | REACHABLE | PROBE | STALE | DELAY;
    /// Known-good address
    pub const CONNECTED: u8 = PERMANENT | NOARP | REACHABLE;
    /// States with a running timer
    pub const IN_TIMER: u8 = INCOMPLETE | REACHABLE | DELAY | PROBE;
}

/// neigh_update flags (Linux NEIGH_UPDATE_F_*)
pub mod upd {
    /// Replace a different cached address
    pub const OVERRIDE: u32 = 1 << 0;
    /// Different address in a connected state: keep it, go STALE
    pub const WEAK_OVERRIDE: u32 = 1 << 1;
    /// What ISROUTER says replaces NTF_ROUTER
    pub const OVERRIDE_ISROUTER: u32 = 1 << 2;
    /// User-triggered (NTF_USE): only drops PERMANENT, then resolution
    /// is started by the caller
    pub const USE: u32 = 1 << 3;
    /// The table keeps it resolved (NTF_MANAGED); otherwise as USE
    pub const MANAGED: u32 = 1 << 4;
    pub const EXT_LEARNED: u32 = 1 << 5;
    pub const ISROUTER: u32 = 1 << 6;
    pub const EXT_VALIDATED: u32 = 1 << 8;
    /// Administrative change (netlink): may touch PERMANENT/NOARP
    pub const ADMIN: u32 = 1 << 31;
}

/// What an entry keeps of NTF_* (ndm_flags) and NTF_EXT_* (NDA_FLAGS_EXT,
/// from bit 8)
pub mod ntf {
    /// Told by a control plane: never collected
    pub const EXT_LEARNED: u32 = 0x10;
    pub const ROUTER: u32 = 0x80;
    /// Probed by the table to stay resolved
    pub const MANAGED: u32 = 1 << 8;
    /// Known good elsewhere: never collected, STALE when probes fail
    pub const EXT_VALIDATED: u32 = 4 << 8;
    /// Those that keep an entry off the gc list
    pub const NO_GC: u32 = EXT_LEARNED | EXT_VALIDATED;
}

/// Link-layer address (Ethernet; IPv6 over Ethernet uses the same)
pub type Lladdr = [u8; 6];
/// Protocol address (IPv4 uses the first 4 bytes)
pub type Key = [u8; 16];

/// The parameters an entry's state machine runs with, read from its
/// device's [`NeighParms`] (Linux NEIGH_VAR(n->parms, ...)), in ms
#[derive(Clone, Copy, Debug)]
pub struct Parms {
    pub base_reachable: u64,
    /// The randomized reachable time (Linux parms->reachable_time)
    pub reachable: u64,
    pub retrans: u64,
    pub delay_probe: u64,
    pub gc_stale: u64,
    pub locktime: u64,
    pub ucast_probes: u32,
    pub mcast_probes: u32,
    pub app_probes: u32,
    pub mcast_reprobes: u32,
    /// Bytes queued per unresolved entry (unres_qlen_bytes)
    pub queue_bytes: usize,
}

impl Parms {
    /// Linux arp_tbl defaults, the reachable time not randomized
    pub const DEFAULT: Self = Self {
        base_reachable: 30_000,
        reachable: 30_000,
        retrans: 1000,
        delay_probe: 5000,
        gc_stale: 60_000,
        locktime: 1000,
        ucast_probes: 3,
        mcast_probes: 3,
        app_probes: 0,
        mcast_reprobes: 0,
        queue_bytes: 212_992,
    };

    /// Retransmit interval, at least 10 ms (Linux max(RETRANS, HZ/100))
    fn retrans(&self) -> u64 {
        self.retrans.max(10)
    }
}

/// Indices of [`NeighParms`] data (Linux NEIGH_VAR_*)
pub mod var {
    pub const MCAST_PROBES: usize = 0;
    pub const UCAST_PROBES: usize = 1;
    pub const APP_PROBES: usize = 2;
    pub const MCAST_REPROBES: usize = 3;
    pub const RETRANS_TIME: usize = 4;
    pub const BASE_REACHABLE_TIME: usize = 5;
    pub const DELAY_PROBE_TIME: usize = 6;
    pub const INTERVAL_PROBE_TIME_MS: usize = 7;
    pub const GC_STALETIME: usize = 8;
    pub const QUEUE_LEN_BYTES: usize = 9;
    pub const PROXY_QLEN: usize = 10;
    pub const ANYCAST_DELAY: usize = 11;
    pub const PROXY_DELAY: usize = 12;
    pub const LOCKTIME: usize = 13;
    pub const DATA_MAX: usize = 14;
}

/// Linux arp_tbl.parms.data (times in ms; SK_WMEM_DEFAULT bytes)
const ARP_DATA: [i64; var::DATA_MAX] = [
    3, 3, 0, 0, 1000, 30_000, 5000, 5000, 60_000, 212_992, 64, 1000, 800, 1000,
];

/// Linux neigh_periodic_work recomputes every reachable time this often
const REACH_RECOMPUTE_MS: u64 = 300_000;

/// A set of neighbour parameters: a table's defaults, or one device's
/// (Linux struct neigh_parms, the in_device's arp_parms). Values are
/// read without a lock and set by sysctl writes (Linux NEIGH_VAR,
/// READ_ONCE/WRITE_ONCE of plain ints): times in ms.
pub struct NeighParms {
    data: [AtomicI64; var::DATA_MAX],
    /// Values written for this set itself, not inherited from the
    /// defaults any more (Linux data_state)
    data_state: AtomicU32,
    /// Randomized reachable time (Linux reachable_time), and when it
    /// was last drawn
    reachable_time: AtomicU64,
    reach_stamp: AtomicU64,
    /// Requests of its device on the proxy queue (Linux p->qlen),
    /// changed under the table's `proxy` lock
    qlen: AtomicI64,
}

impl NeighParms {
    /// ARP's compiled-in defaults (Linux arp_tbl.parms)
    pub fn arp_default() -> Self {
        let p = Self {
            data: ARP_DATA.map(AtomicI64::new),
            data_state: AtomicU32::new(0),
            reachable_time: AtomicU64::new(0),
            reach_stamp: AtomicU64::new(0),
            qlen: AtomicI64::new(0),
        };
        p.set_reach_time();
        p
    }

    /// Become a device's copy of the defaults `src`'s values, none
    /// marked written (Linux neigh_parms_alloc: kmemdup of tbl->parms,
    /// then neigh_parms_data_state_cleanall)
    pub fn copy_from(&self, src: &Self) {
        for (d, s) in self.data.iter().zip(&src.data) {
            d.store(s.load(Relaxed), Relaxed);
        }
        self.data_state.store(0, Relaxed);
        self.set_reach_time();
    }

    /// Value `i` (Linux NEIGH_VAR)
    pub fn get(&self, i: usize) -> i64 {
        self.data[i].load(Relaxed)
    }

    /// Set value `i` (Linux NEIGH_VAR_SET)
    pub fn set(&self, i: usize, v: i64) {
        self.data[i].store(v, Relaxed);
    }

    /// Value `i` was written for this set (Linux test_bit data_state)
    pub fn is_set(&self, i: usize) -> bool {
        self.data_state.load(Relaxed) & (1 << i) != 0
    }

    /// Mark value `i` written (Linux set_bit data_state)
    pub fn mark(&self, i: usize) {
        self.data_state.fetch_or(1 << i, Relaxed);
    }

    /// Every value as written (Linux neigh_parms_data_state_setall)
    pub fn setall(&self) {
        self.data_state.store((1 << var::DATA_MAX) - 1, Relaxed);
    }

    /// Draw a new reachable time (Linux neigh_set_reach_time)
    pub fn set_reach_time(&self) {
        let base = self.get(var::BASE_REACHABLE_TIME).max(0) as u64;
        self.reachable_time.store(rand_reach(base), Relaxed);
        self.reach_stamp.store(now_ms(), Relaxed);
    }

    /// A value as a non-negative quantity (a negative sysctl write
    /// counts as 0)
    fn val(&self, i: usize) -> u64 {
        self.get(i).max(0) as u64
    }

    /// A count (Linux's are ints)
    fn count(&self, i: usize) -> u32 {
        self.val(i).min(u64::from(u32::MAX)) as u32
    }

    /// The values the state machine reads at `now`; the reachable time
    /// is drawn again once it is five minutes old (Linux
    /// neigh_periodic_work walks tbl->parms_list for it; hk keeps no
    /// such list, so each set redraws its own when next read)
    pub fn snapshot(&self, now: u64) -> Parms {
        if now.saturating_sub(self.reach_stamp.load(Relaxed)) >= REACH_RECOMPUTE_MS {
            self.set_reach_time();
        }
        Parms {
            base_reachable: self.val(var::BASE_REACHABLE_TIME),
            reachable: self.reachable_time.load(Relaxed),
            retrans: self.val(var::RETRANS_TIME),
            delay_probe: self.val(var::DELAY_PROBE_TIME),
            gc_stale: self.val(var::GC_STALETIME),
            locktime: self.val(var::LOCKTIME),
            ucast_probes: self.count(var::UCAST_PROBES),
            mcast_probes: self.count(var::MCAST_PROBES),
            app_probes: self.count(var::APP_PROBES),
            mcast_reprobes: self.count(var::MCAST_REPROBES),
            queue_bytes: self.val(var::QUEUE_LEN_BYTES) as usize,
        }
    }
}

// ============================================================================
// State machine (pure)
// ============================================================================

/// What the caller must do after a state change
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    None,
    /// Send a solicitation: unicast to the address, or multicast/broadcast
    Solicit(Option<Lladdr>),
    /// The address became known: transmit the queued packets to it
    Flush(Lladdr),
    /// Resolution failed: report and drop the queued packets
    Fail,
}

/// Verdict of `event_send` for one outgoing packet
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Send {
    /// Transmit now to this address
    Now(Lladdr),
    /// Queue until resolved
    Queue,
    /// Drop (no probes configured)
    Drop,
}

/// One entry's state (Linux struct neighbour fields), times in ms
#[derive(Clone, Copy, Debug)]
pub struct NState {
    pub state: u8,
    pub ha: Lladdr,
    pub probes: u32,
    pub updated: u64,
    /// Signed: in the first minute after boot "never" is before it
    /// (Linux jiffies wrap)
    pub confirmed: i64,
    pub used: u64,
    /// Timer deadline (IN_TIMER states)
    pub timer: Option<u64>,
    /// `ntf` bits (Linux neigh->flags)
    pub flags: u32,
}

/// The time an entry never confirmed has: two base reachable times ago
fn never(now: u64, base_reachable: u64) -> i64 {
    let ago = base_reachable.saturating_mul(2);
    now.cast_signed().saturating_sub_unsigned(ago)
}

impl NState {
    /// A new entry: never confirmed (Linux neigh_alloc: two base
    /// reachable times ago)
    pub fn new(now: u64, base_reachable: u64) -> Self {
        Self {
            state: nud::NONE,
            ha: [0; 6],
            probes: 0,
            updated: now,
            confirmed: never(now, base_reachable),
            used: now,
            timer: None,
            flags: 0,
        }
    }

    /// The time until which the last confirmation is good for `ms`
    fn confirmed_for(&self, ms: u64) -> u64 {
        let until = self.confirmed.saturating_add_unsigned(ms);
        until.max(0).cast_unsigned()
    }

    /// Linux neigh_max_probes
    fn max_probes(&self, p: &Parms) -> u32 {
        let m = if self.state & nud::PROBE != 0 {
            p.mcast_reprobes
        } else {
            p.mcast_probes
        };
        p.ucast_probes + p.app_probes + m
    }

    /// Linux neigh_probe + arp_solicit target choice: probes beyond the
    /// unicast budget are broadcast
    fn probe(&mut self, p: &Parms) -> Act {
        self.probes += 1;
        if self.probes <= p.ucast_probes {
            Act::Solicit(Some(self.ha))
        } else {
            Act::Solicit(None)
        }
    }

    /// A packet wants to go out (Linux __neigh_event_send). Returns the
    /// verdict and a probe to send right away, if any.
    pub fn event_send(&mut self, p: &Parms, now: u64) -> (Send, Act) {
        self.used = now;
        let s = self.state;
        if s & (nud::CONNECTED | nud::DELAY | nud::PROBE) != 0 {
            return (Send::Now(self.ha), Act::None);
        }
        if s & nud::STALE != 0 {
            self.state = nud::DELAY;
            self.updated = now;
            self.timer = Some(now + p.delay_probe);
            return (Send::Now(self.ha), Act::None);
        }
        if s == nud::INCOMPLETE {
            return (Send::Queue, Act::None);
        }
        // NONE or FAILED: start resolving
        if p.mcast_probes + p.app_probes == 0 {
            self.state = nud::FAILED;
            self.updated = now;
            return (Send::Drop, Act::None);
        }
        self.probes = p.ucast_probes;
        self.state = nud::INCOMPLETE;
        self.updated = now;
        self.timer = Some(now + p.retrans());
        (Send::Queue, self.probe(p))
    }

    /// The entry's timer fired (Linux neigh_timer_handler): the action
    /// and whether the change is announced (to STALE, back to REACHABLE,
    /// to PROBE, to FAILED)
    pub fn timer(&mut self, p: &Parms, now: u64) -> (Act, bool) {
        let s = self.state;
        if s & nud::IN_TIMER == 0 {
            self.timer = None;
            return (Act::None, false);
        }
        let mut next = now + 1000;
        let mut notify = false;
        if s & nud::REACHABLE != 0 {
            let until = self.confirmed_for(p.reachable);
            if now <= until {
                next = until;
            } else if now <= self.used + p.delay_probe {
                self.state = nud::DELAY;
                self.updated = now;
                next = now + p.delay_probe;
            } else {
                self.state = nud::STALE;
                self.updated = now;
                notify = true;
            }
        } else if s & nud::DELAY != 0 {
            notify = true;
            if now <= self.confirmed_for(p.delay_probe) {
                self.state = nud::REACHABLE;
                self.updated = now;
                next = self.confirmed_for(p.reachable);
            } else {
                self.state = nud::PROBE;
                self.updated = now;
                self.probes = 0;
                next = now + p.retrans();
            }
        } else {
            next = now + p.retrans();
        }
        if self.state & (nud::INCOMPLETE | nud::PROBE) != 0 && self.probes >= self.max_probes(p) {
            self.updated = now;
            self.timer = None;
            if self.state == nud::PROBE && self.flags & ntf::EXT_VALIDATED != 0 {
                self.state = nud::STALE;
                return (Act::None, true);
            }
            self.state = nud::FAILED;
            return (Act::Fail, true);
        }
        self.timer = (self.state & nud::IN_TIMER != 0).then(|| next.max(now + 10));
        if self.state & (nud::INCOMPLETE | nud::PROBE) != 0 {
            return (self.probe(p), notify);
        }
        (Act::None, notify)
    }

    /// Replace the bits of `mask` in the flags; whether any changed
    fn set_flags(&mut self, mask: u32, to: u32) -> bool {
        let old = self.flags;
        self.flags = old & !mask | to & mask;
        self.flags != old
    }

    /// New information (Linux __neigh_update): an administrative one
    /// sets the flags too, even if the rest is refused. Returns
    /// `change`'s verdict and whether to announce the entry.
    pub fn update(
        &mut self,
        p: &Parms,
        ll: Option<Lladdr>,
        new: u8,
        flags: u32,
        now: u64,
    ) -> (Result<Act, KernelError>, bool) {
        let mut told = false;
        if flags & upd::ADMIN != 0 {
            // neigh_update_flags
            let mut to = 0;
            for (u, n) in [
                (upd::EXT_LEARNED, ntf::EXT_LEARNED),
                (upd::MANAGED, ntf::MANAGED),
                (upd::EXT_VALIDATED, ntf::EXT_VALIDATED),
            ] {
                if flags & u != 0 {
                    to |= n;
                }
            }
            told = self.set_flags(ntf::NO_GC | ntf::MANAGED, to);
        }
        match self.change(p, ll, new, flags, now) {
            Ok((act, notify)) => (Ok(act), told | notify),
            Err(e) => (Err(e), told),
        }
    }

    /// The change of state and address: `ll` = advertised
    /// address (None: keep the cached one), `new` = target state, `p`
    /// the entry's parameters. Returns the action and whether the
    /// change is announced; EPERM for a non-administrative change of a
    /// NOARP or PERMANENT entry, EINVAL for a valid state without any
    /// address.
    fn change(
        &mut self,
        p: &Parms,
        ll: Option<Lladdr>,
        new: u8,
        flags: u32,
        now: u64,
    ) -> Result<(Act, bool), KernelError> {
        let old = self.state;
        if flags & upd::ADMIN == 0 && old & (nud::NOARP | nud::PERMANENT) != 0 {
            return Err(KernelError::NotPermitted);
        }
        if flags & (upd::USE | upd::MANAGED) != 0 {
            self.state = old & !nud::PERMANENT;
            return Ok((Act::None, false));
        }
        if new & nud::VALID == 0 {
            self.timer = None;
            self.state = new;
            if old & (nud::INCOMPLETE | nud::PROBE) != 0 && new & nud::FAILED != 0 {
                return Ok((Act::Fail, true));
            }
            return Ok((Act::None, old & nud::VALID != 0));
        }
        let mut ll = match ll {
            Some(a) => a,
            None if old & nud::VALID == 0 => return Err(KernelError::InvalidArgument),
            None => self.ha,
        };
        if new & nud::CONNECTED != 0 {
            self.confirmed = now.cast_signed();
        }
        let mut new = new;
        let mut isrouter = flags & upd::OVERRIDE_ISROUTER != 0;
        if old & nud::VALID != 0 {
            if ll != self.ha && flags & upd::OVERRIDE == 0 {
                isrouter = false;
                if flags & upd::WEAK_OVERRIDE != 0 && old & nud::CONNECTED != 0 {
                    ll = self.ha;
                    new = nud::STALE;
                } else {
                    return Ok((Act::None, false));
                }
            } else if ll == self.ha && new == nud::STALE && flags & upd::ADMIN == 0 {
                new = old;
            }
        }
        let mut notify = new != old || ll != self.ha;
        if notify {
            self.updated = now;
        }
        if isrouter {
            // neigh_update_is_router
            let to = if flags & upd::ISROUTER != 0 {
                ntf::ROUTER
            } else {
                0
            };
            notify |= self.set_flags(ntf::ROUTER, to);
        }
        if new != old {
            self.timer = None;
            if new & nud::PROBE != 0 {
                self.probes = 0;
            }
            if new & nud::IN_TIMER != 0 {
                let d = if new & nud::REACHABLE != 0 {
                    p.reachable
                } else {
                    0
                };
                self.timer = Some(now + d);
            }
            self.state = new;
        }
        if ll != self.ha {
            self.ha = ll;
            if new & nud::CONNECTED == 0 {
                self.confirmed = never(now, p.base_reachable);
            }
        }
        if new != old && old & nud::VALID == 0 {
            return Ok((Act::Flush(self.ha), notify));
        }
        Ok((Act::None, notify))
    }

    /// Removable by GC (Linux neigh_periodic_work rule)
    pub fn stale_gc(&self, p: &Parms, now: u64) -> bool {
        if self.state & (nud::PERMANENT | nud::IN_TIMER) != 0 || self.flags & ntf::NO_GC != 0 {
            return false;
        }
        let used = self.used.max(self.confirmed_for(0));
        self.state == nud::FAILED || now >= used + p.gc_stale
    }

    /// Not for the gc list (Linux neigh_update_gc_list's test)
    fn gc_exempt(&self) -> bool {
        self.state & nud::PERMANENT != 0 || self.flags & ntf::NO_GC != 0
    }

    /// Removable under memory pressure (Linux neigh_forced_gc rule:
    /// not updated within the last 5 s)
    pub fn forced_gc(&self, now: u64) -> bool {
        if self.gc_exempt() {
            return false;
        }
        self.state == nud::FAILED || self.state == nud::NOARP || now >= self.updated + 5000
    }
}

// ============================================================================
// Table
// ============================================================================

/// Random words of a hash table (Linux NEIGH_NUM_HASH_RND)
pub const HASH_RND: usize = 4;

/// Protocol hooks (Linux neigh_ops + the table's constructor bits)
pub struct NeighOps {
    /// Address family (AF_INET, AF_INET6)
    pub family: u8,
    /// Bytes of `Key` used
    pub key_len: usize,
    /// The key `dev`'s entry for `key` has (arp_constructor: one entry
    /// for all of a loopback device)
    pub key: fn(dev: &NetDevice, key: &Key) -> Key,
    /// A new entry's type (RTN_*), and its address if it needs no
    /// resolution: it is NOARP then (Linux tbl->constructor)
    pub construct: fn(dev: &NetDevice, key: &Key) -> (u8, Option<Lladdr>),
    /// Bucket hash of `key` on `dev` (Linux neigh_table.hash); the top
    /// bits pick the bucket
    pub hash: fn(key: &Key, dev: &NetDevice, rnd: &[u32; HASH_RND]) -> u32,
    /// Send a solicitation for `n`: unicast to `dst` or broadcast;
    /// `hint` is the source address of the newest queued packet (source
    /// address choice, Linux arp_solicit)
    pub solicit: fn(n: &Neighbour, dst: Option<Lladdr>, hint: Option<Key>),
    /// Transmit `skb` (network header first) to link address `ha`
    pub output: fn(skb: Box<SkBuff>, ha: Lladdr) -> Result<(), KernelError>,
    /// A queued packet could not be delivered (resolution failed)
    pub error_report: fn(skb: Box<SkBuff>),
    /// The parameters of `dev`'s entries (Linux
    /// neigh_get_dev_parms_rcu: in_dev->arp_parms for ARP)
    pub parms: fn(dev: &NetDevice) -> &NeighParms,
    /// Process a proxied request again once its delay passed (Linux
    /// tbl->proxy_redo: parp_redo)
    pub proxy_redo: fn(skb: Box<SkBuff>),
    /// The proxy timer's callback: the table's `proxy_process`
    pub proxy_timer: fn(u64),
}

/// What a proxied request carries on the proxy queue (Linux struct
/// neighbour_cb)
#[derive(Clone, Copy, Debug, Default)]
pub struct NeighCb {
    /// When to answer it, ms
    pub sched_next: u64,
    /// It came back from the queue (Linux LOCALLY_ENQUEUED): answer now
    pub locally_enqueued: bool,
}

impl NeighCb {
    /// `skb` came back from a proxy queue
    pub fn locally_enqueued(skb: &SkBuff) -> bool {
        matches!(skb.cb, crate::net::skb::SkbCb::Neigh(c) if c.locally_enqueued)
    }

    fn sched_next(skb: &SkBuff) -> u64 {
        match skb.cb {
            crate::net::skb::SkbCb::Neigh(c) => c.sched_next,
            _ => 0,
        }
    }
}

/// Entry state + queue (under `Neighbour.inner`, Linux neigh->lock)
struct Inner {
    st: NState,
    /// Packets waiting for resolution (Linux arp_queue)
    arp_queue: SkbHead<Box<SkBuff>>,
    /// Their truesize (Linux arp_queue_len_bytes)
    arp_queue_len_bytes: usize,
    /// Off the table (Linux neigh->dead)
    dead: bool,
    /// Who added it (NDA_PROTOCOL, RTPROT_*; Linux neigh->protocol)
    protocol: u8,
}

impl Inner {
    /// Queue `skb` behind the others, dropping the oldest while the
    /// queue would pass `limit` bytes (Linux __neigh_event_send's
    /// QUEUE_LEN_BYTES loop); the dropped packets come back, to free
    /// after the unlock
    fn enqueue(&mut self, skb: Box<SkBuff>, limit: usize) -> SkbHead<Box<SkBuff>> {
        let mut dropped = SkbHead::new();
        let size = skb.truesize();
        while self.arp_queue_len_bytes + size > limit {
            let Some(old) = self.arp_queue.pop_front() else {
                break;
            };
            self.arp_queue_len_bytes -= old.truesize();
            dropped.push_back(old);
        }
        self.arp_queue.push_back(skb);
        self.arp_queue_len_bytes += size;
        dropped
    }

    /// Take the queued packets (Linux __skb_queue_purge's list, or the
    /// flush of a resolved entry)
    fn take_queue(&mut self) -> SkbHead<Box<SkBuff>> {
        self.arp_queue_len_bytes = 0;
        core::mem::take(&mut self.arp_queue)
    }
}

/// A neighbour entry (Linux struct neighbour)
pub struct Neighbour {
    /// On its bucket's chain (Linux neigh->hash)
    hash: HNode,
    /// On its device's list (Linux neigh->dev_list)
    dev_list: Link,
    dev_owner: Owner,
    /// On the table's gc list (Linux neigh->gc_list)
    gc_list: Link,
    gc_owner: Owner,
    /// On the table's list of managed entries (Linux
    /// neigh->managed_list)
    managed_list: Link,
    managed_owner: Owner,
    /// Freed a grace period after it leaves the hash (Linux neigh->rcu)
    rcu: RcuHead,
    /// Its state machine's timer (Linux neigh->timer): a pending arm
    /// holds a reference
    timer: ArcTimer<Neighbour>,
    tbl: &'static NeighTable,
    pub key: Key,
    pub dev: Arc<NetDevice>,
    /// Its address's type, RTN_* (Linux neigh->type)
    ty: u8,
    inner: Mutex<Inner>,
}

crate::hadapter!(NeighHashLink, Neighbour, hash);
crate::owned_adapter!(pub NeighDevLink, Neighbour, dev_list, dev_owner);
crate::owned_adapter!(NeighGcLink, Neighbour, gc_list, gc_owner);
crate::owned_adapter!(NeighManagedLink, Neighbour, managed_list, managed_owner);
crate::rcu_head!(Neighbour, rcu);

impl Drop for Neighbour {
    /// Linux neigh_destroy: the queue goes with it
    fn drop(&mut self) {
        self.tbl.entries.fetch_sub(1, Relaxed);
    }
}

/// An entry's state for dumps and /proc (Linux __neigh_fill_info under
/// neigh->lock)
#[derive(Clone, Copy)]
pub struct NeighInfo {
    pub key: Key,
    pub ifindex: u32,
    /// RTN_* of the key
    pub ty: u8,
    /// `ntf` bits
    pub flags: u32,
    pub state: u8,
    pub ha: Lladdr,
    pub probes: u32,
    /// Ages in ms
    pub confirmed: u64,
    pub used: u64,
    pub updated: u64,
    /// NDA_PROTOCOL (0: none)
    pub protocol: u8,
}

/// The data of a table's lock (Linux tbl->lock): the gc list, the
/// managed entries, and the proof its holder writes the hash chains and
/// the devices' lists
///
/// # Invariants
/// One value exists: `NeighTable::new` makes it, once (`MADE`).
pub struct TblLocked {
    /// Entries GC may free, oldest first (Linux tbl->gc_list)
    gc_list: OwnedList<NeighGcLink>,
    /// Entries `managed_work` keeps resolved (Linux tbl->managed_list)
    managed: OwnedList<NeighManagedLink>,
}

// SAFETY: one value exists (type invariant), reachable only through
// its table's lock
unsafe impl UniqueOwner for TblLocked {}

/// A table was made (one table, ARP, exists; IPv6 neighbour discovery
/// gives its table an owner type of its own)
static MADE: AtomicBool = AtomicBool::new(false);

/// The devices' lists of entries, owned by the table lock
pub type DevNeighbours = crate::sync::LockedBy<OwnedList<NeighDevLink>, TblLocked>;

/// An empty device list (`NetDevice::new`)
pub fn dev_neighbours() -> DevNeighbours {
    crate::sync::LockedBy::new(OwnedList::new())
}

/// The hash chains (Linux struct neigh_hash_table)
struct NeighHash {
    heads: Box<[RcuHList<NeighHashLink, TblLocked>]>,
    shift: u32,
    rnd: [u32; HASH_RND],
    rcu: RcuHead,
}

crate::rcu_head!(NeighHash, rcu);

impl NeighHash {
    /// 2^`shift` empty chains with fresh random words (Linux
    /// neigh_hash_alloc: GFP_ATOMIC, it grows under the table lock)
    fn alloc(shift: u32) -> Result<Arc<Self>, KernelError> {
        with_gfp(Gfp::ATOMIC, || {
            let n = 1usize << shift;
            let mut v = Vec::new();
            v.try_reserve_exact(n)
                .map_err(|_| KernelError::OutOfMemory)?;
            v.extend((0..n).map(|_| RcuHList::new()));
            // Linux neigh_get_hash_rnd: odd
            let rnd = core::array::from_fn(|_| crate::random::get_random_u32() | 1);
            try_arc_gfp(
                Self {
                    heads: v.into_boxed_slice(),
                    shift,
                    rnd,
                    rcu: RcuHead::new(),
                },
                Gfp::ATOMIC,
            )
        })
    }

    /// The chain of `key` on `dev`
    fn bucket(
        &self,
        ops: &NeighOps,
        key: &Key,
        dev: &NetDevice,
    ) -> &RcuHList<NeighHashLink, TblLocked> {
        let h = (ops.hash)(key, dev, &self.rnd) >> (32 - self.shift);
        &self.heads[h as usize]
    }
}

/// A neighbour table (Linux struct neigh_table), one per family
pub struct NeighTable {
    pub ops: &'static NeighOps,
    /// Defaults new devices copy (Linux tbl->parms: init_net's
    /// net/ipv4/neigh/default)
    pub parms: NeighParms,
    /// Linux tbl->gc_interval (ms; reported only) and gc_thresh1/2/3
    pub gc_interval: AtomicI64,
    pub gc_thresh: [AtomicI64; 3],
    /// Linux tbl->lock
    lock: Mutex<TblLocked>,
    /// Linux tbl->nht: replaced under `lock`
    nht: RcuArc<NeighHash>,
    /// Allocated entries (Linux atomic tbl->entries: neigh_alloc and
    /// neigh_destroy count them without the lock)
    entries: AtomicUsize,
    /// Entries on the gc list or being created onto it (Linux atomic
    /// tbl->gc_entries, raised by neigh_alloc before the lock)
    gc_entries: AtomicUsize,
    /// Last forced GC, ms (Linux tbl->last_flush, READ_ONCE)
    last_flush: AtomicU64,
    /// Proxy entries (Linux tbl->phash_buckets)
    pub phash: crate::net::pneigh::PneighTable,
    /// Proxied requests waiting for their delay (Linux tbl->proxy_queue)
    proxy: Mutex<SkbHead<Box<SkBuff>>>,
    /// Fires at the earliest one's time (Linux tbl->proxy_timer)
    proxy_timer: Alarm,
    /// neigh_periodic_work (Linux tbl->gc_work), set by `start`
    gc_work: spin::Once<Arc<IrqSpinlock<DelayedWork>>>,
    /// Probes the managed entries (Linux tbl->managed_work), set by
    /// `start`
    managed_work: spin::Once<Arc<IrqSpinlock<DelayedWork>>>,
}

/// Milliseconds on the monotonic clock
pub fn now_ms() -> u64 {
    crate::time::monotonic_ns() / 1_000_000
}

/// Linux neigh_rand_reach_time: uniform in [base/2, 3*base/2)
fn rand_reach(base: u64) -> u64 {
    base / 2 + u64::from(crate::random::get_random_u32()) % base.max(1)
}

/// `n`'s timer armed for its state machine's deadline, or deleted
/// (Linux neigh_add_timer / neigh_del_timer under neigh->lock)
fn sync_timer(n: &Arc<Neighbour>, st: &NState) {
    match st.timer {
        Some(t) => {
            n.timer.reset(n, t.saturating_mul(1_000_000));
        }
        None => {
            n.timer.stop();
        }
    }
}

impl NeighTable {
    /// The table, with its first hash of 8 chains (Linux
    /// neigh_table_init; boot, so it cannot fail). Panics if a table
    /// exists already (`TblLocked` is unique).
    pub fn new(ops: &'static NeighOps) -> Self {
        assert!(!MADE.swap(true, Relaxed), "neigh: one table only");
        let nht = NeighHash::alloc(3).expect("neigh: no memory at boot");
        Self {
            ops,
            parms: NeighParms::arp_default(),
            gc_interval: AtomicI64::new(30_000),
            gc_thresh: [
                AtomicI64::new(128),
                AtomicI64::new(512),
                AtomicI64::new(1024),
            ],
            // INVARIANT: the one value (MADE)
            lock: Mutex::new(TblLocked {
                gc_list: OwnedList::new(),
                managed: OwnedList::new(),
            }),
            nht: RcuArc::new(nht),
            entries: AtomicUsize::new(0),
            gc_entries: AtomicUsize::new(0),
            last_flush: AtomicU64::new(0),
            phash: crate::net::pneigh::PneighTable::new(ops.key_len),
            proxy: Mutex::new(SkbHead::new()),
            proxy_timer: Alarm::new(ops.proxy_timer),
            gc_work: spin::Once::new(),
            managed_work: spin::Once::new(),
        }
    }

    /// Start periodic GC (Linux neigh_table_init's first
    /// queue_delayed_work of gc_work)
    pub fn start(&'static self) {
        self.managed_work.call_once(|| {
            crate::util::kalloc::arc_nofail(IrqSpinlock::new(DelayedWork::new(move || {
                self.managed_probe();
            })))
        });
        let w = self.gc_work.call_once(|| {
            crate::util::kalloc::arc_nofail(IrqSpinlock::new(DelayedWork::new(move || {
                self.periodic_work();
            })))
        });
        SYSTEM_WQ.queue_delayed_work(w.clone(), self.gc_delay());
    }

    /// Every BASE_REACHABLE/2, at least a second (Linux
    /// neigh_periodic_work's re-queue)
    fn gc_delay(&self) -> u64 {
        let base = self.parms.val(var::BASE_REACHABLE_TIME);
        crate::task::percpu::ms_to_ticks((base / 2).max(1000))
    }

    /// gc_thresh1/2/3 (index 0..3; a negative write counts as 0)
    fn gc_thresh(&self, i: usize) -> usize {
        self.gc_thresh[i].load(Relaxed).max(0) as usize
    }

    /// The parameters `n`'s state machine runs with at `now` (Linux
    /// n->parms, its device's)
    fn nparms(&self, n: &Neighbour, now: u64) -> Parms {
        (self.ops.parms)(&n.dev).snapshot(now)
    }

    /// Allocated entries (Linux tbl->entries)
    pub fn len(&self) -> usize {
        self.entries.load(Relaxed)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The entry for `key` on `dev`, under `g` (Linux
    /// __neigh_lookup_noref)
    fn lookup_rcu<'a>(
        &'a self,
        g: &'a RcuReadGuard,
        dev: &NetDevice,
        key: &Key,
    ) -> Option<RcuRef<'a, Neighbour>> {
        let nht = self.nht.read(g);
        nht.bucket(self.ops, key, dev)
            .iter_ref(g)
            .find(|n| core::ptr::eq(Arc::as_ptr(&n.dev), dev) && n.key == *key)
    }

    /// The entry for `key` on `dev` (Linux neigh_lookup): an RCU walk
    /// and a reference, no lock
    pub fn lookup(&self, dev: &NetDevice, key: &Key) -> Option<Arc<Neighbour>> {
        let g = rcu::read_lock();
        self.lookup_rcu(&g, dev, key).map(RcuRef::get)
    }

    /// The entry for `key` on `dev`, created NONE if there is none
    /// (Linux __neigh_lookup with creat): ENOBUFS when the table is
    /// full even after forced GC or the entry cannot be allocated.
    /// `exempt`: never collected (Linux exempt_from_gc: PERMANENT,
    /// loopback).
    pub fn create(
        &'static self,
        dev: &Arc<NetDevice>,
        key: &Key,
        exempt: bool,
    ) -> Result<Arc<Neighbour>, KernelError> {
        self.create_with(dev, key, 0, exempt)
    }

    /// `create`, a new entry with the `ntf` bits `flags` (Linux
    /// ___neigh_create)
    pub fn create_with(
        &'static self,
        dev: &Arc<NetDevice>,
        key: &Key,
        flags: u32,
        exempt: bool,
    ) -> Result<Arc<Neighbour>, KernelError> {
        let key = &(self.ops.key)(dev, key);
        if let Some(n) = self.lookup(dev, key) {
            return Ok(n);
        }
        let n = self.alloc(dev, key, flags, exempt)?;
        let (r, lost) = self.insert(n, exempt);
        // A losing entry's last reference, after the unlock
        drop(lost);
        r
    }

    /// Linux neigh_alloc: the GC trigger, then the entry (GFP_ATOMIC),
    /// before the table lock
    fn alloc(
        &'static self,
        dev: &Arc<NetDevice>,
        key: &Key,
        flags: u32,
        exempt: bool,
    ) -> Result<Arc<Neighbour>, KernelError> {
        let now = now_ms();
        let (t2, t3) = (self.gc_thresh(1), self.gc_thresh(2));
        if !exempt {
            let entries = self.gc_entries.fetch_add(1, Relaxed);
            let last = self.last_flush.load(Relaxed);
            if (entries >= t3 || (entries >= t2 && now > last + 5000))
                && self.forced_gc() == 0
                && entries >= t3
            {
                // Linux net_info_ratelimited "neighbor table overflow!"
                self.gc_entries.fetch_sub(1, Relaxed);
                return Err(KernelError::NoBufferSpace);
            }
        }
        let (ty, fixed) = (self.ops.construct)(dev, key);
        let mut st = NState::new(now, (self.ops.parms)(dev).val(var::BASE_REACHABLE_TIME));
        st.flags = flags;
        if let Some(ha) = fixed {
            st.state = nud::NOARP;
            st.ha = ha;
        }
        // Counted first: a failed allocation drops the entry, whose
        // drop uncounts it
        self.entries.fetch_add(1, Relaxed);
        let n = try_arc_gfp(
            Neighbour {
                hash: HNode::new(),
                dev_list: Link::new(),
                dev_owner: Owner::new(),
                gc_list: Link::new(),
                gc_owner: Owner::new(),
                managed_list: Link::new(),
                managed_owner: Owner::new(),
                rcu: RcuHead::new(),
                timer: ArcTimer::new(neigh_timer_handler),
                tbl: self,
                key: *key,
                dev: dev.clone(),
                ty,
                inner: Mutex::new(Inner {
                    st,
                    arp_queue: SkbHead::new(),
                    arp_queue_len_bytes: 0,
                    dead: true,
                    protocol: 0,
                }),
            },
            Gfp::ATOMIC,
        );
        n.map_err(|_| {
            if !exempt {
                self.gc_entries.fetch_sub(1, Relaxed);
            }
            KernelError::NoBufferSpace
        })
    }

    /// Hash a new entry (the rest of Linux ___neigh_create), growing
    /// the hash first if it is full; an entry another caller hashed
    /// meanwhile wins, and the new one comes back to drop after the
    /// unlock
    fn insert(
        &self,
        n: Arc<Neighbour>,
        exempt: bool,
    ) -> (Result<Arc<Neighbour>, KernelError>, Option<Arc<Neighbour>>) {
        let mut o = self.lock.lock();
        let g = rcu::read_lock();
        let nht = self.nht.read(&g);
        if self.entries.load(Relaxed) > nht.heads.len() {
            self.grow(&mut o, nht);
        }
        let nht = self.nht.read(&g);
        let unwind = |r| {
            if !exempt {
                self.gc_entries.fetch_sub(1, Relaxed);
            }
            (r, Some(n.clone()))
        };
        // An unregistered device's entries were flushed after it was
        // marked gone: none is added again (Linux parms->dead)
        if n.dev.is_gone() {
            return unwind(Err(KernelError::NoDevice));
        }
        let b = nht.bucket(self.ops, &n.key, &n.dev);
        if let Some(n1) = b
            .iter_locked(&o)
            .find(|x| Arc::ptr_eq(&x.dev, &n.dev) && x.key == n.key)
        {
            let n1 = n1.get();
            return unwind(Ok(n1));
        }
        let managed = {
            let mut i = n.inner.lock();
            i.dead = false;
            i.st.flags & ntf::MANAGED != 0
        };
        if managed {
            self.manage(&mut o, &n);
        }
        if !exempt {
            o.gc_list.push_back(n.clone());
        }
        b.add_head(n.clone(), &mut o);
        n.dev.neighbours.access_mut(&mut o).push_back(n.clone());
        (Ok(n), None)
    }

    /// Double the hash, moving every entry (Linux neigh_hash_grow);
    /// on allocation failure the old one stays
    fn grow(&self, o: &mut TblLocked, old: &NeighHash) {
        let Ok(new) = NeighHash::alloc(old.shift + 1) else {
            return;
        };
        for head in old.heads.iter() {
            head.move_all(|n| new.bucket(self.ops, &n.key, &n.dev), o);
        }
        // Freed after readers of the old chains are done (Linux
        // call_rcu(neigh_hash_free_rcu))
        self.nht.replace(new).defer();
    }

    /// Only the table references `n` besides `extra` references the
    /// caller holds (Linux refcount_read(&n->refcnt) == 1): its hash
    /// chain, its device's list and, if on them, the gc list and the
    /// managed list
    fn unused(o: &TblLocked, n: &Arc<Neighbour>, extra: usize) -> bool {
        let lists = usize::from(o.gc_list.contains(n)) + usize::from(o.managed.contains(n));
        Arc::strong_count(n) == 2 + lists + extra
    }

    /// Take `n` off the gc list, mark it dead (Linux neigh_mark_dead)
    fn mark_dead(&self, o: &mut TblLocked, n: &Neighbour, i: &mut Inner) {
        i.dead = true;
        if o.gc_list.remove(n).is_some() {
            self.gc_entries.fetch_sub(1, Relaxed);
        }
        drop(o.managed.remove(n));
    }

    /// Put `n` on the managed list; the first one starts the probing
    /// (Linux neigh_add_managed_list)
    fn manage(&self, o: &mut TblLocked, n: &Arc<Neighbour>) {
        let first = o.managed.is_empty();
        o.managed.push_back(n.clone());
        if let Some(w) = self.managed_work.get().filter(|_| first) {
            SYSTEM_WQ.queue_delayed_work(w.clone(), 0);
        }
    }

    /// Resolve every managed entry that is not, again in
    /// interval_probe_time (Linux neigh_managed_work). Each goes to the
    /// list's end and is probed with the table unlocked, as nothing is
    /// sent under its lock.
    fn managed_probe(&self) {
        let mut o = self.lock.lock();
        for _ in 0..o.managed.len() {
            let Some(n) = o.managed.pop_front() else {
                break;
            };
            o.managed.push_back(n.clone());
            drop(o);
            self.event_send(&n);
            drop(n);
            o = self.lock.lock();
        }
        if let Some(w) = self.managed_work.get().filter(|_| !o.managed.is_empty()) {
            let ms = self.parms.val(var::INTERVAL_PROBE_TIME_MS);
            SYSTEM_WQ.queue_delayed_work(w.clone(), crate::task::percpu::ms_to_ticks(ms));
        }
    }

    /// Unhash `n` and take it off its device's list (Linux
    /// hlist_del_rcu of hash and dev_list), mark it dead, and return
    /// `(dev, info)` so the caller announces `RTM_DELNEIGH` after
    /// dropping `NeighTable.lock`, `Neighbour.inner`, and RCU; the
    /// hash's reference goes a grace period later
    /// (neigh_cleanup_and_release).
    fn unlink(
        &self,
        o: &mut TblLocked,
        nht: &NeighHash,
        n: &Neighbour,
        i: &mut Inner,
    ) -> (Arc<NetDevice>, NeighInfo) {
        let b = nht.bucket(self.ops, &n.key, &n.dev);
        if let Some(u) = b.del_init(n, o) {
            u.defer();
        }
        drop(n.dev.neighbours.access_mut(o).remove(n));
        self.mark_dead(o, n, i);
        (n.dev.clone(), n.info_locked(i, now_ms()))
    }

    /// Free unused entries from the front of the gc list, down to
    /// gc_thresh2: failed, NOARP or not updated for 5 s (Linux
    /// neigh_forced_gc, at most a millisecond's work); how many went
    fn forced_gc(&self) -> usize {
        let max_clean = self.gc_entries.load(Relaxed) as i64 - self.gc_thresh(1) as i64;
        let tmax = crate::time::monotonic_ns() + 1_000_000;
        let now = now_ms();
        let (mut shrunk, mut loops) = (0usize, 0);
        let mut timed_out = false;
        let mut notes: [Option<(Arc<NetDevice>, NeighInfo)>; 8] = [const { None }; 8];
        loop {
            let mut n_notes = 0usize;
            {
                let mut o = self.lock.lock();
                let g = rcu::read_lock();
                let nht = self.nht.read(&g);
                let mut cur = o.gc_list.front();
                while let Some(n) = cur {
                    cur = o.gc_list.next(&n);
                    // `n` is one reference of ours
                    if !Self::unused(&o, &n, 1) {
                        continue;
                    }
                    let mut i = n.inner.lock();
                    if i.st.forced_gc(now) {
                        notes[n_notes] = Some(self.unlink(&mut o, nht, &n, &mut i));
                        n_notes += 1;
                        shrunk += 1;
                    }
                    drop(i);
                    if shrunk as i64 >= max_clean || n_notes == notes.len() {
                        break;
                    }
                    loops += 1;
                    if loops == 16 {
                        if crate::time::monotonic_ns() > tmax {
                            timed_out = true;
                            break;
                        }
                        loops = 0;
                    }
                }
            }
            for slot in &mut notes[..n_notes] {
                if let Some((dev, info)) = slot.take() {
                    notify_dev(&dev, &info, crate::net::neigh_nl::RTM_DELNEIGH, 0);
                }
            }
            if timed_out {
                return shrunk;
            }
            if shrunk as i64 >= max_clean || n_notes < notes.len() {
                break;
            }
            if crate::time::monotonic_ns() > tmax {
                return shrunk;
            }
        }
        self.last_flush.store(now, Relaxed);
        shrunk
    }

    /// Linux neigh_periodic_work: above gc_thresh1, free unused entries
    /// out of their timers that failed or went unused for gc_stale,
    /// one chain per lock hold; then run again in BASE_REACHABLE/2
    fn periodic_work(&'static self) {
        let now = now_ms();
        let mut notes: [Option<(Arc<NetDevice>, NeighInfo)>; 8] = [const { None }; 8];
        let mut o = self.lock.lock();
        if self.len() >= self.gc_thresh(0) {
            let mut b = 0;
            loop {
                let mut n_notes = 0usize;
                let mut done = false;
                {
                    let g = rcu::read_lock();
                    let nht = self.nht.read(&g);
                    if let Some(head) = nht.heads.get(b) {
                        while n_notes < notes.len() {
                            let Some(n) = self.stale(&o, head, now) else {
                                break;
                            };
                            let mut i = n.inner.lock();
                            // Rechecked under its lock: a user may have come
                            let p = self.nparms(&n, now);
                            if !Self::unused(&o, &n, 1) || !i.st.stale_gc(&p, now) {
                                break;
                            }
                            notes[n_notes] = Some(self.unlink(&mut o, nht, &n, &mut i));
                            n_notes += 1;
                        }
                    } else {
                        done = true;
                    }
                }
                if done {
                    break;
                }
                // Drop `o` before emitting netlink notifications and between
                // chains even if the hash grows meanwhile (Linux's cond_resched)
                drop(o);
                for slot in &mut notes[..n_notes] {
                    if let Some((dev, info)) = slot.take() {
                        notify_dev(&dev, &info, crate::net::neigh_nl::RTM_DELNEIGH, 0);
                    }
                }
                o = self.lock.lock();
                if n_notes < notes.len() {
                    b += 1;
                }
            }
        }
        if let Some(w) = self.gc_work.get() {
            SYSTEM_WQ.queue_delayed_work(w.clone(), self.gc_delay());
        }
    }

    /// The first unused, stale entry of `head` (Linux
    /// neigh_periodic_work's test, `used` caught up with `confirmed`
    /// on the way)
    fn stale(
        &self,
        o: &TblLocked,
        head: &RcuHList<NeighHashLink, TblLocked>,
        now: u64,
    ) -> Option<Arc<Neighbour>> {
        head.iter_locked(o).map(RcuRef::get).find(|n| {
            let mut i = n.inner.lock();
            let st = &mut i.st;
            let confirmed = st.confirmed_for(0);
            if st.used < confirmed && confirmed <= now {
                st.used = confirmed;
            }
            Self::unused(o, n, 1) && st.stale_gc(&self.nparms(n, now), now)
        })
    }

    /// Transmit `skb` via `n` (Linux neigh_resolve_output +
    /// __neigh_event_send): now if the address is usable, else queued
    /// (bounded) while resolving
    pub fn output(&self, n: &Arc<Neighbour>, skb: Box<SkBuff>) -> Result<(), KernelError> {
        let mut i = n.inner.lock();
        if i.dead {
            // Collected since it was looked up. A stale address is still
            // good for this packet; without one it is dropped, which is
            // no error (Linux __neigh_event_send's out_dead)
            let (stale, ha) = (i.st.state == nud::STALE, i.st.ha);
            drop(i);
            return if stale {
                (self.ops.output)(skb, ha)
            } else {
                Ok(())
            };
        }
        let deadline = i.st.timer;
        let now = now_ms();
        let p = self.nparms(n, now);
        let (verdict, act) = i.st.event_send(&p, now);
        // The fast path leaves the timer alone (Linux touches it only
        // in the slow states)
        if i.st.timer != deadline {
            sync_timer(n, &i.st);
        }
        match verdict {
            Send::Now(ha) => {
                drop(i);
                self.after(n, act);
                (self.ops.output)(skb, ha)
            }
            Send::Drop => Err(KernelError::HostUnreachable),
            Send::Queue => {
                let dropped = i.enqueue(skb, p.queue_bytes);
                drop(i);
                drop(dropped);
                self.after(n, act);
                Ok(())
            }
        }
    }

    /// Run an action after `inner` was released
    fn after(&self, n: &Arc<Neighbour>, act: Act) {
        match act {
            Act::None => {}
            Act::Solicit(dst) => {
                // Linux neigh_probe: the newest queued packet's source
                let hint = n.inner.lock().arp_queue.back().and_then(|s| s.saddr);
                (self.ops.solicit)(n, dst, hint.map(key4));
            }
            Act::Flush(ha) => {
                let mut q = n.inner.lock().take_queue();
                while let Some(skb) = q.pop_front() {
                    let _ = (self.ops.output)(skb, ha);
                }
            }
            Act::Fail => {
                let mut q = n.inner.lock().take_queue();
                while let Some(skb) = q.pop_front() {
                    (self.ops.error_report)(skb);
                }
            }
        }
    }

    /// New information about `n` (Linux __neigh_update): a change is
    /// announced under the entry's lock, naming port `pid` (the request
    /// behind it, 0: none); EPERM for a dead entry (it changes no more)
    /// or a non-administrative change of a NOARP or PERMANENT one,
    /// EINVAL for a valid state without any address
    pub fn update(
        &self,
        n: &Arc<Neighbour>,
        ll: Option<Lladdr>,
        new: u8,
        flags: u32,
        pid: u32,
    ) -> Result<(), KernelError> {
        let (act, changed, note) = {
            let mut i = n.inner.lock();
            if i.dead {
                return Err(KernelError::NotPermitted);
            }
            let lists = |s: &NState| (s.gc_exempt(), s.flags & ntf::MANAGED);
            let old = lists(&i.st);
            let now = now_ms();
            let (act, notify) = i.st.update(&self.nparms(n, now), ll, new, flags, now);
            sync_timer(n, &i.st);
            let note = notify.then(|| (n.dev.clone(), n.info_locked(&i, now)));
            (act, lists(&i.st) != old, note)
        };
        if let Some((dev, info)) = note {
            notify_dev(&dev, &info, crate::net::neigh_nl::RTM_NEWNEIGH, pid);
        }
        if changed {
            self.update_lists(n);
        }
        self.after(n, act?);
        Ok(())
    }

    /// Start resolving `n` without a packet (Linux neigh_event_send
    /// with no skb: NTF_USE)
    pub fn event_send(&self, n: &Arc<Neighbour>) {
        let act = {
            let mut i = n.inner.lock();
            if i.dead {
                return;
            }
            let deadline = i.st.timer;
            let now = now_ms();
            let (_, act) = i.st.event_send(&self.nparms(n, now), now);
            if i.st.timer != deadline {
                sync_timer(n, &i.st);
            }
            act
        };
        self.after(n, act);
    }

    /// An entry never collected leaves the gc list, another joins it at
    /// the tail (Linux neigh_update_gc_list); the managed list follows
    /// the entry's flag (neigh_update_managed_list)
    fn update_lists(&self, n: &Arc<Neighbour>) {
        let mut o = self.lock.lock();
        let i = n.inner.lock();
        if i.dead {
            return;
        }
        let exempt = i.st.gc_exempt();
        let managed = i.st.flags & ntf::MANAGED != 0;
        if managed && !o.managed.contains(n) {
            self.manage(&mut o, n);
        } else if !managed {
            drop(o.managed.remove(n));
        }
        let on = o.gc_list.contains(n);
        if exempt && on {
            drop(o.gc_list.remove(n));
            self.gc_entries.fetch_sub(1, Relaxed);
        } else if !exempt && !on {
            o.gc_list.push_back(n.clone());
            self.gc_entries.fetch_add(1, Relaxed);
        }
    }

    /// Whether a new address for `n` may override the cached one now
    /// (Linux arp_process: after `locktime` since the last update)
    pub fn may_override(&self, n: &Neighbour) -> bool {
        let now = now_ms();
        now > n.inner.lock().st.updated + self.nparms(n, now).locktime
    }

    /// Forward progress through `n` was seen: it is confirmed now,
    /// its state untouched (Linux neigh_confirm, from sock_confirm_neigh
    /// and dst_confirm_neigh); the timer finds the fresh confirmation
    pub fn confirm(&self, n: &Neighbour) {
        let now = now_ms();
        let mut i = n.inner.lock();
        let now = now.cast_signed();
        if i.st.confirmed != now {
            i.st.confirmed = now;
        }
    }

    /// Confirm the entry for `key` on `dev`, if there is one (Linux
    /// __ipv4_confirm_neigh: __ipv4_neigh_lookup_noref under RCU, no
    /// entry made)
    pub fn confirm_key(&self, dev: &NetDevice, key: &Key) {
        let g = rcu::read_lock();
        if let Some(n) = self.lookup_rcu(&g, dev, key) {
            self.confirm(&n);
        }
    }

    /// Take `n` off the table for good (Linux neigh_flush_one): its
    /// timer stops; a user still holding it (`n` is the caller's own
    /// reference) finds it dead, its queue gone, NOARP if its address
    /// was valid, else NONE. RTM_DELNEIGH reports that state.
    /// Any drained queued `SkBuff`s are appended to `drop_q` so the caller
    /// drops them outside `NeighTable.lock` and RCU.
    fn flush_one(
        &self,
        o: &mut TblLocked,
        nht: &NeighHash,
        n: &Arc<Neighbour>,
        drop_q: &mut SkbHead<Box<SkBuff>>,
    ) -> (Arc<NetDevice>, NeighInfo) {
        let mut i = n.inner.lock();
        // A pending timer holds a reference: off first (Linux
        // neigh_del_timer before the refcount check)
        n.timer.stop();
        i.st.timer = None;
        let stray = !Self::unused(o, n, 1);
        let mut q = if stray {
            i.st.state = if i.st.state & nud::VALID != 0 {
                nud::NOARP
            } else {
                nud::NONE
            };
            i.take_queue()
        } else {
            SkbHead::new()
        };
        let note = self.unlink(o, nht, n, &mut i);
        drop(i);
        while let Some(skb) = q.pop_front() {
            drop_q.push_back(skb);
        }
        note
    }

    /// Forget every entry of a device going down, dropping queued
    /// packets, its proxy entries and the namespace's queued proxy
    /// requests (Linux neigh_ifdown -> neigh_flush_dev,
    /// pneigh_ifdown_and_unlock, pneigh_queue_purge). Sleeps (the proxy
    /// entries' lock), after the table lock is dropped.
    pub fn flush_dev(&self, dev: &NetDevice) {
        self.ifdown(dev, false);
    }

    /// `dev` lost its carrier: as `flush_dev`, but permanent entries stay
    /// (Linux neigh_carrier_down)
    pub fn carrier_down(&self, dev: &NetDevice) {
        self.ifdown(dev, true);
    }

    /// Linux __neigh_ifdown
    fn ifdown(&self, dev: &NetDevice, skip_perm: bool) {
        self.flush_entries(dev, skip_perm);
        self.phash.ifdown(dev, skip_perm);
        if let Some(net) = dev.net() {
            self.proxy_purge(&net);
        }
    }

    /// Forget `dev`'s entries alone: its way of resolving addresses
    /// changed (Linux neigh_changeaddr)
    pub fn changeaddr(&self, dev: &NetDevice) {
        self.flush_entries(dev, false);
    }

    /// Flush `dev`'s entries, except permanent and externally validated
    /// ones if `skip_perm` (Linux neigh_flush_dev)
    fn flush_entries(&self, dev: &NetDevice, skip_perm: bool) {
        let mut drop_q: SkbHead<Box<SkBuff>> = SkbHead::new();
        let mut notes: [Option<(Arc<NetDevice>, NeighInfo)>; 8] = [const { None }; 8];
        let mut remaining = {
            let o = self.lock.lock();
            dev.neighbours.access(&o).len()
        };
        while remaining > 0 {
            let mut n_notes = 0usize;
            {
                let mut o = self.lock.lock();
                let g = rcu::read_lock();
                let nht = self.nht.read(&g);
                // Each entry once: one that stays goes to the list's end
                while remaining > 0 && n_notes < notes.len() {
                    remaining -= 1;
                    let Some(n) = dev.neighbours.access(&o).front() else {
                        remaining = 0;
                        break;
                    };
                    let stays = skip_perm && {
                        let st = &n.inner.lock().st;
                        st.state & nud::PERMANENT != 0 || st.flags & ntf::EXT_VALIDATED != 0
                    };
                    if stays {
                        let l = dev.neighbours.access_mut(&mut o);
                        drop(l.remove(&n));
                        l.push_back(n);
                    } else {
                        notes[n_notes] = Some(self.flush_one(&mut o, nht, &n, &mut drop_q));
                        n_notes += 1;
                    }
                }
            }
            for slot in &mut notes[..n_notes] {
                if let Some((d, info)) = slot.take() {
                    notify_dev(&d, &info, crate::net::neigh_nl::RTM_DELNEIGH, 0);
                }
            }
        }
        drop(drop_q);
    }

    /// Queue a proxied request to be answered after a random part of
    /// its device's proxy_delay, unless proxy_qlen are queued already
    /// (Linux pneigh_enqueue)
    pub fn pneigh_enqueue(&'static self, p: &NeighParms, mut skb: Box<SkBuff>) {
        let now = now_ms();
        let delay = p.val(var::PROXY_DELAY);
        let sched_next = if delay > 0 {
            now + u64::from(crate::random::get_random_u32()) % delay
        } else {
            now
        };
        skb.cb = crate::net::skb::SkbCb::Neigh(NeighCb {
            sched_next,
            locally_enqueued: true,
        });
        let mut q = self.proxy.lock();
        if p.qlen.load(Relaxed) > p.get(var::PROXY_QLEN) {
            drop(q);
            drop(skb);
            return;
        }
        q.push_back(skb);
        p.qlen.fetch_add(1, Relaxed);
        drop(q);
        self.proxy_timer.arm(sched_next.saturating_mul(1_000_000));
    }

    /// The proxy timer fired (Linux neigh_proxy_process): the requests
    /// whose time came are answered, those of a device no longer
    /// running dropped, the timer re-armed for the next. hk answers
    /// after the queue's lock is dropped (Linux under it).
    pub fn proxy_process(&'static self) {
        self.proxy_timer.fired();
        let now = now_ms();
        let mut due = SkbHead::new();
        let next = {
            let mut q = self.proxy.lock();
            q.move_if(&mut due, |s| NeighCb::sched_next(s) <= now);
            for s in due.iter() {
                self.proxy_dec(s);
            }
            q.iter().map(NeighCb::sched_next).min()
        };
        if let Some(t) = next {
            self.proxy_timer.arm(t.saturating_mul(1_000_000));
        }
        while let Some(skb) = due.pop_front() {
            if skb.dev.as_ref().is_some_and(|d| d.netif_running()) {
                (self.ops.proxy_redo)(skb);
            }
        }
    }

    /// A queued request of `skb`'s device left the queue (Linux
    /// neigh_parms_qlen_dec), the queue's lock held
    fn proxy_dec(&self, skb: &SkBuff) {
        if let Some(d) = skb.dev.as_deref() {
            (self.ops.parms)(d).qlen.fetch_sub(1, Relaxed);
        }
    }

    /// Drop the queued requests of `net`'s devices (Linux
    /// pneigh_queue_purge)
    fn proxy_purge(&self, net: &crate::net::NetNamespace) {
        let mut gone = SkbHead::new();
        {
            let mut q = self.proxy.lock();
            q.move_if(&mut gone, |s| {
                s.dev.as_deref().is_some_and(|d| d.net_is(net))
            });
            for s in gone.iter() {
                self.proxy_dec(s);
            }
        }
        drop(gone);
    }

    /// Take `n` off the table if only the table and the caller's
    /// reference hold it (Linux neigh_release + neigh_remove_one under
    /// tbl->lock); RTM_DELNEIGH announces it
    pub fn remove_one(&self, n: &Arc<Neighbour>) {
        let note = {
            let mut o = self.lock.lock();
            let g = rcu::read_lock();
            let nht = self.nht.read(&g);
            let mut i = n.inner.lock();
            (!i.dead && Self::unused(&o, n, 1)).then(|| self.unlink(&mut o, nht, n, &mut i))
        };
        if let Some((dev, info)) = note {
            notify_dev(&dev, &info, crate::net::neigh_nl::RTM_DELNEIGH, 0);
        }
    }

    /// Every entry, while `g` is held (Linux neigh_dump_table and
    /// neigh_seq walk the buckets under RCU); callers filter by
    /// namespace
    pub fn iter_rcu<'a>(&'a self, g: &'a RcuReadGuard) -> impl Iterator<Item = &'a Neighbour> + 'a {
        self.nht.read(g).heads.iter().flat_map(move |b| b.iter(g))
    }

    /// Every entry with its bucket, bucket by bucket, while `g` is held
    /// (a dump's resumable walk, Linux neigh_dump_table)
    pub fn iter_buckets<'a>(
        &'a self,
        g: &'a RcuReadGuard,
    ) -> impl Iterator<Item = (u32, &'a Neighbour)> + 'a {
        (0u32..)
            .zip(self.nht.read(g).heads.iter())
            .flat_map(move |(b, h)| h.iter(g).map(move |n| (b, n)))
    }

    /// The entry for `key` on `dev`, as dumps report it
    pub fn info(&self, dev: &NetDevice, key: &Key) -> Option<NeighInfo> {
        let g = rcu::read_lock();
        self.lookup_rcu(&g, dev, key).map(|n| n.info(now_ms()))
    }
}

/// `n`'s timer expired (Linux neigh_timer_handler, ktimers/N): the
/// state machine's step, the timer re-armed under the entry's lock,
/// the probe or failure report after it
fn neigh_timer_handler(n: Arc<Neighbour>) {
    let tbl = n.tbl;
    let (act, note) = {
        let mut i = n.inner.lock();
        if i.dead {
            return;
        }
        let now = now_ms();
        let (act, notify) = i.st.timer(&tbl.nparms(&n, now), now);
        let note = notify.then(|| (n.dev.clone(), n.info_locked(&i, now)));
        sync_timer(&n, &i.st);
        (act, note)
    };
    if let Some((dev, info)) = note {
        notify_dev(&dev, &info, crate::net::neigh_nl::RTM_NEWNEIGH, 0);
    }
    tbl.after(&n, act);
}

impl Neighbour {
    /// Current state (NUD_*)
    pub fn state(&self) -> u8 {
        self.inner.lock().st.state
    }

    /// Its state for a dump at `now` (ms)
    pub fn info(&self, now: u64) -> NeighInfo {
        self.info_locked(&self.inner.lock(), now)
    }

    /// Its state from its locked part
    fn info_locked(&self, i: &Inner, now: u64) -> NeighInfo {
        let s = &i.st;
        NeighInfo {
            key: self.key,
            ifindex: self.dev.ifindex(),
            ty: self.ty,
            flags: s.flags,
            state: s.state,
            ha: s.ha,
            probes: s.probes,
            confirmed: now
                .cast_signed()
                .saturating_sub(s.confirmed)
                .max(0)
                .cast_unsigned(),
            used: now.saturating_sub(s.used),
            updated: now.saturating_sub(s.updated),
            protocol: i.protocol,
        }
    }

    /// Record who added it (NDA_PROTOCOL; Linux neigh_add's
    /// neigh->protocol)
    pub fn set_protocol(&self, p: u8) {
        self.inner.lock().protocol = p;
    }

    /// Protocol address as IPv4 (first 4 key bytes)
    pub fn key4(&self) -> crate::net::Ipv4Addr {
        crate::net::Ipv4Addr::from_be_bytes([self.key[0], self.key[1], self.key[2], self.key[3]])
    }
}

/// Announce a neighbour state change to `RTNLGRP_NEIGH` with no table or
/// entry locks held.
fn notify_dev(dev: &NetDevice, info: &NeighInfo, ty: u16, pid: u32) {
    let Some(net) = dev.net() else {
        return;
    };
    crate::net::neigh_nl::notify(&net, info, ty, pid);
}

/// Key of an IPv4 address
pub fn key4(a: crate::net::Ipv4Addr) -> Key {
    let mut k = [0u8; 16];
    k[..4].copy_from_slice(&a.to_be_bytes());
    k
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: Parms = Parms::DEFAULT;
    const MAC: Lladdr = [0x52, 0x55, 10, 0, 2, 2];

    fn fresh() -> NState {
        NState::new(100_000, 30_000)
    }

    /// An update: its action and whether it is announced, or its error
    fn up(
        s: &mut NState,
        ll: Option<Lladdr>,
        new: u8,
        flags: u32,
        now: u64,
    ) -> Result<(Act, bool), KernelError> {
        let (r, notify) = s.update(&P, ll, new, flags, now);
        r.map(|a| (a, notify))
    }

    /// Run the timer at its deadlines until it stops; returns the actions
    fn run(s: &mut NState, until: u64) -> Vec<(u64, Act)> {
        let mut out = Vec::new();
        while let Some(t) = s.timer {
            if t > until {
                break;
            }
            out.push((t, s.timer(&P, t).0));
        }
        out
    }

    #[test]
    fn unanswered_fails_after_three_broadcasts() {
        let mut s = fresh();
        let (v, a) = s.event_send(&P, 100_000);
        assert_eq!(v, Send::Queue);
        assert_eq!(a, Act::Solicit(None));
        assert_eq!(s.state, nud::INCOMPLETE);
        let acts = run(&mut s, 200_000);
        assert_eq!(
            acts,
            [
                (101_000, Act::Solicit(None)),
                (102_000, Act::Solicit(None)),
                (103_000, Act::Fail)
            ]
        );
        assert_eq!(s.state, nud::FAILED);
        assert_eq!(s.timer, None);
        // A new packet restarts resolution
        assert_eq!(s.event_send(&P, 200_000).0, Send::Queue);
        assert_eq!(s.state, nud::INCOMPLETE);
    }

    #[test]
    fn reply_flushes_queue() {
        let mut s = fresh();
        s.event_send(&P, 100_000);
        assert_eq!(
            up(&mut s, Some(MAC), nud::REACHABLE, 0, 100_200),
            Ok((Act::Flush(MAC), true))
        );
        assert_eq!(s.state, nud::REACHABLE);
        assert_eq!(s.event_send(&P, 100_300).0, Send::Now(MAC));
    }

    #[test]
    fn reachable_ages_to_stale_then_probes() {
        let mut s = fresh();
        up(&mut s, Some(MAC), nud::REACHABLE, upd::OVERRIDE, 100_000).unwrap();
        // Unused: REACHABLE -> STALE after the reachable time
        let acts = run(&mut s, 200_000);
        assert!(acts.iter().all(|&(t, a)| a == Act::None && t >= 130_000));
        assert_eq!(s.state, nud::STALE);
        assert_eq!(s.timer, None);
        // Use: STALE -> DELAY (sends now) -> PROBE (3 unicast) -> FAILED
        assert_eq!(s.event_send(&P, 140_000).0, Send::Now(MAC));
        assert_eq!(s.state, nud::DELAY);
        let acts = run(&mut s, 300_000);
        assert_eq!(
            acts,
            [
                (145_000, Act::Solicit(Some(MAC))),
                (146_000, Act::Solicit(Some(MAC))),
                (147_000, Act::Solicit(Some(MAC))),
                (148_000, Act::Fail)
            ]
        );
        assert_eq!(s.state, nud::FAILED);
    }

    /// Just after boot too a new entry is not confirmed: it is probed
    #[test]
    fn first_minute_is_unconfirmed() {
        for boot in [0, 3_000, 29_000, 60_000] {
            let mut s = NState::new(boot, 30_000);
            s.update(&P, Some(MAC), nud::STALE, 0, boot).0.unwrap();
            assert_eq!(s.event_send(&P, boot).0, Send::Now(MAC));
            assert_eq!(s.state, nud::DELAY);
            let t = s.timer.unwrap();
            assert_eq!(s.timer(&P, t).0, Act::Solicit(Some(MAC)), "{boot}");
            assert_eq!(s.state, nud::PROBE);
        }
    }

    #[test]
    fn delay_confirmed_returns_to_reachable() {
        let mut s = fresh();
        up(&mut s, Some(MAC), nud::STALE, upd::OVERRIDE, 100_000).unwrap();
        s.event_send(&P, 100_000);
        assert_eq!(s.state, nud::DELAY);
        // A reply confirms within the delay window
        up(&mut s, Some(MAC), nud::REACHABLE, 0, 102_000).unwrap();
        assert_eq!(s.state, nud::REACHABLE);
        assert!(s.timer.is_some());
    }

    #[test]
    fn address_change_needs_override() {
        let mut s = fresh();
        up(&mut s, Some(MAC), nud::REACHABLE, upd::OVERRIDE, 100_000).unwrap();
        let other = [2, 0, 0, 0, 0, 9];
        assert_eq!(
            up(&mut s, Some(other), nud::REACHABLE, 0, 100_100),
            Ok((Act::None, false))
        );
        assert_eq!(s.ha, MAC);
        up(&mut s, Some(other), nud::REACHABLE, upd::OVERRIDE, 100_200).unwrap();
        assert_eq!(s.ha, other);
    }

    #[test]
    fn permanent_is_sticky() {
        let mut s = fresh();
        up(
            &mut s,
            Some(MAC),
            nud::PERMANENT,
            upd::ADMIN | upd::OVERRIDE,
            1,
        )
        .unwrap();
        assert_eq!(
            up(&mut s, Some([1; 6]), nud::REACHABLE, upd::OVERRIDE, 2),
            Err(KernelError::NotPermitted)
        );
        assert_eq!(s.state, nud::PERMANENT);
        assert!(!s.stale_gc(&P, u64::MAX / 2));
        assert!(!s.forced_gc(u64::MAX / 2));
        assert_eq!(s.event_send(&P, 3).0, Send::Now(MAC));
    }

    /// What Linux announces (__neigh_update, neigh_timer_handler): a
    /// new state or address, an invalidation of a valid entry, a
    /// failure; not a no-op or REACHABLE -> DELAY
    #[test]
    fn notify_rules() {
        let mut s = fresh();
        assert_eq!(
            up(&mut s, None, nud::REACHABLE, 0, 1),
            Err(KernelError::InvalidArgument)
        );
        let f = upd::ADMIN | upd::OVERRIDE;
        assert_eq!(
            up(&mut s, Some(MAC), nud::PERMANENT, f, 1),
            Ok((Act::Flush(MAC), true))
        );
        assert_eq!(
            up(&mut s, Some(MAC), nud::PERMANENT, f, 2),
            Ok((Act::None, false))
        );
        assert_eq!(
            up(&mut s, Some([1; 6]), nud::PERMANENT, f, 3),
            Ok((Act::None, true))
        );
        assert_eq!(up(&mut s, None, nud::FAILED, f, 4), Ok((Act::None, true)));
        assert_eq!(up(&mut s, None, nud::FAILED, f, 5), Ok((Act::None, false)));
        // NTF_USE: PERMANENT dropped, nothing announced
        up(&mut s, Some(MAC), nud::PERMANENT, f, 6).unwrap();
        assert_eq!(
            up(&mut s, None, 0, upd::ADMIN | upd::USE, 7),
            Ok((Act::None, false))
        );
        assert_eq!(s.state, nud::NONE);
        // Timer: REACHABLE -> DELAY quietly, DELAY -> PROBE announced
        let mut s = fresh();
        up(&mut s, Some(MAC), nud::REACHABLE, upd::OVERRIDE, 100_000).unwrap();
        s.used = 130_000;
        let t = s.timer.unwrap();
        assert_eq!(s.timer(&P, t + 1), (Act::None, false));
        assert_eq!(s.state, nud::DELAY);
        let t = s.timer.unwrap();
        assert_eq!(s.timer(&P, t).1, true);
        assert_eq!(s.state, nud::PROBE);
    }

    /// An administrative change sets the NTF_* bits, even one refused
    /// for want of an address; others leave them
    #[test]
    fn flag_rules() {
        let f = upd::ADMIN | upd::OVERRIDE;
        let mut s = fresh();
        let r = s.update(&P, None, nud::STALE, f | upd::EXT_LEARNED, 1);
        assert_eq!(r, (Err(KernelError::InvalidArgument), true));
        assert_eq!(s.flags, ntf::EXT_LEARNED);
        assert!(s.gc_exempt() && !s.stale_gc(&P, u64::MAX / 2));
        // Not NTF_ROUTER without OVERRIDE_ISROUTER
        up(&mut s, Some(MAC), nud::STALE, f | upd::ISROUTER, 2).unwrap();
        assert_eq!(s.flags, 0);
        let r = f | upd::OVERRIDE_ISROUTER | upd::ISROUTER;
        assert_eq!(
            up(&mut s, Some(MAC), nud::STALE, r, 3),
            Ok((Act::None, true))
        );
        assert_eq!(s.flags, ntf::ROUTER);
        // What is learned from the network keeps them
        up(&mut s, Some(MAC), nud::REACHABLE, upd::OVERRIDE, 4).unwrap();
        assert_eq!(s.flags, ntf::ROUTER);
        // MANAGED leaves the state, but for PERMANENT
        up(&mut s, Some(MAC), nud::PERMANENT, f, 5).unwrap();
        assert_eq!(
            up(&mut s, None, nud::NONE, f | upd::MANAGED, 6),
            Ok((Act::None, true))
        );
        assert_eq!(s.flags & ntf::MANAGED, ntf::MANAGED);
        assert_eq!(s.state, nud::NONE);
    }

    /// A validated entry nobody answers for is STALE, not FAILED
    #[test]
    fn validated_outlives_probes() {
        for (flag, end) in [(0, nud::FAILED), (upd::EXT_VALIDATED, nud::STALE)] {
            let mut s = fresh();
            let f = upd::ADMIN | upd::OVERRIDE | flag;
            up(&mut s, Some(MAC), nud::PROBE, f, 100_000).unwrap();
            run(&mut s, 200_000);
            assert_eq!((s.state, s.timer), (end, None));
        }
    }

    #[test]
    fn gc_rules() {
        let mut s = fresh();
        up(&mut s, Some(MAC), nud::STALE, upd::OVERRIDE, 100_000).unwrap();
        assert!(!s.stale_gc(&P, 120_000));
        assert!(s.stale_gc(&P, 100_000 + P.gc_stale));
        assert!(!s.forced_gc(101_000));
        assert!(s.forced_gc(106_000));
    }

    fn skb(n: usize) -> Box<SkBuff> {
        let mut s = SkBuff::alloc(0, n, Gfp::KERNEL).unwrap();
        s.put(n).unwrap();
        s
    }

    /// The queue keeps the newest packets within its byte limit (Linux
    /// QUEUE_LEN_BYTES), dropping from the front
    #[test]
    fn arp_queue_is_byte_bounded() {
        let mut i = Inner {
            st: fresh(),
            arp_queue: SkbHead::new(),
            arp_queue_len_bytes: 0,
            dead: false,
            protocol: 0,
        };
        let size = skb(100).truesize();
        let limit = 3 * size + size / 2;
        for n in 0..10 {
            let d = i.enqueue(skb(100), limit);
            assert_eq!(d.len(), usize::from(n >= 3));
        }
        assert_eq!(i.arp_queue.len(), 3);
        assert_eq!(i.arp_queue_len_bytes, 3 * size);
        // A packet larger than the limit still goes in, alone
        let big = skb(4000);
        let bs = big.truesize();
        assert_eq!(i.enqueue(big, bs - 1).len(), 3);
        assert_eq!(i.arp_queue_len_bytes, bs);
        assert_eq!(i.take_queue().len(), 1);
        assert_eq!(i.arp_queue_len_bytes, 0);
    }
}
