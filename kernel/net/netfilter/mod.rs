//! Generic Netfilter hook core and `NETLINK_NETFILTER` dispatch (Linux
//! `net/netfilter/core.c`, `net/netfilter/nfnetlink.c`).
//!
//! Resident kernel code provides only the hook registry, per-skb conntrack
//! state tags, and `NETLINK_NETFILTER` subsystem dispatch; concrete tables,
//! expressions, stateful conntrack, and bridge-netfilter live in loadable `.ko`
//! modules (`nf_conntrack.ko`, `nf_tables.ko`, `br_netfilter.ko`).
//!
//! ## Locking
//!
//! - `NF_HOOKS`: `SpinRwLock<HookTable>` (fixed-capacity inline array, zero
//!   heap allocations), thread context only (softnet RX and socket TX read-lock;
//!   module init/exit write-lock). Never taken in hardirq; hook callbacks must
//!   not take `NF_HOOKS` recursively.
//! - `HOOK_COUNT`: `AtomicU32` fast-path counter checked with `Acquire` load
//!   so packets bypass `NF_HOOKS` completely when no hooks are registered.

pub mod netlink;

use alloc::boxed::Box;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::net::NetNamespace;
use crate::net::core::device::NetDevice;
use crate::net::core::skb::SkBuff;
use crate::sync::SpinRwLock;
use crate::util::error::KernelError;

/// Protocol families for Netfilter hooks (Linux `NFPROTO_*`).
pub const NFPROTO_INET: u8 = 1;
pub const NFPROTO_IPV4: u8 = 2;
pub const NFPROTO_IPV6: u8 = 10;

/// Hook numbers (Linux `NF_INET_*` / `NF_BR_*`).
pub const NF_INET_PRE_ROUTING: u8 = 0;
pub const NF_INET_LOCAL_IN: u8 = 1;
pub const NF_INET_FORWARD: u8 = 2;
pub const NF_INET_LOCAL_OUT: u8 = 3;
pub const NF_INET_POST_ROUTING: u8 = 4;

/// Hook verdict `NF_ACCEPT` (Linux `NF_ACCEPT`).
pub const NF_ACCEPT: u32 = 1;

/// Context passed to registered Netfilter hook callbacks.
pub struct NfHookState<'a> {
    pub pf: u8,
    pub hook: u8,
    pub net: &'a NetNamespace,
    pub in_dev: Option<&'a NetDevice>,
    pub out_dev: Option<&'a NetDevice>,
}

/// Hook function pointer signature called from the kernel or `.ko` modules.
/// Returns one of `NF_DROP`, `NF_ACCEPT`, `NF_STOLEN`, `NF_REPEAT`.
pub type NfHookFn = extern "C" fn(
    ctx: *mut c_void,
    skb: *mut hk_abi::drv::HkSkb,
    state: *const hk_abi::drv::HkNfHookState,
) -> u32;

#[derive(Clone, Copy)]
struct NfHookEntry {
    id: u64,
    pf: u8,
    hook: u8,
    priority: i32,
    func: NfHookFn,
    ctx: *mut c_void,
}

// SAFETY: module hook callback pointers and contexts remain valid until
// `unregister_hook` completes (enforced by module exit cleanup).
unsafe impl Send for NfHookEntry {}
// SAFETY: hook callbacks are reentrant across softnet/TX threads.
unsafe impl Sync for NfHookEntry {}

const MAX_NF_HOOKS: usize = 64;

const EMPTY_HOOK: NfHookEntry = NfHookEntry {
    id: 0,
    pf: 0,
    hook: 0,
    priority: 0,
    func: dummy_hook,
    ctx: core::ptr::null_mut(),
};

struct HookTable {
    entries: [NfHookEntry; MAX_NF_HOOKS],
    len: usize,
}

impl HookTable {
    const fn new() -> Self {
        Self {
            entries: [EMPTY_HOOK; MAX_NF_HOOKS],
            len: 0,
        }
    }

    fn as_slice(&self) -> &[NfHookEntry] {
        &self.entries[..self.len]
    }
}

static HOOK_COUNT: AtomicU32 = AtomicU32::new(0);
static NEXT_HOOK_ID: AtomicU64 = AtomicU64::new(1);
static NF_HOOKS: SpinRwLock<HookTable> = SpinRwLock::new(HookTable::new());

/// Register a Netfilter hook sorted by `(pf, hook, priority)`.
/// Returns a unique hook id for [`unregister_hook`].
pub fn register_hook(
    pf: u8,
    hook: u8,
    priority: i32,
    func: NfHookFn,
    ctx: *mut c_void,
) -> Result<u64, KernelError> {
    let id = NEXT_HOOK_ID.fetch_add(1, Ordering::Relaxed);
    let entry = NfHookEntry {
        id,
        pf,
        hook,
        priority,
        func,
        ctx,
    };
    let mut hooks = NF_HOOKS.write();
    if hooks.len >= MAX_NF_HOOKS {
        return Err(KernelError::NoSpace);
    }
    let pos = hooks
        .as_slice()
        .iter()
        .position(|h| h.priority > priority)
        .unwrap_or(hooks.len);
    for i in (pos..hooks.len).rev() {
        hooks.entries[i + 1] = hooks.entries[i];
    }
    hooks.entries[pos] = entry;
    hooks.len += 1;
    HOOK_COUNT.fetch_add(1, Ordering::Release);
    Ok(id)
}

/// Unregister a Netfilter hook previously registered via [`register_hook`].
pub fn unregister_hook(id: u64) -> bool {
    let mut hooks = NF_HOOKS.write();
    let Some(pos) = hooks.as_slice().iter().position(|h| h.id == id) else {
        return false;
    };
    for i in pos..hooks.len - 1 {
        hooks.entries[i] = hooks.entries[i + 1];
    }
    hooks.len -= 1;
    let tail = hooks.len;
    hooks.entries[tail] = EMPTY_HOOK;
    HOOK_COUNT.fetch_sub(1, Ordering::Release);
    true
}

/// Fast check: are any Netfilter hooks currently registered?
#[inline]
pub fn has_hooks() -> bool {
    HOOK_COUNT.load(Ordering::Acquire) != 0
}

/// Invoke all hooks matching `pf` (and `NFPROTO_INET` when `pf` is IPv4 or
/// IPv6) at `hook` in ascending priority order on a borrowed `SkBuff`.
///
/// Safe in atomic context (never acquires sleeping locks or allocates).
/// Returns `NF_ACCEPT`, `NF_DROP`, or `NF_STOLEN`.
pub fn nf_hook_mut_id(
    pf: u8,
    hook: u8,
    netns_id: u64,
    in_dev: Option<&NetDevice>,
    out_dev: Option<&NetDevice>,
    skb: &mut SkBuff,
) -> u32 {
    if !has_hooks() {
        return NF_ACCEPT;
    }

    // Snapshot matching hooks under brief read lock so callbacks can safely
    // acquire their own locks or send packets without holding `NF_HOOKS`.
    let mut matched = [NfHookEntry {
        id: 0,
        pf: 0,
        hook: 0,
        priority: 0,
        func: dummy_hook,
        ctx: core::ptr::null_mut(),
    }; 32];
    let mut count = 0usize;
    {
        let hooks = NF_HOOKS.read();
        let match_inet = pf == NFPROTO_IPV4 || pf == NFPROTO_IPV6;
        for h in hooks.as_slice() {
            if h.hook == hook
                && (h.pf == pf || (match_inet && h.pf == NFPROTO_INET))
                && count < matched.len()
            {
                matched[count] = *h;
                count += 1;
            }
        }
    }
    if count == 0 {
        return NF_ACCEPT;
    }

    let c_state = hk_abi::drv::HkNfHookState {
        pf,
        hook,
        _pad: [0; 2],
        netns_id,
        in_ifindex: in_dev.map_or(0, NetDevice::ifindex),
        out_ifindex: out_dev.map_or(0, NetDevice::ifindex),
        in_dev: in_dev.map_or(core::ptr::null(), |d| core::ptr::from_ref(d).cast()),
        out_dev: out_dev.map_or(core::ptr::null(), |d| core::ptr::from_ref(d).cast()),
    };

    for entry in &matched[..count] {
        let skb_ptr = core::ptr::from_mut(skb).cast::<hk_abi::drv::HkSkb>();
        let verdict = (entry.func)(entry.ctx, skb_ptr, &raw const c_state);
        if verdict != NF_ACCEPT {
            return verdict;
        }
    }
    NF_ACCEPT
}

/// Invoke all hooks matching `pf` (and `NFPROTO_INET` when `pf` is IPv4 or
/// IPv6) at `hook` in ascending priority order on a borrowed `SkBuff`.
///
/// Returns `NF_ACCEPT`, `NF_DROP`, or `NF_STOLEN`.
pub fn nf_hook_mut(state: &NfHookState<'_>, skb: &mut SkBuff) -> u32 {
    nf_hook_mut_id(
        state.pf,
        state.hook,
        state.net.id,
        state.in_dev,
        state.out_dev,
        skb,
    )
}

/// Invoke all hooks matching `pf` (and `NFPROTO_INET` when `pf` is IPv4 or
/// IPv6) at `hook` in ascending priority order.
///
/// Returns `Some(skb)` if accepted, or `None` if dropped/stolen.
pub fn nf_hook(state: &NfHookState<'_>, mut skb: Box<SkBuff>) -> Option<Box<SkBuff>> {
    (nf_hook_mut(state, &mut skb) == NF_ACCEPT).then_some(skb)
}

extern "C" fn dummy_hook(
    _ctx: *mut c_void,
    _skb: *mut hk_abi::drv::HkSkb,
    _state: *const hk_abi::drv::HkNfHookState,
) -> u32 {
    NF_ACCEPT
}
