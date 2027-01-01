//! Extended networking, RTNL link ops, Netfilter, Netlink, Genetlink,
//! iSCSI netlink, and dynamic net sysctl exports for loadable `.ko` modules.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;

use crate::export_symbol;
use crate::mm::alloc::page_alloc::Gfp;
use crate::net::core::csum::Summed;
use crate::net::core::dev as netdev_core;
use crate::net::core::device::{LinkInfo, NetDevice, NetDeviceOps, RxHandler};
use crate::net::core::netns;
use crate::net::core::skb::SkBuff;
use crate::net::core::sysctl::{self as net_sysctl, DynNetCtl};
use crate::net::ethernet::EtherType;
use crate::net::netfilter::{self, NfHookState};
use crate::net::netlink::{self, NlSock, genetlink, rtnetlink};
use crate::util::error::KernelError;
use crate::util::kalloc::{try_arc, try_box_gfp};

use super::super::drv_abi::*;
use super::{errno_to_err, set_err, str_from_raw};

/// Borrow an `&Arc<NetDevice>` from a `*const HkNetDev` without altering refcount.
///
/// # Safety
/// `dev` must be a live handle made from an `Arc<NetDevice>`.
unsafe fn netdev_borrow(dev: *const HkNetDev) -> core::mem::ManuallyDrop<Arc<NetDevice>> {
    // SAFETY: caller contract.
    core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(dev.cast::<NetDevice>()) })
}

// ============================================================================
// Extended SkBuff operations
// ============================================================================

/// Prepend `len` bytes to `skb` and return a writable pointer, or null.
///
/// # Safety
/// `skb` must be a valid `*mut HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_push(skb: *mut HkSkb, len: usize) -> *mut u8 {
    if skb.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let s = unsafe { &mut *skb.cast::<SkBuff>() };
    s.push(len)
        .map_or(core::ptr::null_mut(), |b| b.as_mut_ptr())
}
export_symbol!(hk_skb_push);

/// Pull `len` bytes from the front of `skb`.
///
/// # Safety
/// `skb` must be a valid `*mut HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_pull(skb: *mut HkSkb, len: usize) -> bool {
    if skb.is_null() {
        return false;
    }
    // SAFETY: caller contract.
    let s = unsafe { &mut *skb.cast::<SkBuff>() };
    s.may_pull(len) && s.pull(len).is_some()
}
export_symbol!(hk_skb_pull);

/// Unpull `len` bytes previously pulled from the front of `skb`.
///
/// # Safety
/// `skb` must be a valid `*mut HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_unpull(skb: *mut HkSkb, len: usize) -> bool {
    if skb.is_null() {
        return false;
    }
    // SAFETY: caller contract.
    unsafe { &mut *skb.cast::<SkBuff>() }.unpull(len).is_some()
}
export_symbol!(hk_skb_unpull);

/// Trim `len` bytes from the end of `skb`.
///
/// # Safety
/// `skb` must be a valid `*mut HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_trim(skb: *mut HkSkb, len: usize) -> bool {
    if skb.is_null() {
        return false;
    }
    // SAFETY: caller contract.
    unsafe { &mut *skb.cast::<SkBuff>() }.trim(len).is_some()
}
export_symbol!(hk_skb_trim);

/// Clone `skb` (shared data, independent headers/metadata). Null on OOM.
///
/// # Safety
/// `skb` must be a valid `*const HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_clone(skb: *const HkSkb, gfp_atomic: bool) -> *mut HkSkb {
    if skb.is_null() {
        return core::ptr::null_mut();
    }
    let gfp = if gfp_atomic { Gfp::ATOMIC } else { Gfp::KERNEL };
    // SAFETY: caller contract.
    let s = unsafe { &*skb.cast::<SkBuff>() };
    let Some(cloned) = s.clone_gfp(gfp) else {
        return core::ptr::null_mut();
    };
    match try_box_gfp(cloned, gfp) {
        Ok(b) => Box::into_raw(b).cast::<HkSkb>(),
        Err(_) => core::ptr::null_mut(),
    }
}
export_symbol!(hk_skb_clone);

/// Linearize any paged fragments in `skb` into its head buffer.
///
/// # Safety
/// `skb` must be a valid `*mut HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_linearize(skb: *mut HkSkb) -> bool {
    if skb.is_null() {
        return false;
    }
    // SAFETY: caller contract.
    unsafe { &mut *skb.cast::<SkBuff>() }.linearize()
}
export_symbol!(hk_skb_linearize);

/// Attach `dev` (or clear if null) as `skb.dev`.
///
/// # Safety
/// `skb` must be a valid `*mut HkSkb`; `dev` null or a live `*const HkNetDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_set_dev(skb: *mut HkSkb, dev: *const HkNetDev) {
    if skb.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let s = unsafe { &mut *skb.cast::<SkBuff>() };
    if dev.is_null() {
        s.dev = None;
    } else {
        // SAFETY: caller contract.
        let d = unsafe { netdev_borrow(dev) };
        s.dev = Some(Arc::clone(&d));
    }
}
export_symbol!(hk_skb_set_dev);

/// Return a strong reference to `skb.dev` (caller releases via `hk_netdev_put`),
/// or null if unset.
///
/// # Safety
/// `skb` must be a valid `*const HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_dev(skb: *const HkSkb) -> *mut HkNetDev {
    if skb.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let s = unsafe { &*skb.cast::<SkBuff>() };
    match s.dev.as_ref() {
        Some(d) => Arc::into_raw(Arc::clone(d)).cast_mut().cast::<HkNetDev>(),
        None => core::ptr::null_mut(),
    }
}
export_symbol!(hk_skb_dev);

/// Read `skb.nf_ct_state`.
///
/// # Safety
/// `skb` must be a valid `*const HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_ct_state(skb: *const HkSkb) -> u8 {
    if skb.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*skb.cast::<SkBuff>() }.nf_ct_state
}
export_symbol!(hk_skb_ct_state);

/// Write `skb.nf_ct_state`.
///
/// # Safety
/// `skb` must be a valid `*mut HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_set_ct_state(skb: *mut HkSkb, state: u8) {
    if !skb.is_null() {
        // SAFETY: caller contract.
        unsafe { &mut *skb.cast::<SkBuff>() }.nf_ct_state = state;
    }
}
export_symbol!(hk_skb_set_ct_state);

/// Read `skb.nf_ct_flags`.
///
/// # Safety
/// `skb` must be a valid `*const HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_ct_flags(skb: *const HkSkb) -> u8 {
    if skb.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*skb.cast::<SkBuff>() }.nf_ct_flags
}
export_symbol!(hk_skb_ct_flags);

/// Write `skb.nf_ct_flags`.
///
/// # Safety
/// `skb` must be a valid `*mut HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_set_ct_flags(skb: *mut HkSkb, flags: u8) {
    if !skb.is_null() {
        // SAFETY: caller contract.
        unsafe { &mut *skb.cast::<SkBuff>() }.nf_ct_flags = flags;
    }
}
export_symbol!(hk_skb_set_ct_flags);

/// Read `skb.mark`.
///
/// # Safety
/// `skb` must be a valid `*const HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_mark(skb: *const HkSkb) -> u32 {
    if skb.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*skb.cast::<SkBuff>() }.mark
}
export_symbol!(hk_skb_mark);

/// Write `skb.mark`.
///
/// # Safety
/// `skb` must be a valid `*mut HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_set_mark(skb: *mut HkSkb, mark: u32) {
    if !skb.is_null() {
        // SAFETY: caller contract.
        unsafe { &mut *skb.cast::<SkBuff>() }.mark = mark;
    }
}
export_symbol!(hk_skb_set_mark);

/// Transmit `skb` via `dev_queue_xmit`, consuming ownership of `skb`.
///
/// # Safety
/// `skb` must be an exclusively owned `*mut HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_dev_queue_xmit(skb: *mut HkSkb) -> i32 {
    if skb.is_null() {
        return -KernelError::InvalidArgument.errno();
    }
    // SAFETY: caller transfers ownership of `skb`.
    let s = unsafe { Box::from_raw(skb.cast::<SkBuff>()) };
    match netdev_core::dev_queue_xmit(s) {
        Ok(()) => 0,
        Err(e) => -e.errno(),
    }
}
export_symbol!(hk_skb_dev_queue_xmit);

/// Queue `skb` on this CPU's softnet backlog (`netif_rx`), consuming `skb`.
///
/// # Safety
/// `skb` must be an exclusively owned `*mut HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_netif_rx(skb: *mut HkSkb) -> bool {
    if skb.is_null() {
        return false;
    }
    // SAFETY: caller transfers ownership of `skb`.
    let s = unsafe { Box::from_raw(skb.cast::<SkBuff>()) };
    netdev_core::netif_rx(s)
}
export_symbol!(hk_skb_netif_rx);

/// Set `skb.protocol` from big-endian EtherType value.
///
/// # Safety
/// `skb` must be a valid `*mut HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_set_protocol(skb: *mut HkSkb, proto_be: u16) {
    if !skb.is_null() {
        // SAFETY: caller contract.
        unsafe { &mut *skb.cast::<SkBuff>() }.protocol = EtherType::from_be(proto_be);
    }
}
export_symbol!(hk_skb_set_protocol);

/// Read `skb.protocol` as big-endian EtherType value.
///
/// # Safety
/// `skb` must be a valid `*const HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_protocol(skb: *const HkSkb) -> u16 {
    if skb.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*skb.cast::<SkBuff>() }.protocol.to_be()
}
export_symbol!(hk_skb_protocol);

/// Mark `skb.ip_summed` as `CHECKSUM_UNNECESSARY`.
///
/// # Safety
/// `skb` must be a valid `*mut HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_set_csum_unnecessary(skb: *mut HkSkb) {
    if !skb.is_null() {
        // SAFETY: caller contract.
        unsafe { &mut *skb.cast::<SkBuff>() }.ip_summed = Summed::Unnecessary;
    }
}
export_symbol!(hk_skb_set_csum_unnecessary);

// ============================================================================
// Virtual NetDevice & RTNL Link Ops
// ============================================================================

struct ModVirtNetDevOps {
    vops: HkVirtNetDevOps,
    kind: String,
}

// SAFETY: module warrants virtual netdev ops context is Send + Sync.
unsafe impl Send for ModVirtNetDevOps {}
// SAFETY: same as Send.
unsafe impl Sync for ModVirtNetDevOps {}

impl Drop for ModVirtNetDevOps {
    fn drop(&mut self) {
        if let Some(f) = self.vops.ops.drop_ctx {
            // SAFETY: module drop callback matches `ctx`.
            unsafe { f(self.vops.ops.ctx) };
        }
    }
}

impl NetDeviceOps for ModVirtNetDevOps {
    fn xmit(&self, mut skb: Box<SkBuff>) -> Result<(), KernelError> {
        skb.dev = None;
        let raw = Box::into_raw(skb).cast::<HkSkb>();
        // SAFETY: transfers ownership of `raw` to module `xmit`.
        let rc = unsafe { (self.vops.ops.xmit)(self.vops.ops.ctx, raw) };
        if rc == 0 {
            Ok(())
        } else {
            Err(errno_to_err(rc))
        }
    }

    fn mtu(&self) -> u32 {
        if self.vops.ops.mtu != 0 {
            self.vops.ops.mtu
        } else {
            1500
        }
    }

    fn max_mtu(&self) -> u32 {
        if self.vops.ops.max_mtu != 0 {
            self.vops.ops.max_mtu
        } else {
            65535
        }
    }

    fn open(&self, dev: &Arc<NetDevice>) -> Result<(), KernelError> {
        let Some(f) = self.vops.ops.open else {
            return Ok(());
        };
        // SAFETY: `dev` is live during `open`.
        let rc = unsafe { f(self.vops.ops.ctx, Arc::as_ptr(dev).cast::<HkNetDev>()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(errno_to_err(rc))
        }
    }

    fn stop(&self, dev: &Arc<NetDevice>) -> Result<(), KernelError> {
        let Some(f) = self.vops.ops.stop else {
            return Ok(());
        };
        // SAFETY: `dev` is live during `stop`.
        let rc = unsafe { f(self.vops.ops.ctx, Arc::as_ptr(dev).cast::<HkNetDev>()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(errno_to_err(rc))
        }
    }

    fn set_mac(&self, _mac: &[u8; 6]) -> Result<(), KernelError> {
        Ok(())
    }

    fn link_kind_owned(&self) -> Option<String> {
        if self.kind.is_empty() {
            None
        } else {
            Some(self.kind.clone())
        }
    }

    fn add_slave(&self, dev: &Arc<NetDevice>, slave: &Arc<NetDevice>) -> Result<(), KernelError> {
        let Some(f) = self.vops.add_slave else {
            return Err(KernelError::OperationNotSupported);
        };
        // SAFETY: both `dev` and `slave` are live under RTNL.
        let rc = unsafe {
            f(
                self.vops.ops.ctx,
                Arc::as_ptr(dev).cast::<HkNetDev>(),
                Arc::as_ptr(slave).cast::<HkNetDev>(),
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(errno_to_err(rc))
        }
    }

    fn del_slave(&self, dev: &Arc<NetDevice>, slave: &Arc<NetDevice>) -> Result<(), KernelError> {
        let Some(f) = self.vops.del_slave else {
            return Err(KernelError::OperationNotSupported);
        };
        // SAFETY: both `dev` and `slave` are live under RTNL.
        let rc = unsafe {
            f(
                self.vops.ops.ctx,
                Arc::as_ptr(dev).cast::<HkNetDev>(),
                Arc::as_ptr(slave).cast::<HkNetDev>(),
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(errno_to_err(rc))
        }
    }

    fn fill_link_info(&self, out: &mut Vec<u8>) {
        let Some(f) = self.vops.fill_link_info else {
            return;
        };
        let mut buf = [0u8; 256];
        // SAFETY: `buf` is writable for `buf.len()` bytes.
        let n = unsafe { f(self.vops.ops.ctx, buf.as_mut_ptr(), buf.len()) };
        let n = n.min(buf.len());
        if n > 0 && out.try_reserve(n).is_ok() {
            out.extend_from_slice(&buf[..n]);
        }
    }
}

/// Allocate an unregistered virtual `NetDevice` from inside an RTNL `newlink`
/// callback (RTNL already held). Returns owned `*mut HkNetDev` or null.
///
/// # Safety
/// `name`/`mac`/`ops` must be valid; `err_out` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_alloc_rtnl(
    name: *const u8,
    name_len: usize,
    mac: *const u8,
    ops: *const HkVirtNetDevOps,
    err_out: *mut i32,
) -> *mut HkNetDev {
    if ops.is_null() {
        // SAFETY: `err_out` contract.
        unsafe { set_err(err_out, KernelError::InvalidArgument) };
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let name_str = match unsafe { str_from_raw(name, name_len) } {
        Ok(s) if !s.is_empty() => s,
        _ => {
            // SAFETY: `err_out` contract.
            unsafe { set_err(err_out, KernelError::InvalidArgument) };
            return core::ptr::null_mut();
        }
    };
    // SAFETY: caller contract.
    let vops = unsafe { *ops };
    // SAFETY: caller contract.
    let kind_str = match unsafe { str_from_raw(vops.link_kind, vops.link_kind_len) } {
        Ok(s) => String::from(s),
        Err(e) => {
            // SAFETY: `err_out` contract.
            unsafe { set_err(err_out, e) };
            return core::ptr::null_mut();
        }
    };
    let mut mac_bytes = [0u8; 6];
    if !mac.is_null() {
        // SAFETY: caller contract (6 bytes).
        unsafe { core::ptr::copy_nonoverlapping(mac, mac_bytes.as_mut_ptr(), 6) };
    }
    let link_info = match vops.link_type {
        HK_LINK_INFO_NONE => LinkInfo::NONE,
        _ => LinkInfo::ETHER,
    };
    let Ok(mod_ops) = try_arc(ModVirtNetDevOps {
        vops,
        kind: kind_str,
    }) else {
        // SAFETY: `err_out` contract.
        unsafe { set_err(err_out, KernelError::OutOfMemory) };
        return core::ptr::null_mut();
    };
    let dev = match NetDevice::try_new_arc(String::from(name_str), mac_bytes, link_info, mod_ops) {
        Ok(d) => d,
        Err(e) => {
            // SAFETY: `err_out` contract.
            unsafe { set_err(err_out, e) };
            return core::ptr::null_mut();
        }
    };
    if let Some(post) = vops.ops.post_alloc {
        // SAFETY: `dev` is live.
        let rc = unsafe { post(vops.ops.ctx, Arc::as_ptr(&dev).cast::<HkNetDev>()) };
        if rc < 0 {
            // SAFETY: `err_out` contract.
            unsafe { set_err(err_out, errno_to_err(rc)) };
            return core::ptr::null_mut();
        }
    }
    Arc::into_raw(dev).cast_mut().cast::<HkNetDev>()
}
export_symbol!(hk_netdev_alloc_rtnl);

/// Return `dev.ifindex()`.
///
/// # Safety
/// `dev` must be a live `*const HkNetDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_ifindex(dev: *const HkNetDev) -> u32 {
    if dev.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*dev.cast::<NetDevice>() }.ifindex()
}
export_symbol!(hk_netdev_ifindex);

/// Return the network namespace ID of `dev` (or 0 if unregistered).
///
/// # Safety
/// `dev` must be a live `*const HkNetDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_netns_id(dev: *const HkNetDev) -> u64 {
    if dev.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*dev.cast::<NetDevice>() }
        .net()
        .map_or(0, |n| n.id)
}
export_symbol!(hk_netdev_netns_id);

/// Copy `dev`'s 6-byte MAC address to `out`.
///
/// # Safety
/// `dev` must be live; `out` writable for 6 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_mac(dev: *const HkNetDev, out: *mut u8) {
    if dev.is_null() || out.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let m = unsafe { &*dev.cast::<NetDevice>() }.mac();
    // SAFETY: caller contract.
    unsafe { core::ptr::copy_nonoverlapping(m.as_ptr(), out, 6) };
}
export_symbol!(hk_netdev_mac);

/// Return `dev.mtu()`.
///
/// # Safety
/// `dev` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_mtu(dev: *const HkNetDev) -> u32 {
    if dev.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*dev.cast::<NetDevice>() }.mtu()
}
export_symbol!(hk_netdev_mtu);

/// Return `dev.is_up()`.
///
/// # Safety
/// `dev` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_is_up(dev: *const HkNetDev) -> bool {
    if dev.is_null() {
        return false;
    }
    // SAFETY: caller contract.
    unsafe { &*dev.cast::<NetDevice>() }.is_up()
}
export_symbol!(hk_netdev_is_up);

/// Look up a `NetDevice` by `(netns_id, ifindex)`, returning a strong ref
/// released via `hk_netdev_put`, or null.
///
/// # Safety
/// Thread context only.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_get_by_index(netns_id: u64, ifindex: u32) -> *mut HkNetDev {
    let Some(net) = netns::find_net_ns_by_id(netns_id) else {
        return core::ptr::null_mut();
    };
    match net.dev_get_by_index(ifindex) {
        Some(d) => Arc::into_raw(d).cast_mut().cast::<HkNetDev>(),
        None => core::ptr::null_mut(),
    }
}
export_symbol!(hk_netdev_get_by_index);

/// Look up a `NetDevice` by `(netns_id, name)`, returning a strong ref
/// released via `hk_netdev_put`, or null.
///
/// # Safety
/// `name` must be valid for `name_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_get_by_name(
    netns_id: u64,
    name: *const u8,
    name_len: usize,
) -> *mut HkNetDev {
    // SAFETY: caller contract.
    let Ok(name) = (unsafe { str_from_raw(name, name_len) }) else {
        return core::ptr::null_mut();
    };
    let Some(net) = netns::find_net_ns_by_id(netns_id) else {
        return core::ptr::null_mut();
    };
    match net.get_device(name) {
        Some(d) => Arc::into_raw(d).cast_mut().cast::<HkNetDev>(),
        None => core::ptr::null_mut(),
    }
}
export_symbol!(hk_netdev_get_by_name);

/// Read the primary IPv4 address (4 big-endian bytes) configured on `dev`.
/// Returns `true` if `dev` has an IPv4 address.
///
/// # Safety
/// `dev` must be live; `addr_out` writable for 4 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_primary_ipv4(dev: *const HkNetDev, addr_out: *mut u8) -> bool {
    if dev.is_null() || addr_out.is_null() {
        return false;
    }
    // SAFETY: caller contract.
    let d = unsafe { &*dev.cast::<NetDevice>() };
    let g = crate::sync::rcu::read_lock();
    let Some(ifa) = d.in_dev().addrs(&g).next() else {
        return false;
    };
    let octets = ifa.local.octets();
    // SAFETY: caller contract (4 bytes).
    unsafe { core::ptr::copy_nonoverlapping(octets.as_ptr(), addr_out, 4) };
    true
}
export_symbol!(hk_netdev_primary_ipv4);

/// Install (`cb = Some`) or clear (`cb = None`) a port receive handler on `dev`.
///
/// # Safety
/// `dev` must be live; `cb`/`ctx` must remain valid until cleared.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_set_rx_handler(
    dev: *const HkNetDev,
    cb: Option<HkRxHandlerFn>,
    ctx: *mut c_void,
) -> i32 {
    if dev.is_null() {
        return -KernelError::InvalidArgument.errno();
    }
    // SAFETY: caller contract.
    let d = unsafe { &*dev.cast::<NetDevice>() };
    let handler = cb.map(|func| RxHandler { func, ctx });
    match d.set_rx_handler(handler) {
        Ok(()) => 0,
        Err(e) => -e.errno(),
    }
}
export_symbol!(hk_netdev_set_rx_handler);

/// Register dynamic RTNL link operations for `kind`.
///
/// # Safety
/// `kind` and `ops` must be valid; callbacks stay valid until unregistered.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_rtnl_register_link_ops(
    kind: *const u8,
    kind_len: usize,
    ops: *const HkRtnlLinkOps,
) -> i32 {
    if ops.is_null() {
        return -KernelError::InvalidArgument.errno();
    }
    // SAFETY: caller contract.
    let Ok(kind_str) = (unsafe { str_from_raw(kind, kind_len) }) else {
        return -KernelError::InvalidArgument.errno();
    };
    // SAFETY: caller contract.
    let link_ops = unsafe { *ops };
    match rtnetlink::link::register_link_ops(String::from(kind_str), link_ops) {
        Ok(()) => 0,
        Err(e) => -e.errno(),
    }
}
export_symbol!(hk_rtnl_register_link_ops);

/// Unregister dynamic RTNL link operations for `kind`.
///
/// # Safety
/// `kind` must be valid for `kind_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_rtnl_unregister_link_ops(kind: *const u8, kind_len: usize) {
    // SAFETY: caller contract.
    if let Ok(kind_str) = unsafe { str_from_raw(kind, kind_len) } {
        rtnetlink::link::unregister_link_ops(kind_str);
    }
}
export_symbol!(hk_rtnl_unregister_link_ops);

// ============================================================================
// Netfilter hooks & NETLINK_NETFILTER
// ============================================================================

/// Register a Netfilter hook; returns non-zero hook ID, or 0 on error.
///
/// # Safety
/// `func`/`ctx` must remain valid until `hk_nf_unregister_hook`; `err_out` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_nf_register_hook(
    pf: u8,
    hook: u8,
    priority: i32,
    func: HkNfHookFn,
    ctx: *mut c_void,
    err_out: *mut i32,
) -> u64 {
    match netfilter::register_hook(pf, hook, priority, func, ctx) {
        Ok(id) => id,
        Err(e) => {
            // SAFETY: `err_out` contract.
            unsafe { set_err(err_out, e) };
            0
        }
    }
}
export_symbol!(hk_nf_register_hook);

/// Unregister a Netfilter hook by ID.
#[unsafe(no_mangle)]
pub extern "C" fn hk_nf_unregister_hook(id: u64) -> bool {
    netfilter::unregister_hook(id)
}
export_symbol!(hk_nf_unregister_hook);

/// Invoke registered Netfilter hooks for `(pf, hook)` on borrowed `skb`.
/// Returns `HK_NF_ACCEPT`, `HK_NF_DROP`, or `HK_NF_STOLEN`.
///
/// # Safety
/// `skb` must be valid; `in_dev`/`out_dev` null or live `*const HkNetDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_nf_hook_run(
    pf: u8,
    hook: u8,
    netns_id: u64,
    in_dev: *const HkNetDev,
    out_dev: *const HkNetDev,
    skb: *mut HkSkb,
) -> u32 {
    if skb.is_null() {
        return HK_NF_DROP;
    }
    let Some(net) = netns::find_net_ns_by_id(netns_id) else {
        return HK_NF_ACCEPT;
    };
    // SAFETY: caller contract.
    let s = unsafe { &mut *skb.cast::<SkBuff>() };
    // SAFETY: caller contract.
    let in_d = (!in_dev.is_null()).then(|| unsafe { &*in_dev.cast::<NetDevice>() });
    // SAFETY: caller contract.
    let out_d = (!out_dev.is_null()).then(|| unsafe { &*out_dev.cast::<NetDevice>() });
    netfilter::nf_hook_mut(
        &NfHookState {
            pf,
            hook,
            net: &net,
            in_dev: in_d,
            out_dev: out_d,
        },
        s,
    )
}
export_symbol!(hk_nf_hook_run);

/// Register a `NETLINK_NETFILTER` subsystem handler (`subsys_id`).
///
/// # Safety
/// `handler`/`ctx` must remain valid until `hk_nfnl_unregister_subsys`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_nfnl_register_subsys(
    subsys_id: u8,
    handler: HkNfnlHandlerFn,
    ctx: *mut c_void,
) -> i32 {
    match netfilter::netlink::register_subsys(subsys_id, handler, ctx) {
        Ok(()) => 0,
        Err(e) => -e.errno(),
    }
}
export_symbol!(hk_nfnl_register_subsys);

/// Unregister a `NETLINK_NETFILTER` subsystem handler.
#[unsafe(no_mangle)]
pub extern "C" fn hk_nfnl_unregister_subsys(subsys_id: u8) {
    netfilter::netlink::unregister_subsys(subsys_id);
}
export_symbol!(hk_nfnl_unregister_subsys);

// ============================================================================
// Netlink unicast / broadcast, Genetlink, iSCSI netlink
// ============================================================================

/// Send a kernel netlink reply message on a borrowed `nl_sock`.
///
/// # Safety
/// `nl_sock` must be live; `data` readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_nl_unicast(
    nl_sock: *const HkNlSock,
    data: *const u8,
    len: usize,
) -> i32 {
    if nl_sock.is_null() || (len > 0 && data.is_null()) {
        return -KernelError::InvalidArgument.errno();
    }
    // SAFETY: caller contract.
    let sk = unsafe { &*nl_sock.cast::<NlSock>() };
    let slice = if len == 0 {
        &[]
    } else {
        // SAFETY: caller contract.
        unsafe { core::slice::from_raw_parts(data, len) }
    };
    let mut v = Vec::new();
    if v.try_reserve_exact(slice.len()).is_err() {
        return -KernelError::OutOfMemory.errno();
    }
    v.extend_from_slice(slice);
    if sk.unicast(netlink::kernel_skb(v, 0)) {
        0
    } else {
        -KernelError::NoBufferSpace.errno()
    }
}
export_symbol!(hk_nl_unicast);

/// Send a kernel netlink message to a socket identified by `(netns_id, protocol, portid)`.
///
/// # Safety
/// `data` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_nl_unicast_pid(
    netns_id: u64,
    protocol: i32,
    portid: u32,
    data: *const u8,
    len: usize,
) -> i32 {
    if len > 0 && data.is_null() {
        return -KernelError::InvalidArgument.errno();
    }
    let Some(net) = netns::find_net_ns_by_id(netns_id) else {
        return -KernelError::NoDevice.errno();
    };
    let slice = if len == 0 {
        &[]
    } else {
        // SAFETY: caller contract.
        unsafe { core::slice::from_raw_parts(data, len) }
    };
    let mut v = Vec::new();
    if v.try_reserve_exact(slice.len()).is_err() {
        return -KernelError::OutOfMemory.errno();
    }
    v.extend_from_slice(slice);
    if netlink::unicast_pid(&net, protocol, portid, v) {
        0
    } else {
        -KernelError::ConnectionRefused.errno()
    }
}
export_symbol!(hk_nl_unicast_pid);

/// Broadcast a kernel netlink message to multicast `group` on `(netns_id, protocol)`.
///
/// # Safety
/// `data` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_nl_broadcast(
    netns_id: u64,
    protocol: i32,
    group: u32,
    data: *const u8,
    len: usize,
) -> i32 {
    if len > 0 && data.is_null() {
        return -KernelError::InvalidArgument.errno();
    }
    let Some(net) = netns::find_net_ns_by_id(netns_id) else {
        return -KernelError::NoDevice.errno();
    };
    let slice = if len == 0 {
        &[]
    } else {
        // SAFETY: caller contract.
        unsafe { core::slice::from_raw_parts(data, len) }
    };
    let mut v = Vec::new();
    if v.try_reserve_exact(slice.len()).is_err() {
        return -KernelError::OutOfMemory.errno();
    }
    v.extend_from_slice(slice);
    netlink::broadcast(
        &net,
        protocol,
        netlink::kernel_skb(v, group),
        0,
        Gfp::KERNEL,
    );
    0
}
export_symbol!(hk_nl_broadcast);

/// Register a dynamic `NETLINK_GENERIC` family. Writes assigned family ID to `*id_out`.
///
/// # Safety
/// `name`, `ops`, `id_out` must be valid; `handler`/`ctx` valid until unregistered.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_genl_register_family(
    name: *const u8,
    name_len: usize,
    version: u8,
    ops: *const HkGenlOp,
    ops_len: usize,
    handler: HkGenlHandlerFn,
    ctx: *mut c_void,
    id_out: *mut u16,
) -> i32 {
    if id_out.is_null() || (ops_len > 0 && ops.is_null()) {
        return -KernelError::InvalidArgument.errno();
    }
    // SAFETY: caller contract.
    let Ok(name_str) = (unsafe { str_from_raw(name, name_len) }) else {
        return -KernelError::InvalidArgument.errno();
    };
    let mut ops_vec = Vec::new();
    if ops_len > 0 {
        if ops_vec.try_reserve_exact(ops_len).is_err() {
            return -KernelError::OutOfMemory.errno();
        }
        // SAFETY: caller contract.
        let slice = unsafe { core::slice::from_raw_parts(ops, ops_len) };
        ops_vec.extend_from_slice(slice);
    }
    match genetlink::register_dynamic(
        String::from(name_str),
        version,
        ops_vec,
        Vec::new(),
        handler,
        ctx,
    ) {
        Ok((id, _)) => {
            // SAFETY: caller contract.
            unsafe { id_out.write(id) };
            0
        }
        Err(e) => -e.errno(),
    }
}
export_symbol!(hk_genl_register_family);

/// Unregister a dynamic `NETLINK_GENERIC` family by ID.
#[unsafe(no_mangle)]
pub extern "C" fn hk_genl_unregister_family(family_id: u16) {
    genetlink::unregister_dynamic(family_id);
}
export_symbol!(hk_genl_unregister_family);

/// Register the `NETLINK_ISCSI` kernel handler.
///
/// # Safety
/// `handler`/`ctx` must remain valid until `hk_iscsi_nl_unregister`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_iscsi_nl_register(handler: HkIscsiNlFn, ctx: *mut c_void) -> i32 {
    match netlink::register_iscsi_handler(handler, ctx) {
        Ok(()) => 0,
        Err(e) => -e.errno(),
    }
}
export_symbol!(hk_iscsi_nl_register);

/// Unregister the `NETLINK_ISCSI` kernel handler.
#[unsafe(no_mangle)]
pub extern "C" fn hk_iscsi_nl_unregister() {
    netlink::unregister_iscsi_handler();
}
export_symbol!(hk_iscsi_nl_unregister);

// ============================================================================
// Dynamic integer network sysctls (`/proc/sys/net/...`)
// ============================================================================

/// Register a dynamic integer sysctl under `/proc/sys/net/...`.
///
/// # Safety
/// `path` must be readable for `path_len` bytes; `err_out` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_net_sysctl_register_int(
    path: *const u8,
    path_len: usize,
    default_val: i32,
    lo: i32,
    hi: i32,
    err_out: *mut i32,
) -> *mut HkNetSysctl {
    // SAFETY: caller contract.
    let Ok(path_str) = (unsafe { str_from_raw(path, path_len) }) else {
        // SAFETY: `err_out` contract.
        unsafe { set_err(err_out, KernelError::InvalidArgument) };
        return core::ptr::null_mut();
    };
    match net_sysctl::register_dyn_int(String::from(path_str), default_val, lo, hi) {
        Ok(ctl) => Arc::into_raw(ctl).cast_mut().cast::<HkNetSysctl>(),
        Err(e) => {
            // SAFETY: `err_out` contract.
            unsafe { set_err(err_out, e) };
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_net_sysctl_register_int);

/// Read the current integer value of a dynamic network sysctl.
///
/// # Safety
/// `ctl` must be a live `*const HkNetSysctl`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_net_sysctl_get(ctl: *const HkNetSysctl) -> i32 {
    if ctl.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*ctl.cast::<DynNetCtl>() }.get()
}
export_symbol!(hk_net_sysctl_get);

/// Unregister and release a dynamic network sysctl handle.
///
/// # Safety
/// `ctl` must be null or an owned `*mut HkNetSysctl`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_net_sysctl_unregister(ctl: *mut HkNetSysctl) {
    if ctl.is_null() {
        return;
    }
    // SAFETY: caller transfers ownership of the `Arc<DynNetCtl>`.
    let arc = unsafe { Arc::from_raw(ctl.cast::<DynNetCtl>()) };
    net_sysctl::unregister_dyn_int(&arc);
}
export_symbol!(hk_net_sysctl_unregister);
