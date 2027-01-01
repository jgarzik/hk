//! Safe wrappers for extended networking, virtual RTNL links, Netfilter hooks,
//! `NETLINK_NETFILTER`, `NETLINK_GENERIC`, `NETLINK_ISCSI`, and dynamic net
//! sysctls.

use alloc::vec::Vec;
use core::ffi::c_void;

use crate::drv_abi::{
    HK_NF_ACCEPT, HkGenlHandlerFn, HkGenlOp, HkIscsiNlFn, HkNetDev, HkNetSysctl, HkNfHookFn,
    HkNfnlHandlerFn, HkNlSock, HkRtnlLinkOps, HkRxHandlerFn, HkSkb, HkVirtNetDevOps,
    hk_genl_register_family, hk_genl_unregister_family, hk_iscsi_nl_register,
    hk_iscsi_nl_unregister, hk_net_sysctl_get, hk_net_sysctl_register_int,
    hk_net_sysctl_unregister, hk_netdev_alloc_rtnl, hk_netdev_get_by_index, hk_netdev_get_by_name,
    hk_netdev_ifindex, hk_netdev_is_up, hk_netdev_mac, hk_netdev_mtu, hk_netdev_netns_id,
    hk_netdev_primary_ipv4, hk_netdev_set_rx_handler, hk_nf_hook_run, hk_nf_register_hook,
    hk_nf_unregister_hook, hk_nfnl_register_subsys, hk_nfnl_unregister_subsys, hk_nl_broadcast,
    hk_nl_unicast, hk_nl_unicast_pid, hk_rtnl_register_link_ops, hk_rtnl_unregister_link_ops,
    hk_skb_clone, hk_skb_ct_flags, hk_skb_ct_state, hk_skb_dev, hk_skb_dev_queue_xmit,
    hk_skb_linearize, hk_skb_mark, hk_skb_netif_rx, hk_skb_protocol, hk_skb_pull, hk_skb_push,
    hk_skb_set_csum_unnecessary, hk_skb_set_ct_flags, hk_skb_set_ct_state, hk_skb_set_dev,
    hk_skb_set_mark, hk_skb_set_protocol, hk_skb_trim, hk_skb_unpull,
};
use crate::err::{EINVAL, ENOMEM, ModResult, check};
use crate::net::{NetDevBorrow, NetDevRef, Skb};

// ============================================================================
// Extended Skb helpers
// ============================================================================

/// Prepend `len` bytes to a raw `*mut HkSkb`, returning a writable slice.
///
/// # Safety
/// `skb` must be a valid, exclusively borrowed `*mut HkSkb`.
pub unsafe fn skb_push_mut<'a>(skb: *mut HkSkb, len: usize) -> Option<&'a mut [u8]> {
    if len == 0 {
        return Some(&mut []);
    }
    // SAFETY: caller contract.
    let ptr = unsafe { hk_skb_push(skb, len) };
    // SAFETY: `hk_skb_push` returned `len` writable bytes.
    (!ptr.is_null()).then(|| unsafe { core::slice::from_raw_parts_mut(ptr, len) })
}

/// Pull `len` bytes from the front of `skb`.
///
/// # Safety
/// `skb` must be a valid `*mut HkSkb`.
pub unsafe fn skb_pull(skb: *mut HkSkb, len: usize) -> bool {
    // SAFETY: caller contract.
    unsafe { hk_skb_pull(skb, len) }
}

/// Unpull `len` bytes previously pulled from `skb`.
///
/// # Safety
/// `skb` must be a valid `*mut HkSkb`.
pub unsafe fn skb_unpull(skb: *mut HkSkb, len: usize) -> bool {
    // SAFETY: caller contract.
    unsafe { hk_skb_unpull(skb, len) }
}

/// Trim `len` bytes from the tail of `skb`.
///
/// # Safety
/// `skb` must be a valid `*mut HkSkb`.
pub unsafe fn skb_trim(skb: *mut HkSkb, len: usize) -> bool {
    // SAFETY: caller contract.
    unsafe { hk_skb_trim(skb, len) }
}

/// Clone `skb` into a newly owned [`Skb`].
///
/// # Safety
/// `skb` must be a valid `*const HkSkb`.
pub unsafe fn skb_clone(skb: *const HkSkb, gfp_atomic: bool) -> Option<Skb> {
    // SAFETY: caller contract.
    let raw = unsafe { hk_skb_clone(skb, gfp_atomic) };
    // SAFETY: `hk_skb_clone` returns a newly owned `Box<SkBuff>`.
    (!raw.is_null()).then(|| unsafe { Skb::from_raw(raw) })
}

/// Linearize fragments of `skb` into its head buffer.
///
/// # Safety
/// `skb` must be a valid `*mut HkSkb`.
pub unsafe fn skb_linearize(skb: *mut HkSkb) -> bool {
    // SAFETY: caller contract.
    unsafe { hk_skb_linearize(skb) }
}

/// Attach `dev` as `skb.dev`.
///
/// # Safety
/// `skb` must be valid; `dev` null or a live `*const HkNetDev`.
pub unsafe fn skb_set_dev(skb: *mut HkSkb, dev: *const HkNetDev) {
    // SAFETY: caller contract.
    unsafe { hk_skb_set_dev(skb, dev) };
}

/// Read `skb.dev` as a strong [`NetDevRef`].
///
/// # Safety
/// `skb` must be valid.
pub unsafe fn skb_dev(skb: *const HkSkb) -> Option<NetDevRef> {
    // SAFETY: caller contract.
    let raw = unsafe { hk_skb_dev(skb) };
    // SAFETY: `hk_skb_dev` returns an owned `Arc<NetDevice>` ref.
    (!raw.is_null()).then(|| unsafe { NetDevRef::from_raw(raw) })
}

/// Read/write conntrack state & flags and packet mark on a raw `*mut HkSkb`.
///
/// # Safety
/// `skb` must be valid.
pub unsafe fn skb_ct_state(skb: *const HkSkb) -> u8 {
    // SAFETY: caller contract.
    unsafe { hk_skb_ct_state(skb) }
}

/// # Safety
/// `skb` must be valid.
pub unsafe fn skb_set_ct_state(skb: *mut HkSkb, state: u8) {
    // SAFETY: caller contract.
    unsafe { hk_skb_set_ct_state(skb, state) };
}

/// # Safety
/// `skb` must be valid.
pub unsafe fn skb_ct_flags(skb: *const HkSkb) -> u8 {
    // SAFETY: caller contract.
    unsafe { hk_skb_ct_flags(skb) }
}

/// # Safety
/// `skb` must be valid.
pub unsafe fn skb_set_ct_flags(skb: *mut HkSkb, flags: u8) {
    // SAFETY: caller contract.
    unsafe { hk_skb_set_ct_flags(skb, flags) };
}

/// # Safety
/// `skb` must be valid.
pub unsafe fn skb_mark(skb: *const HkSkb) -> u32 {
    // SAFETY: caller contract.
    unsafe { hk_skb_mark(skb) }
}

/// # Safety
/// `skb` must be valid.
pub unsafe fn skb_set_mark(skb: *mut HkSkb, mark: u32) {
    // SAFETY: caller contract.
    unsafe { hk_skb_set_mark(skb, mark) };
}

/// # Safety
/// `skb` must be valid.
pub unsafe fn skb_protocol(skb: *const HkSkb) -> u16 {
    // SAFETY: caller contract.
    unsafe { hk_skb_protocol(skb) }
}

/// # Safety
/// `skb` must be valid.
pub unsafe fn skb_set_protocol(skb: *mut HkSkb, proto_be: u16) {
    // SAFETY: caller contract.
    unsafe { hk_skb_set_protocol(skb, proto_be) };
}

/// # Safety
/// `skb` must be valid.
pub unsafe fn skb_set_csum_unnecessary(skb: *mut HkSkb) {
    // SAFETY: caller contract.
    unsafe { hk_skb_set_csum_unnecessary(skb) };
}

/// Transmit an owned [`Skb`] via `dev_queue_xmit`.
pub fn dev_queue_xmit(skb: Skb) -> ModResult<()> {
    let raw = skb.into_raw_pub();
    // SAFETY: caller contract.
    check(unsafe { hk_skb_dev_queue_xmit(raw) })
}

/// Queue an owned [`Skb`] onto the local softnet backlog (`netif_rx`).
pub fn netif_rx(skb: Skb) -> bool {
    let raw = skb.into_raw_pub();
    // SAFETY: transfers ownership of `raw` to `netif_rx`.
    unsafe { hk_skb_netif_rx(raw) }
}

// ============================================================================
// Extended NetDevice & RTNL link helpers
// ============================================================================

/// Allocate a virtual `NetDevice` from an RTNL `newlink` callback.
///
/// # Safety
/// `ops` callbacks and `ctx` must remain valid until `drop_ctx`.
pub unsafe fn netdev_alloc_rtnl(
    name: &str,
    mac: &[u8; 6],
    ops: &HkVirtNetDevOps,
) -> ModResult<*mut HkNetDev> {
    let mut err = 0i32;
    // SAFETY: caller contract.
    let raw =
        unsafe { hk_netdev_alloc_rtnl(name.as_ptr(), name.len(), mac.as_ptr(), ops, &raw mut err) };
    if raw.is_null() {
        return Err(if err != 0 { err } else { ENOMEM });
    }
    Ok(raw)
}

/// Look up a `NetDevice` by `(netns_id, ifindex)`.
pub fn netdev_get_by_index(netns_id: u64, ifindex: u32) -> Option<NetDevRef> {
    // SAFETY: thread context lookup.
    let raw = unsafe { hk_netdev_get_by_index(netns_id, ifindex) };
    // SAFETY: kernel returns an owned `Arc<NetDevice>`.
    (!raw.is_null()).then(|| unsafe { NetDevRef::from_raw(raw) })
}

/// Look up a `NetDevice` by `(netns_id, name)`.
pub fn netdev_get_by_name(netns_id: u64, name: &str) -> Option<NetDevRef> {
    // SAFETY: valid string slice.
    let raw = unsafe { hk_netdev_get_by_name(netns_id, name.as_ptr(), name.len()) };
    // SAFETY: kernel returns an owned `Arc<NetDevice>`.
    (!raw.is_null()).then(|| unsafe { NetDevRef::from_raw(raw) })
}

/// Read metadata from a borrowed `*const HkNetDev`.
///
/// # Safety
/// `dev` must be live.
pub unsafe fn netdev_ifindex(dev: *const HkNetDev) -> u32 {
    // SAFETY: caller contract.
    unsafe { hk_netdev_ifindex(dev) }
}

/// # Safety
/// `dev` must be live.
pub unsafe fn netdev_netns_id(dev: *const HkNetDev) -> u64 {
    // SAFETY: caller contract.
    unsafe { hk_netdev_netns_id(dev) }
}

/// # Safety
/// `dev` must be live.
pub unsafe fn netdev_mac(dev: *const HkNetDev) -> [u8; 6] {
    let mut out = [0u8; 6];
    // SAFETY: caller contract.
    unsafe { hk_netdev_mac(dev, out.as_mut_ptr()) };
    out
}

/// # Safety
/// `dev` must be live.
pub unsafe fn netdev_mtu(dev: *const HkNetDev) -> u32 {
    // SAFETY: caller contract.
    unsafe { hk_netdev_mtu(dev) }
}

/// # Safety
/// `dev` must be live.
pub unsafe fn netdev_is_up(dev: *const HkNetDev) -> bool {
    // SAFETY: caller contract.
    unsafe { hk_netdev_is_up(dev) }
}

/// Read the primary IPv4 address on `dev`.
///
/// # Safety
/// `dev` must be live.
pub unsafe fn netdev_primary_ipv4(dev: *const HkNetDev) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    // SAFETY: caller contract.
    let ok = unsafe { hk_netdev_primary_ipv4(dev, out.as_mut_ptr()) };
    ok.then_some(out)
}

/// Install or clear an `rx_handler` on `dev`.
///
/// # Safety
/// `dev` must be live; `cb`/`ctx` valid until cleared.
pub unsafe fn netdev_set_rx_handler(
    dev: *const HkNetDev,
    cb: Option<HkRxHandlerFn>,
    ctx: *mut c_void,
) -> ModResult<()> {
    // SAFETY: caller contract.
    check(unsafe { hk_netdev_set_rx_handler(dev, cb, ctx) })
}

/// Register/unregister dynamic RTNL link operations.
///
/// # Safety
/// Callbacks in `ops` must remain valid until [`rtnl_unregister_link_ops`].
pub unsafe fn rtnl_register_link_ops(kind: &str, ops: &HkRtnlLinkOps) -> ModResult<()> {
    // SAFETY: caller contract.
    check(unsafe { hk_rtnl_register_link_ops(kind.as_ptr(), kind.len(), ops) })
}

pub fn rtnl_unregister_link_ops(kind: &str) {
    // SAFETY: valid slice.
    unsafe { hk_rtnl_unregister_link_ops(kind.as_ptr(), kind.len()) };
}

// ============================================================================
// Netfilter hooks & Netlink helpers
// ============================================================================

/// RAII registration of a Netfilter hook.
pub struct NfHookReg {
    id: u64,
}

impl NfHookReg {
    /// Register a Netfilter hook.
    ///
    /// # Safety
    /// `func`/`ctx` must remain valid until this `NfHookReg` is dropped.
    pub unsafe fn register(
        pf: u8,
        hook: u8,
        priority: i32,
        func: HkNfHookFn,
        ctx: *mut c_void,
    ) -> ModResult<Self> {
        let mut err = 0i32;
        // SAFETY: caller contract.
        let id = unsafe { hk_nf_register_hook(pf, hook, priority, func, ctx, &raw mut err) };
        if id == 0 {
            return Err(if err != 0 { err } else { EINVAL });
        }
        Ok(Self { id })
    }
}

impl Drop for NfHookReg {
    fn drop(&mut self) {
        if self.id != 0 {
            // SAFETY: `self.id` came from `hk_nf_register_hook`.
            unsafe { hk_nf_unregister_hook(self.id) };
            self.id = 0;
        }
    }
}

/// Invoke registered Netfilter hooks for `(pf, hook)` on `skb`.
///
/// # Safety
/// `skb` must be valid; `in_dev`/`out_dev` null or live.
pub unsafe fn nf_hook_run(
    pf: u8,
    hook: u8,
    netns_id: u64,
    in_dev: *const HkNetDev,
    out_dev: *const HkNetDev,
    skb: *mut HkSkb,
) -> u32 {
    if skb.is_null() {
        return HK_NF_ACCEPT;
    }
    // SAFETY: caller contract.
    unsafe { hk_nf_hook_run(pf, hook, netns_id, in_dev, out_dev, skb) }
}

/// Register/unregister a `NETLINK_NETFILTER` subsystem handler.
///
/// # Safety
/// `handler`/`ctx` must remain valid until [`nfnl_unregister_subsys`].
pub unsafe fn nfnl_register_subsys(
    subsys_id: u8,
    handler: HkNfnlHandlerFn,
    ctx: *mut c_void,
) -> ModResult<()> {
    // SAFETY: caller contract.
    check(unsafe { hk_nfnl_register_subsys(subsys_id, handler, ctx) })
}

pub fn nfnl_unregister_subsys(subsys_id: u8) {
    // SAFETY: pure unregister call.
    unsafe { hk_nfnl_unregister_subsys(subsys_id) };
}

/// Send a netlink reply message on a borrowed `*const HkNlSock`.
///
/// # Safety
/// `nl_sock` must be valid during the netlink callback.
pub unsafe fn nl_unicast(nl_sock: *const HkNlSock, data: &[u8]) -> ModResult<()> {
    // SAFETY: caller contract.
    check(unsafe { hk_nl_unicast(nl_sock, data.as_ptr(), data.len()) })
}

/// Send a netlink message to a peer `(netns_id, protocol, portid)`.
pub fn nl_unicast_pid(netns_id: u64, protocol: i32, portid: u32, data: &[u8]) -> ModResult<()> {
    // SAFETY: valid slice.
    check(unsafe { hk_nl_unicast_pid(netns_id, protocol, portid, data.as_ptr(), data.len()) })
}

/// Broadcast a netlink message to multicast `group`.
pub fn nl_broadcast(netns_id: u64, protocol: i32, group: u32, data: &[u8]) -> ModResult<()> {
    // SAFETY: valid slice.
    check(unsafe { hk_nl_broadcast(netns_id, protocol, group, data.as_ptr(), data.len()) })
}

/// RAII registration of a dynamic `NETLINK_GENERIC` family.
pub struct GenlFamilyReg {
    id: u16,
}

impl GenlFamilyReg {
    /// Register a dynamic generic netlink family.
    ///
    /// # Safety
    /// `handler`/`ctx` must remain valid until this handle is dropped.
    pub unsafe fn register(
        name: &str,
        version: u8,
        ops: &[HkGenlOp],
        handler: HkGenlHandlerFn,
        ctx: *mut c_void,
    ) -> ModResult<Self> {
        let mut id = 0u16;
        // SAFETY: caller contract.
        let rc = unsafe {
            hk_genl_register_family(
                name.as_ptr(),
                name.len(),
                version,
                ops.as_ptr(),
                ops.len(),
                handler,
                ctx,
                &raw mut id,
            )
        };
        check(rc)?;
        Ok(Self { id })
    }

    pub fn id(&self) -> u16 {
        self.id
    }
}

impl Drop for GenlFamilyReg {
    fn drop(&mut self) {
        if self.id != 0 {
            // SAFETY: `self.id` came from `hk_genl_register_family`.
            unsafe { hk_genl_unregister_family(self.id) };
            self.id = 0;
        }
    }
}

/// Register/unregister the `NETLINK_ISCSI` kernel handler.
///
/// # Safety
/// `handler`/`ctx` must remain valid until [`iscsi_nl_unregister`].
pub unsafe fn iscsi_nl_register(handler: HkIscsiNlFn, ctx: *mut c_void) -> ModResult<()> {
    // SAFETY: caller contract.
    check(unsafe { hk_iscsi_nl_register(handler, ctx) })
}

pub fn iscsi_nl_unregister() {
    // SAFETY: pure unregister call.
    unsafe { hk_iscsi_nl_unregister() };
}

// ============================================================================
// Dynamic integer network sysctl
// ============================================================================

/// RAII handle for a dynamically registered `/proc/sys/net/...` integer sysctl.
pub struct NetSysctlInt {
    raw: *mut HkNetSysctl,
}

// SAFETY: `HkNetSysctl` wraps an `Arc<DynNetCtl>` with atomic value.
unsafe impl Send for NetSysctlInt {}
// SAFETY: same as Send.
unsafe impl Sync for NetSysctlInt {}

impl NetSysctlInt {
    pub fn register(path: &str, default_val: i32, lo: i32, hi: i32) -> ModResult<Self> {
        let mut err = 0i32;
        // SAFETY: valid slice and writable `err`.
        let raw = unsafe {
            hk_net_sysctl_register_int(path.as_ptr(), path.len(), default_val, lo, hi, &raw mut err)
        };
        if raw.is_null() {
            return Err(if err != 0 { err } else { ENOMEM });
        }
        Ok(Self { raw })
    }

    pub fn get(&self) -> i32 {
        // SAFETY: `self.raw` is live until `Drop`.
        unsafe { hk_net_sysctl_get(self.raw) }
    }
}

impl Drop for NetSysctlInt {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: transfers ownership back to kernel for unregister.
            unsafe { hk_net_sysctl_unregister(self.raw) };
            self.raw = core::ptr::null_mut();
        }
    }
}

/// Helper to read all bytes from a raw `*const HkSkb` into a `Vec<u8>`.
///
/// # Safety
/// `skb` must be valid.
pub unsafe fn skb_copy_bytes(skb: *const HkSkb) -> ModResult<Vec<u8>> {
    // SAFETY: caller contract.
    let len = unsafe { crate::drv_abi::hk_skb_len(skb) };
    let mut out = crate::try_vec(len, 0u8)?;
    if len > 0 {
        // SAFETY: caller contract.
        let ptr = unsafe { crate::drv_abi::hk_skb_data(skb) };
        if !ptr.is_null() {
            // SAFETY: `ptr` has `len` readable bytes.
            out.copy_from_slice(unsafe { core::slice::from_raw_parts(ptr, len) });
        }
    }
    Ok(out)
}

/// Convenience extension on [`NetDevBorrow`].
pub fn borrow_raw(b: &NetDevBorrow) -> *const HkNetDev {
    b.as_raw()
}
