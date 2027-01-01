//! `NETLINK_NETFILTER` (protocol 12) batch & subsystem dispatch (Linux
//! `net/netfilter/nfnetlink.c`).
//!
//! Parses `NFNL_MSG_BATCH_BEGIN` (16) / `NFNL_MSG_BATCH_END` (17) transactional
//! batches as well as single netfilter netlink messages, routing each to the
//! registered subsystem handler (`NFNL_SUBSYS_NFTABLES = 10`,
//! `NFNL_SUBSYS_CTNETLINK = 1`, etc.) and auto-loading `.ko` modules on demand.
//!
//! ## Locking
//!
//! - `SUBSYS_TABLE`: `SpinRwLock<Vec<SubsysEntry>>`, thread context only.
//!   Read-locked briefly to copy the handler pointer before invoking it.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;

use crate::net::netlink::ack::ack;
use crate::net::netlink::attr::{Hdr, NLMSG_HDRLEN, align};
use crate::net::netlink::{ExtAck, NlSock};
use crate::net::unix::scm::Creds;
use crate::sync::SpinRwLock;
use crate::task::CAP_NET_ADMIN;
use crate::util::error::KernelError;

/// Well-known `NFNL_SUBSYS_*` IDs (Linux `include/uapi/linux/netfilter/nfnetlink.h`).
pub const NFNL_SUBSYS_NONE: u8 = 0;
pub const NFNL_SUBSYS_CTNETLINK: u8 = 1;
pub const NFNL_SUBSYS_NFTABLES: u8 = 10;

/// Batch start delimiter (`nlmsg_type` with `subsys == 0`).
pub const NFNL_MSG_BATCH_BEGIN: u16 = 16;

/// Netfilter netlink subsystem callback signature.
///
/// Receives the raw Netlink message stream (either a single message or an
/// entire `BATCH_BEGIN..BATCH_END` buffer), the socket handle for sending
/// replies, netns ID, and portid. Returns 0 or negative Linux errno.
pub type NfnlHandlerFn = extern "C" fn(
    ctx: *mut c_void,
    nl_sock: *const hk_abi::drv::HkNlSock,
    netns_id: u64,
    portid: u32,
    data: *const u8,
    len: usize,
) -> i32;

#[derive(Clone, Copy)]
struct SubsysEntry {
    subsys_id: u8,
    handler: NfnlHandlerFn,
    ctx: *mut c_void,
}

// SAFETY: module handler pointers stay valid until `unregister_subsys`.
unsafe impl Send for SubsysEntry {}
// SAFETY: handlers synchronize internally.
unsafe impl Sync for SubsysEntry {}

static SUBSYS_TABLE: SpinRwLock<Vec<SubsysEntry>> = SpinRwLock::new(Vec::new());

/// Register a `NETLINK_NETFILTER` subsystem handler (`subsys_id`, e.g. 10 for `nf_tables`).
pub fn register_subsys(
    subsys_id: u8,
    handler: NfnlHandlerFn,
    ctx: *mut c_void,
) -> Result<(), KernelError> {
    let mut tbl = SUBSYS_TABLE.write();
    if tbl.iter().any(|e| e.subsys_id == subsys_id) {
        return Err(KernelError::Busy);
    }
    tbl.try_reserve(1).map_err(|_| KernelError::OutOfMemory)?;
    tbl.push(SubsysEntry {
        subsys_id,
        handler,
        ctx,
    });
    Ok(())
}

/// Unregister a previously registered `NETLINK_NETFILTER` subsystem handler.
pub fn unregister_subsys(subsys_id: u8) {
    let mut tbl = SUBSYS_TABLE.write();
    if let Some(pos) = tbl.iter().position(|e| e.subsys_id == subsys_id) {
        tbl.remove(pos);
    }
}

fn lookup_subsys(subsys_id: u8) -> Option<SubsysEntry> {
    let tbl = SUBSYS_TABLE.read();
    tbl.iter().copied().find(|e| e.subsys_id == subsys_id)
}

fn find_or_load_subsys(subsys_id: u8) -> Option<SubsysEntry> {
    if let Some(e) = lookup_subsys(subsys_id) {
        return Some(e);
    }
    match subsys_id {
        NFNL_SUBSYS_NFTABLES => {
            let _ = crate::module::request_module("nf_tables");
        }
        NFNL_SUBSYS_CTNETLINK => {
            let _ = crate::module::request_module("nf_conntrack");
        }
        _ => {}
    }
    lookup_subsys(subsys_id)
}

/// Extract the `subsys_id` from a `NETLINK_NETFILTER` message or batch.
fn detect_subsys(buf: &[u8]) -> Option<u8> {
    let h = Hdr::parse(buf)?;
    if h.ty == NFNL_MSG_BATCH_BEGIN {
        // `struct nfgenmsg` follows the 16-byte nlmsghdr: res_id (big-endian u16) at bytes 18..20.
        if buf.len() >= NLMSG_HDRLEN + 4 {
            let res_id = u16::from_be_bytes([buf[NLMSG_HDRLEN + 2], buf[NLMSG_HDRLEN + 3]]);
            if res_id != 0 {
                return Some(res_id as u8);
            }
        }
        // Fallback: inspect first inner message inside the batch.
        let step = align(h.len as usize);
        if step >= NLMSG_HDRLEN
            && step + NLMSG_HDRLEN <= buf.len()
            && let Some(inner) = Hdr::parse(&buf[step..])
        {
            return Some((inner.ty >> 8) as u8);
        }
        return Some(NFNL_SUBSYS_NFTABLES);
    }
    Some((h.ty >> 8) as u8)
}

/// Kernel receiver for `NETLINK_NETFILTER` messages sent to port 0.
pub fn rcv(sk: &Arc<NlSock>, buf: &[u8], explicit: bool, _creds: &Creds) {
    let Some(h) = Hdr::parse(buf) else {
        return;
    };
    let ext = ExtAck::default();
    if !sk.net_capable(CAP_NET_ADMIN, explicit) {
        ack(sk, &h, buf, -KernelError::NotPermitted.errno(), &ext);
        return;
    }

    let Some(subsys_id) = detect_subsys(buf) else {
        ack(sk, &h, buf, -KernelError::InvalidArgument.errno(), &ext);
        return;
    };

    if subsys_id == NFNL_SUBSYS_NONE {
        ack(sk, &h, buf, 0, &ext);
        return;
    }

    let Some(entry) = find_or_load_subsys(subsys_id) else {
        ack(sk, &h, buf, -KernelError::NotFound.errno(), &ext);
        return;
    };

    let nl_ptr = core::ptr::from_ref(&**sk).cast::<hk_abi::drv::HkNlSock>();
    let rc = (entry.handler)(
        entry.ctx,
        nl_ptr,
        sk.net().id,
        sk.portid(),
        buf.as_ptr(),
        buf.len(),
    );
    if rc < 0 {
        ack(sk, &h, buf, rc, &ext);
    }
}
