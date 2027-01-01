//! Kernel-space TCP/UDP socket exports for loadable `.ko` modules (`vxlan`,
//! `wireguard`, `sunrpc`, `nfs`, `iscsi_tcp`).

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;

use crate::export_symbol;
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::net::core::netns;
use crate::net::core::sock::sf;
use crate::net::msg::{Dst, RecvMsg, SendMsg, Src};
use crate::net::socket::{AF_INET, AF_INET6, ProtoOps, SOCK_DGRAM, SOCK_STREAM};
use crate::net::tcp;
use crate::net::uapi::{Family, IPPROTO_TCP, IPPROTO_UDP};
use crate::net::udp::{self, UdpEncapRcv, UdpSock};
use crate::util::error::KernelError;
use crate::util::kalloc::try_box;

use super::super::drv_abi::*;
use super::set_err;

struct KernelSock {
    ops: Arc<dyn ProtoOps>,
    /// Retained file reference for sockets adopted via `hk_ksock_from_fd`
    /// (`None` for kernel-created sockets that must invoke `ops.release()`).
    _file: Option<crate::fs::file::FileRef>,
}

/// Create a kernel-space TCP or UDP socket in network namespace `netns_id`
/// (`0` = current task's namespace).
///
/// # Safety
/// `err_out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ksock_create(
    netns_id: u64,
    family: i32,
    stype: i32,
    proto: i32,
    err_out: *mut i32,
) -> *mut HkKSock {
    let Some(net) = netns::find_net_ns_by_id(netns_id) else {
        // SAFETY: `err_out` contract.
        unsafe { set_err(err_out, KernelError::NoDevice) };
        return core::ptr::null_mut();
    };
    let fam = match family {
        f if f == i32::from(AF_INET) => Family::Inet,
        f if f == i32::from(AF_INET6) => Family::Inet6,
        _ => {
            // SAFETY: `err_out` contract.
            unsafe { set_err(err_out, KernelError::AddressFamilyNotSupported) };
            return core::ptr::null_mut();
        }
    };
    let ops: Result<Arc<dyn ProtoOps>, KernelError> = match stype {
        SOCK_STREAM if proto == 0 || proto == i32::from(IPPROTO_TCP) => tcp::create_in(net, fam),
        SOCK_DGRAM if proto == 0 || proto == i32::from(IPPROTO_UDP) => {
            udp::create_in(net, fam).map(|s| s as Arc<dyn ProtoOps>)
        }
        _ => Err(KernelError::ProtocolNotSupported),
    };
    let ops = match ops {
        Ok(o) => o,
        Err(e) => {
            // SAFETY: `err_out` contract.
            unsafe { set_err(err_out, e) };
            return core::ptr::null_mut();
        }
    };
    match try_box(KernelSock { ops, _file: None }) {
        Ok(b) => Box::into_raw(b).cast::<HkKSock>(),
        Err(e) => {
            // SAFETY: `err_out` contract.
            unsafe { set_err(err_out, e) };
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_ksock_create);

/// Adopt a connected socket from the current task's file descriptor `fd`
/// (Linux `sockfd_lookup`, used by `iscsi_tcp.ko` on `ISCSI_UEVENT_BIND_CONN`).
///
/// # Safety
/// `err_out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ksock_from_fd(fd: i32, err_out: *mut i32) -> *mut HkKSock {
    let file = match crate::task::fdtable::fget(crate::task::Fd::from_raw(fd)) {
        Ok(f) => f,
        Err(e) => {
            // SAFETY: `err_out` contract.
            unsafe { set_err(err_out, e) };
            return core::ptr::null_mut();
        }
    };
    let Some(ops) = crate::net::socket::sock_of(&file) else {
        // SAFETY: `err_out` contract.
        unsafe { set_err(err_out, KernelError::NotSocket) };
        return core::ptr::null_mut();
    };
    match try_box(KernelSock {
        ops,
        _file: Some(file),
    }) {
        Ok(b) => Box::into_raw(b).cast::<HkKSock>(),
        Err(e) => {
            // SAFETY: `err_out` contract.
            unsafe { set_err(err_out, e) };
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_ksock_from_fd);

/// Release and free a kernel socket created by `hk_ksock_create` or `hk_ksock_from_fd`.
///
/// # Safety
/// `sock` must be null or an owned `*mut HkKSock`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ksock_close(sock: *mut HkKSock) {
    if sock.is_null() {
        return;
    }
    // SAFETY: caller transfers ownership of `sock`.
    let ks = unsafe { Box::from_raw(sock.cast::<KernelSock>()) };
    if let Some(udp_sk) = ks.ops.as_any().downcast_ref::<UdpSock>() {
        udp_sk.set_encap_rcv(None);
    }
    if ks._file.is_none() {
        ks.ops.release();
    }
}
export_symbol!(hk_ksock_close);

/// Bind a kernel socket to a raw `sockaddr_in` / `sockaddr_in6` byte buffer.
///
/// # Safety
/// `sock` must be live; `addr` readable for `addr_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ksock_bind(
    sock: *const HkKSock,
    addr: *const u8,
    addr_len: usize,
) -> i32 {
    if sock.is_null() || addr.is_null() || addr_len == 0 {
        return -KernelError::InvalidArgument.errno();
    }
    // SAFETY: caller contract.
    let ks = unsafe { &*sock.cast::<KernelSock>() };
    // SAFETY: caller contract.
    let bytes = unsafe { core::slice::from_raw_parts(addr, addr_len) };
    match ks.ops.bind(bytes) {
        Ok(()) => 0,
        Err(e) => -e.errno(),
    }
}
export_symbol!(hk_ksock_bind);

/// Connect a kernel socket to a raw `sockaddr_in` / `sockaddr_in6` byte buffer.
///
/// # Safety
/// `sock` must be live; `addr` readable for `addr_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ksock_connect(
    sock: *const HkKSock,
    addr: *const u8,
    addr_len: usize,
    nonblock: bool,
) -> i32 {
    if sock.is_null() || addr.is_null() || addr_len == 0 {
        return -KernelError::InvalidArgument.errno();
    }
    // SAFETY: caller contract.
    let ks = unsafe { &*sock.cast::<KernelSock>() };
    // SAFETY: caller contract.
    let bytes = unsafe { core::slice::from_raw_parts(addr, addr_len) };
    match ks.ops.connect(bytes, nonblock) {
        Ok(()) => 0,
        Err(e) => -e.errno(),
    }
}
export_symbol!(hk_ksock_connect);

/// Read the local (`peer == false`) or remote (`peer == true`) socket address.
/// Returns byte length copied (or negative errno).
///
/// # Safety
/// `sock` must be live; `buf` writable for `cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ksock_getname(
    sock: *const HkKSock,
    peer: bool,
    buf: *mut u8,
    cap: usize,
) -> isize {
    if sock.is_null() || (cap > 0 && buf.is_null()) {
        return -KernelError::InvalidArgument.errno() as isize;
    }
    // SAFETY: caller contract.
    let ks = unsafe { &*sock.cast::<KernelSock>() };
    match ks.ops.getname(peer) {
        Ok(addr) => {
            let n = addr.len().min(cap);
            if n > 0 {
                // SAFETY: caller contract.
                unsafe { core::ptr::copy_nonoverlapping(addr.as_ptr(), buf, n) };
            }
            addr.len() as isize
        }
        Err(e) => -e.errno() as isize,
    }
}
export_symbol!(hk_ksock_getname);

/// Send data on a connected kernel socket. Returns bytes sent or negative errno.
///
/// # Safety
/// `sock` must be live; `data` readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ksock_send(
    sock: *const HkKSock,
    data: *const u8,
    len: usize,
    flags: i32,
) -> isize {
    // SAFETY: forwards to `hk_ksock_sendto` with null destination address.
    unsafe { hk_ksock_sendto(sock, data, len, flags, core::ptr::null(), 0) }
}
export_symbol!(hk_ksock_send);

/// Send data to an optional destination address on a kernel socket.
/// Returns bytes sent or negative errno.
///
/// # Safety
/// `sock` must be live; `data` readable for `len` bytes; `addr` null or readable for `addr_len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ksock_sendto(
    sock: *const HkKSock,
    data: *const u8,
    len: usize,
    flags: i32,
    addr: *const u8,
    addr_len: usize,
) -> isize {
    if sock.is_null() || (len > 0 && data.is_null()) {
        return -KernelError::InvalidArgument.errno() as isize;
    }
    // SAFETY: caller contract.
    let ks = unsafe { &*sock.cast::<KernelSock>() };
    let slice = if len == 0 {
        &[]
    } else {
        // SAFETY: caller contract.
        unsafe { core::slice::from_raw_parts(data, len) }
    };
    let dest = (!addr.is_null() && addr_len > 0).then(|| {
        // SAFETY: caller contract.
        unsafe { core::slice::from_raw_parts(addr, addr_len) }
    });
    let mut msg = SendMsg {
        addr: dest,
        data: Src::Iter {
            from: IovSource::kernel(slice),
            total: slice.len(),
        },
        control: Vec::new(),
    };
    match ks.ops.sendmsg(&mut msg, flags) {
        Ok(n) => {
            crate::net::core::dev::netif_rx_flush_sent();
            n as isize
        }
        Err(e) => -e.errno() as isize,
    }
}
export_symbol!(hk_ksock_sendto);

/// Receive data from a connected kernel socket. Returns bytes received or negative errno.
///
/// # Safety
/// `sock` must be live; `buf` writable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ksock_recv(
    sock: *const HkKSock,
    buf: *mut u8,
    len: usize,
    flags: i32,
) -> isize {
    // SAFETY: forwards to `hk_ksock_recvfrom` with null source-address output.
    unsafe {
        hk_ksock_recvfrom(
            sock,
            buf,
            len,
            flags,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    }
}
export_symbol!(hk_ksock_recv);

/// Receive data and optional peer address from a kernel socket.
///
/// # Safety
/// `sock` must be live; `buf` writable for `len`; `addr_out`/`addr_cap` null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ksock_recvfrom(
    sock: *const HkKSock,
    buf: *mut u8,
    len: usize,
    flags: i32,
    addr_out: *mut u8,
    addr_cap: *mut usize,
) -> isize {
    if sock.is_null() || (len > 0 && buf.is_null()) {
        return -KernelError::InvalidArgument.errno() as isize;
    }
    // SAFETY: caller contract.
    let ks = unsafe { &*sock.cast::<KernelSock>() };
    let slice = if len == 0 {
        &mut []
    } else {
        // SAFETY: caller contract.
        unsafe { core::slice::from_raw_parts_mut(buf, len) }
    };
    let want_name = !addr_out.is_null() && !addr_cap.is_null();
    let total = slice.len();
    let mut msg = RecvMsg::new(
        Dst::Iter {
            to: IovDest::kernel(slice),
            total,
        },
        want_name,
        0,
    );
    match ks.ops.recvmsg(&mut msg, flags) {
        Ok(n) => {
            if want_name && let Some(name) = msg.name {
                // SAFETY: caller contract.
                let cap = unsafe { *addr_cap };
                let copy_len = name.len().min(cap);
                if copy_len > 0 {
                    // SAFETY: caller contract.
                    unsafe { core::ptr::copy_nonoverlapping(name.as_ptr(), addr_out, copy_len) };
                }
                // SAFETY: caller contract.
                unsafe { *addr_cap = name.len() };
            }
            n as isize
        }
        Err(e) => -e.errno() as isize,
    }
}
export_symbol!(hk_ksock_recvfrom);

/// Poll readiness mask of a kernel socket (`POLLIN`/`POLLOUT`/`POLLERR`/`POLLHUP`).
///
/// # Safety
/// `sock` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ksock_poll(sock: *const HkKSock) -> u16 {
    if sock.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*sock.cast::<KernelSock>() }.ops.poll()
}
export_symbol!(hk_ksock_poll);

/// Shut down read/write halves of a kernel socket (`SHUT_RD=0`, `SHUT_WR=1`, `SHUT_RDWR=2`).
///
/// # Safety
/// `sock` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ksock_shutdown(sock: *const HkKSock, how: i32) -> i32 {
    if sock.is_null() {
        return -KernelError::InvalidArgument.errno();
    }
    // SAFETY: caller contract.
    match unsafe { &*sock.cast::<KernelSock>() }.ops.shutdown(how) {
        Ok(()) => 0,
        Err(e) => -e.errno(),
    }
}
export_symbol!(hk_ksock_shutdown);

/// Set receive and send timeouts in milliseconds (`0` = wait forever).
///
/// # Safety
/// `sock` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ksock_set_timeout_ms(sock: *const HkKSock, recv_ms: u64, send_ms: u64) {
    if sock.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let sk = unsafe { &*sock.cast::<KernelSock>() }.ops.sk();
    let r_ns = if recv_ms == 0 {
        u64::MAX
    } else {
        recv_ms.saturating_mul(1_000_000)
    };
    let s_ns = if send_ms == 0 {
        u64::MAX
    } else {
        send_ms.saturating_mul(1_000_000)
    };
    sk.set_timeo(true, r_ns);
    sk.set_timeo(false, s_ns);
}
export_symbol!(hk_ksock_set_timeout_ms);

/// Install or clear a UDP encapsulation receive hook on a kernel UDP socket.
///
/// # Safety
/// `sock` must be live; `cb`/`ctx` valid until cleared or socket closed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ksock_set_udp_encap(
    sock: *const HkKSock,
    cb: Option<HkUdpEncapFn>,
    ctx: *mut c_void,
) -> i32 {
    if sock.is_null() {
        return -KernelError::InvalidArgument.errno();
    }
    // SAFETY: caller contract.
    let ks = unsafe { &*sock.cast::<KernelSock>() };
    let Some(udp_sk) = ks.ops.as_any().downcast_ref::<UdpSock>() else {
        return -KernelError::OperationNotSupported.errno();
    };
    udp_sk.set_encap_rcv(cb.map(|func| UdpEncapRcv { func, ctx }));
    0
}
export_symbol!(hk_ksock_set_udp_encap);

/// Set `IPV6_V6ONLY` on an `AF_INET6` kernel UDP socket.
///
/// # Safety
/// `sock` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ksock_set_v6only(sock: *const HkKSock, v6only: bool) -> i32 {
    if sock.is_null() {
        return -KernelError::InvalidArgument.errno();
    }
    // SAFETY: caller contract.
    let ks = unsafe { &*sock.cast::<KernelSock>() };
    let Some(udp_sk) = ks.ops.as_any().downcast_ref::<UdpSock>() else {
        return -KernelError::OperationNotSupported.errno();
    };
    match udp_sk.set_v6only(v6only) {
        Ok(()) => 0,
        Err(e) => -e.errno(),
    }
}
export_symbol!(hk_ksock_set_v6only);

/// Enable or disable `SO_REUSEADDR` on a kernel socket.
///
/// # Safety
/// `sock` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ksock_set_reuseaddr(sock: *const HkKSock, on: bool) -> i32 {
    if sock.is_null() {
        return -KernelError::InvalidArgument.errno();
    }
    // SAFETY: caller contract.
    unsafe { &*sock.cast::<KernelSock>() }
        .ops
        .sk()
        .set_flag(sf::REUSEADDR, on);
    0
}
export_symbol!(hk_ksock_set_reuseaddr);
