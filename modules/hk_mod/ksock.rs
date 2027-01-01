//! Safe kernel-space TCP/UDP socket wrapper for loadable `.ko` modules.

use core::ffi::c_void;

use crate::drv_abi::{
    HkKSock, HkUdpEncapFn, hk_ksock_bind, hk_ksock_close, hk_ksock_connect, hk_ksock_create,
    hk_ksock_from_fd, hk_ksock_getname, hk_ksock_poll, hk_ksock_recv, hk_ksock_recvfrom,
    hk_ksock_send, hk_ksock_sendto, hk_ksock_set_reuseaddr, hk_ksock_set_timeout_ms,
    hk_ksock_set_udp_encap, hk_ksock_set_v6only, hk_ksock_shutdown,
};
use crate::err::{ENOMEM, ModResult, check};

pub const AF_INET: i32 = 2;
pub const AF_INET6: i32 = 10;
pub const SOCK_STREAM: i32 = 1;
pub const SOCK_DGRAM: i32 = 2;
pub const IPPROTO_TCP: i32 = 6;
pub const IPPROTO_UDP: i32 = 17;
pub const MSG_DONTWAIT: i32 = 0x40;

/// Encode a Linux `struct sockaddr_in` (16 bytes).
pub fn sockaddr_in(ip: [u8; 4], port: u16) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
    b[2..4].copy_from_slice(&port.to_be_bytes());
    b[4..8].copy_from_slice(&ip);
    b
}

/// Encode a Linux `struct sockaddr_in6` (28 bytes).
pub fn sockaddr_in6(ip: [u8; 16], port: u16, scope_id: u32) -> [u8; 28] {
    let mut b = [0u8; 28];
    b[0..2].copy_from_slice(&(AF_INET6 as u16).to_ne_bytes());
    b[2..4].copy_from_slice(&port.to_be_bytes());
    b[8..24].copy_from_slice(&ip);
    b[24..28].copy_from_slice(&scope_id.to_ne_bytes());
    b
}

/// Owned kernel-space TCP or UDP socket. Closed cleanly on `Drop`.
pub struct KSock {
    raw: *mut HkKSock,
}

// SAFETY: `HkKSock` wraps an `Arc<dyn ProtoOps>` which is `Send + Sync`.
unsafe impl Send for KSock {}
// SAFETY: same as Send.
unsafe impl Sync for KSock {}

impl KSock {
    pub fn create(netns_id: u64, family: i32, stype: i32, proto: i32) -> ModResult<Self> {
        let mut err = 0i32;
        // SAFETY: `err` is writable.
        let raw = unsafe { hk_ksock_create(netns_id, family, stype, proto, &raw mut err) };
        if raw.is_null() {
            return Err(if err != 0 { err } else { ENOMEM });
        }
        Ok(Self { raw })
    }

    /// Adopt a connected socket from the current task's file descriptor `fd`.
    pub fn from_fd(fd: i32) -> ModResult<Self> {
        let mut err = 0i32;
        // SAFETY: `err` is writable.
        let raw = unsafe { hk_ksock_from_fd(fd, &raw mut err) };
        if raw.is_null() {
            return Err(if err != 0 { err } else { ENOMEM });
        }
        Ok(Self { raw })
    }

    pub fn bind(&self, addr: &[u8]) -> ModResult<()> {
        // SAFETY: `self.raw` is live; `addr` is valid.
        check(unsafe { hk_ksock_bind(self.raw, addr.as_ptr(), addr.len()) })
    }

    pub fn connect(&self, addr: &[u8], nonblock: bool) -> ModResult<()> {
        // SAFETY: `self.raw` is live; `addr` is valid.
        check(unsafe { hk_ksock_connect(self.raw, addr.as_ptr(), addr.len(), nonblock) })
    }

    pub fn getname(&self, peer: bool, buf: &mut [u8]) -> ModResult<usize> {
        // SAFETY: `self.raw` is live; `buf` is writable.
        let rc = unsafe { hk_ksock_getname(self.raw, peer, buf.as_mut_ptr(), buf.len()) };
        if rc < 0 {
            Err(rc as i32)
        } else {
            Ok(rc as usize)
        }
    }

    pub fn send(&self, data: &[u8], flags: i32) -> ModResult<usize> {
        // SAFETY: `self.raw` is live; `data` is readable.
        let rc = unsafe { hk_ksock_send(self.raw, data.as_ptr(), data.len(), flags) };
        if rc < 0 {
            Err(rc as i32)
        } else {
            Ok(rc as usize)
        }
    }

    pub fn send_all(&self, mut data: &[u8]) -> ModResult<()> {
        while !data.is_empty() {
            let n = self.send(data, 0)?;
            if n == 0 {
                return Err(crate::err::EPIPE);
            }
            data = &data[n..];
        }
        Ok(())
    }

    pub fn sendto(&self, data: &[u8], flags: i32, addr: &[u8]) -> ModResult<usize> {
        // SAFETY: `self.raw` is live; slices are readable.
        let rc = unsafe {
            hk_ksock_sendto(
                self.raw,
                data.as_ptr(),
                data.len(),
                flags,
                addr.as_ptr(),
                addr.len(),
            )
        };
        if rc < 0 {
            Err(rc as i32)
        } else {
            Ok(rc as usize)
        }
    }

    pub fn recv(&self, buf: &mut [u8], flags: i32) -> ModResult<usize> {
        // SAFETY: `self.raw` is live; `buf` is writable.
        let rc = unsafe { hk_ksock_recv(self.raw, buf.as_mut_ptr(), buf.len(), flags) };
        if rc < 0 {
            Err(rc as i32)
        } else {
            Ok(rc as usize)
        }
    }

    pub fn recv_exact(&self, mut buf: &mut [u8]) -> ModResult<()> {
        while !buf.is_empty() {
            let n = self.recv(buf, 0)?;
            if n == 0 {
                return Err(crate::err::ECONNRESET);
            }
            buf = &mut buf[n..];
        }
        Ok(())
    }

    pub fn recvfrom(
        &self,
        buf: &mut [u8],
        flags: i32,
        addr_out: &mut [u8],
    ) -> ModResult<(usize, usize)> {
        let mut cap = addr_out.len();
        // SAFETY: `self.raw` is live; buffers are writable.
        let rc = unsafe {
            hk_ksock_recvfrom(
                self.raw,
                buf.as_mut_ptr(),
                buf.len(),
                flags,
                addr_out.as_mut_ptr(),
                &raw mut cap,
            )
        };
        if rc < 0 {
            Err(rc as i32)
        } else {
            Ok((rc as usize, cap))
        }
    }

    pub fn poll(&self) -> u16 {
        // SAFETY: `self.raw` is live.
        unsafe { hk_ksock_poll(self.raw) }
    }

    pub fn shutdown(&self, how: i32) -> ModResult<()> {
        // SAFETY: `self.raw` is live.
        check(unsafe { hk_ksock_shutdown(self.raw, how) })
    }

    pub fn set_timeout_ms(&self, recv_ms: u64, send_ms: u64) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_ksock_set_timeout_ms(self.raw, recv_ms, send_ms) };
    }

    /// Install or clear a UDP encapsulation callback.
    ///
    /// # Safety
    /// `cb`/`ctx` must remain valid until cleared or this `KSock` is dropped.
    pub unsafe fn set_udp_encap(
        &self,
        cb: Option<HkUdpEncapFn>,
        ctx: *mut c_void,
    ) -> ModResult<()> {
        // SAFETY: caller contract.
        check(unsafe { hk_ksock_set_udp_encap(self.raw, cb, ctx) })
    }

    pub fn set_v6only(&self, v6only: bool) -> ModResult<()> {
        // SAFETY: `self.raw` is live.
        check(unsafe { hk_ksock_set_v6only(self.raw, v6only) })
    }

    pub fn set_reuseaddr(&self, on: bool) -> ModResult<()> {
        // SAFETY: `self.raw` is live.
        check(unsafe { hk_ksock_set_reuseaddr(self.raw, on) })
    }
}

impl Drop for KSock {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: transfers ownership back to kernel for release.
            unsafe { hk_ksock_close(self.raw) };
            self.raw = core::ptr::null_mut();
        }
    }
}
