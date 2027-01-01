//! Shared C ABI and RFC 4506 XDR encoding/decoding helpers between
//! `sunrpc.ko` and loadable RPC client modules (`nfs.ko`).

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use hk_mod::err::{EINVAL, ENOMEM, ModResult};

/// Opaque handle to a TCP ONC-RPC v2 client owned by `sunrpc.ko`.
#[repr(C)]
pub struct HkRpcClient {
    _opaque: [u8; 0],
}

#[cfg(not(test))]
unsafe extern "C" {
    /// Connect an ONC-RPC v2 TCP client to `(family, addr, port)` for `(prog, vers)`.
    pub fn hk_rpc_client_create(
        netns_id: u64,
        family: u16,
        addr: *const u8,
        port: u16,
        prog: u32,
        vers: u32,
        err_out: *mut i32,
    ) -> *mut HkRpcClient;

    /// Execute one synchronous RPC call with `AUTH_SYS(uid, gid)`.
    pub fn hk_rpc_client_call(
        clnt: *const HkRpcClient,
        proc_num: u32,
        uid: u32,
        gid: u32,
        req: *const u8,
        req_len: usize,
        resp_out: *mut u8,
        resp_cap: usize,
        resp_len_out: *mut usize,
    ) -> i32;

    /// Close and free an `HkRpcClient`.
    pub fn hk_rpc_client_destroy(clnt: *mut HkRpcClient);
}

/// Safe RAII wrapper around an [`HkRpcClient`] exported by `sunrpc.ko`.
#[cfg(not(test))]
pub struct RpcClient {
    raw: *mut HkRpcClient,
}

#[cfg(not(test))]
// SAFETY: `HkRpcClient` synchronizes all socket I/O under an internal `SleepMutex`.
unsafe impl Send for RpcClient {}
#[cfg(not(test))]
// SAFETY: same as `Send`.
unsafe impl Sync for RpcClient {}

#[cfg(not(test))]
impl RpcClient {
    pub fn connect_v4(
        netns_id: u64,
        ip: [u8; 4],
        port: u16,
        prog: u32,
        vers: u32,
    ) -> ModResult<Self> {
        let mut err = 0i32;
        // SAFETY: `ip` is 4 readable bytes and `err` is writable.
        let raw = unsafe {
            hk_rpc_client_create(netns_id, 2, ip.as_ptr(), port, prog, vers, &raw mut err)
        };
        if raw.is_null() {
            return Err(if err != 0 { err } else { ENOMEM });
        }
        Ok(Self { raw })
    }

    pub fn connect_v6(
        netns_id: u64,
        ip: [u8; 16],
        port: u16,
        prog: u32,
        vers: u32,
    ) -> ModResult<Self> {
        let mut err = 0i32;
        // SAFETY: `ip` is 16 readable bytes and `err` is writable.
        let raw = unsafe {
            hk_rpc_client_create(netns_id, 10, ip.as_ptr(), port, prog, vers, &raw mut err)
        };
        if raw.is_null() {
            return Err(if err != 0 { err } else { ENOMEM });
        }
        Ok(Self { raw })
    }

    pub fn call(
        &self,
        proc_num: u32,
        uid: u32,
        gid: u32,
        req: &[u8],
        resp: &mut [u8],
    ) -> ModResult<usize> {
        let mut out_len = 0usize;
        // SAFETY: `self.raw` is live; `req` and `resp` slices are valid.
        let rc = unsafe {
            hk_rpc_client_call(
                self.raw,
                proc_num,
                uid,
                gid,
                req.as_ptr(),
                req.len(),
                resp.as_mut_ptr(),
                resp.len(),
                &raw mut out_len,
            )
        };
        if rc < 0 { Err(rc) } else { Ok(out_len) }
    }
}

#[cfg(not(test))]
impl Drop for RpcClient {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: transfers ownership back to `sunrpc.ko` for teardown.
            unsafe { hk_rpc_client_destroy(self.raw) };
            self.raw = core::ptr::null_mut();
        }
    }
}

// ============================================================================
// RFC 4506 XDR Encoder / Decoder
// ============================================================================

/// Big-endian XDR serializer with automatic 4-byte padding.
#[derive(Default)]
pub struct XdrEnc {
    buf: Vec<u8>,
}

impl XdrEnc {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn with_capacity(cap: usize) -> ModResult<Self> {
        let mut buf = Vec::new();
        buf.try_reserve_exact(cap).map_err(|_| ENOMEM)?;
        Ok(Self { buf })
    }

    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn bool_u32(&mut self, v: bool) {
        self.u32(u32::from(v));
    }

    pub fn fixed(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
        let pad = (4 - (bytes.len() & 3)) & 3;
        for _ in 0..pad {
            self.buf.push(0);
        }
    }

    pub fn opaque(&mut self, bytes: &[u8]) {
        self.u32(bytes.len() as u32);
        self.fixed(bytes);
    }

    pub fn string(&mut self, s: &str) {
        self.opaque(s.as_bytes());
    }

    pub fn bitmap(&mut self, words: &[u32]) {
        // Trim trailing zero words.
        let mut len = words.len();
        while len > 0 && words[len - 1] == 0 {
            len -= 1;
        }
        self.u32(len as u32);
        for &w in &words[..len] {
            self.u32(w);
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

/// Big-endian XDR deserializer with bounds checking (never panics on malformed input).
pub struct XdrDec<'a> {
    buf: &'a [u8],
    off: usize,
}

impl<'a> XdrDec<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, off: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.off)
    }

    pub fn u32(&mut self) -> ModResult<u32> {
        let s = self.buf.get(self.off..self.off + 4).ok_or(EINVAL)?;
        self.off += 4;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    pub fn u64(&mut self) -> ModResult<u64> {
        let s = self.buf.get(self.off..self.off + 8).ok_or(EINVAL)?;
        self.off += 8;
        Ok(u64::from_be_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    pub fn fixed(&mut self, n: usize) -> ModResult<&'a [u8]> {
        let end = self.off.checked_add(n).ok_or(EINVAL)?;
        let padded = self.off.checked_add((n + 3) & !3).ok_or(EINVAL)?;
        if padded > self.buf.len() {
            return Err(EINVAL);
        }
        let res = &self.buf[self.off..end];
        self.off = padded;
        Ok(res)
    }

    pub fn opaque(&mut self) -> ModResult<&'a [u8]> {
        let n = self.u32()? as usize;
        self.fixed(n)
    }

    pub fn string(&mut self) -> ModResult<String> {
        let b = self.opaque()?;
        Ok(String::from(core::str::from_utf8(b).map_err(|_| EINVAL)?))
    }

    pub fn bitmap(&mut self) -> ModResult<[u32; 3]> {
        let n = self.u32()? as usize;
        let mut out = [0u32; 3];
        for i in 0..n {
            let w = self.u32()?;
            if i < out.len() {
                out[i] = w;
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xdr_roundtrip_and_padding() {
        let mut enc = XdrEnc::new();
        enc.u32(0x1234_5678);
        enc.u64(0x0102_0304_0506_0708);
        enc.string("hello");
        enc.opaque(&[1, 2, 3]);
        enc.bitmap(&[0x5, 0x0, 0x0]);

        let mut dec = XdrDec::new(enc.as_slice());
        assert_eq!(dec.u32().unwrap(), 0x1234_5678);
        assert_eq!(dec.u64().unwrap(), 0x0102_0304_0506_0708);
        assert_eq!(dec.string().unwrap(), "hello");
        assert_eq!(dec.opaque().unwrap(), &[1, 2, 3]);
        assert_eq!(dec.bitmap().unwrap(), [0x5, 0, 0]);
        assert_eq!(dec.remaining(), 0);
    }

    #[test]
    fn xdr_truncated_returns_einval() {
        let mut dec = XdrDec::new(&[0, 0, 0, 10, 1, 2]);
        assert_eq!(dec.opaque(), Err(EINVAL));
    }
}
