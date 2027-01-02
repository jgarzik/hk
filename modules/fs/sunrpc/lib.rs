//! Loadable SunRPC module (`sunrpc.ko`).
//!
//! Provides:
//! 1. The `rpc_pipefs` virtual filesystem (`mount -t rpc_pipefs sunrpc /run/rpc_pipefs`)
//!    with standard Linux directories (`nfs`, `gssd`, `cache`, `statd`, `lockd`,
//!    `portmap`, `nfsd4_cb`) required by Ubuntu `nfs-common` / `run-rpc_pipefs.mount`.
//! 2. Exported ONC-RPC v2 over TCP client transport (`hk_rpc_client_create`,
//!    `hk_rpc_client_call`, `hk_rpc_client_destroy`) with RFC 5531 Record Marking
//!    and `AUTH_SYS` credentials, consumed by `nfs.ko`.

#![cfg_attr(not(test), no_std)]
#![cfg_attr(
    test,
    allow(
        dead_code,
        unused_imports,
        reason = "module entrypoints are cfg(not(test))"
    )
)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::CStr;

use hk_mod::abi::{
    DT_DIR, DT_REG, HK_ATTR_MODE, HK_ATTR_SIZE, HkIattr, HkInodeAttr, HkStatFs, HkTimespec,
    S_IFDIR, S_IFREG,
};
use hk_mod::define_module;
use hk_mod::err::{EBADF, EEXIST, EINVAL, EIO, ENOENT, ENOMEM, ENOTDIR, ENOTEMPTY, ModResult};
use hk_mod::fs::{DirCtx, File, FileSystem, Found, FsHandle, Inode, OwnedInode, Sb};
use hk_mod::sync::SleepMutex;
use hk_mod::try_box;
use hk_sunrpc_abi::{XdrDec, XdrEnc};

const RPC_PIPEFS_MAGIC: i64 = 0x6759_6969;
const RPC_VERSION_2: u32 = 2;
const RPC_MSG_CALL: u32 = 0;
const RPC_MSG_REPLY: u32 = 1;
const RPC_MSG_ACCEPTED: u32 = 0;
const RPC_ACCEPT_SUCCESS: u32 = 0;
const AUTH_NONE: u32 = 0;
const AUTH_SYS: u32 = 1;

// ============================================================================
// ONC-RPC v2 Record Marking & Framing helpers (tested on host)
// ============================================================================

/// Encode an ONC-RPC v2 CALL message with `AUTH_SYS` credentials and 4-byte
/// RFC 5531 single-fragment record-marking header.
pub fn encode_rpc_call(
    xid: u32,
    prog: u32,
    vers: u32,
    proc_num: u32,
    uid: u32,
    gid: u32,
    args: &[u8],
) -> ModResult<Vec<u8>> {
    let mut auth = XdrEnc::new();
    auth.u32(0); // stamp
    auth.string("hk");
    auth.u32(uid);
    auth.u32(gid);
    auth.u32(0); // aux gids count

    let mut body = XdrEnc::with_capacity(64 + auth.as_slice().len() + args.len())?;
    body.u32(xid);
    body.u32(RPC_MSG_CALL);
    body.u32(RPC_VERSION_2);
    body.u32(prog);
    body.u32(vers);
    body.u32(proc_num);
    body.u32(AUTH_SYS);
    body.opaque(auth.as_slice());
    body.u32(AUTH_NONE);
    body.opaque(&[]);
    let body_bytes = body.into_vec();

    let total_len = body_bytes.len() + args.len();
    let rm_hdr = 0x8000_0000u32 | (total_len as u32);
    let mut frame = Vec::new();
    frame.try_reserve_exact(4 + total_len).map_err(|_| ENOMEM)?;
    frame.extend_from_slice(&rm_hdr.to_be_bytes());
    frame.extend_from_slice(&body_bytes);
    frame.extend_from_slice(args);
    Ok(frame)
}

/// Validate an ONC-RPC v2 REPLY body (after stripping RFC 5531 record headers)
/// and return the byte slice containing the procedure-specific reply payload.
pub fn decode_rpc_reply(buf: &[u8], expected_xid: u32) -> ModResult<&[u8]> {
    let mut dec = XdrDec::new(buf);
    let xid = dec.u32()?;
    if xid != expected_xid {
        return Err(EIO);
    }
    let mtype = dec.u32()?;
    if mtype != RPC_MSG_REPLY {
        return Err(EIO);
    }
    let reply_stat = dec.u32()?;
    if reply_stat != RPC_MSG_ACCEPTED {
        return Err(EIO);
    }
    let _verf_flavor = dec.u32()?;
    let _verf_body = dec.opaque()?;
    let accept_stat = dec.u32()?;
    if accept_stat != RPC_ACCEPT_SUCCESS {
        return Err(EIO);
    }
    let consumed = buf.len() - dec.remaining();
    Ok(&buf[consumed..])
}

// ============================================================================
// Exported TCP ONC-RPC v2 Client (`#[cfg(not(test))]` for clean host linking)
// ============================================================================

#[cfg(not(test))]
mod rpc_transport {
    use alloc::boxed::Box;
    use alloc::vec::Vec;

    use hk_mod::err::{EINVAL, EIO, EMSGSIZE, ENOMEM, ModResult};
    use hk_mod::export_symbol;
    use hk_mod::ksock::{
        AF_INET, AF_INET6, IPPROTO_TCP, KSock, SOCK_STREAM, sockaddr_in, sockaddr_in6,
    };
    use hk_mod::sync::SleepMutex;
    use hk_mod::{try_box, try_vec};
    use hk_sunrpc_abi::HkRpcClient;

    use crate::{decode_rpc_reply, encode_rpc_call};

    const RPC_TIMEOUT_MS: u64 = 15_000;
    const MAX_RPC_RECORD: usize = 2 * 1024 * 1024;

    #[derive(Clone, Copy)]
    enum PeerAddr {
        V4([u8; 4], u16),
        V6([u8; 16], u16),
    }

    struct RpcConnState {
        sock: Option<KSock>,
        next_xid: u32,
    }

    struct RpcClientInner {
        netns_id: u64,
        peer: PeerAddr,
        prog: u32,
        vers: u32,
        conn: SleepMutex<RpcConnState>,
    }

    impl RpcClientInner {
        fn dial(&self) -> ModResult<KSock> {
            let (fam, sa_v4, sa_v6) = match self.peer {
                PeerAddr::V4(ip, port) => (AF_INET, Some(sockaddr_in(ip, port)), None),
                PeerAddr::V6(ip, port) => (AF_INET6, None, Some(sockaddr_in6(ip, port, 0))),
            };
            let sock = KSock::create(self.netns_id, fam, SOCK_STREAM, IPPROTO_TCP)?;
            sock.set_timeout_ms(RPC_TIMEOUT_MS, RPC_TIMEOUT_MS);
            if let Some(sa) = sa_v4 {
                sock.connect(&sa, false)?;
            } else if let Some(sa) = sa_v6 {
                sock.connect(&sa, false)?;
            }
            Ok(sock)
        }

        fn call_once(
            &self,
            st: &mut RpcConnState,
            proc_num: u32,
            uid: u32,
            gid: u32,
            req: &[u8],
        ) -> ModResult<Vec<u8>> {
            if st.sock.is_none() {
                st.sock = Some(self.dial()?);
            }
            let xid = st.next_xid;
            st.next_xid = st.next_xid.wrapping_add(1).max(1);
            let frame = encode_rpc_call(xid, self.prog, self.vers, proc_num, uid, gid, req)?;

            let sock = st.sock.as_ref().ok_or(EIO)?;
            sock.send_all(&frame)?;

            // Read RFC 5531 record-marked fragments until the last-fragment bit is set.
            let mut reply = Vec::new();
            loop {
                let mut hdr = [0u8; 4];
                sock.recv_exact(&mut hdr)?;
                let word = u32::from_be_bytes(hdr);
                let is_last = (word & 0x8000_0000) != 0;
                let frag_len = (word & 0x7fff_ffff) as usize;
                if reply.len().saturating_add(frag_len) > MAX_RPC_RECORD {
                    return Err(EMSGSIZE);
                }
                let start = reply.len();
                reply.try_reserve(frag_len).map_err(|_| ENOMEM)?;
                reply.resize(start + frag_len, 0u8);
                sock.recv_exact(&mut reply[start..start + frag_len])?;
                if is_last {
                    break;
                }
            }
            let payload = decode_rpc_reply(&reply, xid)?;
            let mut out = try_vec(payload.len(), 0u8)?;
            out.copy_from_slice(payload);
            Ok(out)
        }
    }

    /// Create a TCP ONC-RPC v2 client connected to `(family, addr, port)`.
    ///
    /// # Safety
    /// `addr` must point to 4 bytes (`AF_INET`) or 16 bytes (`AF_INET6`); `err_out` null or writable.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_rpc_client_create(
        netns_id: u64,
        family: u16,
        addr: *const u8,
        port: u16,
        prog: u32,
        vers: u32,
        err_out: *mut i32,
    ) -> *mut HkRpcClient {
        let set_e = |e: i32| {
            if !err_out.is_null() {
                // SAFETY: caller contract.
                unsafe { err_out.write(e) };
            }
        };
        if addr.is_null() || port == 0 {
            set_e(EINVAL);
            return core::ptr::null_mut();
        }
        let peer = if i32::from(family) == AF_INET {
            let mut ip = [0u8; 4];
            // SAFETY: caller provides 4 bytes for AF_INET.
            unsafe { core::ptr::copy_nonoverlapping(addr, ip.as_mut_ptr(), 4) };
            PeerAddr::V4(ip, port)
        } else if i32::from(family) == AF_INET6 {
            let mut ip = [0u8; 16];
            // SAFETY: caller provides 16 bytes for AF_INET6.
            unsafe { core::ptr::copy_nonoverlapping(addr, ip.as_mut_ptr(), 16) };
            PeerAddr::V6(ip, port)
        } else {
            set_e(EINVAL);
            return core::ptr::null_mut();
        };

        let conn = match SleepMutex::try_new(
            RpcConnState {
                sock: None,
                next_xid: 1,
            },
            60,
        ) {
            Ok(c) => c,
            Err(e) => {
                set_e(e);
                return core::ptr::null_mut();
            }
        };
        let inner = RpcClientInner {
            netns_id,
            peer,
            prog,
            vers,
            conn,
        };
        // Eagerly establish TCP connection so mount errors fail fast.
        match inner.dial() {
            Ok(sock) => {
                inner.conn.lock().sock = Some(sock);
            }
            Err(e) => {
                set_e(e);
                return core::ptr::null_mut();
            }
        }
        match try_box(inner) {
            Ok(b) => Box::into_raw(b).cast::<HkRpcClient>(),
            Err(e) => {
                set_e(e);
                core::ptr::null_mut()
            }
        }
    }
    export_symbol!(hk_rpc_client_create);

    /// Execute one synchronous RPC call on `clnt`.
    ///
    /// # Safety
    /// `clnt` must be live; `req[..req_len]`, `resp_out[..resp_cap]`, `resp_len_out` valid.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_rpc_client_call(
        clnt: *const HkRpcClient,
        proc_num: u32,
        uid: u32,
        gid: u32,
        req: *const u8,
        req_len: usize,
        resp_out: *mut u8,
        resp_cap: usize,
        resp_len_out: *mut usize,
    ) -> i32 {
        if clnt.is_null() || resp_len_out.is_null() {
            return EINVAL;
        }
        // SAFETY: `clnt` is live for the duration of this call.
        let inner = unsafe { &*clnt.cast::<RpcClientInner>() };
        let req_slice = if req_len == 0 || req.is_null() {
            &[]
        } else {
            // SAFETY: caller contract.
            unsafe { core::slice::from_raw_parts(req, req_len) }
        };

        let mut st = inner.conn.lock();
        let res = match inner.call_once(&mut st, proc_num, uid, gid, req_slice) {
            Ok(v) => Ok(v),
            Err(_) => {
                // Reconnect once on broken TCP pipe / peer restart.
                st.sock = None;
                inner.call_once(&mut st, proc_num, uid, gid, req_slice)
            }
        };
        drop(st);

        match res {
            Ok(payload) => {
                if payload.len() > resp_cap {
                    return EMSGSIZE;
                }
                if !payload.is_empty() && !resp_out.is_null() {
                    // SAFETY: `resp_out` has `resp_cap >= payload.len()` writable bytes.
                    unsafe {
                        core::ptr::copy_nonoverlapping(payload.as_ptr(), resp_out, payload.len());
                    }
                }
                // SAFETY: `resp_len_out` is writable.
                unsafe { resp_len_out.write(payload.len()) };
                0
            }
            Err(e) => e,
        }
    }
    export_symbol!(hk_rpc_client_call);

    /// Close and destroy an `HkRpcClient`.
    ///
    /// # Safety
    /// `clnt` must be null or an owned pointer from `hk_rpc_client_create`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_rpc_client_destroy(clnt: *mut HkRpcClient) {
        if !clnt.is_null() {
            // SAFETY: balances `Box::into_raw` in `hk_rpc_client_create`.
            unsafe { drop(Box::from_raw(clnt.cast::<RpcClientInner>())) };
        }
    }
    export_symbol!(hk_rpc_client_destroy);
}

// ============================================================================
// `rpc_pipefs` Virtual Filesystem (for systemd `run-rpc_pipefs.mount`)
// ============================================================================

enum PipeNode {
    Dir(BTreeMap<String, u64>),
    File(Vec<u8>),
}

struct PipeEntry {
    mode: u16,
    node: PipeNode,
}

struct PipeFsSb {
    state: SleepMutex<BTreeMap<u64, PipeEntry>>,
}

struct PipeInodeData;

fn sb_pipe<'a>(sb: Sb) -> ModResult<&'a PipeFsSb> {
    // SAFETY: `PipeFsSb` is stored in `sb` for its lifetime.
    unsafe { sb.data_ref::<PipeFsSb>() }.ok_or(EINVAL)
}

fn pipe_make_inode(sb: Sb, ino: u64, mode: u16, size: u64) -> ModResult<OwnedInode> {
    let nlink = if mode & S_IFDIR != 0 { 2 } else { 1 };
    let owned = sb.new_inode(
        ino,
        mode,
        0,
        0,
        size,
        0,
        0,
        HkTimespec { sec: 0, nsec: 0 },
        Some(try_box(PipeInodeData)?),
        false,
        false,
    )?;
    owned.as_inode().set_nlink(nlink);
    Ok(owned)
}

const DEFAULT_RPC_PIPEFS_DIRS: &[&str] = &[
    "nfs", "gssd", "cache", "statd", "lockd", "portmap", "nfsd4_cb",
];

struct RpcPipeFs;

impl FileSystem for RpcPipeFs {
    const NAME: &'static CStr = c"rpc_pipefs";
    const FS_FLAGS: u32 = 0;
    const HAS_STATFS: bool = true;
    const HAS_FILE_IO: bool = true;
    const HAS_LOOKUP: bool = true;
    const HAS_READDIR: bool = true;
    const HAS_CREATE: bool = true;
    const HAS_MKDIR: bool = true;
    const HAS_UNLINK: bool = true;
    const HAS_RMDIR: bool = true;
    const HAS_SETATTR: bool = true;
    const HAS_GETATTR: bool = true;

    fn fill_super(sb: Sb, _opts: &[u8]) -> ModResult<()> {
        let mut entries = BTreeMap::new();
        let mut root_children = BTreeMap::new();
        let root_ino = sb.alloc_ino();

        for &dname in DEFAULT_RPC_PIPEFS_DIRS {
            let dino = sb.alloc_ino();
            root_children.insert(String::from(dname), dino);
            entries.insert(
                dino,
                PipeEntry {
                    mode: S_IFDIR | 0o555,
                    node: PipeNode::Dir(BTreeMap::new()),
                },
            );
        }
        entries.insert(
            root_ino,
            PipeEntry {
                mode: S_IFDIR | 0o555,
                node: PipeNode::Dir(root_children),
            },
        );

        let sb_data = try_box(PipeFsSb {
            state: SleepMutex::try_new(entries, 61)?,
        })?;
        sb.set_data(sb_data)?;
        let root = pipe_make_inode(sb, root_ino, S_IFDIR | 0o555, 0)?;
        sb.set_root(root)
    }

    fn statfs(_sb: Sb) -> ModResult<HkStatFs> {
        Ok(HkStatFs {
            f_type: RPC_PIPEFS_MAGIC,
            f_bsize: 4096,
            f_blocks: 0,
            f_bfree: 0,
            f_bavail: 0,
            f_files: 0,
            f_ffree: 0,
            f_namelen: 255,
            f_frsize: 4096,
        })
    }

    fn lookup(dir: Inode, name: &[u8], _flags: u32) -> ModResult<Found> {
        let Ok(name_str) = core::str::from_utf8(name) else {
            return Ok(Found::none());
        };
        let sb = dir.sb();
        let st = sb_pipe(sb)?.state.lock();
        let Some(PipeEntry {
            node: PipeNode::Dir(children),
            ..
        }) = st.get(&dir.ino())
        else {
            return Err(ENOTDIR);
        };
        let Some(&child_ino) = children.get(name_str) else {
            return Ok(Found::none());
        };
        let Some(ent) = st.get(&child_ino) else {
            return Ok(Found::none());
        };
        let (mode, size) = (
            ent.mode,
            match &ent.node {
                PipeNode::Dir(_) => 0,
                PipeNode::File(d) => d.len() as u64,
            },
        );
        drop(st);
        if let Some(cached) = sb.icache_lookup_ino(child_ino) {
            return Ok(Found::some(cached));
        }
        Ok(Found::some(pipe_make_inode(sb, child_ino, mode, size)?))
    }

    fn readdir(file: File, ctx: &mut DirCtx) -> ModResult<()> {
        let dir = file.inode().ok_or(EBADF)?;
        let sb = dir.sb();
        if ctx.pos() == 0 {
            if !ctx.emit_at(0, dir.ino(), DT_DIR, b".") {
                return Ok(());
            }
            ctx.set_pos(1);
        }
        if ctx.pos() == 1 {
            if !ctx.emit_at(1, dir.ino(), DT_DIR, b"..") {
                return Ok(());
            }
            ctx.set_pos(2);
        }
        let st = sb_pipe(sb)?.state.lock();
        let Some(PipeEntry {
            node: PipeNode::Dir(children),
            ..
        }) = st.get(&dir.ino())
        else {
            return Err(ENOTDIR);
        };
        for (idx, (name, &cino)) in children.iter().enumerate() {
            let pos = (idx as u64) + 2;
            if pos < ctx.pos() {
                continue;
            }
            let dtype = st.get(&cino).map_or(DT_REG, |e| {
                if e.mode & S_IFDIR != 0 {
                    DT_DIR
                } else {
                    DT_REG
                }
            });
            if !ctx.emit_at(pos, cino, dtype, name.as_bytes()) {
                break;
            }
            ctx.set_pos(pos + 1);
        }
        Ok(())
    }

    fn create(dir: Inode, name: &[u8], mode: u16) -> ModResult<OwnedInode> {
        let name_str = core::str::from_utf8(name).map_err(|_| EINVAL)?;
        let sb = dir.sb();
        let mut st = sb_pipe(sb)?.state.lock();
        let Some(PipeEntry {
            node: PipeNode::Dir(children),
            ..
        }) = st.get(&dir.ino())
        else {
            return Err(ENOTDIR);
        };
        if children.contains_key(name_str) {
            return Err(EEXIST);
        }
        let ino = sb.alloc_ino();
        let full_mode = S_IFREG | (mode & 0o7777);
        if let Some(PipeEntry {
            node: PipeNode::Dir(children),
            ..
        }) = st.get_mut(&dir.ino())
        {
            children.insert(String::from(name_str), ino);
        }
        st.insert(
            ino,
            PipeEntry {
                mode: full_mode,
                node: PipeNode::File(Vec::new()),
            },
        );
        drop(st);
        pipe_make_inode(sb, ino, full_mode, 0)
    }

    fn mkdir(dir: Inode, name: &[u8], mode: u16) -> ModResult<OwnedInode> {
        let name_str = core::str::from_utf8(name).map_err(|_| EINVAL)?;
        let sb = dir.sb();
        let mut st = sb_pipe(sb)?.state.lock();
        let Some(PipeEntry {
            node: PipeNode::Dir(children),
            ..
        }) = st.get(&dir.ino())
        else {
            return Err(ENOTDIR);
        };
        if children.contains_key(name_str) {
            return Err(EEXIST);
        }
        let ino = sb.alloc_ino();
        let full_mode = S_IFDIR | (mode & 0o7777);
        if let Some(PipeEntry {
            node: PipeNode::Dir(children),
            ..
        }) = st.get_mut(&dir.ino())
        {
            children.insert(String::from(name_str), ino);
        }
        st.insert(
            ino,
            PipeEntry {
                mode: full_mode,
                node: PipeNode::Dir(BTreeMap::new()),
            },
        );
        drop(st);
        pipe_make_inode(sb, ino, full_mode, 0)
    }

    fn unlink(dir: Inode, name: &[u8], _dentry: hk_mod::fs::Dentry) -> ModResult<()> {
        let name_str = core::str::from_utf8(name).map_err(|_| EINVAL)?;
        let sb = dir.sb();
        let mut st = sb_pipe(sb)?.state.lock();
        let child_ino = match st.get_mut(&dir.ino()) {
            Some(PipeEntry {
                node: PipeNode::Dir(children),
                ..
            }) => children.remove(name_str).ok_or(ENOENT)?,
            _ => return Err(ENOTDIR),
        };
        st.remove(&child_ino);
        Ok(())
    }

    fn rmdir(dir: Inode, name: &[u8], _dentry: hk_mod::fs::Dentry) -> ModResult<()> {
        let name_str = core::str::from_utf8(name).map_err(|_| EINVAL)?;
        let sb = dir.sb();
        let mut st = sb_pipe(sb)?.state.lock();
        let child_ino = match st.get(&dir.ino()) {
            Some(PipeEntry {
                node: PipeNode::Dir(children),
                ..
            }) => *children.get(name_str).ok_or(ENOENT)?,
            _ => return Err(ENOTDIR),
        };
        match st.get(&child_ino) {
            Some(PipeEntry {
                node: PipeNode::Dir(c),
                ..
            }) if !c.is_empty() => return Err(ENOTEMPTY),
            Some(PipeEntry {
                node: PipeNode::Dir(_),
                ..
            }) => {}
            _ => return Err(ENOTDIR),
        }
        if let Some(PipeEntry {
            node: PipeNode::Dir(children),
            ..
        }) = st.get_mut(&dir.ino())
        {
            children.remove(name_str);
        }
        st.remove(&child_ino);
        Ok(())
    }

    fn read_file(file: File, pos: u64, dst: &mut [u8]) -> ModResult<usize> {
        let inode = file.inode().ok_or(EBADF)?;
        let st = sb_pipe(inode.sb())?.state.lock();
        let Some(PipeEntry {
            node: PipeNode::File(data),
            ..
        }) = st.get(&inode.ino())
        else {
            return Err(EIO);
        };
        let off = pos as usize;
        if off >= data.len() {
            return Ok(0);
        }
        let n = (data.len() - off).min(dst.len());
        dst[..n].copy_from_slice(&data[off..off + n]);
        Ok(n)
    }

    fn write_file(file: File, pos: u64, src: &[u8]) -> ModResult<usize> {
        let inode = file.inode().ok_or(EBADF)?;
        let mut st = sb_pipe(inode.sb())?.state.lock();
        let Some(PipeEntry {
            node: PipeNode::File(data),
            ..
        }) = st.get_mut(&inode.ino())
        else {
            return Err(EIO);
        };
        let off = pos as usize;
        let end = off.checked_add(src.len()).ok_or(EINVAL)?;
        if end > data.len() {
            data.try_reserve(end - data.len()).map_err(|_| ENOMEM)?;
            data.resize(end, 0);
        }
        data[off..end].copy_from_slice(src);
        let new_sz = data.len() as u64;
        drop(st);
        inode.set_size(new_sz);
        Ok(src.len())
    }

    fn setattr(inode: Inode, attr: &HkIattr) -> ModResult<()> {
        let mut st = sb_pipe(inode.sb())?.state.lock();
        if let Some(ent) = st.get_mut(&inode.ino()) {
            if attr.valid & HK_ATTR_MODE != 0 {
                ent.mode = (ent.mode & !0o7777) | (attr.mode & 0o7777);
                inode.set_mode_perm(attr.mode & 0o7777);
            }
            if attr.valid & HK_ATTR_SIZE != 0
                && let PipeNode::File(ref mut data) = ent.node
            {
                let sz = attr.size as usize;
                if sz > data.len() {
                    data.try_reserve(sz - data.len()).map_err(|_| ENOMEM)?;
                }
                data.resize(sz, 0);
                inode.set_size(attr.size);
            }
        }
        Ok(())
    }

    fn getattr(_inode: Inode) -> HkInodeAttr {
        HkInodeAttr::default()
    }
}

define_module! {
    name: "sunrpc",
    license: "MIT",
    description: "Loadable SunRPC ONC-RPC v2 TCP client transport and rpc_pipefs",
    alias: "fs-rpc_pipefs",
    state: FsHandle,
    init: FsHandle::register::<RpcPipeFs>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_call_and_reply_framing_roundtrip() {
        let frame = encode_rpc_call(42, 100003, 4, 1, 1000, 1000, b"payload").unwrap();
        let hdr = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
        assert_eq!(hdr & 0x8000_0000, 0x8000_0000);
        assert_eq!((hdr & 0x7fff_ffff) as usize, frame.len() - 4);

        let mut rep = XdrEnc::new();
        rep.u32(42);
        rep.u32(RPC_MSG_REPLY);
        rep.u32(RPC_MSG_ACCEPTED);
        rep.u32(AUTH_NONE);
        rep.opaque(&[]);
        rep.u32(RPC_ACCEPT_SUCCESS);
        let mut raw = rep.into_vec();
        raw.extend_from_slice(b"nfs-reply");

        let body = decode_rpc_reply(&raw, 42).unwrap();
        assert_eq!(body, b"nfs-reply");
        assert!(decode_rpc_reply(&raw, 99).is_err());
    }
}
