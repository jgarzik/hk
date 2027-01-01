//! Loadable NFSv4.1 / 4.2 TCP client filesystem module (`nfs.ko`).
//!
//! Registers both `nfs` and `nfs4` filesystems (`alias: "fs-nfs"`, `"fs-nfs4"`)
//! backed by `sunrpc.ko` ONC-RPC v2 over TCP.

#![cfg_attr(not(test), no_std)]
#![cfg_attr(test, allow(dead_code))]

extern crate alloc;

mod nfs4;
mod opts;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::CStr;

use hk_mod::abi::{
    DT_DIR, HK_ATTR_ATIME, HK_ATTR_BLKSIZE, HK_ATTR_BLOCKS, HK_ATTR_MODE, HK_ATTR_MTIME,
    HK_ATTR_SIZE, HkIattr, HkInodeAttr, HkStatFs, HkTimespec,
};
use hk_mod::define_module;
use hk_mod::err::{EBADF, EINVAL, EIO, ENOENT, ModResult};
use hk_mod::fs::{
    Dentry, DirCtx, File, FileSystem, Found, FsHandle, Inode, OptionsEmitter, OwnedInode, Sb,
};
use hk_mod::sync::SleepMutex;
use hk_mod::{try_box, try_vec};
use hk_sunrpc_abi::{XdrDec, XdrEnc};

use crate::nfs4::{
    FILE_SYNC4, NF4DIR, NF4LNK, NFS_PROGRAM, NFS_V4, NFS4_OK, NFSPROC4_COMPOUND, NfsAttr, OP_CLOSE,
    OP_COMMIT, OP_CREATE, OP_DESTROY_CLIENTID, OP_DESTROY_SESSION, OP_GETATTR, OP_GETFH, OP_LINK,
    OP_LOOKUP, OP_OPEN, OP_PUTROOTFH, OP_READ, OP_READDIR, OP_READLINK, OP_RECLAIM_COMPLETE,
    OP_REMOVE, OP_RENAME, OP_SAVEFH, OP_SETATTR, OP_WRITE, READDIR_ATTR_MASK, STATFS_ATTR_MASK,
    STD_ATTR_MASK, build_create_session, build_exchange_id, dec_change_info,
    dec_compound_seq_prefix, dec_op_status, decode_fattr4, enc_compound_hdr, enc_getattr,
    enc_putfh, enc_sequence, enc_setattr_fattr, nfs4_err_to_errno, parse_create_session,
    parse_exchange_id, parse_readdir_entries,
};
use crate::opts::{NfsAddr, NfsMountOpts, parse_mount_opts};

const NFS_SUPER_MAGIC: i64 = 0x6969;
const IO_CHUNK: usize = 65_536;
const RPC_RESP_BUF_SIZE: usize = 131_072;

#[cfg(not(test))]
use hk_sunrpc_abi::RpcClient;

#[cfg(test)]
struct RpcClient;

#[cfg(test)]
impl RpcClient {
    fn connect_v4(_netns: u64, _ip: [u8; 4], _p: u16, _prog: u32, _v: u32) -> ModResult<Self> {
        Err(EIO)
    }
    fn connect_v6(_netns: u64, _ip: [u8; 16], _p: u16, _prog: u32, _v: u32) -> ModResult<Self> {
        Err(EIO)
    }
    fn call(
        &self,
        _proc: u32,
        _u: u32,
        _g: u32,
        _req: &[u8],
        _resp: &mut [u8],
    ) -> ModResult<usize> {
        Err(EIO)
    }
}

struct SessionState {
    clientid: u64,
    session_id: [u8; 16],
    seq_id: u32,
    resp_buf: Vec<u8>,
}

/// Maps inode numbers (`fileid`) to their current NFSv4 filehandle so renames
/// immediately refresh handles for already-cached VFS inodes (including servers
/// with path-derived filehandles).
#[derive(Default)]
struct FhTable {
    map: BTreeMap<u64, Vec<u8>>,
}

impl FhTable {
    fn set(&mut self, ino: u64, fh: Vec<u8>) {
        self.map.insert(ino, fh);
    }

    fn get(&self, ino: u64) -> Option<Vec<u8>> {
        self.map.get(&ino).cloned()
    }

    fn remove(&mut self, ino: u64) {
        self.map.remove(&ino);
    }
}

struct NfsSb {
    rpc: RpcClient,
    minorversion: u32,
    opts: NfsMountOpts,
    root_fh: Vec<u8>,
    sess: SleepMutex<SessionState>,
    fhs: SleepMutex<FhTable>,
}

struct NfsInode;

fn sb_nfs<'a>(sb: Sb) -> ModResult<&'a NfsSb> {
    // SAFETY: `NfsSb` is stored in `sb` during `fill_super` for the mount's lifetime.
    unsafe { sb.data_ref::<NfsSb>() }.ok_or(EINVAL)
}

fn inode_fh(nfs: &NfsSb, inode: Inode) -> ModResult<Vec<u8>> {
    nfs.fhs.lock().get(inode.ino()).ok_or(ENOENT)
}

fn call_compound<R, F>(
    nfs: &NfsSb,
    num_ops_after_seq: u32,
    encode_ops: impl FnOnce(&mut XdrEnc),
    decode_ops: F,
) -> ModResult<R>
where
    F: FnOnce(&mut XdrDec<'_>) -> ModResult<R>,
{
    let uid = hk_mod::sync::current_fsuid();
    let gid = hk_mod::sync::current_fsgid();
    let mut sess = nfs.sess.lock();
    let seq_id = sess.seq_id;
    let sid = sess.session_id;

    let mut req = XdrEnc::new();
    enc_compound_hdr(&mut req, nfs.minorversion, 1 + num_ops_after_seq);
    enc_sequence(&mut req, &sid, seq_id);
    encode_ops(&mut req);

    let n = nfs.rpc.call(
        NFSPROC4_COMPOUND,
        uid,
        gid,
        req.as_slice(),
        &mut sess.resp_buf,
    )?;
    sess.seq_id = sess.seq_id.wrapping_add(1).max(1);

    let mut dec = XdrDec::new(&sess.resp_buf[..n]);
    let _rem_ops = dec_compound_seq_prefix(&mut dec)?;
    decode_ops(&mut dec)
}

fn apply_attr_to_inode(inode: Inode, a: &NfsAttr) {
    inode.set_size(a.size);
    if a.mode != 0 {
        inode.set_mode_perm((a.mode as u16) & 0o7777);
    }
    if a.nlink > 0 {
        inode.set_nlink(a.nlink);
    }
    let at = (a.atime_sec != 0).then_some(HkTimespec {
        sec: a.atime_sec,
        nsec: a.atime_nsec,
    });
    let mt = (a.mtime_sec != 0).then_some(HkTimespec {
        sec: a.mtime_sec,
        nsec: a.mtime_nsec,
    });
    let ct = (a.ctime_sec != 0).then_some(HkTimespec {
        sec: a.ctime_sec,
        nsec: a.ctime_nsec,
    });
    inode.set_times_raw(at, mt, ct);
}

fn make_or_get_inode(sb: Sb, nfs: &NfsSb, fh: Vec<u8>, a: &NfsAttr) -> ModResult<OwnedInode> {
    let ino = a.fileid.max(1);
    nfs.fhs.lock().set(ino, fh);
    if let Some(existing) = sb.icache_lookup_ino(ino) {
        apply_attr_to_inode(existing.as_inode(), a);
        return Ok(existing);
    }
    let owned = sb.new_inode(
        ino,
        a.vfs_mode(),
        0,
        0,
        a.size,
        0,
        0,
        HkTimespec {
            sec: a.mtime_sec,
            nsec: a.mtime_nsec,
        },
        Some(try_box(NfsInode)?),
        false,
        false,
    )?;
    owned.as_inode().set_nlink(a.nlink.max(1));
    apply_attr_to_inode(owned.as_inode(), a);
    Ok(owned)
}

// ============================================================================
// Shared NFSv4 FileSystem implementation (used by both `nfs` and `nfs4`)
// ============================================================================

fn nfs_fill_super(sb: Sb, opts_raw: &[u8]) -> ModResult<()> {
    let source = sb.source().unwrap_or_default();
    let opts = parse_mount_opts(&source, opts_raw)?;

    let rpc = match opts.addr {
        NfsAddr::V4(ip) => RpcClient::connect_v4(0, ip, opts.port, NFS_PROGRAM, NFS_V4)?,
        NfsAddr::V6(ip) => RpcClient::connect_v6(0, ip, opts.port, NFS_PROGRAM, NFS_V4)?,
    };

    let mut resp_buf = try_vec(RPC_RESP_BUF_SIZE, 0u8)?;
    let uid = hk_mod::sync::current_fsuid();
    let gid = hk_mod::sync::current_fsgid();

    // 1. EXCHANGE_ID
    let ex_req = build_exchange_id(opts.minorversion);
    let n = rpc.call(
        NFSPROC4_COMPOUND,
        uid,
        gid,
        ex_req.as_slice(),
        &mut resp_buf,
    )?;
    let (clientid, eir_seqid) = parse_exchange_id(&resp_buf[..n])?;

    // 2. CREATE_SESSION
    let cs_req = build_create_session(opts.minorversion, clientid, eir_seqid);
    let n = rpc.call(
        NFSPROC4_COMPOUND,
        uid,
        gid,
        cs_req.as_slice(),
        &mut resp_buf,
    )?;
    let session_id = parse_create_session(&resp_buf[..n])?;

    let mut nfs = NfsSb {
        rpc,
        minorversion: opts.minorversion,
        opts,
        root_fh: Vec::new(),
        sess: SleepMutex::try_new(
            SessionState {
                clientid,
                session_id,
                seq_id: 1,
                resp_buf,
            },
            62,
        )?,
        fhs: SleepMutex::try_new(FhTable::default(), 63)?,
    };

    // 3. SEQUENCE + RECLAIM_COMPLETE
    call_compound(
        &nfs,
        1,
        |enc| {
            enc.u32(OP_RECLAIM_COMPLETE);
            enc.bool_u32(false);
        },
        |dec| dec_op_status(dec, OP_RECLAIM_COMPLETE),
    )?;

    // 4. SEQUENCE + PUTROOTFH + LOOKUP(export_comps...) + GETFH + GETATTR
    let ncomps = nfs.opts.export_comps.len() as u32;
    let comps = nfs.opts.export_comps.clone();
    let (root_fh, root_attr) = call_compound(
        &nfs,
        1 + ncomps + 2,
        |enc| {
            enc.u32(OP_PUTROOTFH);
            for c in &comps {
                enc.u32(OP_LOOKUP);
                enc.string(c);
            }
            enc.u32(OP_GETFH);
            enc_getattr(enc, &STD_ATTR_MASK);
        },
        |dec| {
            dec_op_status(dec, OP_PUTROOTFH)?;
            for _ in 0..ncomps {
                dec_op_status(dec, OP_LOOKUP)?;
            }
            dec_op_status(dec, OP_GETFH)?;
            let fh = Vec::from(dec.opaque()?);
            dec_op_status(dec, OP_GETATTR)?;
            let attr = decode_fattr4(dec)?;
            Ok((fh, attr))
        },
    )?;

    nfs.root_fh = root_fh.clone();
    sb.set_data(try_box(nfs)?)?;
    let nfs_ref = sb_nfs(sb)?;
    let root = make_or_get_inode(sb, nfs_ref, root_fh, &root_attr)?;
    sb.set_root(root)
}

fn nfs_put_super(sb: Sb) {
    let Ok(nfs) = sb_nfs(sb) else {
        return;
    };
    let mut sess = nfs.sess.lock();
    let sid = sess.session_id;
    let cid = sess.clientid;

    let mut req = XdrEnc::new();
    enc_compound_hdr(&mut req, nfs.minorversion, 2);
    req.u32(OP_DESTROY_SESSION);
    req.fixed(&sid);
    req.u32(OP_DESTROY_CLIENTID);
    req.u64(cid);
    let _ = nfs
        .rpc
        .call(NFSPROC4_COMPOUND, 0, 0, req.as_slice(), &mut sess.resp_buf);
}

fn nfs_show_options(sb: Sb, out: &mut OptionsEmitter) {
    if let Ok(nfs) = sb_nfs(sb) {
        out.emit(&alloc::format!(
            ",vers=4.{},proto=tcp,port={},addr={}",
            nfs.minorversion,
            nfs.opts.port,
            nfs.opts.raw_addr
        ));
    }
}

fn nfs_statfs(sb: Sb) -> ModResult<HkStatFs> {
    let nfs = sb_nfs(sb)?;
    let attr = call_compound(
        nfs,
        2,
        |enc| {
            enc_putfh(enc, &nfs.root_fh);
            enc_getattr(enc, &STATFS_ATTR_MASK);
        },
        |dec| {
            dec_op_status(dec, crate::nfs4::OP_PUTFH)?;
            dec_op_status(dec, OP_GETATTR)?;
            decode_fattr4(dec)
        },
    )?;
    let bsize = 4096u64;
    Ok(HkStatFs {
        f_type: NFS_SUPER_MAGIC,
        f_bsize: bsize,
        f_blocks: attr.space_total / bsize,
        f_bfree: attr.space_free / bsize,
        f_bavail: attr.space_avail / bsize,
        f_files: attr.files_total,
        f_ffree: attr.files_free,
        f_namelen: 255,
        f_frsize: bsize,
    })
}

fn nfs_lookup(dir: Inode, name: &[u8]) -> ModResult<Found> {
    let name_str = core::str::from_utf8(name).map_err(|_| EINVAL)?;
    let sb = dir.sb();
    let nfs = sb_nfs(sb)?;
    let dir_fh = inode_fh(nfs, dir)?;

    let res = call_compound(
        nfs,
        4,
        |enc| {
            enc_putfh(enc, &dir_fh);
            enc.u32(OP_LOOKUP);
            enc.string(name_str);
            enc.u32(OP_GETFH);
            enc_getattr(enc, &STD_ATTR_MASK);
        },
        |dec| {
            dec_op_status(dec, crate::nfs4::OP_PUTFH)?;
            let op = dec.u32()?;
            let st = dec.u32()?;
            if op != OP_LOOKUP {
                return Err(EIO);
            }
            if st != NFS4_OK {
                return Err(nfs4_err_to_errno(st));
            }
            dec_op_status(dec, OP_GETFH)?;
            let fh = Vec::from(dec.opaque()?);
            dec_op_status(dec, OP_GETATTR)?;
            let attr = decode_fattr4(dec)?;
            Ok((fh, attr))
        },
    );
    match res {
        Ok((fh, attr)) => Ok(Found::some(make_or_get_inode(sb, nfs, fh, &attr)?)),
        Err(e) if e == ENOENT => Ok(Found::none()),
        Err(e) => Err(e),
    }
}

fn nfs_readdir(file: File, ctx: &mut DirCtx) -> ModResult<()> {
    let dir = file.inode().ok_or(EBADF)?;
    let nfs = sb_nfs(dir.sb())?;
    let dir_fh = inode_fh(nfs, dir)?;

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

    let mut all_entries: Vec<(String, u64, u8)> = Vec::new();
    let mut cookie = 0u64;
    let mut verf = [0u8; 8];
    for _ in 0..256 {
        let page = call_compound(
            nfs,
            2,
            |enc| {
                enc_putfh(enc, &dir_fh);
                enc.u32(OP_READDIR);
                enc.u64(cookie);
                enc.fixed(&verf);
                enc.u32(8192);
                enc.u32(32768);
                enc.bitmap(&READDIR_ATTR_MASK);
            },
            |dec| {
                dec_op_status(dec, crate::nfs4::OP_PUTFH)?;
                parse_readdir_entries(dec)
            },
        )?;
        all_entries.extend(page.entries);
        if page.eof || page.last_cookie == cookie {
            break;
        }
        cookie = page.last_cookie;
        verf = page.verf;
    }

    for (idx, (name, ino, dtype)) in all_entries.iter().enumerate() {
        let pos = (idx as u64) + 2;
        if pos < ctx.pos() {
            continue;
        }
        if !ctx.emit_at(pos, *ino, *dtype, name.as_bytes()) {
            break;
        }
        ctx.set_pos(pos + 1);
    }
    Ok(())
}

fn nfs_create(dir: Inode, name: &[u8], mode: u16) -> ModResult<OwnedInode> {
    let name_str = core::str::from_utf8(name).map_err(|_| EINVAL)?;
    let sb = dir.sb();
    let nfs = sb_nfs(sb)?;
    let dir_fh = inode_fh(nfs, dir)?;
    let clientid = nfs.sess.lock().clientid;

    let (fh, attr, sid_seq, sid_other) = call_compound(
        nfs,
        4,
        |enc| {
            enc_putfh(enc, &dir_fh);
            enc.u32(OP_OPEN);
            enc.u32(0); // seqid (ignored in 4.1)
            enc.u32(3); // OPEN4_SHARE_ACCESS_BOTH
            enc.u32(0); // OPEN4_SHARE_DENY_NONE
            enc.u64(clientid);
            enc.opaque(b"hk-open-owner");
            enc.u32(1); // OPEN4_CREATE
            enc.u32(0); // UNCHECKED4
            enc_setattr_fattr(enc, None, Some(u32::from(mode & 0o7777)), None, None);
            enc.u32(0); // CLAIM_NULL
            enc.string(name_str);
            enc.u32(OP_GETFH);
            enc_getattr(enc, &STD_ATTR_MASK);
        },
        |dec| {
            dec_op_status(dec, crate::nfs4::OP_PUTFH)?;
            dec_op_status(dec, OP_OPEN)?;
            let sseq = dec.u32()?;
            let sother_slice = dec.fixed(12)?;
            let mut sother = [0u8; 12];
            sother.copy_from_slice(sother_slice);
            dec_change_info(dec)?;
            let _rflags = dec.u32()?;
            let _attrset = dec.bitmap()?;
            let deleg_type = dec.u32()?;
            if deleg_type != 0 {
                // Skip simple read/write delegation if any server grants one.
                let _ = dec.u32()?;
                let _ = dec.fixed(12)?;
                let _ = dec.u32()?;
            }
            dec_op_status(dec, OP_GETFH)?;
            let fh = Vec::from(dec.opaque()?);
            dec_op_status(dec, OP_GETATTR)?;
            let attr = decode_fattr4(dec)?;
            Ok((fh, attr, sseq, sother))
        },
    )?;

    // Immediately close open stateid (I/O uses anonymous stateid on FH).
    let _ = call_compound(
        nfs,
        2,
        |enc| {
            enc_putfh(enc, &fh);
            enc.u32(OP_CLOSE);
            enc.u32(0);
            enc.u32(sid_seq);
            enc.fixed(&sid_other);
        },
        |dec| {
            dec_op_status(dec, crate::nfs4::OP_PUTFH)?;
            dec_op_status(dec, OP_CLOSE)
        },
    );

    make_or_get_inode(sb, nfs, fh, &attr)
}

fn nfs_mkdir(dir: Inode, name: &[u8], mode: u16) -> ModResult<OwnedInode> {
    let name_str = core::str::from_utf8(name).map_err(|_| EINVAL)?;
    let sb = dir.sb();
    let nfs = sb_nfs(sb)?;
    let dir_fh = inode_fh(nfs, dir)?;

    let (fh, attr) = call_compound(
        nfs,
        4,
        |enc| {
            enc_putfh(enc, &dir_fh);
            enc.u32(OP_CREATE);
            enc.u32(NF4DIR);
            enc.string(name_str);
            enc_setattr_fattr(enc, None, Some(u32::from(mode & 0o7777)), None, None);
            enc.u32(OP_GETFH);
            enc_getattr(enc, &STD_ATTR_MASK);
        },
        |dec| {
            dec_op_status(dec, crate::nfs4::OP_PUTFH)?;
            dec_op_status(dec, OP_CREATE)?;
            dec_change_info(dec)?;
            let _attrset = dec.bitmap()?;
            dec_op_status(dec, OP_GETFH)?;
            let fh = Vec::from(dec.opaque()?);
            dec_op_status(dec, OP_GETATTR)?;
            let attr = decode_fattr4(dec)?;
            Ok((fh, attr))
        },
    )?;

    make_or_get_inode(sb, nfs, fh, &attr)
}

fn nfs_symlink(dir: Inode, name: &[u8], target: &[u8]) -> ModResult<OwnedInode> {
    let name_str = core::str::from_utf8(name).map_err(|_| EINVAL)?;
    let target_str = core::str::from_utf8(target).map_err(|_| EINVAL)?;
    let sb = dir.sb();
    let nfs = sb_nfs(sb)?;
    let dir_fh = inode_fh(nfs, dir)?;

    let (fh, attr) = call_compound(
        nfs,
        4,
        |enc| {
            enc_putfh(enc, &dir_fh);
            enc.u32(OP_CREATE);
            enc.u32(NF4LNK);
            enc.string(target_str);
            enc.string(name_str);
            enc_setattr_fattr(enc, None, Some(0o777), None, None);
            enc.u32(OP_GETFH);
            enc_getattr(enc, &STD_ATTR_MASK);
        },
        |dec| {
            dec_op_status(dec, crate::nfs4::OP_PUTFH)?;
            dec_op_status(dec, OP_CREATE)?;
            dec_change_info(dec)?;
            let _attrset = dec.bitmap()?;
            dec_op_status(dec, OP_GETFH)?;
            let fh = Vec::from(dec.opaque()?);
            dec_op_status(dec, OP_GETATTR)?;
            let attr = decode_fattr4(dec)?;
            Ok((fh, attr))
        },
    )?;

    make_or_get_inode(sb, nfs, fh, &attr)
}

fn nfs_readlink(inode: Inode, buf: &mut [u8]) -> ModResult<usize> {
    let nfs = sb_nfs(inode.sb())?;
    let fh = inode_fh(nfs, inode)?;
    let link = call_compound(
        nfs,
        2,
        |enc| {
            enc_putfh(enc, &fh);
            enc.u32(OP_READLINK);
        },
        |dec| {
            dec_op_status(dec, crate::nfs4::OP_PUTFH)?;
            dec_op_status(dec, OP_READLINK)?;
            Ok(Vec::from(dec.opaque()?))
        },
    )?;
    let n = link.len().min(buf.len());
    buf[..n].copy_from_slice(&link[..n]);
    Ok(n)
}

fn nfs_link(dir: Inode, name: &[u8], inode: Inode) -> ModResult<()> {
    let name_str = core::str::from_utf8(name).map_err(|_| EINVAL)?;
    let nfs = sb_nfs(dir.sb())?;
    let src_fh = inode_fh(nfs, inode)?;
    let dir_fh = inode_fh(nfs, dir)?;

    call_compound(
        nfs,
        4,
        |enc| {
            enc_putfh(enc, &src_fh);
            enc.u32(OP_SAVEFH);
            enc_putfh(enc, &dir_fh);
            enc.u32(OP_LINK);
            enc.string(name_str);
        },
        |dec| {
            dec_op_status(dec, crate::nfs4::OP_PUTFH)?;
            dec_op_status(dec, OP_SAVEFH)?;
            dec_op_status(dec, crate::nfs4::OP_PUTFH)?;
            dec_op_status(dec, OP_LINK)?;
            dec_change_info(dec)
        },
    )
}

fn nfs_remove(dir: Inode, name: &[u8]) -> ModResult<()> {
    let name_str = core::str::from_utf8(name).map_err(|_| EINVAL)?;
    let nfs = sb_nfs(dir.sb())?;
    let dir_fh = inode_fh(nfs, dir)?;

    call_compound(
        nfs,
        2,
        |enc| {
            enc_putfh(enc, &dir_fh);
            enc.u32(OP_REMOVE);
            enc.string(name_str);
        },
        |dec| {
            dec_op_status(dec, crate::nfs4::OP_PUTFH)?;
            dec_op_status(dec, OP_REMOVE)?;
            dec_change_info(dec)
        },
    )
}

fn nfs_rename(old_dir: Inode, old_name: &[u8], new_dir: Inode, new_name: &[u8]) -> ModResult<()> {
    let old_str = core::str::from_utf8(old_name).map_err(|_| EINVAL)?;
    let new_str = core::str::from_utf8(new_name).map_err(|_| EINVAL)?;
    let sb = old_dir.sb();
    let nfs = sb_nfs(sb)?;
    let old_fh = inode_fh(nfs, old_dir)?;
    let new_fh = inode_fh(nfs, new_dir)?;

    call_compound(
        nfs,
        4,
        |enc| {
            enc_putfh(enc, &old_fh);
            enc.u32(OP_SAVEFH);
            enc_putfh(enc, &new_fh);
            enc.u32(OP_RENAME);
            enc.string(old_str);
            enc.string(new_str);
        },
        |dec| {
            dec_op_status(dec, crate::nfs4::OP_PUTFH)?;
            dec_op_status(dec, OP_SAVEFH)?;
            dec_op_status(dec, crate::nfs4::OP_PUTFH)?;
            dec_op_status(dec, OP_RENAME)?;
            dec_change_info(dec)?;
            dec_change_info(dec)
        },
    )?;

    // Refresh cached FH for the moved inode (handles servers with path-derived FHs).
    if let Ok((moved_fh, attr)) = call_compound(
        nfs,
        4,
        |enc| {
            enc_putfh(enc, &new_fh);
            enc.u32(OP_LOOKUP);
            enc.string(new_str);
            enc.u32(OP_GETFH);
            enc_getattr(enc, &STD_ATTR_MASK);
        },
        |dec| {
            dec_op_status(dec, crate::nfs4::OP_PUTFH)?;
            dec_op_status(dec, OP_LOOKUP)?;
            dec_op_status(dec, OP_GETFH)?;
            let fh = Vec::from(dec.opaque()?);
            dec_op_status(dec, OP_GETATTR)?;
            let a = decode_fattr4(dec)?;
            Ok((fh, a))
        },
    ) {
        nfs.fhs.lock().set(attr.fileid.max(1), moved_fh);
    }
    Ok(())
}

fn nfs_read_file(file: File, pos: u64, dst: &mut [u8]) -> ModResult<usize> {
    if dst.is_empty() {
        return Ok(0);
    }
    let inode = file.inode().ok_or(EBADF)?;
    let nfs = sb_nfs(inode.sb())?;
    let fh = inode_fh(nfs, inode)?;

    let mut total = 0usize;
    let mut off = pos;
    while total < dst.len() {
        let want = (dst.len() - total).min(IO_CHUNK) as u32;
        let (chunk, eof) = call_compound(
            nfs,
            2,
            |enc| {
                enc_putfh(enc, &fh);
                enc.u32(OP_READ);
                enc.u32(0); // stateid.seqid = 0 (anonymous)
                enc.fixed(&[0u8; 12]);
                enc.u64(off);
                enc.u32(want);
            },
            |dec| {
                dec_op_status(dec, crate::nfs4::OP_PUTFH)?;
                dec_op_status(dec, OP_READ)?;
                let eof = dec.u32()? != 0;
                let data = Vec::from(dec.opaque()?);
                Ok((data, eof))
            },
        )?;
        if chunk.is_empty() {
            break;
        }
        let n = chunk.len().min(dst.len() - total);
        dst[total..total + n].copy_from_slice(&chunk[..n]);
        total += n;
        off += n as u64;
        if eof {
            break;
        }
    }
    Ok(total)
}

fn nfs_write_file(file: File, pos: u64, src: &[u8]) -> ModResult<usize> {
    if src.is_empty() {
        return Ok(0);
    }
    let inode = file.inode().ok_or(EBADF)?;
    let nfs = sb_nfs(inode.sb())?;
    let fh = inode_fh(nfs, inode)?;

    let mut total = 0usize;
    let mut off = pos;
    while total < src.len() {
        let chunk = &src[total..(total + IO_CHUNK).min(src.len())];
        let written = call_compound(
            nfs,
            2,
            |enc| {
                enc_putfh(enc, &fh);
                enc.u32(OP_WRITE);
                enc.u32(0); // anonymous stateid
                enc.fixed(&[0u8; 12]);
                enc.u64(off);
                enc.u32(FILE_SYNC4);
                enc.opaque(chunk);
            },
            |dec| {
                dec_op_status(dec, crate::nfs4::OP_PUTFH)?;
                dec_op_status(dec, OP_WRITE)?;
                let count = dec.u32()? as usize;
                let _committed = dec.u32()?;
                let _verf = dec.fixed(8)?;
                Ok(count)
            },
        )?;
        if written == 0 {
            break;
        }
        total += written;
        off += written as u64;
    }
    if off > inode.size() {
        inode.set_size(off);
    }
    Ok(total)
}

fn nfs_fsync(file: File) -> ModResult<()> {
    let inode = file.inode().ok_or(EBADF)?;
    let nfs = sb_nfs(inode.sb())?;
    let fh = inode_fh(nfs, inode)?;
    call_compound(
        nfs,
        2,
        |enc| {
            enc_putfh(enc, &fh);
            enc.u32(OP_COMMIT);
            enc.u64(0);
            enc.u32(0);
        },
        |dec| {
            dec_op_status(dec, crate::nfs4::OP_PUTFH)?;
            dec_op_status(dec, OP_COMMIT)?;
            let _verf = dec.fixed(8)?;
            Ok(())
        },
    )
}

fn nfs_setattr(inode: Inode, attr: &HkIattr) -> ModResult<()> {
    let nfs = sb_nfs(inode.sb())?;
    let fh = inode_fh(nfs, inode)?;

    let sz = (attr.valid & HK_ATTR_SIZE != 0).then_some(attr.size);
    let mode = (attr.valid & HK_ATTR_MODE != 0).then_some(u32::from(attr.mode & 0o7777));
    let atime = (attr.valid & HK_ATTR_ATIME != 0).then_some((attr.atime.sec, attr.atime.nsec));
    let mtime = (attr.valid & HK_ATTR_MTIME != 0).then_some((attr.mtime.sec, attr.mtime.nsec));
    if sz.is_none() && mode.is_none() && atime.is_none() && mtime.is_none() {
        return Ok(());
    }

    let updated = call_compound(
        nfs,
        3,
        |enc| {
            enc_putfh(enc, &fh);
            enc.u32(OP_SETATTR);
            enc.u32(0);
            enc.fixed(&[0u8; 12]);
            enc_setattr_fattr(enc, sz, mode, atime, mtime);
            enc_getattr(enc, &STD_ATTR_MASK);
        },
        |dec| {
            dec_op_status(dec, crate::nfs4::OP_PUTFH)?;
            dec_op_status(dec, OP_SETATTR)?;
            let _applied = dec.bitmap()?;
            dec_op_status(dec, OP_GETATTR)?;
            decode_fattr4(dec)
        },
    )?;
    apply_attr_to_inode(inode, &updated);
    Ok(())
}

fn nfs_getattr(inode: Inode) -> HkInodeAttr {
    if let Ok(nfs) = sb_nfs(inode.sb())
        && let Ok(fh) = inode_fh(nfs, inode)
        && let Ok(a) = call_compound(
            nfs,
            2,
            |enc| {
                enc_putfh(enc, &fh);
                enc_getattr(enc, &STD_ATTR_MASK);
            },
            |dec| {
                dec_op_status(dec, crate::nfs4::OP_PUTFH)?;
                dec_op_status(dec, OP_GETATTR)?;
                decode_fattr4(dec)
            },
        )
    {
        apply_attr_to_inode(inode, &a);
        return HkInodeAttr {
            valid_mask: HK_ATTR_BLOCKS | HK_ATTR_BLKSIZE,
            _pad: 0,
            blocks: a.size.div_ceil(512),
            blksize: 4096,
            _pad2: 0,
        };
    }
    HkInodeAttr::default()
}

fn nfs_evict_inode(inode: Inode) {
    if let Ok(nfs) = sb_nfs(inode.sb()) {
        nfs.fhs.lock().remove(inode.ino());
    }
}

macro_rules! impl_nfs_fs {
    ($ty:ident, $name:literal) => {
        struct $ty;

        impl FileSystem for $ty {
            const NAME: &'static CStr = $name;
            const FS_FLAGS: u32 = 0;
            const HAS_PUT_SUPER: bool = true;
            const HAS_STATFS: bool = true;
            const HAS_SHOW_OPTIONS: bool = true;
            const HAS_EVICT_INODE: bool = true;
            const HAS_FSYNC: bool = true;
            const HAS_FILE_IO: bool = true;
            const HAS_LOOKUP: bool = true;
            const HAS_READDIR: bool = true;
            const HAS_CREATE: bool = true;
            const HAS_MKDIR: bool = true;
            const HAS_SYMLINK: bool = true;
            const HAS_READLINK: bool = true;
            const HAS_LINK: bool = true;
            const HAS_UNLINK: bool = true;
            const HAS_RMDIR: bool = true;
            const HAS_RENAME: bool = true;
            const HAS_SETATTR: bool = true;
            const HAS_GETATTR: bool = true;

            fn fill_super(sb: Sb, opts: &[u8]) -> ModResult<()> {
                nfs_fill_super(sb, opts)
            }
            fn put_super(sb: Sb) {
                nfs_put_super(sb);
            }
            fn statfs(sb: Sb) -> ModResult<HkStatFs> {
                nfs_statfs(sb)
            }
            fn show_options(sb: Sb, out: &mut OptionsEmitter) {
                nfs_show_options(sb, out);
            }
            fn evict_inode(inode: Inode) {
                nfs_evict_inode(inode);
            }
            fn fsync(file: File, _start: u64, _end: u64, _datasync: bool) -> ModResult<()> {
                nfs_fsync(file)
            }
            fn read_file(file: File, pos: u64, dst: &mut [u8]) -> ModResult<usize> {
                nfs_read_file(file, pos, dst)
            }
            fn write_file(file: File, pos: u64, src: &[u8]) -> ModResult<usize> {
                nfs_write_file(file, pos, src)
            }
            fn lookup(dir: Inode, name: &[u8], _flags: u32) -> ModResult<Found> {
                nfs_lookup(dir, name)
            }
            fn readdir(file: File, ctx: &mut DirCtx) -> ModResult<()> {
                nfs_readdir(file, ctx)
            }
            fn create(dir: Inode, name: &[u8], mode: u16) -> ModResult<OwnedInode> {
                nfs_create(dir, name, mode)
            }
            fn mkdir(dir: Inode, name: &[u8], mode: u16) -> ModResult<OwnedInode> {
                nfs_mkdir(dir, name, mode)
            }
            fn symlink(dir: Inode, name: &[u8], target: &[u8]) -> ModResult<OwnedInode> {
                nfs_symlink(dir, name, target)
            }
            fn readlink(inode: Inode, buf: &mut [u8]) -> ModResult<usize> {
                nfs_readlink(inode, buf)
            }
            fn link(dir: Inode, name: &[u8], inode: Inode) -> ModResult<()> {
                nfs_link(dir, name, inode)
            }
            fn unlink(dir: Inode, name: &[u8], _dentry: Dentry) -> ModResult<()> {
                nfs_remove(dir, name)
            }
            fn rmdir(dir: Inode, name: &[u8], _dentry: Dentry) -> ModResult<()> {
                nfs_remove(dir, name)
            }
            fn rename(
                old_dir: Inode,
                old_name: &[u8],
                new_dir: Inode,
                new_name: &[u8],
                _flags: u32,
            ) -> ModResult<()> {
                nfs_rename(old_dir, old_name, new_dir, new_name)
            }
            fn setattr(inode: Inode, attr: &HkIattr) -> ModResult<()> {
                nfs_setattr(inode, attr)
            }
            fn getattr(inode: Inode) -> HkInodeAttr {
                nfs_getattr(inode)
            }
        }
    };
}

impl_nfs_fs!(NfsFs, c"nfs");
impl_nfs_fs!(Nfs4Fs, c"nfs4");

struct NfsRegs {
    _nfs: FsHandle,
    _nfs4: FsHandle,
}

fn nfs_init() -> ModResult<NfsRegs> {
    let nfs = FsHandle::register::<NfsFs>()?;
    let nfs4 = FsHandle::register::<Nfs4Fs>()?;
    Ok(NfsRegs {
        _nfs: nfs,
        _nfs4: nfs4,
    })
}

define_module! {
    name: "nfs",
    license: "MIT",
    description: "Loadable NFSv4.1/4.2 TCP client filesystem",
    alias: "fs-nfs",
    alias: "fs-nfs4",
    state: NfsRegs,
    init: nfs_init,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fh_table_updates_handle_across_rename_and_evicts() {
        let mut t = FhTable::default();
        t.set(42, b"FH:written.txt".to_vec());
        assert_eq!(t.get(42).as_deref(), Some(&b"FH:written.txt"[..]));

        // Rename updates FH for the same cached inode number.
        t.set(42, b"FH:subdir/moved.txt".to_vec());
        assert_eq!(t.get(42).as_deref(), Some(&b"FH:subdir/moved.txt"[..]));

        t.remove(42);
        assert!(t.get(42).is_none());
    }
}
