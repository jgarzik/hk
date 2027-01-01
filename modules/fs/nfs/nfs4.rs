//! RFC 5661 / 8881 NFSv4.1 / 4.2 COMPOUND client operations over `sunrpc.ko`.

use alloc::string::String;
use alloc::vec::Vec;

use hk_mod::abi::{DT_DIR, DT_LNK, DT_REG, S_IFDIR, S_IFLNK, S_IFREG};
use hk_mod::err::{
    EACCES, EEXIST, EINVAL, EIO, EISDIR, ENOENT, ENOMEM, ENOSPC, ENOTDIR, ENOTEMPTY, EPERM, EROFS,
    ModResult,
};
use hk_sunrpc_abi::{XdrDec, XdrEnc};

pub const NFS_PROGRAM: u32 = 100_003;
pub const NFS_V4: u32 = 4;
pub const NFSPROC4_COMPOUND: u32 = 1;

// NFSv4 status codes
pub const NFS4_OK: u32 = 0;
const NFS4ERR_PERM: u32 = 1;
const NFS4ERR_NOENT: u32 = 2;
const NFS4ERR_IO: u32 = 5;
const NFS4ERR_ACCESS: u32 = 13;
const NFS4ERR_EXIST: u32 = 17;
const NFS4ERR_NOTDIR: u32 = 20;
const NFS4ERR_ISDIR: u32 = 21;
const NFS4ERR_INVAL: u32 = 22;
const NFS4ERR_NOSPC: u32 = 28;
const NFS4ERR_ROFS: u32 = 30;
const NFS4ERR_NOTEMPTY: u32 = 66;

// NFSv4.1 opcodes
pub const OP_CLOSE: u32 = 4;
pub const OP_COMMIT: u32 = 5;
pub const OP_CREATE: u32 = 6;
pub const OP_GETATTR: u32 = 9;
pub const OP_GETFH: u32 = 10;
pub const OP_LINK: u32 = 11;
pub const OP_LOOKUP: u32 = 15;
pub const OP_OPEN: u32 = 18;
pub const OP_PUTFH: u32 = 22;
pub const OP_PUTROOTFH: u32 = 24;
pub const OP_READ: u32 = 25;
pub const OP_READDIR: u32 = 26;
pub const OP_READLINK: u32 = 27;
pub const OP_REMOVE: u32 = 28;
pub const OP_RENAME: u32 = 29;
pub const OP_SAVEFH: u32 = 32;
pub const OP_SETATTR: u32 = 34;
pub const OP_WRITE: u32 = 38;
pub const OP_EXCHANGE_ID: u32 = 42;
pub const OP_CREATE_SESSION: u32 = 43;
pub const OP_DESTROY_SESSION: u32 = 44;
pub const OP_SEQUENCE: u32 = 53;
pub const OP_DESTROY_CLIENTID: u32 = 57;
pub const OP_RECLAIM_COMPLETE: u32 = 58;

// File types (nfs_ftype4)
#[cfg(test)]
pub const NF4REG: u32 = 1;
pub const NF4DIR: u32 = 2;
pub const NF4LNK: u32 = 5;

// Attribute bits
pub const FATTR4_TYPE: u32 = 1;
pub const FATTR4_SIZE: u32 = 4;
pub const FATTR4_FILEID: u32 = 20;
pub const FATTR4_FILES_AVAIL: u32 = 21;
pub const FATTR4_FILES_FREE: u32 = 22;
pub const FATTR4_FILES_TOTAL: u32 = 23;
pub const FATTR4_MODE: u32 = 33;
pub const FATTR4_NUMLINKS: u32 = 35;
pub const FATTR4_SPACE_AVAIL: u32 = 42;
pub const FATTR4_SPACE_FREE: u32 = 43;
pub const FATTR4_SPACE_TOTAL: u32 = 44;
pub const FATTR4_TIME_ACCESS: u32 = 47;
pub const FATTR4_TIME_ACCESS_SET: u32 = 48;
pub const FATTR4_TIME_METADATA: u32 = 52;
pub const FATTR4_TIME_MODIFY: u32 = 53;
pub const FATTR4_TIME_MODIFY_SET: u32 = 54;

pub const FILE_SYNC4: u32 = 2;

/// Standard inode attribute mask requested on `LOOKUP` / `GETATTR` / `CREATE`.
pub const STD_ATTR_MASK: [u32; 2] = [
    (1 << FATTR4_TYPE) | (1 << FATTR4_SIZE) | (1 << FATTR4_FILEID),
    (1 << (FATTR4_MODE - 32))
        | (1 << (FATTR4_NUMLINKS - 32))
        | (1 << (FATTR4_TIME_ACCESS - 32))
        | (1 << (FATTR4_TIME_METADATA - 32))
        | (1 << (FATTR4_TIME_MODIFY - 32)),
];

/// Minimal attribute mask requested on `READDIR`.
pub const READDIR_ATTR_MASK: [u32; 1] = [(1 << FATTR4_TYPE) | (1 << FATTR4_FILEID)];

/// Statfs attribute mask.
pub const STATFS_ATTR_MASK: [u32; 2] = [
    (1 << FATTR4_FILES_AVAIL) | (1 << FATTR4_FILES_FREE) | (1 << FATTR4_FILES_TOTAL),
    (1 << (FATTR4_SPACE_AVAIL - 32))
        | (1 << (FATTR4_SPACE_FREE - 32))
        | (1 << (FATTR4_SPACE_TOTAL - 32)),
];

pub fn nfs4_err_to_errno(status: u32) -> i32 {
    match status {
        NFS4_OK => 0,
        NFS4ERR_PERM => EPERM,
        NFS4ERR_NOENT => ENOENT,
        NFS4ERR_IO => EIO,
        NFS4ERR_ACCESS => EACCES,
        NFS4ERR_EXIST => EEXIST,
        NFS4ERR_NOTDIR => ENOTDIR,
        NFS4ERR_ISDIR => EISDIR,
        NFS4ERR_INVAL => EINVAL,
        NFS4ERR_NOSPC => ENOSPC,
        NFS4ERR_ROFS => EROFS,
        NFS4ERR_NOTEMPTY => ENOTEMPTY,
        _ => EIO,
    }
}

#[derive(Clone, Copy, Default, Debug)]
pub struct NfsAttr {
    pub ftype: u32,
    pub size: u64,
    pub fileid: u64,
    pub mode: u32,
    pub nlink: u32,
    pub atime_sec: i64,
    pub atime_nsec: i64,
    pub ctime_sec: i64,
    pub ctime_nsec: i64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub files_total: u64,
    pub files_free: u64,
    pub space_total: u64,
    pub space_free: u64,
    pub space_avail: u64,
}

impl NfsAttr {
    pub fn vfs_mode(&self) -> u16 {
        let perm = (self.mode as u16) & 0o7777;
        let ty = match self.ftype {
            NF4DIR => S_IFDIR,
            NF4LNK => S_IFLNK,
            _ => S_IFREG,
        };
        let default_perm = if perm == 0 {
            if self.ftype == NF4DIR { 0o755 } else { 0o644 }
        } else {
            perm
        };
        ty | default_perm
    }

    pub fn dtype(&self) -> u8 {
        match self.ftype {
            NF4DIR => DT_DIR,
            NF4LNK => DT_LNK,
            _ => DT_REG,
        }
    }
}

/// Decode an XDR `fattr4` (`bitmap4` + opaque attrlist) into [`NfsAttr`].
pub fn decode_fattr4(dec: &mut XdrDec<'_>) -> ModResult<NfsAttr> {
    let words = dec.bitmap()?;
    let raw = dec.opaque()?;
    let mut ad = XdrDec::new(raw);
    let mut out = NfsAttr::default();

    for bit in 0u32..96 {
        let w = words[(bit / 32) as usize];
        if (w & (1u32 << (bit % 32))) == 0 {
            continue;
        }
        match bit {
            FATTR4_TYPE => out.ftype = ad.u32()?,
            FATTR4_SIZE => out.size = ad.u64()?,
            FATTR4_FILEID => out.fileid = ad.u64()?,
            FATTR4_FILES_AVAIL => {
                let _ = ad.u64()?;
            }
            FATTR4_FILES_FREE => out.files_free = ad.u64()?,
            FATTR4_FILES_TOTAL => out.files_total = ad.u64()?,
            FATTR4_MODE => out.mode = ad.u32()?,
            FATTR4_NUMLINKS => out.nlink = ad.u32()?,
            FATTR4_SPACE_AVAIL => out.space_avail = ad.u64()?,
            FATTR4_SPACE_FREE => out.space_free = ad.u64()?,
            FATTR4_SPACE_TOTAL => out.space_total = ad.u64()?,
            FATTR4_TIME_ACCESS => {
                out.atime_sec = ad.u64()? as i64;
                out.atime_nsec = i64::from(ad.u32()?);
            }
            FATTR4_TIME_METADATA => {
                out.ctime_sec = ad.u64()? as i64;
                out.ctime_nsec = i64::from(ad.u32()?);
            }
            FATTR4_TIME_MODIFY => {
                out.mtime_sec = ad.u64()? as i64;
                out.mtime_nsec = i64::from(ad.u32()?);
            }
            _ => return Err(EINVAL),
        }
    }
    Ok(out)
}

/// Encode a COMPOUND4args header (`tag`, `minorversion`, `num_ops`).
pub fn enc_compound_hdr(enc: &mut XdrEnc, minorversion: u32, num_ops: u32) {
    enc.opaque(&[]); // empty tag
    enc.u32(minorversion);
    enc.u32(num_ops);
}

/// Encode `OP_SEQUENCE` for slot 0.
pub fn enc_sequence(enc: &mut XdrEnc, session_id: &[u8; 16], seq_id: u32) {
    enc.u32(OP_SEQUENCE);
    enc.fixed(session_id);
    enc.u32(seq_id);
    enc.u32(0); // slotid
    enc.u32(0); // highest_slotid
    enc.bool_u32(false); // cachethis
}

pub fn enc_putfh(enc: &mut XdrEnc, fh: &[u8]) {
    enc.u32(OP_PUTFH);
    enc.opaque(fh);
}

pub fn enc_getattr(enc: &mut XdrEnc, mask: &[u32]) {
    enc.u32(OP_GETATTR);
    enc.bitmap(mask);
}

/// Skip the COMPOUND4res header (`status`, `tag`, `num_ops`) and verify `OP_SEQUENCE` result.
pub fn dec_compound_seq_prefix(dec: &mut XdrDec<'_>) -> ModResult<u32> {
    let overall = dec.u32()?;
    let _tag = dec.opaque()?;
    let num_ops = dec.u32()?;
    if num_ops == 0 {
        return Err(if overall != NFS4_OK {
            nfs4_err_to_errno(overall)
        } else {
            EIO
        });
    }
    let op = dec.u32()?;
    let st = dec.u32()?;
    if op != OP_SEQUENCE {
        return Err(EIO);
    }
    if st != NFS4_OK {
        return Err(nfs4_err_to_errno(st));
    }
    let _sid = dec.fixed(16)?;
    let _seq = dec.u32()?;
    let _slot = dec.u32()?;
    let _highest = dec.u32()?;
    let _target_highest = dec.u32()?;
    let _flags = dec.u32()?;
    Ok(num_ops - 1)
}

/// Verify the next operation header `(expected_op, status)` in a COMPOUND4res.
pub fn dec_op_status(dec: &mut XdrDec<'_>, expected_op: u32) -> ModResult<()> {
    let op = dec.u32()?;
    let st = dec.u32()?;
    if op != expected_op {
        return Err(EIO);
    }
    if st != NFS4_OK {
        return Err(nfs4_err_to_errno(st));
    }
    Ok(())
}

/// Skip an XDR `change_info4` (`atomic: bool`, `before: u64`, `after: u64`).
pub fn dec_change_info(dec: &mut XdrDec<'_>) -> ModResult<()> {
    let _atomic = dec.u32()?;
    let _before = dec.u64()?;
    let _after = dec.u64()?;
    Ok(())
}

/// Build an `EXCHANGE_ID` compound request.
pub fn build_exchange_id(minorversion: u32) -> XdrEnc {
    let mut enc = XdrEnc::new();
    enc_compound_hdr(&mut enc, minorversion, 1);
    enc.u32(OP_EXCHANGE_ID);
    enc.fixed(b"HKNFS41V"); // client verifier (8B)
    enc.opaque(b"hk-nfs4-client");
    enc.u32(0); // flags
    enc.u32(0); // SP4_NONE
    enc.u32(0); // impl_id count
    enc
}

/// Parse an `EXCHANGE_ID` compound response -> `(clientid, sequenceid)`.
pub fn parse_exchange_id(buf: &[u8]) -> ModResult<(u64, u32)> {
    let mut dec = XdrDec::new(buf);
    let overall = dec.u32()?;
    let _tag = dec.opaque()?;
    let _nops = dec.u32()?;
    if overall != NFS4_OK {
        return Err(nfs4_err_to_errno(overall));
    }
    dec_op_status(&mut dec, OP_EXCHANGE_ID)?;
    let cid = dec.u64()?;
    let seq = dec.u32()?;
    Ok((cid, seq))
}

/// Build a `CREATE_SESSION` compound request.
pub fn build_create_session(minorversion: u32, clientid: u64, seqid: u32) -> XdrEnc {
    let mut enc = XdrEnc::new();
    enc_compound_hdr(&mut enc, minorversion, 1);
    enc.u32(OP_CREATE_SESSION);
    enc.u64(clientid);
    enc.u32(seqid);
    enc.u32(0x0000_0001); // CREATE_SESSION4_FLAG_PERSIST
    // fore_chan_attrs + back_chan_attrs
    for _ in 0..2 {
        enc.u32(0); // headerpadsize
        enc.u32(131_072); // maxrequestsize
        enc.u32(131_072); // maxresponsesize
        enc.u32(32_768); // maxresponsesize_cached
        enc.u32(16); // maxoperations
        enc.u32(8); // maxrequests
        enc.u32(0); // rdma_ird count
    }
    enc.u32(0x4000_0000); // cb_program
    enc.u32(1); // sec_parms count
    enc.u32(0); // AUTH_NONE
    enc
}

/// Parse a `CREATE_SESSION` compound response -> `session_id` (16 bytes).
pub fn parse_create_session(buf: &[u8]) -> ModResult<[u8; 16]> {
    let mut dec = XdrDec::new(buf);
    let overall = dec.u32()?;
    let _tag = dec.opaque()?;
    let _nops = dec.u32()?;
    if overall != NFS4_OK {
        return Err(nfs4_err_to_errno(overall));
    }
    dec_op_status(&mut dec, OP_CREATE_SESSION)?;
    let sid_bytes = dec.fixed(16)?;
    let mut sid = [0u8; 16];
    sid.copy_from_slice(sid_bytes);
    Ok(sid)
}

/// Encode `fattr4` for `SETATTR` / `CREATE` / `OPEN`.
pub fn enc_setattr_fattr(
    enc: &mut XdrEnc,
    size: Option<u64>,
    mode: Option<u32>,
    atime: Option<(i64, i64)>,
    mtime: Option<(i64, i64)>,
) {
    let mut w0 = 0u32;
    let mut w1 = 0u32;
    let mut vals = XdrEnc::new();

    if let Some(sz) = size {
        w0 |= 1 << FATTR4_SIZE;
        vals.u64(sz);
    }
    if let Some(m) = mode {
        w1 |= 1 << (FATTR4_MODE - 32);
        vals.u32(m);
    }
    if let Some((sec, nsec)) = atime {
        w1 |= 1 << (FATTR4_TIME_ACCESS_SET - 32);
        vals.u32(1); // SET_TO_CLIENT_TIME4
        vals.u64(sec as u64);
        vals.u32(nsec as u32);
    }
    if let Some((sec, nsec)) = mtime {
        w1 |= 1 << (FATTR4_TIME_MODIFY_SET - 32);
        vals.u32(1); // SET_TO_CLIENT_TIME4
        vals.u64(sec as u64);
        vals.u32(nsec as u32);
    }

    enc.bitmap(&[w0, w1]);
    enc.opaque(vals.as_slice());
}

pub struct ReaddirPage {
    pub entries: Vec<(String, u64, u8)>,
    pub last_cookie: u64,
    pub verf: [u8; 8],
    pub eof: bool,
}

/// Decode a `READDIR` reply entry list.
pub fn parse_readdir_entries(dec: &mut XdrDec<'_>) -> ModResult<ReaddirPage> {
    dec_op_status(dec, OP_READDIR)?;
    let verf_slice = dec.fixed(8)?;
    let mut verf = [0u8; 8];
    verf.copy_from_slice(verf_slice);

    let mut entries = Vec::new();
    let mut last_cookie = 0u64;
    loop {
        let follows = dec.u32()?;
        if follows == 0 {
            break;
        }
        let cookie = dec.u64()?;
        last_cookie = cookie;
        let name = dec.string()?;
        let attr = decode_fattr4(dec)?;
        entries.try_reserve(1).map_err(|_| ENOMEM)?;
        entries.push((name, attr.fileid.max(1), attr.dtype()));
    }
    let eof = dec.u32()? != 0;
    Ok(ReaddirPage {
        entries,
        last_cookie,
        verf,
        eof,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fattr4_decode_and_setattr_encode_roundtrip() {
        let mut vals = XdrEnc::new();
        vals.u32(NF4REG);
        vals.u64(1234);
        vals.u64(42);
        vals.u32(0o644);
        vals.u32(2);
        vals.u64(100);
        vals.u32(10);
        vals.u64(200);
        vals.u32(20);
        vals.u64(300);
        vals.u32(30);

        let mut fattr = XdrEnc::new();
        fattr.bitmap(&STD_ATTR_MASK);
        fattr.opaque(vals.as_slice());

        let mut dec = XdrDec::new(fattr.as_slice());
        let a = decode_fattr4(&mut dec).unwrap();
        assert_eq!(a.ftype, NF4REG);
        assert_eq!(a.size, 1234);
        assert_eq!(a.fileid, 42);
        assert_eq!(a.vfs_mode(), S_IFREG | 0o644);
        assert_eq!(a.nlink, 2);
        assert_eq!((a.atime_sec, a.ctime_sec, a.mtime_sec), (100, 200, 300));
    }

    #[test]
    fn exchange_id_and_create_session_builders() {
        let req = build_exchange_id(1);
        let mut d = XdrDec::new(req.as_slice());
        assert_eq!(d.opaque().unwrap(), b"");
        assert_eq!(d.u32().unwrap(), 1);
        assert_eq!(d.u32().unwrap(), 1);
        assert_eq!(d.u32().unwrap(), OP_EXCHANGE_ID);

        let cs = build_create_session(1, 7, 1);
        let mut d2 = XdrDec::new(cs.as_slice());
        let _ = d2.opaque().unwrap();
        assert_eq!(d2.u32().unwrap(), 1);
        assert_eq!(d2.u32().unwrap(), 1);
        assert_eq!(d2.u32().unwrap(), OP_CREATE_SESSION);
        assert_eq!(d2.u64().unwrap(), 7);
    }
}
