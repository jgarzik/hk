//! Loadable ext4 filesystem module (`ext4.ko`, Linux `fs/ext4/`).
//!
//! Phase 1 (read-only): supports extents (arbitrary depth + unwritten),
//! legacy indirect blocks, `64bit`, `metadata_csum` (CRC32C), `flex_bg`,
//! `meta_bg`, `dir_index` (HTree), `inline_data` (files, symlinks, dirs),
//! fast and slow symlinks, device nodes, extended attributes (`ibody` +
//! external block), and `exportfs` file handles.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

mod crc32c;
mod dir;
mod extents;
mod ondisk;
mod xattr;

use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicPtr, Ordering};

use hk_mod::abi::{
    FS_REQUIRES_DEV, HK_ATTR_BLKSIZE, HK_ATTR_BLOCKS, HkDirCtx, HkExportOps, HkFile, HkFound,
    HkFsHandle, HkFsOps, HkInode, HkInodeAttr, HkSb, HkStatFs, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG,
    hk_register_fs, hk_unregister_fs,
};
use hk_mod::blk::{Bdev, Bh, MapBh};
use hk_mod::err::{
    EFSCORRUPTED, EINVAL, EIO, ENAMETOOLONG, ENOENT, ENOMEM, EOPNOTSUPP, EROFS, ESTALE, ModResult,
};
use hk_mod::fs::{DirCtx, File, Inode, OwnedInode, Sb, sb_flag_word};

use ondisk::{EXT4_ROOT_INO, EXT4_SUPER_MAGIC, GroupDesc, InodeDisk, SuperBlockDisk, iflags};

/// Per-superblock state stored in `sb.s_fs_info`.
pub struct Ext4Sb {
    pub bdev: Bdev,
    pub disk: SuperBlockDisk,
    pub groups: Vec<GroupDesc>,
    pub noload: bool,
}

impl Ext4Sb {
    /// Read one filesystem block (`self.disk.block_size` bytes) from the block device.
    pub fn bread(&self, blk: u64) -> ModResult<Bh> {
        if blk >= self.disk.blocks_count {
            return Err(EFSCORRUPTED);
        }
        self.bdev.bread(blk, self.disk.block_size)
    }

    /// Return the block group descriptor for `group`.
    pub fn group_desc(&self, group: u32) -> ModResult<&GroupDesc> {
        self.groups.get(group as usize).ok_or(EFSCORRUPTED)
    }

    /// Read raw on-disk inode bytes for `ino` (1-based) into a freshly allocated buffer.
    pub fn read_raw_inode(&self, ino: u32) -> ModResult<Vec<u8>> {
        if ino == 0 || ino > self.disk.inodes_count {
            return Err(ENOENT);
        }
        let group = (ino - 1) / self.disk.inodes_per_group;
        let idx = u64::from((ino - 1) % self.disk.inodes_per_group);
        let gd = self.group_desc(group)?;
        let isz = u64::from(self.disk.inode_size);
        let bs = u64::from(self.disk.block_size);
        let byte_off = idx.checked_mul(isz).ok_or(EFSCORRUPTED)?;
        let blk = gd
            .inode_table
            .checked_add(byte_off / bs)
            .ok_or(EFSCORRUPTED)?;
        let off_in_blk = (byte_off % bs) as usize;
        if off_in_blk + isz as usize > bs as usize {
            return Err(EFSCORRUPTED);
        }
        let bh = self.bread(blk)?;
        let mut raw = hk_mod::try_vec(isz as usize, 0u8)?;
        bh.read_data(off_in_blk, &mut raw);
        Ok(raw)
    }
}

/// Per-inode private state attached to kernel `Inode`s.
pub struct Ext4Inode {
    pub ino: u32,
    pub mode: u16,
    pub size: u64,
    pub blocks_512: u64,
    pub flags: u32,
    pub generation: u32,
    pub file_acl: u64,
    pub i_block: [u8; 60],
    /// Raw in-inode xattr area (`raw[128 + extra_isize .. inode_size]`).
    pub ibody_xattr: Vec<u8>,
}

impl Ext4Inode {
    #[inline]
    pub fn uses_extents(&self) -> bool {
        self.flags & iflags::EXTENTS != 0
    }

    #[inline]
    pub fn has_inline_data(&self) -> bool {
        self.flags & iflags::INLINE_DATA != 0
    }

    #[inline]
    pub fn is_indexed_dir(&self) -> bool {
        self.flags & iflags::INDEX != 0
    }
}

/// Borrow `&Ext4Sb` from a kernel `Sb`.
fn sb_data(sb: Sb) -> ModResult<&'static Ext4Sb> {
    // SAFETY: `sb`'s private data is always `Ext4Sb`, attached in `ext4_fill_super`.
    unsafe { sb.data_ref::<Ext4Sb>() }.ok_or(EIO)
}

/// Borrow `&Ext4Inode` from a kernel `Inode`.
fn inode_data(inode: Inode) -> ModResult<&'static Ext4Inode> {
    // SAFETY: `inode`'s private data is always `Ext4Inode`, attached in `ext4_iget`.
    unsafe { inode.data_ref::<Ext4Inode>() }.ok_or(EIO)
}

/// Parse ext4 mount options (`opts`), returning `noload` flag.
fn parse_mount_opts(opts: &[u8]) -> ModResult<bool> {
    let mut noload = false;
    if opts.is_empty() {
        return Ok(false);
    }
    for part in opts.split(|&b| b == b',') {
        if part.is_empty() || sb_flag_word(part) {
            continue;
        }
        match part {
            b"noload" | b"norecovery" => noload = true,
            b"errors=continue" | b"errors=remount-ro" | b"errors=panic" => {}
            b"data=ordered" | b"data=writeback" | b"data=journal" => {}
            b"acl" | b"noacl" | b"user_xattr" | b"nouser_xattr" => {}
            b"barrier" | b"nobarrier" | b"barrier=0" | b"barrier=1" => {}
            b"discard" | b"nodiscard" | b"init_itable" | b"noinit_itable" => {}
            b"delalloc" | b"nodelalloc" | b"auto_da_alloc" | b"noauto_da_alloc" => {}
            b"journal_checksum" | b"nojournal_checksum" | b"i_version" => {}
            _ if part.starts_with(b"commit=")
                || part.starts_with(b"init_itable=")
                || part.starts_with(b"stripe=")
                || part.starts_with(b"inode_readahead_blks=")
                || part.starts_with(b"max_batch_time=")
                || part.starts_with(b"min_batch_time=") => {}
            _ => return Err(EINVAL),
        }
    }
    Ok(noload)
}

/// Load or look up inode `ino` in `sb`'s icache (Linux `ext4_iget`).
fn ext4_iget(sb: Sb, esb: &Ext4Sb, ino: u32) -> ModResult<OwnedInode> {
    if ino == 0 || ino > esb.disk.inodes_count {
        return Err(ENOENT);
    }
    if let Some(existing) = sb.icache_lookup_ino(u64::from(ino)) {
        return Ok(existing);
    }

    let raw = esb.read_raw_inode(ino)?;
    let disk = InodeDisk::parse(&esb.disk, ino, &raw)?;
    if disk.mode == 0 || disk.nlink == 0 {
        return Err(ESTALE);
    }

    let xattr_start = 128 + usize::from(disk.extra_isize);
    let ibody_xattr = if xattr_start < raw.len() {
        hk_mod::try_to_vec(&raw[xattr_start..])?
    } else {
        Vec::new()
    };

    let ftype = disk.mode & S_IFMT;
    let is_reg = ftype == S_IFREG;
    let priv_data = hk_mod::try_box(Ext4Inode {
        ino,
        mode: disk.mode,
        size: disk.size,
        blocks_512: disk.blocks_512,
        flags: disk.flags,
        generation: disk.generation,
        file_acl: disk.file_acl,
        i_block: disk.i_block,
        ibody_xattr,
    })?;
    let cand = sb.new_inode(
        u64::from(ino),
        disk.mode,
        disk.uid,
        disk.gid,
        disk.size,
        disk.rdev,
        disk.generation,
        disk.mtime,
        Some(priv_data),
        is_reg,
        false,
    )?;

    let i = cand.as_inode();
    i.set_nlink(disk.nlink);
    i.set_times_raw(Some(disk.atime), Some(disk.mtime), Some(disk.ctime));

    // Atomically deduplicate in icache by `ino`.
    let want = u64::from(ino);
    sb.icache_iget5(want, |existing| existing.ino() == want, cand)
}

// ============================================================================
// HkFsOps callbacks
// ============================================================================

extern "C" fn ext4_fill_super(sb_raw: *const HkSb, opts_ptr: *const u8, opts_len: usize) -> i32 {
    // SAFETY: `sb_raw` is valid for `fill_super`.
    let sb = unsafe { Sb::from_raw(sb_raw) };
    let opts = if opts_ptr.is_null() || opts_len == 0 {
        &[]
    } else {
        // SAFETY: kernel guarantees `opts_ptr..opts_ptr+opts_len` is valid.
        unsafe { core::slice::from_raw_parts(opts_ptr, opts_len) }
    };
    match fill_super_inner(sb, opts) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

fn fill_super_inner(sb: Sb, opts: &[u8]) -> ModResult<()> {
    let noload = parse_mount_opts(opts)?;
    // Phase 1 read-only ext4: require MS_RDONLY until jbd2.ko + read-write lands.
    if !sb.rdonly() {
        return Err(EROFS);
    }
    let bdev = sb.bdev().ok_or(EINVAL)?;
    // Read the 1024-byte superblock starting at byte offset 1024 (block 1 of 1024-byte blocks).
    if sb.set_blocksize(1024) == 0 {
        return Err(EINVAL);
    }
    let sb_bh = bdev.bread(1, 1024)?;
    let mut raw_sb = [0u8; 1024];
    sb_bh.read_data(0, &mut raw_sb);
    drop(sb_bh);

    let disk = SuperBlockDisk::parse(&raw_sb)?;
    if disk.block_size != 1024 && sb.set_blocksize(disk.block_size) == 0 {
        return Err(EINVAL);
    }

    // Load and checksum-verify all block group descriptors.
    let ngroups = usize::try_from(disk.groups_count).map_err(|_| EFSCORRUPTED)?;
    let mut groups = Vec::new();
    groups.try_reserve_exact(ngroups).map_err(|_| ENOMEM)?;
    let dsz = usize::from(disk.desc_size);
    let mut cached_blk: Option<(u64, Bh)> = None;
    let mut desc_buf = [0u8; 64];
    for g in 0..ngroups {
        let (blk, off) = disk.group_desc_block(g as u64);
        let bh = match &cached_blk {
            Some((b, bh)) if *b == blk => bh,
            _ => {
                let bh = bdev.bread(blk, disk.block_size)?;
                cached_blk = Some((blk, bh));
                &cached_blk.as_ref().expect("just set").1
            }
        };
        bh.read_data(off, &mut desc_buf[..dsz]);
        groups.push(GroupDesc::parse(&disk, g as u32, &desc_buf[..dsz])?);
    }
    drop(cached_blk);

    let esb = hk_mod::try_box(Ext4Sb {
        bdev,
        disk,
        groups,
        noload,
    })?;
    sb.set_data(esb)?;

    let esb_ref = sb_data(sb)?;
    let root = ext4_iget(sb, esb_ref, EXT4_ROOT_INO)?;
    if root.as_inode().mode() & S_IFMT != S_IFDIR {
        return Err(EFSCORRUPTED);
    }
    sb.set_root(root)
}

extern "C" fn ext4_statfs(sb_raw: *const HkSb, out: *mut HkStatFs) -> i32 {
    // SAFETY: `sb_raw` and `out` are valid.
    let sb = unsafe { Sb::from_raw(sb_raw) };
    let Ok(esb) = sb_data(sb) else {
        return EIO;
    };
    let bs = u64::from(esb.disk.block_size);
    let bavail = esb
        .disk
        .free_blocks_count
        .saturating_sub(esb.disk.r_blocks_count);
    // SAFETY: `out` is writable.
    unsafe {
        *out = HkStatFs {
            f_type: EXT4_SUPER_MAGIC,
            f_bsize: bs,
            f_blocks: esb.disk.blocks_count,
            f_bfree: esb.disk.free_blocks_count,
            f_bavail: bavail,
            f_files: u64::from(esb.disk.inodes_count),
            f_ffree: u64::from(esb.disk.free_inodes_count),
            f_namelen: 255,
            f_frsize: bs,
        };
    }
    0
}

extern "C" fn ext4_remount(
    _sb_raw: *const HkSb,
    ro: bool,
    opts_ptr: *const u8,
    opts_len: usize,
) -> i32 {
    let opts = if opts_ptr.is_null() || opts_len == 0 {
        &[]
    } else {
        // SAFETY: kernel guarantees valid slice.
        unsafe { core::slice::from_raw_parts(opts_ptr, opts_len) }
    };
    if let Err(e) = parse_mount_opts(opts) {
        return e;
    }
    if !ro {
        return EROFS;
    }
    0
}

extern "C" fn ext4_show_options(
    sb_raw: *const HkSb,
    emit: extern "C" fn(*mut c_void, *const u8, usize),
    ctx: *mut c_void,
) {
    // SAFETY: `sb_raw` is valid.
    let sb = unsafe { Sb::from_raw(sb_raw) };
    if let Ok(esb) = sb_data(sb)
        && esb.noload
    {
        let s = b",noload";
        emit(ctx, s.as_ptr(), s.len());
    }
}

extern "C" fn ext4_lookup(
    dir_raw: *const HkInode,
    name_ptr: *const u8,
    name_len: usize,
    out: *mut HkFound,
) -> i32 {
    // SAFETY: kernel guarantees `dir_raw`, `name_ptr..name_ptr+name_len`, and `out` are valid.
    let dir_i = unsafe { Inode::from_raw(dir_raw) };
    // SAFETY: caller contract.
    let name = unsafe { core::slice::from_raw_parts(name_ptr, name_len) };
    let res = (|| -> ModResult<Option<OwnedInode>> {
        let sb = dir_i.sb();
        let esb = sb_data(sb)?;
        let ed = inode_data(dir_i)?;
        match dir::lookup(esb, ed, name)? {
            Some(child_ino) => Ok(Some(ext4_iget(sb, esb, child_ino)?)),
            None => Ok(None),
        }
    })();
    match res {
        Ok(Some(child)) => {
            // SAFETY: `out` is writable.
            unsafe {
                (*out).inode = child.into_raw();
                (*out).d_time = 0;
            }
            0
        }
        Ok(None) => {
            // SAFETY: `out` is writable.
            unsafe {
                (*out).inode = core::ptr::null_mut();
                (*out).d_time = 0;
            }
            0
        }
        Err(e) => e,
    }
}

extern "C" fn ext4_readdir(file_raw: *const HkFile, ctx_raw: *mut HkDirCtx) -> i32 {
    // SAFETY: kernel guarantees `file_raw` and `ctx_raw` are valid.
    let file = unsafe { File::from_raw(file_raw) };
    // SAFETY: kernel guarantees `ctx_raw` is valid.
    let mut ctx = unsafe { DirCtx::from_raw(ctx_raw) };
    let res = (|| -> ModResult<()> {
        let dir_i = file.inode().ok_or(EIO)?;
        let sb = dir_i.sb();
        let esb = sb_data(sb)?;
        let ed = inode_data(dir_i)?;
        dir::readdir(esb, ed, &mut ctx)
    })();
    match res {
        Ok(()) => 0,
        Err(e) => e,
    }
}

extern "C" fn ext4_readlink(inode_raw: *const HkInode, buf: *mut u8, cap: usize) -> isize {
    // SAFETY: kernel guarantees `inode_raw` and `buf..buf+cap` are valid.
    let inode = unsafe { Inode::from_raw(inode_raw) };
    // SAFETY: caller contract.
    let out = unsafe { core::slice::from_raw_parts_mut(buf, cap) };
    let res = (|| -> ModResult<usize> {
        let sb = inode.sb();
        let esb = sb_data(sb)?;
        let ei = inode_data(inode)?;
        if ei.mode & S_IFMT != S_IFLNK {
            return Err(EINVAL);
        }
        let target_len = usize::try_from(ei.size).map_err(|_| ENAMETOOLONG)?;
        if target_len == 0 {
            return Ok(0);
        }
        let copy_len = target_len.min(out.len());
        if ei.has_inline_data() {
            let data = xattr::read_inline_bytes(esb, ei)?;
            let n = copy_len.min(data.len());
            out[..n].copy_from_slice(&data[..n]);
            return Ok(n);
        }
        // Fast symlink: target bytes stored directly inside `i_block[0..60]` (blocks == 0).
        if !ei.uses_extents() && ei.blocks_512 == 0 && target_len <= 60 {
            out[..copy_len].copy_from_slice(&ei.i_block[..copy_len]);
            return Ok(copy_len);
        }
        // Slow (block-backed) symlink.
        let bs = esb.disk.block_size as usize;
        let mut copied = 0usize;
        let mut lblk = 0u64;
        while copied < copy_len {
            let chunk = (copy_len - copied).min(bs);
            if let Some(pblk) = extents::map_block_ro(esb, ei, lblk)? {
                let bh = esb.bread(pblk)?;
                bh.read_data(0, &mut out[copied..copied + chunk]);
            } else {
                out[copied..copied + chunk].fill(0);
            }
            copied += chunk;
            lblk += 1;
        }
        Ok(copied)
    })();
    match res {
        Ok(n) => n as isize,
        Err(e) => e as isize,
    }
}

extern "C" fn ext4_get_block(
    inode_raw: *const HkInode,
    iblock: u64,
    bh_raw: *const hk_mod::abi::HkBh,
    create: bool,
) -> i32 {
    if create {
        return EROFS;
    }
    // SAFETY: kernel guarantees `inode_raw` and `bh_raw` are valid.
    let inode = unsafe { Inode::from_raw(inode_raw) };
    // SAFETY: caller contract.
    let bh = unsafe { MapBh::from_raw(bh_raw) };
    let res = (|| -> ModResult<()> {
        let sb = inode.sb();
        let esb = sb_data(sb)?;
        let ei = inode_data(inode)?;
        if let Some(pblk) = extents::map_block_ro(esb, ei, iblock)? {
            bh.map(sb, pblk, false)?;
        }
        Ok(())
    })();
    match res {
        Ok(()) => 0,
        Err(e) => e,
    }
}

extern "C" fn ext4_read_inline_page(
    inode_raw: *const HkInode,
    index: u64,
    dst: *mut u8,
    len: usize,
) -> i32 {
    // SAFETY: kernel guarantees `inode_raw` and `dst..dst+len` are valid.
    let inode = unsafe { Inode::from_raw(inode_raw) };
    // SAFETY: caller contract.
    let page = unsafe { core::slice::from_raw_parts_mut(dst, len) };
    let sb = inode.sb();
    let Ok(esb) = sb_data(sb) else {
        return EIO;
    };
    let Ok(ei) = inode_data(inode) else {
        return EIO;
    };
    if !ei.has_inline_data() {
        return 0;
    }
    if index > 0 {
        // Inline data fits entirely in page 0; pages past EOF stay zeroed.
        return 1;
    }
    match xattr::read_inline_bytes(esb, ei) {
        Ok(data) => {
            let n = (ei.size as usize).min(data.len()).min(page.len());
            page[..n].copy_from_slice(&data[..n]);
            1
        }
        Err(e) => e,
    }
}

extern "C" fn ext4_getattr(inode_raw: *const HkInode, out: *mut HkInodeAttr) {
    // SAFETY: `inode_raw` and `out` are valid.
    let inode = unsafe { Inode::from_raw(inode_raw) };
    if let (Ok(esb), Ok(ei)) = (sb_data(inode.sb()), inode_data(inode)) {
        // SAFETY: `out` is writable.
        unsafe {
            (*out).valid_mask = HK_ATTR_BLOCKS | HK_ATTR_BLKSIZE;
            (*out).blocks = ei.blocks_512;
            (*out).blksize = esb.disk.block_size;
        }
    }
}

extern "C" fn ext4_getxattr(
    inode_raw: *const HkInode,
    name_ptr: *const u8,
    name_len: usize,
    val_ptr: *mut u8,
    val_len: usize,
) -> isize {
    // SAFETY: kernel guarantees pointers/lengths are valid.
    let inode = unsafe { Inode::from_raw(inode_raw) };
    // SAFETY: caller contract.
    let name = unsafe { core::slice::from_raw_parts(name_ptr, name_len) };
    let dst = if val_ptr.is_null() || val_len == 0 {
        &mut []
    } else {
        // SAFETY: caller contract.
        unsafe { core::slice::from_raw_parts_mut(val_ptr, val_len) }
    };
    let res = (|| -> ModResult<usize> {
        let sb = inode.sb();
        let esb = sb_data(sb)?;
        let ei = inode_data(inode)?;
        xattr::getxattr(esb, ei, name, dst)
    })();
    match res {
        Ok(n) => n as isize,
        Err(e) => e as isize,
    }
}

extern "C" fn ext4_listxattr(inode_raw: *const HkInode, buf: *mut u8, buf_len: usize) -> isize {
    // SAFETY: kernel guarantees pointers/lengths are valid.
    let inode = unsafe { Inode::from_raw(inode_raw) };
    let dst = if buf.is_null() || buf_len == 0 {
        &mut []
    } else {
        // SAFETY: caller contract.
        unsafe { core::slice::from_raw_parts_mut(buf, buf_len) }
    };
    let res = (|| -> ModResult<usize> {
        let sb = inode.sb();
        let esb = sb_data(sb)?;
        let ei = inode_data(inode)?;
        xattr::listxattr(esb, ei, dst)
    })();
    match res {
        Ok(n) => n as isize,
        Err(e) => e as isize,
    }
}

extern "C" fn ext4_encode_fh(inode_raw: *const HkInode, fh: *mut u32, max_words: usize) -> i32 {
    const FILEID_INO32_GEN: i32 = 1;
    if max_words < 2 {
        return -2;
    }
    // SAFETY: `inode_raw` and `fh[..2]` are valid.
    let inode = unsafe { Inode::from_raw(inode_raw) };
    // SAFETY: `fh` has room for 2 `u32` words.
    unsafe {
        *fh = inode.ino() as u32;
        *fh.add(1) = inode.generation();
    }
    (FILEID_INO32_GEN << 16) | 2
}

extern "C" fn ext4_fh_to_inode(
    sb_raw: *const HkSb,
    fh: *const u32,
    words: usize,
    fh_type: i32,
    err_out: *mut i32,
) -> *mut HkInode {
    if fh_type != 1 || words < 2 {
        return core::ptr::null_mut();
    }
    // SAFETY: `sb_raw` and `fh[..2]` are valid.
    let sb = unsafe { Sb::from_raw(sb_raw) };
    // SAFETY: `words >= 2`.
    let (ino, generation) = unsafe { (*fh, *fh.add(1)) };
    let res = (|| -> ModResult<OwnedInode> {
        let esb = sb_data(sb)?;
        let i = ext4_iget(sb, esb, ino)?;
        if i.as_inode().generation() != generation {
            return Err(ESTALE);
        }
        Ok(i)
    })();
    match res {
        Ok(i) => i.into_raw(),
        Err(ESTALE) | Err(ENOENT) => core::ptr::null_mut(),
        Err(e) => {
            if !err_out.is_null() {
                // SAFETY: caller provided writable `err_out`.
                unsafe { *err_out = e };
            }
            core::ptr::null_mut()
        }
    }
}

extern "C" fn ext4_ro_create(
    _: *const HkInode,
    _: *const u8,
    _: usize,
    _: u16,
    err_out: *mut i32,
) -> *mut HkInode {
    if !err_out.is_null() {
        // SAFETY: caller provided writable `err_out`.
        unsafe { *err_out = EROFS };
    }
    core::ptr::null_mut()
}

extern "C" fn ext4_ro_unlink(
    _: *const HkInode,
    _: *const u8,
    _: usize,
    _: *const hk_mod::abi::HkDentry,
) -> i32 {
    EROFS
}

extern "C" fn ext4_ro_truncate(_: *const HkInode, _: u64) -> i32 {
    EROFS
}

extern "C" fn ext4_ro_fallocate(_: *const HkInode, _: i32, _: u64, _: u64) -> i32 {
    EOPNOTSUPP
}

// ============================================================================
// Module registration
// ============================================================================

static EXT4_HANDLE: AtomicPtr<HkFsHandle> = AtomicPtr::new(core::ptr::null_mut());

static EXT4_OPS: HkFsOps = {
    let mut ops = HkFsOps::new(
        c"ext4".as_ptr().cast::<u8>(),
        FS_REQUIRES_DEV,
        ext4_fill_super,
    );
    ops.maps_cache = 1;
    ops.can_odirect = 1;
    ops.statfs = Some(ext4_statfs);
    ops.remount = Some(ext4_remount);
    ops.show_options = Some(ext4_show_options);
    ops.get_block = Some(ext4_get_block);
    ops.read_inline_page = Some(ext4_read_inline_page);
    ops.lookup = Some(ext4_lookup);
    ops.readdir = Some(ext4_readdir);
    ops.readlink = Some(ext4_readlink);
    ops.create = Some(ext4_ro_create);
    ops.mkdir = Some(ext4_ro_create);
    ops.unlink = Some(ext4_ro_unlink);
    ops.rmdir = Some(ext4_ro_unlink);
    ops.truncate = Some(ext4_ro_truncate);
    ops.fallocate = Some(ext4_ro_fallocate);
    ops.getattr = Some(ext4_getattr);
    ops.getxattr = Some(ext4_getxattr);
    ops.listxattr = Some(ext4_listxattr);
    ops.export_ops = HkExportOps {
        encode_fh: Some(ext4_encode_fh),
        fh_to_inode: Some(ext4_fh_to_inode),
    };
    ops
};

extern "C" fn ext4_init() -> i32 {
    // SAFETY: `EXT4_OPS` is `'static` for the lifetime of this loaded module.
    let h = unsafe { hk_register_fs(core::ptr::from_ref(&EXT4_OPS)) };
    if h.is_null() {
        return ENOMEM;
    }
    EXT4_HANDLE.store(h, Ordering::Release);
    0
}

extern "C" fn ext4_exit() {
    let h = EXT4_HANDLE.swap(core::ptr::null_mut(), Ordering::AcqRel);
    if !h.is_null() {
        // SAFETY: `h` was returned by `hk_register_fs` in `ext4_init`.
        let _ = unsafe { hk_unregister_fs(h) };
    }
}

hk_mod::define_module! {
    name: "ext4",
    license: "MIT",
    description: "ext4 filesystem",
    alias: "fs-ext4",
    init: ext4_init,
    exit: Some(ext4_exit),
}
