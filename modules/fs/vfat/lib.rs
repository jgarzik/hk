//! VFAT Filesystem Implementation
//!
//! VFAT driver for mounting FAT32 filesystems on block devices.
//!
//! ## Features
//! - FAT32 filesystem support (FAT12/16 planned for future)
//! - VFAT long filename support
//! - Read and write access
//!
//! ## On-Disk Format
//! FAT32 uses:
//! - Boot sector with BIOS Parameter Block (BPB)
//! - File Allocation Table (FAT) for cluster chains
//! - 32-byte directory entries with optional long filename entries

#![cfg_attr(not(test), no_std)]
#![cfg_attr(test, allow(dead_code))]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

use hk_mod::abi::{
    DT_DIR, DT_REG, FALLOC_FL_KEEP_SIZE, FS_REQUIRES_DEV, HkBh, HkDentry, HkDentryOps, HkDirCtx,
    HkFile, HkFound, HkFsOps, HkInode, HkInodeAttr, HkSb, HkStatFs, HkTimespec as Timespec,
    LOOKUP_CREATE, LOOKUP_RCU, LOOKUP_RENAME_TARGET, PAGE_SIZE, S_IFDIR, S_IFREG,
};
use hk_mod::blk::{Bdev, MapBh};
use hk_mod::err::{
    EBADF, ECHILD, EFBIG, EINVAL, EIO, ENAMETOOLONG, ENOMEM, ENOTBLK, ENOTDIR, EOPNOTSUPP,
    ModResult,
};
use hk_mod::fs::{Dentry, DirCtx, File, FsHandle, Inode, OwnedInode, Sb, name_hash_nocase};
use hk_mod::sync::{SleepMutex, SpinLock};
use hk_mod::{define_module, try_box};

mod aops;
mod cache;
mod dir;
mod fatent;
mod fattime;
mod namei;

use dir::*;
use namei::*;

use fatent::{FAT_ENT_EOF, fat_alloc_clusters, fat_free_clusters};

const TIMESPEC_ZERO: Timespec = Timespec { sec: 0, nsec: 0 };
const MSDOS_SUPER_MAGIC: i64 = 0x4d44;

/// Fallible growing vector helper (mirrors kernel `KVec`).
struct KVec<T>(Vec<T>);

impl<T> KVec<T> {
    const fn new() -> Self {
        Self(Vec::new())
    }

    fn try_push(&mut self, v: T) -> ModResult<()> {
        self.0.try_reserve(1).map_err(|_| ENOMEM)?;
        self.0.push(v);
        Ok(())
    }

    fn into_vec(self) -> Vec<T> {
        self.0
    }
}

/// Read a packed little-endian POD struct from a byte slice.
fn pod_read<T: Copy>(src: &[u8]) -> Option<T> {
    if src.len() < core::mem::size_of::<T>() {
        return None;
    }
    // SAFETY: `T` is a packed POD struct of integers/byte arrays and `src` has sufficient bytes.
    Some(unsafe { core::ptr::read_unaligned(src.as_ptr().cast::<T>()) })
}

/// View a packed POD struct as its raw bytes.
fn pod_as_bytes<T: Copy>(v: &T) -> &[u8] {
    // SAFETY: `T` is `#[repr(C, packed)]` with no padding bytes.
    unsafe {
        core::slice::from_raw_parts(
            core::ptr::from_ref(v).cast::<u8>(),
            core::mem::size_of::<T>(),
        )
    }
}

/// Parse an octal permission mask (e.g. `022`, `0755`).
fn parse_octal(s: &[u8]) -> Option<u16> {
    if s.is_empty() {
        return None;
    }
    let mut acc: u16 = 0;
    for &b in s {
        if !(b'0'..=b'7').contains(&b) {
            return None;
        }
        acc = acc.checked_mul(8)?.checked_add(u16::from(b - b'0'))?;
    }
    Some(acc)
}

/// Parse a signed 32-bit integer in base 0 (decimal, `0x` hex, or leading-`0` octal).
fn parse_i32_base0(s: &[u8]) -> Option<i32> {
    let text = core::str::from_utf8(s).ok()?;
    if text.is_empty() {
        return None;
    }
    let (neg, rest) = if let Some(r) = text.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = text.strip_prefix('+') {
        (false, r)
    } else {
        (false, text)
    };
    let (radix, digits) =
        if let Some(r) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
            (16, r)
        } else if rest.len() > 1 && rest.starts_with('0') {
            (8, &rest[1..])
        } else {
            (10, rest)
        };
    let mag = i64::from_str_radix(digits, radix).ok()?;
    let signed = if neg { -mag } else { mag };
    i32::try_from(signed).ok()
}

fn mark_inode_dirty(inode: Inode) {
    inode.mark_dirty();
}

fn mark_inode_dirty_sync(inode: Inode) {
    inode.mark_dirty_sync();
}

fn set_inode_metadata_writeback(inode: Inode) {
    inode.set_metadata_writeback();
}

fn sync_inode_metadata(inode: Inode, wait: bool) -> ModResult<()> {
    inode.sync_metadata(wait)
}

fn write_inode_now(inode: Inode, wait: bool) -> ModResult<()> {
    inode.write_now(wait)
}

// ============================================================================
// VFAT file writes and truncation (Linux fs/fat/file.c)
// ============================================================================

/// Zeros to copy into a buffer (Linux memset)
static ZEROS: [u8; PAGE_SIZE] = [0; PAGE_SIZE];

/// Grow the file to `size` (Linux fat_cont_expand)
fn fat_cont_expand(inode: Inode, size: u64) -> ModResult<()> {
    let start = inode.size();
    inode.cont_expand(size)?;
    fat_truncate_time(inode, None, false, true);
    mark_inode_dirty(inode);
    if !inode.is_sync() {
        return Ok(());
    }
    let r = inode.filemap_write_and_wait_range(start, size - 1);
    let r2 = inode.mmb_sync();
    let r3 = write_inode_now(inode, true);
    r.and(r2).and(r3)
}

/// Free the clusters past byte `offset` (Linux fat_truncate_blocks),
/// mmu_private lowered to it first: a write into the hole a grown
/// file left zeroes it again
fn fat_truncate_blocks(inode: Inode, offset: u64) -> ModResult<()> {
    let sb_data = msdos_sb_of(inode);
    with_vi(inode, |v| {
        v.mmu_private.fetch_min(offset, Ordering::Relaxed)
    })?;
    let nr_clusters = offset.div_ceil(u64::from(sb_data.cluster_size));
    fat_free(sb_data, inode, nr_clusters as usize)
}

/// Release unwritten fallocated clusters on inode eviction (Linux
/// fat_free_eofblocks): those past mmu_private's cluster go, and the
/// entry is written with the new chain (a file of no bytes gets no
/// first cluster again)
fn fat_free_eofblocks(inode: Inode) {
    let cs = cluster_size(inode);
    let (Ok(d), Ok(mmu)) = (get_inode_data(inode), mmu_private(inode)) else {
        return;
    };
    let cs = u64::from(cs);
    if u64::from(d.clusters) * cs <= mmu.next_multiple_of(cs) {
        return;
    }
    let _ = fat_truncate_blocks(inode, mmu);
    if sync_inode_metadata(inode, fatent::inode_needs_sync(inode)).is_err() {
        hk_mod::printkln!(
            "FAT-fs: Failed to update on disk inode for unused fallocated blocks, inode could be corrupted. Please run fsck"
        );
    }
}

/// Point `inode` at the chain at `start` (Linux MSDOS_I(inode)->i_start
/// and i_logstart)
fn set_start(inode: Inode, start: u32) -> ModResult<()> {
    with_vi(inode, |v| {
        v.d.lock().start_cluster = start;
        // After the data: a walk that sees the new id sees the new chain
        v.cache.lock().set_start(start);
    })
}

/// Free the clusters of `inode`'s chain past its first `skip` (Linux
/// fat_free from fat_truncate_blocks), its cached positions forgotten
/// first: the new size written first (with `skip` 0 the inode's first
/// cluster cleared; its times; the inode dirty, synced at once on a
/// dirsync mount, IS_DIRSYNC, its first cluster put back if that
/// fails), then a new end written past the kept clusters, then the
/// rest of the chain freed
fn fat_free(sb_data: &VfatSbData, inode: Inode, skip: usize) -> ModResult<()> {
    let i_start = get_inode_data(inode)?.start_cluster;
    if i_start == 0 {
        return Ok(());
    }
    cache::inval(inode)?;
    let wait = inode.sb().dirsync();
    let mut free_start = i_start;
    // First, we write the new file size (Linux)
    if skip == 0 {
        set_start(inode, 0)?;
    }
    fat_truncate_time(inode, None, false, true);
    mark_inode_dirty(inode);
    if wait && let Err(e) = sync_inode_metadata(inode, true) {
        set_start(inode, i_start)?;
        return Err(e);
    }
    // Write a new EOF, and get the remaining cluster chain for freeing
    if skip > 0 {
        let want = u32::try_from(skip - 1).map_err(|_| EIO)?;
        let Some((f, dclus)) = cache::get_cluster(sb_data, inode, want)? else {
            return Ok(());
        };
        if f < want {
            return Ok(());
        }
        let mut fe = fatent::FatEnt::new();
        let next = fatent::fat_ent_read(sb_data, &mut fe, dclus)?;
        if next == FAT_ENT_EOF {
            return Ok(());
        }
        if next == fatent::FAT_ENT_FREE {
            hk_mod::printkln!(
                "FAT-fs: fat_free: invalid cluster chain (i_pos {})",
                get_inode_data(inode)?.i_pos
            );
            return Err(EIO);
        }
        fatent::fat_ent_write(sb_data, inode, &fe, FAT_ENT_EOF, wait)?;
        fe.brelse();
        // Again once the chain is cut: a walk that began in between
        // may have cached clusters past the new end
        cache::inval(inode)?;
        free_start = next;
    }
    set_clusters(inode, u32::try_from(skip).unwrap_or(u32::MAX))?;
    // Freeing the remained cluster chain
    fat_free_clusters(sb_data, inode, free_start)
}

/// The file has `n` clusters left after a cut (Linux fat_free: i_blocks)
fn set_clusters(inode: Inode, n: u32) -> ModResult<()> {
    with_vi(inode, |v| {
        let mut d = v.d.lock();
        d.clusters = d.clusters.min(n);
    })
}

// ============================================================================
// VFAT On-Disk Structures
// ============================================================================

/// VFAT Boot Sector / BIOS Parameter Block (BPB)
///
/// This is the first 512 bytes of a FAT32 volume.
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct VfatBootSector {
    /// Jump instruction to boot code
    pub jump_boot: [u8; 3],
    /// OEM name
    pub oem_name: [u8; 8],
    /// Bytes per sector (usually 512)
    pub bytes_per_sector: u16,
    /// Sectors per cluster
    pub sectors_per_cluster: u8,
    /// Reserved sector count (before first FAT)
    pub reserved_sector_count: u16,
    /// Number of FATs (usually 2)
    pub num_fats: u8,
    /// Root entry count (0 for FAT32)
    pub root_entry_count: u16,
    /// Total sectors 16-bit (0 for FAT32)
    pub total_sectors_16: u16,
    /// Media type
    pub media_type: u8,
    /// FAT size 16-bit (0 for FAT32)
    pub fat_size_16: u16,
    /// Sectors per track
    pub sectors_per_track: u16,
    /// Number of heads
    pub num_heads: u16,
    /// Hidden sectors
    pub hidden_sectors: u32,
    /// Total sectors 32-bit
    pub total_sectors_32: u32,
    // FAT32 extended BPB
    /// FAT size 32-bit (sectors per FAT)
    pub fat_size_32: u32,
    /// Extended flags
    pub ext_flags: u16,
    /// Filesystem version
    pub fs_version: u16,
    /// Root directory cluster
    pub root_cluster: u32,
    /// FSInfo sector number
    pub fs_info: u16,
    /// Backup boot sector
    pub backup_boot_sector: u16,
    /// Reserved
    pub reserved: [u8; 12],
    /// Drive number
    pub drive_number: u8,
    /// Reserved
    pub reserved1: u8,
    /// Boot signature (0x29)
    pub boot_signature: u8,
    /// Volume ID
    pub volume_id: u32,
    /// Volume label
    pub volume_label: [u8; 11],
    /// Filesystem type string ("FAT32   ")
    pub fs_type: [u8; 8],
}
// On-disk structures are little-endian, as hk's CPUs are: their bytes
// are the in-memory layout (packed)
const _: () = assert!(cfg!(target_endian = "little"));
impl VfatBootSector {
    fn read_from(src: &[u8]) -> Option<Self> {
        pod_read(src)
    }
}

/// VFAT Directory Entry (32 bytes)
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct VfatDirEntry {
    /// Short name (8.3 format, space padded)
    pub name: [u8; 8],
    /// Extension (3 chars, space padded)
    pub ext: [u8; 3],
    /// Attributes
    pub attr: u8,
    /// Reserved for NT
    pub nt_reserved: u8,
    /// Creation time tenths of second
    pub create_time_tenth: u8,
    /// Creation time
    pub create_time: u16,
    /// Creation date
    pub create_date: u16,
    /// Last access date
    pub access_date: u16,
    /// First cluster high 16 bits
    pub first_cluster_hi: u16,
    /// Last modification time
    pub write_time: u16,
    /// Last modification date
    pub write_date: u16,
    /// First cluster low 16 bits
    pub first_cluster_lo: u16,
    /// File size in bytes
    pub file_size: u32,
}
impl VfatDirEntry {
    fn read_from(src: &[u8]) -> Option<Self> {
        pod_read(src)
    }
}

/// VFAT Long Filename Entry (32 bytes)
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct VfatLfnEntry {
    /// Sequence number (0x01-0x14, OR'd with 0x40 for last entry)
    pub order: u8,
    /// Name characters 1-5 (UCS-2)
    pub name1: [u16; 5],
    /// Attribute (always 0x0F for LFN)
    pub attr: u8,
    /// Entry type (0 for LFN)
    pub entry_type: u8,
    /// Checksum of short name
    pub checksum: u8,
    /// Name characters 6-11 (UCS-2)
    pub name2: [u16; 6],
    /// First cluster (always 0 for LFN)
    pub first_cluster: u16,
    /// Name characters 12-13 (UCS-2)
    pub name3: [u16; 2],
}
impl VfatLfnEntry {
    fn read_from(src: &[u8]) -> Option<Self> {
        pod_read(src)
    }

    fn as_bytes(&self) -> &[u8] {
        pod_as_bytes(self)
    }
}

/// Directory entry attributes
pub mod attr {
    /// Read-only file
    pub const READ_ONLY: u8 = 0x01;
    /// Hidden file
    pub const HIDDEN: u8 = 0x02;
    /// System file
    pub const SYSTEM: u8 = 0x04;
    /// Volume label
    pub const VOLUME_ID: u8 = 0x08;
    /// Directory
    pub const DIRECTORY: u8 = 0x10;
    /// Archive (file needs backup)
    pub const ARCHIVE: u8 = 0x20;
    /// Long filename entry (combination of special flags)
    pub const LONG_NAME: u8 = READ_ONLY | HIDDEN | SYSTEM | VOLUME_ID;
    /// Mask for long filename detection
    pub const LONG_NAME_MASK: u8 = LONG_NAME | DIRECTORY | ARCHIVE;
}

/// Deleted entry marker
const DELETED_MARKER: u8 = 0xE5;
/// End of directory marker
const END_MARKER: u8 = 0x00;
/// Kanji lead byte marker (actually 0xE5)
const KANJI_MARKER: u8 = 0x05;

// ============================================================================
// VFAT Filesystem State
// ============================================================================

/// VFAT superblock data (Linux msdos_sb_info)
pub struct VfatSbData {
    /// Underlying block device
    pub bdev: Bdev,
    /// Bytes per sector (usually 512)
    pub bytes_per_sector: u32,
    /// Sectors per cluster
    pub sectors_per_cluster: u32,
    /// First sector of the first FAT
    pub fat_start_sector: u64,
    /// Size of each FAT in sectors
    pub fat_sectors: u64,
    /// Number of FAT copies, each written on a change (Linux sbi->fats)
    pub num_fats: u64,
    /// First sector of the data region
    pub data_start_sector: u64,
    /// Root directory cluster
    pub root_cluster: u32,
    /// One past the last data cluster (data clusters are 2..max_cluster)
    pub max_cluster: u32,
    /// Cluster size in bytes
    pub cluster_size: u32,
    /// Mount options
    pub opts: VfatOpts,
    /// Serializes FAT allocation and freeing and the free count (lockdep class 0)
    pub fat: SleepMutex<FatState>,
    /// Protects inode `i_pos` changes and in-place entry patches (lockdep class 2)
    pub ipos: SpinLock<()>,
    /// The FAT's own inode holding dirty FAT metadata buffers
    pub fat_inode: FatInode,
}

/// [`VfatSbData::fat_inode`]: one owned kernel inode reference, set once by fill_super
/// and put by `fat_put_data` while `VfatSbData` is still live.
pub struct FatInode(AtomicPtr<HkInode>);

impl FatInode {
    const fn new() -> Self {
        Self(AtomicPtr::new(core::ptr::null_mut()))
    }

    fn set(&self, i: OwnedInode) {
        let old = self.0.swap(i.into_raw(), Ordering::Release);
        debug_assert!(old.is_null(), "vfat: FAT inode set twice");
    }

    pub fn get(&self) -> Inode {
        let p = self.0.load(Ordering::Acquire);
        assert!(!p.is_null(), "vfat: no FAT inode");
        // SAFETY: `p` is the owned inode stored by `set`, valid until `put` during unmount.
        unsafe { Inode::from_raw(p) }
    }

    /// # Safety
    /// No borrow from `get` lives or is taken after: called from `put_super` or failed fill.
    unsafe fn put(&self) {
        let p = self.0.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !p.is_null() {
            // SAFETY: takes back the single owned reference stored by `set`.
            drop(unsafe { OwnedInode::from_raw(p) });
        }
    }
}

impl Drop for FatInode {
    fn drop(&mut self) {
        // SAFETY: `&mut self`: no borrow of it lives.
        unsafe { self.put() };
    }
}

fn fat_put_data(sb: Sb) {
    // SAFETY: `put_super` or failed fill with `VfatSbData` installed.
    let d = unsafe { msdos_sb(sb) };
    // SAFETY: every other inode is evicted before `put_super`.
    unsafe { d.fat_inode.put() };
}

/// What the FAT lock guards beyond the FAT itself
pub struct FatState {
    /// Free data clusters, -1 until counted (Linux sbi->free_clusters,
    /// counted by the first statfs, fat_count_free_clusters, then kept
    /// by every allocation and free)
    free: i64,
    /// The cluster allocated last: the next search starts after it
    /// (Linux sbi->prev_free, next fit)
    prev_free: u32,
}

/// How long names map to bytes (Linux iocharset and utf8)
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Charset {
    /// UTF-8 (the utf8 option or iocharset=utf8)
    Utf8,
    /// iso8859-1: a byte is its code point (Ubuntu's default iocharset)
    Latin1,
    /// cp437 (Ubuntu's only built-in NLS table)
    Cp437,
}

/// cp437's upper half (Linux nls_cp437)
const CP437_HIGH: &str = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐\
    └┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{a0}";

impl Charset {
    /// A user's name as text; None if it does not decode (UTF-8)
    fn to_text(self, b: &[u8]) -> Option<String> {
        match self {
            Self::Utf8 => core::str::from_utf8(b).ok().map(String::from),
            Self::Latin1 => Some(b.iter().map(|&c| c as char).collect()),
            Self::Cp437 => Some(
                b.iter()
                    .map(|&c| match c {
                        0..0x80 => c as char,
                        _ => CP437_HIGH.chars().nth((c - 0x80) as usize).unwrap_or('?'),
                    })
                    .collect(),
            ),
        }
    }

    /// A long name as the user sees it; '?' for what the charset lacks
    fn to_bytes(self, s: &str) -> Vec<u8> {
        match self {
            Self::Utf8 => s.as_bytes().to_vec(),
            Self::Latin1 => s.chars().map(|c| u8::try_from(c).unwrap_or(b'?')).collect(),
            Self::Cp437 => s
                .chars()
                .map(|c| match c as u32 {
                    0..0x80 => c as u8,
                    _ => CP437_HIGH
                        .chars()
                        .position(|x| x == c)
                        .map_or(b'?', |i| 0x80 + i as u8),
                })
                .collect(),
        }
    }
}

/// vfat mount options (Linux struct fat_mount_options)
#[derive(Clone, Copy)]
pub struct VfatOpts {
    pub uid: u32,
    pub gid: u32,
    pub fmask: u16,
    pub dmask: u16,
    pub cs: Charset,
    /// tz=UTC or time_offset= given (Linux tz_set)
    pub tz_set: bool,
    /// Minutes the entries' local time is ahead of UTC (Linux
    /// time_offset)
    pub time_offset: i32,
}

impl VfatOpts {
    fn file_mode(&self) -> u16 {
        S_IFREG | (0o777 & !self.fmask)
    }

    fn dir_mode(&self) -> u16 {
        S_IFDIR | (0o777 & !self.dmask)
    }

    fn tz(&self) -> i64 {
        fattime::tz_offset(self.tz_set, self.time_offset)
    }

    fn parse(opts: &[u8]) -> Result<Self, i32> {
        let umask = hk_mod::sync::current_umask();
        let mut o = Self {
            uid: hk_mod::sync::current_fsuid(),
            gid: hk_mod::sync::current_fsgid(),
            fmask: umask,
            dmask: umask,
            cs: Charset::Latin1,
            tz_set: false,
            time_offset: 0,
        };
        let bad = EINVAL;
        let num = |v: &[u8]| {
            core::str::from_utf8(v)
                .ok()
                .and_then(|v| v.parse::<u32>().ok())
        };
        let oct = |v: &[u8]| parse_octal(v).map(|m| m & 0o777);
        let mut utf8 = false;
        for kv in opts.split(|&b| b == b',').filter(|kv| !kv.is_empty()) {
            let (k, v) = match kv.iter().position(|&b| b == b'=') {
                Some(i) => (&kv[..i], &kv[i + 1..]),
                None => (kv, &b""[..]),
            };
            match k {
                b"uid" => o.uid = num(v).ok_or(bad)?,
                b"gid" => o.gid = num(v).ok_or(bad)?,
                b"umask" => (o.fmask, o.dmask) = (oct(v).ok_or(bad)?, oct(v).ok_or(bad)?),
                b"fmask" => o.fmask = oct(v).ok_or(bad)?,
                b"dmask" => o.dmask = oct(v).ok_or(bad)?,
                b"iocharset" => {
                    o.cs = match v {
                        b"utf8" => Charset::Utf8,
                        b"iso8859-1" => Charset::Latin1,
                        b"cp437" => Charset::Cp437,
                        _ => return Err(bad),
                    }
                }
                b"utf8" => utf8 = matches!(v, b"" | b"1" | b"yes" | b"true"),
                b"codepage" if v == b"437" => {}
                b"shortname" if matches!(v, b"lower" | b"win95" | b"winnt" | b"mixed") => {}
                b"quiet" | b"showexec" | b"debug" | b"sys_immutable" | b"flush" | b"usefree"
                | b"nocase" | b"discard" | b"dos1xfloppy" | b"rodir" | b"nonumtail"
                | b"uni_xlate" | b"allow_utime" | b"errors" | b"check" | b"nfs" => {}
                b"tz" if v == b"UTC" => (o.tz_set, o.time_offset) = (true, 0),
                b"time_offset" => {
                    let n = parse_i32_base0(v)
                        .filter(|n| (-24 * 60..=24 * 60).contains(n))
                        .ok_or(bad)?;
                    (o.tz_set, o.time_offset) = (true, n);
                }
                _ => return Err(bad),
            }
        }
        if utf8 {
            o.cs = Charset::Utf8;
        }
        Ok(o)
    }
}

fn opts_of(i: Inode) -> VfatOpts {
    msdos_sb_of(i).opts
}

fn user_name(dir: Inode, name: &[u8], err: i32) -> Result<String, i32> {
    let cs = opts_of(dir).cs;
    let s = cs.to_text(name).ok_or(err)?;
    Ok(String::from(s.trim_end_matches('.')))
}

fn striptail(name: &[u8]) -> &[u8] {
    let n = name.iter().rposition(|&c| c != b'.').map_or(0, |i| i + 1);
    &name[..n]
}

extern "C" fn vfat_d_hash(_parent: *const HkDentry, name: *const u8, len: usize) -> u64 {
    // SAFETY: kernel passes valid name slice.
    let slice = unsafe { core::slice::from_raw_parts(name, len) };
    name_hash_nocase(striptail(slice))
}

extern "C" fn vfat_d_compare(
    _d: *const HkDentry,
    stored: *const u8,
    stored_len: usize,
    name: *const u8,
    name_len: usize,
) -> bool {
    // SAFETY: kernel passes valid slices.
    let a = unsafe { core::slice::from_raw_parts(stored, stored_len) };
    // SAFETY: kernel passes valid slices.
    let b = unsafe { core::slice::from_raw_parts(name, name_len) };
    striptail(a).eq_ignore_ascii_case(striptail(b))
}

extern "C" fn vfat_d_revalidate(
    dir: *const HkInode,
    d: *const HkDentry,
    inode: *const HkInode,
    flags: u32,
) -> i32 {
    if flags & LOOKUP_RCU != 0 {
        return ECHILD;
    }
    if !inode.is_null() {
        return 1;
    }
    if flags == 0 || flags & (LOOKUP_CREATE | LOOKUP_RENAME_TARGET) != 0 {
        return 0;
    }
    // SAFETY: kernel passes valid `dir` and `d`.
    let dir = unsafe { Inode::from_raw(dir) };
    // SAFETY: kernel passes valid `d`.
    let d = unsafe { Dentry::from_raw(d) };
    i32::from(dir.iversion() == d.d_time())
}

fn new_name(dir: Inode, name: &[u8]) -> Result<String, i32> {
    let s = user_name(dir, name, EINVAL)?;
    if s.is_empty()
        || s.chars()
            .any(|c| (c as u32) < 0x20 || "*?<>|\":/\\".contains(c))
    {
        return Err(EINVAL);
    }
    if s.encode_utf16().count() > 255 {
        return Err(ENAMETOOLONG);
    }
    Ok(s)
}

/// VFAT inode data copied in and out of `VfatInode`.
#[derive(Clone, Copy)]
pub struct VfatInodeData {
    pub start_cluster: u32,
    pub file_size: u32,
    pub is_dir: bool,
    pub parent_cluster: u32,
    pub short_name: [u8; 11],
    pub clusters: u32,
    pub crtime: Timespec,
    pub i_pos: u64,
}

/// A vfat inode's private data attached via `Sb::new_inode`.
pub struct VfatInode {
    /// Lockdep class 0 leaf spinlock for inode metadata.
    pub d: SpinLock<VfatInodeData>,
    pub mmu_private: AtomicU64,
    /// Lockdep class 1 leaf spinlock for cluster cache.
    pub cache: SpinLock<cache::FatCache>,
}

fn new_vfat_inode_box(d: VfatInodeData) -> ModResult<alloc::boxed::Box<VfatInode>> {
    try_box(VfatInode {
        d: SpinLock::try_new(d, 0)?,
        mmu_private: AtomicU64::new(u64::from(d.file_size)),
        cache: cache::new_cache(d.start_cluster)?,
    })
}

fn with_vi<R>(inode: Inode, f: impl FnOnce(&VfatInode) -> R) -> Result<R, i32> {
    // SAFETY: every vfat inode stores `Box<VfatInode>` as its private data.
    let v = unsafe { inode.data_ref::<VfatInode>() }.ok_or(EIO)?;
    Ok(f(v))
}

fn i_sb(inode: Inode) -> Sb {
    inode.sb()
}

/// # Safety
/// Caller holds an active reference to `sb`, a live inode of `sb`, or `put_super`.
unsafe fn msdos_sb<'a>(sb: Sb) -> &'a VfatSbData {
    // SAFETY: caller contract; every vfat superblock attaches `Box<VfatSbData>`.
    unsafe { sb.data_ref::<VfatSbData>() }.expect("vfat: a superblock with no data")
}

fn msdos_sb_of<'a>(inode: Inode) -> &'a VfatSbData {
    // SAFETY: `inode` is live (or being evicted), keeping its superblock data alive.
    unsafe { msdos_sb(i_sb(inode)) }
}

/// The cluster size of `inode`'s filesystem
fn cluster_size(inode: Inode) -> u32 {
    msdos_sb_of(inode).cluster_size
}

/// A copy of `inode`'s VFAT data
fn get_inode_data(inode: Inode) -> Result<VfatInodeData, i32> {
    with_vi(inode, |v| *v.d.lock())
}

/// The file's mmu_private (`VfatInode.mmu_private`), read under i_rwsem
fn mmu_private(inode: Inode) -> Result<u64, i32> {
    with_vi(inode, |v| v.mmu_private.load(Ordering::Relaxed))
}

/// Check if cluster number indicates end of chain
fn is_end_of_chain(cluster: u32) -> bool {
    cluster >= 0x0FFF_FFF8
}

/// Convert cluster number to byte offset in data region
fn cluster_to_offset(sb_data: &VfatSbData, cluster: u32) -> u64 {
    let data_offset = (u64::from(cluster) - 2) * u64::from(sb_data.cluster_size);
    sb_data.data_start_sector * u64::from(sb_data.bytes_per_sector) + data_offset
}

/// The clusters of the chain at `start` (0: none), one at a time, the
/// FAT read as it goes by `fat` (Linux fat_get_cluster's walk over
/// fat_ent_read): EIO, ending the walk, for a cluster mid-chain that
/// is free, bad or past the last one (`max_cluster`), or a chain longer
/// than any file or directory may be (a loop: Linux bounds the walk by
/// s_maxbytes >> cluster_bits, 4 GiB here)
struct Chain<F> {
    fat: F,
    max_cluster: u32,
    /// The next cluster to yield, as read (None: the walk is over)
    next: Option<u32>,
    /// The one before it, whose FAT entry gives the next (None: `next`
    /// is the first)
    prev: Option<u32>,
    /// Clusters left before the chain is a loop
    left: u64,
}

impl<F: FnMut(u32) -> Result<u32, i32>> Chain<F> {
    fn with(fat: F, max_cluster: u32, cluster_size: u32, start: u32) -> Self {
        Self {
            fat,
            max_cluster,
            next: (start != 0).then_some(start),
            prev: None,
            left: u64::from(max_cluster).min((1u64 << 32) / u64::from(cluster_size) + 1),
        }
    }
}

/// The chain at `start` of `sb_data`'s FAT
fn fat_chain(sb_data: &VfatSbData, start: u32) -> Chain<impl FnMut(u32) -> Result<u32, i32> + '_> {
    let mut fe = fatent::FatEnt::new();
    Chain::with(
        move |c| fatent::fat_ent_read(sb_data, &mut fe, c),
        sb_data.max_cluster,
        sb_data.cluster_size,
        start,
    )
}

impl<F: FnMut(u32) -> Result<u32, i32>> Iterator for Chain<F> {
    type Item = Result<u32, i32>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(p) = self.prev.take() {
            match (self.fat)(p) {
                Ok(n) => self.next = (!is_end_of_chain(n)).then_some(n),
                Err(e) => {
                    self.next = None;
                    return Some(Err(e));
                }
            }
        }
        let c = self.next.take()?;
        // A free (0), reserved, bad or out-of-range entry is corruption
        if !(2..self.max_cluster).contains(&c) || self.left == 0 {
            return Some(Err(EIO));
        }
        self.left -= 1;
        self.prev = Some(c);
        Some(Ok(c))
    }
}

/// The clusters of the chain at `start_cluster` (0: none), a corrupt
/// chain EIO as `Chain` finds it; the vector grows fallibly
fn read_cluster_chain(sb_data: &VfatSbData, start_cluster: u32) -> Result<Vec<u32>, i32> {
    let mut chain = Vec::new();
    for c in fat_chain(sb_data, start_cluster) {
        chain.try_reserve(1).map_err(|_| ENOMEM)?;
        chain.push(c?);
    }
    Ok(chain)
}

// ============================================================================
// Clusters (Linux fat_alloc_clusters / fat_free_clusters: fatent.rs)
// ============================================================================

/// The rest of a new directory cluster of `dir` zeroed (Linux
/// fat_zeroed_cluster): from block `blknr + nr_used` to the cluster's
/// end, each buffer zeroed under its lock (a device-node read sees the
/// old bytes or zeros), uptodate and dirty on `dir`'s metadata list;
/// with `bhs`, the cluster's filled buffers, synced on a dirsync mount
/// a page's worth at a time. On failure the unsynced ones are forgotten
/// (bforget).
fn fat_zeroed_cluster(
    sb_data: &VfatSbData,
    dir: Inode,
    blknr: u64,
    nr_used: u64,
    mut bhs: fatent::Bhs,
) -> ModResult<()> {
    let bs = sb_data.bytes_per_sector as usize;
    let dirsync = dir.sb().dirsync();
    let last_blknr = blknr + u64::from(sb_data.sectors_per_cluster);
    let r = (|| {
        for b in blknr + nr_used..last_blknr {
            let bh = sb_data.bdev.getblk(b, sb_data.bytes_per_sector)?;
            bh.lock();
            bh.write_data(0, &ZEROS[..bs]);
            bh.set_uptodate();
            bh.unlock();
            mmb_dirty(dir, &bh);
            bhs.push(bh);
            if bhs.is_full() {
                if dirsync {
                    fatent::fat_sync_bhs(bhs.iter())?;
                }
                bhs.clear();
            }
        }
        if dirsync {
            fatent::fat_sync_bhs(bhs.iter())?;
        }
        Ok(())
    })();
    if r.is_err() {
        bhs.forget();
    }
    r
}

// ============================================================================
// VFAT File & Superblock Operations + Module Registration
// ============================================================================

fn vfat_fsync(file: File, start: u64, end: u64, datasync: bool) -> ModResult<()> {
    file.simple_fsync_noflush(start, end, datasync)?;
    let inode = file.inode().ok_or(EBADF)?;
    let sb_data = msdos_sb_of(inode);
    sb_data.fat_inode.get().mmb_sync()?;
    sb_data.bdev.issue_flush()
}

fn vfat_readdir(file: File, ctx: &mut DirCtx) -> ModResult<()> {
    let inode = file.inode().ok_or(EBADF)?;
    let sb = i_sb(inode);
    let sb_data = msdos_sb_of(inode);
    let inode_data = get_inode_data(inode)?;

    if !inode_data.is_dir {
        return Err(ENOTDIR);
    }

    if !ctx.emit_at(0, inode.ino(), DT_DIR, b".") || !ctx.emit_at(1, 1, DT_DIR, b"..") {
        return Ok(());
    }

    let entries = read_directory_entries(sb_data, inode_data.start_cluster)?;
    for entry in entries {
        let file_type = if entry.is_dir() { DT_DIR } else { DT_REG };
        let ino = if entry.start_cluster > 0 {
            u64::from(entry.start_cluster)
        } else {
            sb.alloc_ino()
        };
        let name = sb_data.opts.cs.to_bytes(&entry.name);
        if !ctx.emit_at(entry.slot + 2, ino, file_type, &name) {
            break;
        }
    }
    Ok(())
}

fn vfat_statfs(sb: Sb) -> Result<HkStatFs, i32> {
    // SAFETY: `statfs` holds an active reference on `sb`.
    let d = unsafe { msdos_sb(sb) };
    let free = fatent::fat_count_free_clusters(d)?;
    Ok(HkStatFs {
        f_type: MSDOS_SUPER_MAGIC,
        f_bsize: u64::from(d.cluster_size),
        f_blocks: u64::from(d.max_cluster - 2),
        f_bfree: free,
        f_bavail: free,
        f_files: 0,
        f_ffree: 0,
        f_namelen: 255 * 6,
        f_frsize: u64::from(d.cluster_size),
    })
}

fn vfat_fill_super(sb: Sb, opts: &[u8]) -> ModResult<()> {
    let bdev = sb.bdev().ok_or(ENOTBLK)?;
    let opts = VfatOpts::parse(opts)?;
    if sb.min_blocksize(512) == 0 {
        return Err(EINVAL);
    }
    let mut boot_sector_buf = [0u8; 512];
    sb.bread(0)?.read_data(0, &mut boot_sector_buf);

    let boot_sector =
        VfatBootSector::read_from(&boot_sector_buf).expect("boot sector fits 512 bytes");

    let bytes_per_sector = boot_sector.bytes_per_sector;
    if !(512..=4096).contains(&bytes_per_sector) || !bytes_per_sector.is_power_of_two() {
        return Err(EINVAL);
    }
    if u32::from(bytes_per_sector) < sb.blocksize() {
        return Err(EIO);
    }
    if u32::from(bytes_per_sector) > sb.blocksize()
        && sb.set_blocksize(u32::from(bytes_per_sector)) == 0
    {
        return Err(EIO);
    }

    if boot_sector.fat_size_16 != 0 || boot_sector.fat_size_32 == 0 {
        return Err(EINVAL);
    }
    if boot_sector.root_entry_count != 0 {
        return Err(EINVAL);
    }

    let spc = boot_sector.sectors_per_cluster;
    if spc == 0 || !spc.is_power_of_two() {
        return Err(EINVAL);
    }
    if boot_sector.num_fats == 0 || boot_sector.reserved_sector_count == 0 {
        return Err(EINVAL);
    }
    let media = boot_sector.media_type;
    if media != 0xf0 && media < 0xf8 {
        return Err(EINVAL);
    }

    let fat_start_sector = u64::from(boot_sector.reserved_sector_count);
    let fat_sectors = u64::from(boot_sector.fat_size_32);
    let num_fats = u64::from(boot_sector.num_fats);
    let data_start_sector = fat_start_sector + (fat_sectors * num_fats);
    let cluster_size = u32::from(spc) * u32::from(bytes_per_sector);

    let total_sectors = if boot_sector.total_sectors_16 != 0 {
        u64::from(boot_sector.total_sectors_16)
    } else {
        u64::from(boot_sector.total_sectors_32)
    };
    if total_sectors <= data_start_sector {
        return Err(EINVAL);
    }
    let total_clusters = (total_sectors - data_start_sector) / u64::from(spc);
    let fat_entries = fat_sectors.saturating_mul(u64::from(bytes_per_sector)) / 4;
    if total_clusters == 0 || total_clusters + 2 > fat_entries {
        return Err(EINVAL);
    }
    if total_clusters + 2 > u64::from(fatent::BAD_FAT32) {
        return Err(EINVAL);
    }

    let sb_data = try_box(VfatSbData {
        bdev,
        bytes_per_sector: u32::from(bytes_per_sector),
        sectors_per_cluster: u32::from(boot_sector.sectors_per_cluster),
        fat_start_sector,
        fat_sectors,
        num_fats,
        data_start_sector,
        root_cluster: boot_sector.root_cluster,
        max_cluster: (total_clusters + 2) as u32,
        cluster_size,
        opts,
        ipos: SpinLock::try_new((), 2)?,
        fat_inode: FatInode::new(),
        fat: SleepMutex::try_new(
            FatState {
                free: -1,
                prev_free: 2,
            },
            0,
        )?,
    })?;
    sb.set_data(sb_data)?;
    // SAFETY: `sb.set_data` just installed `VfatSbData` for `sb`.
    let sbi = unsafe { msdos_sb(sb) };
    fat_fill_inodes(sb, sbi).inspect_err(|_| fat_put_data(sb))
}

fn fat_fill_inodes(sb: Sb, sb_data: &VfatSbData) -> ModResult<()> {
    let vi = new_vfat_inode_box(VfatInodeData {
        start_cluster: 0,
        file_size: 0,
        is_dir: false,
        parent_cluster: 0,
        short_name: [b' '; 11],
        clusters: 0,
        crtime: TIMESPEC_ZERO,
        i_pos: 0,
    })?;
    let fat_inode = sb.new_inode(
        sb.alloc_ino(),
        S_IFREG,
        0,
        0,
        0,
        0,
        0,
        TIMESPEC_ZERO,
        Some(vi),
        false,
        true,
    )?;
    sb_data.fat_inode.set(fat_inode);

    read_cluster_chain(sb_data, sb_data.root_cluster)?;
    sb.set_maxbytes(0xffff_ffff);
    fat_read_root(sb, sb_data, sb_data.root_cluster)
}

fn fat_read_root(sb: Sb, sb_data: &VfatSbData, root_cluster: u32) -> ModResult<()> {
    let root_ino = sb.alloc_ino();
    let n = fat_subdirs(sb_data, root_cluster)? + 2;
    let vi = new_vfat_inode_box(VfatInodeData {
        start_cluster: root_cluster,
        file_size: 0,
        is_dir: true,
        parent_cluster: 0,
        short_name: [b' '; 11],
        clusters: 0,
        crtime: TIMESPEC_ZERO,
        i_pos: 0,
    })?;
    let root_inode = sb.new_inode(
        root_ino,
        sb_data.opts.dir_mode(),
        sb_data.opts.uid,
        sb_data.opts.gid,
        0,
        0,
        0,
        TIMESPEC_ZERO,
        Some(vi),
        true,
        true,
    )?;
    let r = root_inode.as_inode();
    r.inc_iversion();
    r.set_nlink(n);
    r.icache_insert(0);
    sb.set_root(root_inode)
}

// --- extern "C" ABI trampolines ---

extern "C" fn cb_fill_super(sb: *const HkSb, opts: *const u8, opts_len: usize) -> i32 {
    // SAFETY: kernel passes valid `sb` and `opts..opts+opts_len`.
    let sb = unsafe { Sb::from_raw(sb) };
    let slice = if opts.is_null() || opts_len == 0 {
        &[]
    } else {
        // SAFETY: kernel passes valid mount options slice.
        unsafe { core::slice::from_raw_parts(opts, opts_len) }
    };
    match vfat_fill_super(sb, slice) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

extern "C" fn cb_put_super(sb: *const HkSb) {
    // SAFETY: kernel passes valid `sb` during unmount.
    fat_put_data(unsafe { Sb::from_raw(sb) });
}

extern "C" fn cb_statfs(sb: *const HkSb, out: *mut HkStatFs) -> i32 {
    // SAFETY: kernel passes valid `sb` and `out`.
    match vfat_statfs(unsafe { Sb::from_raw(sb) }) {
        Ok(st) => {
            // SAFETY: `out` is a valid writable `HkStatFs`.
            unsafe { *out = st };
            0
        }
        Err(e) => e,
    }
}

extern "C" fn cb_remount(sb: *const HkSb, _ro: bool, _opts: *const u8, _opts_len: usize) -> i32 {
    // SAFETY: kernel passes valid `sb`.
    let _ = unsafe { Sb::from_raw(sb) }.sync_filesystem();
    0
}

extern "C" fn cb_write_inode(inode: *const HkInode, _sync: bool) -> i32 {
    // SAFETY: kernel passes valid `inode`.
    match fat_write_inode(unsafe { Inode::from_raw(inode) }) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

extern "C" fn cb_sync_inode_metadata(inode: *const HkInode, _sync: bool) -> i32 {
    // SAFETY: kernel passes valid `inode`.
    match fat_sync_inode_metadata(unsafe { Inode::from_raw(inode) }) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

extern "C" fn cb_evict_inode(inode: *const HkInode) {
    // SAFETY: kernel passes valid `inode`.
    vfat_evict_inode(unsafe { Inode::from_raw(inode) });
}

extern "C" fn cb_get_block(
    inode: *const HkInode,
    iblock: u64,
    bh: *const HkBh,
    create: bool,
) -> i32 {
    // SAFETY: kernel passes valid `inode` and `bh`.
    let r = aops::fat_get_block(
        unsafe { Inode::from_raw(inode) },
        iblock,
        unsafe { MapBh::from_raw(bh) },
        create,
    );
    match r {
        Ok(()) => 0,
        Err(e) => e,
    }
}

extern "C" fn cb_get_block_bmap(inode: *const HkInode, iblock: u64, bh: *const HkBh) -> i32 {
    // SAFETY: kernel passes valid `inode` and `bh`.
    let r = aops::fat_get_block_bmap(unsafe { Inode::from_raw(inode) }, iblock, unsafe {
        MapBh::from_raw(bh)
    });
    match r {
        Ok(()) => 0,
        Err(e) => e,
    }
}

extern "C" fn cb_mmu_private_ptr(inode: *const HkInode) -> *const AtomicU64 {
    // SAFETY: kernel passes valid `inode`; `VfatInode` outlives the borrow.
    let i = unsafe { Inode::from_raw(inode) };
    // SAFETY: vfat inodes always attach `VfatInode`.
    match unsafe { i.data_ref::<VfatInode>() } {
        Some(v) => core::ptr::from_ref(&v.mmu_private),
        None => core::ptr::null(),
    }
}

extern "C" fn cb_write_failed(inode: *const HkInode, to: u64) {
    // SAFETY: kernel passes valid `inode`.
    aops::fat_write_failed(unsafe { Inode::from_raw(inode) }, to);
}

extern "C" fn cb_fsync(file: *const HkFile, start: u64, end: u64, datasync: bool) -> i32 {
    // SAFETY: kernel passes valid `file`.
    match vfat_fsync(unsafe { File::from_raw(file) }, start, end, datasync) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

extern "C" fn cb_lookup(
    dir: *const HkInode,
    name: *const u8,
    len: usize,
    out: *mut HkFound,
) -> i32 {
    // SAFETY: kernel passes valid `dir`, `name..name+len`, and `out`.
    let dir = unsafe { Inode::from_raw(dir) };
    // SAFETY: valid name slice.
    let slice = unsafe { core::slice::from_raw_parts(name, len) };
    match vfat_lookup_neg(dir, slice) {
        Ok(found) => {
            // SAFETY: `out` is writable.
            unsafe { *out = found };
            0
        }
        Err(e) => e,
    }
}

extern "C" fn cb_readdir(file: *const HkFile, ctx: *mut HkDirCtx) -> i32 {
    // SAFETY: kernel passes valid `file` and `ctx`.
    let file = unsafe { File::from_raw(file) };
    // SAFETY: valid `ctx`.
    let mut ctx = unsafe { DirCtx::from_raw(ctx) };
    match vfat_readdir(file, &mut ctx) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

extern "C" fn cb_create(
    dir: *const HkInode,
    name: *const u8,
    len: usize,
    mode: u16,
    err_out: *mut i32,
) -> *mut HkInode {
    // SAFETY: kernel passes valid `dir`, `name`, `err_out`.
    let dir = unsafe { Inode::from_raw(dir) };
    // SAFETY: valid name slice.
    let slice = unsafe { core::slice::from_raw_parts(name, len) };
    match vfat_create(dir, slice, mode) {
        Ok(i) => i.into_raw(),
        Err(e) => {
            if !err_out.is_null() {
                // SAFETY: `err_out` is writable.
                unsafe { *err_out = e };
            }
            core::ptr::null_mut()
        }
    }
}

extern "C" fn cb_mkdir(
    dir: *const HkInode,
    name: *const u8,
    len: usize,
    mode: u16,
    err_out: *mut i32,
) -> *mut HkInode {
    // SAFETY: kernel passes valid `dir`, `name`, `err_out`.
    let dir = unsafe { Inode::from_raw(dir) };
    // SAFETY: valid name slice.
    let slice = unsafe { core::slice::from_raw_parts(name, len) };
    match vfat_mkdir(dir, slice, mode) {
        Ok(i) => i.into_raw(),
        Err(e) => {
            if !err_out.is_null() {
                // SAFETY: `err_out` is writable.
                unsafe { *err_out = e };
            }
            core::ptr::null_mut()
        }
    }
}

extern "C" fn cb_unlink(
    dir: *const HkInode,
    name: *const u8,
    len: usize,
    d: *const HkDentry,
) -> i32 {
    // SAFETY: kernel passes valid `dir`, `name`, `d`.
    let dir = unsafe { Inode::from_raw(dir) };
    // SAFETY: valid name slice.
    let slice = unsafe { core::slice::from_raw_parts(name, len) };
    // SAFETY: valid dentry.
    let d = unsafe { Dentry::from_raw(d) };
    match vfat_unlink(dir, slice, d) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

extern "C" fn cb_rmdir(
    dir: *const HkInode,
    name: *const u8,
    len: usize,
    d: *const HkDentry,
) -> i32 {
    // SAFETY: kernel passes valid `dir`, `name`, `d`.
    let dir = unsafe { Inode::from_raw(dir) };
    // SAFETY: valid name slice.
    let slice = unsafe { core::slice::from_raw_parts(name, len) };
    // SAFETY: valid dentry.
    let d = unsafe { Dentry::from_raw(d) };
    match vfat_rmdir(dir, slice, d) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

extern "C" fn cb_rename(
    old_dir: *const HkInode,
    old_name: *const u8,
    old_len: usize,
    new_dir: *const HkInode,
    new_name: *const u8,
    new_len: usize,
    flags: u32,
) -> i32 {
    // SAFETY: kernel passes valid directories and name slices.
    let old_dir = unsafe { Inode::from_raw(old_dir) };
    // SAFETY: valid name slice.
    let old_slice = unsafe { core::slice::from_raw_parts(old_name, old_len) };
    // SAFETY: valid dir.
    let new_dir = unsafe { Inode::from_raw(new_dir) };
    // SAFETY: valid name slice.
    let new_slice = unsafe { core::slice::from_raw_parts(new_name, new_len) };
    match vfat_rename(old_dir, old_slice, new_dir, new_slice, flags) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

extern "C" fn cb_truncate(inode: *const HkInode, len: u64) -> i32 {
    // SAFETY: kernel passes valid `inode`.
    match vfat_truncate(unsafe { Inode::from_raw(inode) }, len) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

extern "C" fn cb_fallocate(inode: *const HkInode, mode: i32, offset: u64, len: u64) -> i32 {
    // SAFETY: kernel passes valid `inode`.
    match vfat_fallocate(unsafe { Inode::from_raw(inode) }, mode, offset, len) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

extern "C" fn cb_update_time(inode: *const HkInode, what: u32, now: Timespec) {
    // SAFETY: kernel passes valid `inode`.
    vfat_update_time(unsafe { Inode::from_raw(inode) }, what, now);
}

extern "C" fn cb_setattr(
    inode: *const HkInode,
    has_a: bool,
    a: Timespec,
    has_m: bool,
    m: Timespec,
    has_c: bool,
    c: Timespec,
) {
    // SAFETY: kernel passes valid `inode`.
    vfat_setattr(
        unsafe { Inode::from_raw(inode) },
        has_a.then_some(a),
        has_m.then_some(m),
        has_c.then_some(c),
    );
}

extern "C" fn cb_getattr(inode: *const HkInode, out: *mut HkInodeAttr) {
    // SAFETY: kernel passes valid `inode` and `out`.
    let attr = vfat_getattr(unsafe { Inode::from_raw(inode) });
    // SAFETY: `out` is writable.
    unsafe { *out = attr };
}

static VFAT_OPS: HkFsOps = {
    let mut o = HkFsOps::new(
        c"vfat".as_ptr().cast::<u8>(),
        FS_REQUIRES_DEV,
        cb_fill_super,
    );
    o.maps_cache = 1;
    o.use_cont_write = 1;
    o.can_odirect = 1;
    o.max_file_size = u32::MAX as u64;
    o.put_super = Some(cb_put_super);
    o.statfs = Some(cb_statfs);
    o.remount = Some(cb_remount);
    o.write_inode = Some(cb_write_inode);
    o.sync_inode_metadata = Some(cb_sync_inode_metadata);
    o.evict_inode = Some(cb_evict_inode);
    o.get_block = Some(cb_get_block);
    o.get_block_bmap = Some(cb_get_block_bmap);
    o.mmu_private_ptr = Some(cb_mmu_private_ptr);
    o.write_failed = Some(cb_write_failed);
    o.fsync = Some(cb_fsync);
    o.lookup = Some(cb_lookup);
    o.readdir = Some(cb_readdir);
    o.create = Some(cb_create);
    o.mkdir = Some(cb_mkdir);
    o.unlink = Some(cb_unlink);
    o.rmdir = Some(cb_rmdir);
    o.rename = Some(cb_rename);
    o.truncate = Some(cb_truncate);
    o.fallocate = Some(cb_fallocate);
    o.update_time = Some(cb_update_time);
    o.setattr = Some(cb_setattr);
    o.getattr = Some(cb_getattr);
    o.d_ops = HkDentryOps {
        d_hash: Some(vfat_d_hash),
        d_compare: Some(vfat_d_compare),
        d_revalidate: Some(vfat_d_revalidate),
    };
    o
};

static FS_HANDLE: AtomicPtr<hk_mod::abi::HkFsHandle> = AtomicPtr::new(core::ptr::null_mut());

extern "C" fn vfat_init() -> i32 {
    match FsHandle::register(&VFAT_OPS) {
        Ok(h) => {
            let raw = core::mem::ManuallyDrop::new(h);
            // SAFETY: store the registered handle pointer atomically for `vfat_exit`.
            let ptr: *mut hk_mod::abi::HkFsHandle = unsafe { core::mem::transmute_copy(&*raw) };
            FS_HANDLE.store(ptr, Ordering::Release);
            0
        }
        Err(e) => e,
    }
}

extern "C" fn vfat_exit() {
    let ptr = FS_HANDLE.swap(core::ptr::null_mut(), Ordering::AcqRel);
    if !ptr.is_null() {
        // SAFETY: `ptr` came from `hk_register_fs` in `vfat_init`.
        let _ = unsafe { hk_mod::abi::hk_unregister_fs(ptr) };
    }
}

define_module! {
    name: "vfat",
    license: "MIT",
    description: "Loadable FAT32/VFAT filesystem module",
    alias: "fs-vfat",
    init: vfat_init,
    exit: Some(vfat_exit),
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// The clusters a chain walk yields over the FAT `fat` (index =
    /// cluster), then whether it ended in EIO
    fn walk(fat: &[u32], start: u32) -> (Vec<u32>, bool) {
        let mut got = Vec::new();
        let max = fat.len() as u32;
        for c in Chain::with(|c| Ok(fat[c as usize]), max, 4096, start) {
            match c {
                Ok(c) => got.push(c),
                Err(_) => return (got, true),
            }
        }
        (got, false)
    }

    /// Linux fat_get_cluster: a chain ends at an end-of-chain mark; one
    /// that reaches a free, reserved or out-of-range cluster, or loops,
    /// is EIO (never a quiet end, which would let a later allocation
    /// cross-link the free cluster)
    #[test]
    fn chain_walk() {
        const EOC: u32 = 0x0FFF_FFFF;
        assert_eq!(walk(&[0, 0, 3, 4, EOC], 2), (vec![2, 3, 4], false));
        assert_eq!(walk(&[0, 0, EOC], 0), (vec![], false));
        // 3's entry is free (0) mid-chain: EIO after 3
        assert_eq!(walk(&[0, 0, 3, 0, 0], 2), (vec![2, 3], true));
        assert_eq!(walk(&[0, 0, 0, 0], 2), (vec![2], true));
        assert_eq!(walk(&[0, 0, 1, 0], 2), (vec![2], true));
        assert_eq!(walk(&[0, 0, 9, 0], 2), (vec![2], true));
        assert_eq!(walk(&[0, 0, fatent::BAD_FAT32, 0], 2), (vec![2], true));
        // A loop: EIO once more clusters than the FAT has were walked
        assert!(walk(&[0, 0, 3, 2], 2).1);
        // A bad start
        assert_eq!(walk(&[0, 0, EOC], 1), (vec![], true));
    }

    /// Short names never start with a space; a base of only dots and
    /// spaces before the last dot makes the whole name the base (Linux
    /// vfat_create_shortname)
    #[test]
    fn short_names() {
        let g = |n: &str| generate_short_name(n, &[]);
        assert_eq!(g("a.b"), Some(*b"A       B  "));
        assert_eq!(g("  .txt"), Some(*b"TXT        "));
        assert_eq!(g("...test"), Some(*b"TEST       "));
        assert_eq!(g(".bashrc"), Some(*b"BASHRC     "));
        assert_eq!(g(" "), None);
        assert_eq!(g("..."), None);
        let taken = [*b"A       B  "];
        assert_eq!(generate_short_name("a.b", &taken), Some(*b"A~1     B  "));
    }

    /// The names of `entries` read back as the directory reader does
    fn read_back(entries: &[VfatLfnEntry]) -> String {
        let mut parts: Vec<(u8, Vec<u16>)> = entries
            .iter()
            .map(|e| (e.order & 0x3f, lfn_entry_chars(e)))
            .collect();
        lfn_name(&mut parts)
    }

    /// LFN entries: highest order first with 0x40 on it, every one
    /// carrying the short name's checksum; a name filling its last
    /// entry exactly has no terminator (Linux xlate_to_uni); a
    /// surrogate pair may span two entries
    #[test]
    fn long_name_entries() {
        let short = *b"LONGFI~1TXT";
        let sum = short_name_checksum(&short);
        let e = create_lfn_entries("a.txt", &short);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].order, 0x41);
        let n1 = e[0].name1;
        assert_eq!(n1, [0x61, 0x2e, 0x74, 0x78, 0x74]);
        let n2 = e[0].name2;
        assert_eq!(n2, [0, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff]);
        let thirteen = "abcdefghijklm";
        let e = create_lfn_entries(thirteen, &short);
        assert_eq!(e.len(), 1);
        let n3 = e[0].name3;
        assert_eq!(n3, [0x6c, 0x6d]);
        assert_eq!(read_back(&e), thirteen);
        let long = "a name that needs three entries.txt";
        let e = create_lfn_entries(long, &short);
        assert_eq!(e.len(), 3);
        assert_eq!(e.iter().map(|x| x.order).collect::<Vec<_>>(), [0x43, 2, 1]);
        assert!(e.iter().all(|x| x.checksum == sum));
        assert_eq!(read_back(&e), long);
        // U+1F600 is a pair at units 12 and 13: split between entries
        let pair = "abcdefghijkl\u{1F600}x";
        assert_eq!(read_back(&create_lfn_entries(pair, &short)), pair);
    }

    /// The short-name checksum (Microsoft FAT spec, Linux fat_checksum):
    /// both forms agree
    #[test]
    fn checksums() {
        let s = *b"README  TXT";
        assert_eq!(short_name_checksum(&s), 0x73);
        let (n, e) = s.split_at(8);
        assert_eq!(
            lfn_checksum(n.try_into().unwrap(), e.try_into().unwrap()),
            0x73
        );
    }

    /// 8.3 names as text: the dot only with an extension, 0x05 is 0xE5
    #[test]
    fn short_name_text() {
        assert_eq!(short_name_to_string(b"README  ", b"TXT"), "README.TXT");
        assert_eq!(short_name_to_string(b"MAKEFILE", b"   "), "MAKEFILE");
        assert_eq!(short_name_to_string(b"\x05BC     ", b"   "), "\u{e5}BC");
    }

    /// cp437 and iso8859-1 both ways; what a charset lacks is '?'
    #[test]
    fn charsets() {
        assert_eq!(Charset::Cp437.to_bytes("\u{e9}t\u{e9}"), [0x82, b't', 0x82]);
        assert_eq!(
            Charset::Cp437.to_text(&[0x82, 0xe1]).unwrap(),
            "\u{e9}\u{df}"
        );
        assert_eq!(Charset::Latin1.to_bytes("\u{e9}\u{20ac}"), [0xe9, b'?']);
        assert_eq!(Charset::Latin1.to_text(&[0xe9]).unwrap(), "\u{e9}");
        assert!(Charset::Utf8.to_text(&[0xff]).is_none());
        for b in 0x80..=0xffu8 {
            let t = Charset::Cp437.to_text(&[b]).unwrap();
            assert_eq!(Charset::Cp437.to_bytes(&t), [b]);
        }
    }
}
