//! On-disk ext4 data structures, feature flags, and safe little-endian parsers
//! (Linux `fs/ext4/ext4.h`).

use alloc::vec::Vec;

use hk_mod::abi::HkTimespec;
use hk_mod::err::{EFSCORRUPTED, EINVAL, EIO, EOPNOTSUPP, ModResult};

use crate::crc32c;

pub const EXT4_SUPER_MAGIC: i64 = 0xef53;
pub const EXT4_ROOT_INO: u32 = 2;
#[allow(dead_code)]
pub const EXT4_JOURNAL_INO: u32 = 8;

/// Compatible feature flags (`s_feature_compat`).
#[allow(dead_code)]
pub mod compat {
    pub const HAS_JOURNAL: u32 = 0x0004;
    pub const EXT_ATTR: u32 = 0x0008;
    pub const RESIZE_INODE: u32 = 0x0010;
    pub const DIR_INDEX: u32 = 0x0020;
    pub const SPARSE_SUPER2: u32 = 0x0200;
    pub const FAST_COMMIT: u32 = 0x0400;
    pub const STABLE_INODES: u32 = 0x0800;
    pub const ORPHAN_FILE: u32 = 0x1000;
}

/// Incompatible feature flags (`s_feature_incompat`).
#[allow(dead_code)]
pub mod incompat {
    pub const COMPRESSION: u32 = 0x0001;
    pub const FILETYPE: u32 = 0x0002;
    pub const RECOVER: u32 = 0x0004;
    pub const JOURNAL_DEV: u32 = 0x0008;
    pub const META_BG: u32 = 0x0010;
    pub const EXTENTS: u32 = 0x0040;
    pub const BIT64: u32 = 0x0080;
    pub const MMP: u32 = 0x0100;
    pub const FLEX_BG: u32 = 0x0200;
    pub const EA_INODE: u32 = 0x0400;
    pub const DIRDATA: u32 = 0x1000;
    pub const CSUM_SEED: u32 = 0x2000;
    pub const LARGEDIR: u32 = 0x4000;
    pub const INLINE_DATA: u32 = 0x8000;
    pub const ENCRYPT: u32 = 0x1_0000;
    pub const CASEFOLD: u32 = 0x2_0000;

    /// Incompat features supported for read-only mounting.
    pub const SUPP_RO: u32 = FILETYPE
        | RECOVER
        | META_BG
        | EXTENTS
        | BIT64
        | FLEX_BG
        | CSUM_SEED
        | LARGEDIR
        | INLINE_DATA;
}

/// Read-only compatible feature flags (`s_feature_ro_compat`).
#[allow(dead_code)]
pub mod ro_compat {
    pub const SPARSE_SUPER: u32 = 0x0001;
    pub const LARGE_FILE: u32 = 0x0002;
    pub const BTREE_DIR: u32 = 0x0004;
    pub const HUGE_FILE: u32 = 0x0008;
    pub const GDT_CSUM: u32 = 0x0010;
    pub const DIR_NLINK: u32 = 0x0020;
    pub const EXTRA_ISIZE: u32 = 0x0040;
    pub const METADATA_CSUM: u32 = 0x0400;
    pub const READONLY: u32 = 0x1000;
    pub const PROJECT: u32 = 0x2000;
    pub const ORPHAN_PRESENT: u32 = 0x1_0000;

    /// RO-compat features safe for read-write mounting (reject unknown RO-compat bits on RW).
    pub const SUPP_RW: u32 = SPARSE_SUPER
        | LARGE_FILE
        | BTREE_DIR
        | HUGE_FILE
        | GDT_CSUM
        | DIR_NLINK
        | EXTRA_ISIZE
        | METADATA_CSUM
        | PROJECT
        | ORPHAN_PRESENT;
}

/// Block group descriptor flags (`bg_flags`).
#[allow(dead_code)]
pub mod bg_flags {
    pub const INODE_UNINIT: u16 = 0x0001;
    pub const BLOCK_UNINIT: u16 = 0x0002;
    pub const INODE_ZEROED: u16 = 0x0004;
}

/// Inode flags (`i_flags`).
#[allow(dead_code)]
pub mod iflags {
    pub const IMMUTABLE: u32 = 0x0000_0010;
    pub const APPEND: u32 = 0x0000_0020;
    pub const INDEX: u32 = 0x0000_1000;
    pub const HUGE_FILE: u32 = 0x0004_0000;
    pub const EXTENTS: u32 = 0x0008_0000;
    pub const INLINE_DATA: u32 = 0x1000_0000;
}

/// Directory entry `file_type` values (`EXT4_FT_*`).
#[allow(dead_code)]
pub mod ft {
    pub const UNKNOWN: u8 = 0;
    pub const REG_FILE: u8 = 1;
    pub const DIR: u8 = 2;
    pub const CHRDEV: u8 = 3;
    pub const BLKDEV: u8 = 4;
    pub const FIFO: u8 = 5;
    pub const SOCK: u8 = 6;
    pub const SYMLINK: u8 = 7;
    /// Sentinel used for `ext4_dir_entry_tail` (`metadata_csum`).
    pub const DIR_CSUM: u8 = 0xde;

    /// Convert ext4 `file_type` to Linux `DT_*` dirent d_type.
    pub fn to_dt(ft: u8) -> u8 {
        match ft {
            REG_FILE => 8, // DT_REG
            DIR => 4,      // DT_DIR
            CHRDEV => 2,   // DT_CHR
            BLKDEV => 6,   // DT_BLK
            FIFO => 1,     // DT_FIFO
            SOCK => 12,    // DT_SOCK
            SYMLINK => 10, // DT_LNK
            _ => 0,        // DT_UNKNOWN
        }
    }

    /// Convert POSIX `S_IFMT` mode bits to ext4 `EXT4_FT_*`.
    pub fn from_mode(mode: u16) -> u8 {
        match mode & 0xf000 {
            0x8000 => REG_FILE,
            0x4000 => DIR,
            0x2000 => CHRDEV,
            0x6000 => BLKDEV,
            0x1000 => FIFO,
            0xc000 => SOCK,
            0xa000 => SYMLINK,
            _ => UNKNOWN,
        }
    }
}

#[inline]
pub fn put_le16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

#[inline]
pub fn put_le32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

#[inline]
pub fn le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline]
pub fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[allow(dead_code)]
#[inline]
pub fn le64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

/// Parsed ext4 on-disk superblock (`struct ext4_super_block`, 1024 bytes at byte offset 1024).
#[derive(Clone, Debug)]
pub struct SuperBlockDisk {
    pub inodes_count: u32,
    pub blocks_count: u64,
    pub r_blocks_count: u64,
    pub free_blocks_count: u64,
    pub free_inodes_count: u32,
    pub first_data_block: u32,
    pub log_block_size: u32,
    pub block_size: u32,
    pub blocks_per_group: u32,
    pub clusters_per_group: u32,
    pub inodes_per_group: u32,
    pub rev_level: u32,
    pub first_ino: u32,
    pub inode_size: u16,
    pub feature_compat: u32,
    pub feature_incompat: u32,
    pub feature_ro_compat: u32,
    pub uuid: [u8; 16],
    pub journal_inum: u32,
    pub last_orphan: u32,
    pub orphan_file_inum: u32,
    pub hash_seed: [u32; 4],
    pub def_hash_version: u8,
    pub desc_size: u16,
    pub reserved_gdt_blocks: u16,
    pub first_meta_bg: u32,
    pub log_groups_per_flex: u8,
    pub csum_seed: u32,
    pub groups_count: u64,
    pub raw: Vec<u8>,
}

impl SuperBlockDisk {
    pub fn parse(raw: &[u8]) -> ModResult<Self> {
        if raw.len() < 1024 {
            return Err(EIO);
        }
        let raw = &raw[..1024];
        let magic = le16(raw, 0x38);
        if i64::from(magic) != EXT4_SUPER_MAGIC {
            return Err(EINVAL);
        }
        let log_block_size = le32(raw, 0x18);
        if log_block_size > 6 {
            return Err(EINVAL);
        }
        let block_size = 1024u32.checked_shl(log_block_size).ok_or(EINVAL)?;
        // hk page cache is 4 KiB; reject block sizes > PAGE_SIZE (4096).
        if !(1024..=4096).contains(&block_size) {
            return Err(EOPNOTSUPP);
        }

        let rev_level = le32(raw, 0x4c);
        let (feature_compat, feature_incompat, feature_ro_compat, inode_size, first_ino) =
            if rev_level >= 1 {
                (
                    le32(raw, 0x5c),
                    le32(raw, 0x60),
                    le32(raw, 0x64),
                    le16(raw, 0x58),
                    le32(raw, 0x54),
                )
            } else {
                (0, 0, 0, 128, 11)
            };

        if feature_incompat & incompat::JOURNAL_DEV != 0 {
            return Err(EINVAL);
        }
        if feature_incompat & !incompat::SUPP_RO != 0 {
            return Err(EOPNOTSUPP);
        }

        let is_64bit = feature_incompat & incompat::BIT64 != 0;
        let has_metadata_csum = feature_ro_compat & ro_compat::METADATA_CSUM != 0;

        if has_metadata_csum {
            let csum_type = raw[0x175];
            if csum_type != 1 {
                return Err(EFSCORRUPTED);
            }
            let stored = le32(raw, 0x3fc);
            let calc = crc32c::superblock_csum(raw);
            if stored != calc {
                return Err(EFSCORRUPTED);
            }
        }

        if inode_size < 128 || !inode_size.is_power_of_two() || u32::from(inode_size) > block_size {
            return Err(EFSCORRUPTED);
        }

        let blocks_lo = u64::from(le32(raw, 0x04));
        let blocks_hi = if is_64bit {
            u64::from(le32(raw, 0x150))
        } else {
            0
        };
        let blocks_count = blocks_lo | (blocks_hi << 32);

        let r_blocks_lo = u64::from(le32(raw, 0x08));
        let r_blocks_hi = if is_64bit {
            u64::from(le32(raw, 0x154))
        } else {
            0
        };
        let r_blocks_count = r_blocks_lo | (r_blocks_hi << 32);

        let free_blocks_lo = u64::from(le32(raw, 0x0c));
        let free_blocks_hi = if is_64bit {
            u64::from(le32(raw, 0x158))
        } else {
            0
        };
        let free_blocks_count = free_blocks_lo | (free_blocks_hi << 32);

        let inodes_count = le32(raw, 0x00);
        let free_inodes_count = le32(raw, 0x10);
        let first_data_block = le32(raw, 0x14);
        let blocks_per_group = le32(raw, 0x20);
        let clusters_per_group = le32(raw, 0x24);
        let inodes_per_group = le32(raw, 0x28);

        let max_bits = block_size.saturating_mul(8);
        if blocks_count == 0
            || blocks_per_group == 0
            || blocks_per_group > max_bits
            || inodes_per_group == 0
            || inodes_per_group > max_bits
            || inodes_count == 0
            || u64::from(first_data_block) >= blocks_count
        {
            return Err(EFSCORRUPTED);
        }

        let raw_desc_size = le16(raw, 0xfe);
        let desc_size = if is_64bit {
            if raw_desc_size < 64
                || !raw_desc_size.is_power_of_two()
                || u32::from(raw_desc_size) > block_size
            {
                return Err(EFSCORRUPTED);
            }
            raw_desc_size
        } else if raw_desc_size == 0 || raw_desc_size == 32 {
            32
        } else {
            return Err(EFSCORRUPTED);
        };

        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&raw[0x68..0x78]);
        let csum_seed = if feature_incompat & incompat::CSUM_SEED != 0 {
            le32(raw, 0x270)
        } else {
            crc32c::uuid_seed(&uuid)
        };

        let hash_seed = [
            le32(raw, 0xec),
            le32(raw, 0xf0),
            le32(raw, 0xf4),
            le32(raw, 0xf8),
        ];
        let def_hash_version = raw[0xfc];
        let journal_inum = le32(raw, 0xe0);
        let last_orphan = le32(raw, 0xe8);
        let orphan_file_inum = le32(raw, 0x28c);
        let reserved_gdt_blocks = le16(raw, 0xce);
        let first_meta_bg = le32(raw, 0x104);
        let log_groups_per_flex = raw[0x174];

        let data_blocks = blocks_count - u64::from(first_data_block);
        let groups_count = data_blocks.div_ceil(u64::from(blocks_per_group));
        if u64::from(inodes_count) > groups_count.saturating_mul(u64::from(inodes_per_group)) {
            return Err(EFSCORRUPTED);
        }

        Ok(Self {
            inodes_count,
            blocks_count,
            r_blocks_count,
            free_blocks_count,
            free_inodes_count,
            first_data_block,
            log_block_size,
            block_size,
            blocks_per_group,
            clusters_per_group,
            inodes_per_group,
            rev_level,
            first_ino,
            inode_size,
            feature_compat,
            feature_incompat,
            feature_ro_compat,
            uuid,
            journal_inum,
            last_orphan,
            orphan_file_inum,
            hash_seed,
            def_hash_version,
            desc_size,
            reserved_gdt_blocks,
            first_meta_bg,
            log_groups_per_flex,
            csum_seed,
            groups_count,
            raw: hk_mod::try_to_vec(raw)?,
        })
    }

    /// Encode mutable superblock fields (`free_blocks_count`, `free_inodes_count`,
    /// `last_orphan`, `feature_ro_compat`, `s_wtime`, `s_state`, `s_checksum`) into `self.raw`.
    pub fn encode(&mut self, wtime: u32, clean: bool) -> &[u8] {
        put_le32(&mut self.raw, 0x0c, self.free_blocks_count as u32);
        if self.has_64bit() {
            put_le32(&mut self.raw, 0x158, (self.free_blocks_count >> 32) as u32);
        }
        put_le32(&mut self.raw, 0x10, self.free_inodes_count);
        put_le32(&mut self.raw, 0x30, wtime);
        put_le16(&mut self.raw, 0x3a, if clean { 1 } else { 0 });
        if self.has_journal() {
            if clean {
                self.feature_incompat &= !incompat::RECOVER;
            } else {
                self.feature_incompat |= incompat::RECOVER;
            }
            put_le32(&mut self.raw, 0x60, self.feature_incompat);
        }
        put_le32(&mut self.raw, 0x64, self.feature_ro_compat);
        put_le32(&mut self.raw, 0xe8, self.last_orphan);
        if self.has_metadata_csum() {
            let c = crc32c::superblock_csum(&self.raw);
            put_le32(&mut self.raw, 0x3fc, c);
        }
        &self.raw
    }

    #[inline]
    pub fn has_journal(&self) -> bool {
        self.feature_compat & compat::HAS_JOURNAL != 0 && self.journal_inum != 0
    }

    #[inline]
    pub fn has_metadata_csum(&self) -> bool {
        self.feature_ro_compat & ro_compat::METADATA_CSUM != 0
    }

    #[inline]
    pub fn has_64bit(&self) -> bool {
        self.feature_incompat & incompat::BIT64 != 0
    }

    #[inline]
    pub fn has_filetype(&self) -> bool {
        self.feature_incompat & incompat::FILETYPE != 0
    }

    #[inline]
    pub fn has_meta_bg(&self) -> bool {
        self.feature_incompat & incompat::META_BG != 0
    }

    #[inline]
    pub fn has_huge_file(&self) -> bool {
        self.feature_ro_compat & ro_compat::HUGE_FILE != 0
    }

    /// Disk block number holding group `group`'s descriptor (supports `META_BG`).
    pub fn group_desc_block(&self, group: u64) -> (u64, usize) {
        let desc_per_block = u64::from(self.block_size) / u64::from(self.desc_size);
        let desc_block = group / desc_per_block;
        let idx = (group % desc_per_block) as usize;
        let off = idx * usize::from(self.desc_size);

        if !self.has_meta_bg() || desc_block < u64::from(self.first_meta_bg) {
            let first_gdt = if self.block_size == 1024 { 2 } else { 1 };
            (first_gdt + desc_block, off)
        } else {
            let meta_bg = desc_block;
            let first_group = meta_bg * desc_per_block;
            let mut blk =
                u64::from(self.first_data_block) + first_group * u64::from(self.blocks_per_group);
            if has_superblock_backup(self, first_group) {
                blk += 1;
            }
            (blk, off)
        }
    }
}

/// Whether `group` carries a superblock backup (Linux `ext4_bg_has_super`).
pub fn has_superblock_backup(sb: &SuperBlockDisk, group: u64) -> bool {
    if group == 0 {
        return true;
    }
    if sb.feature_compat & compat::SPARSE_SUPER2 != 0 {
        return false;
    }
    if sb.feature_ro_compat & ro_compat::SPARSE_SUPER == 0 {
        return true;
    }
    if group <= 1 {
        return true;
    }
    is_power_of(group, 3) || is_power_of(group, 5) || is_power_of(group, 7)
}

fn is_power_of(mut n: u64, base: u64) -> bool {
    while n > 1 {
        if !n.is_multiple_of(base) {
            return false;
        }
        n /= base;
    }
    n == 1
}

/// Parsed block group descriptor (`struct ext4_group_desc`).
#[derive(Clone, Copy, Debug)]
pub struct GroupDesc {
    pub block_bitmap: u64,
    pub inode_bitmap: u64,
    pub inode_table: u64,
    pub free_blocks_count: u32,
    pub free_inodes_count: u32,
    pub used_dirs_count: u32,
    pub flags: u16,
    pub itable_unused: u32,
    pub block_bitmap_csum: u32,
    pub inode_bitmap_csum: u32,
    pub checksum: u16,
    pub raw: [u8; 64],
}

impl GroupDesc {
    pub fn parse(sb: &SuperBlockDisk, group: u32, raw: &[u8]) -> ModResult<Self> {
        let dsz = usize::from(sb.desc_size);
        if raw.len() < dsz || !(32..=64).contains(&dsz) {
            return Err(EIO);
        }
        let d = &raw[..dsz];
        let stored_csum = le16(d, 0x1e);
        if sb.has_metadata_csum() {
            let calc = crc32c::group_desc_csum(sb.csum_seed, group, d);
            if stored_csum != calc {
                return Err(EFSCORRUPTED);
            }
        }
        let is_64 = sb.has_64bit() && dsz >= 64;
        let block_bitmap = u64::from(le32(d, 0x00))
            | if is_64 {
                u64::from(le32(d, 0x20)) << 32
            } else {
                0
            };
        let inode_bitmap = u64::from(le32(d, 0x04))
            | if is_64 {
                u64::from(le32(d, 0x24)) << 32
            } else {
                0
            };
        let inode_table = u64::from(le32(d, 0x08))
            | if is_64 {
                u64::from(le32(d, 0x28)) << 32
            } else {
                0
            };
        let free_blocks_count = u32::from(le16(d, 0x0c))
            | if is_64 {
                u32::from(le16(d, 0x2c)) << 16
            } else {
                0
            };
        let free_inodes_count = u32::from(le16(d, 0x0e))
            | if is_64 {
                u32::from(le16(d, 0x2e)) << 16
            } else {
                0
            };
        let used_dirs_count = u32::from(le16(d, 0x10))
            | if is_64 {
                u32::from(le16(d, 0x30)) << 16
            } else {
                0
            };
        let flags = le16(d, 0x12);
        let block_bitmap_csum = u32::from(le16(d, 0x18))
            | if is_64 {
                u32::from(le16(d, 0x38)) << 16
            } else {
                0
            };
        let inode_bitmap_csum = u32::from(le16(d, 0x1a))
            | if is_64 {
                u32::from(le16(d, 0x3a)) << 16
            } else {
                0
            };
        let itable_unused = u32::from(le16(d, 0x1c))
            | if is_64 {
                u32::from(le16(d, 0x32)) << 16
            } else {
                0
            };
        if block_bitmap >= sb.blocks_count
            || inode_bitmap >= sb.blocks_count
            || inode_table >= sb.blocks_count
        {
            return Err(EFSCORRUPTED);
        }
        let mut raw_buf = [0u8; 64];
        raw_buf[..dsz].copy_from_slice(d);
        Ok(Self {
            block_bitmap,
            inode_bitmap,
            inode_table,
            free_blocks_count,
            free_inodes_count,
            used_dirs_count,
            flags,
            itable_unused,
            block_bitmap_csum,
            inode_bitmap_csum,
            checksum: stored_csum,
            raw: raw_buf,
        })
    }

    /// Encode mutable group descriptor fields and recompute `bg_checksum`.
    pub fn encode(&mut self, sb: &SuperBlockDisk, group: u32) -> &[u8] {
        let dsz = usize::from(sb.desc_size);
        let is_64 = sb.has_64bit() && dsz >= 64;
        put_le16(&mut self.raw, 0x0c, self.free_blocks_count as u16);
        put_le16(&mut self.raw, 0x0e, self.free_inodes_count as u16);
        put_le16(&mut self.raw, 0x10, self.used_dirs_count as u16);
        put_le16(&mut self.raw, 0x12, self.flags);
        put_le16(&mut self.raw, 0x18, self.block_bitmap_csum as u16);
        put_le16(&mut self.raw, 0x1a, self.inode_bitmap_csum as u16);
        put_le16(&mut self.raw, 0x1c, self.itable_unused as u16);
        if is_64 {
            put_le16(&mut self.raw, 0x2c, (self.free_blocks_count >> 16) as u16);
            put_le16(&mut self.raw, 0x2e, (self.free_inodes_count >> 16) as u16);
            put_le16(&mut self.raw, 0x30, (self.used_dirs_count >> 16) as u16);
            put_le16(&mut self.raw, 0x32, (self.itable_unused >> 16) as u16);
            put_le16(&mut self.raw, 0x38, (self.block_bitmap_csum >> 16) as u16);
            put_le16(&mut self.raw, 0x3a, (self.inode_bitmap_csum >> 16) as u16);
        }
        if sb.has_metadata_csum() {
            let c = crc32c::group_desc_csum(sb.csum_seed, group, &self.raw[..dsz]);
            self.checksum = c;
            put_le16(&mut self.raw, 0x1e, c);
        }
        &self.raw[..dsz]
    }
}

/// Parsed ext4 on-disk inode (`struct ext4_inode`).
#[derive(Clone, Debug)]
pub struct InodeDisk {
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub nlink: u32,
    pub blocks_512: u64,
    pub flags: u32,
    pub generation: u32,
    pub file_acl: u64,
    pub atime: HkTimespec,
    pub mtime: HkTimespec,
    pub ctime: HkTimespec,
    pub dtime: u32,
    pub rdev: u64,
    pub extra_isize: u16,
    pub i_block: [u8; 60],
}

/// Encode ext4 extended timestamp (`ext4_encode_extra_time`).
pub fn encode_extra_time(ts: HkTimespec) -> (u32, u32) {
    let lo = ts.sec as u32;
    let epoch = ((ts.sec - i64::from(lo as i32)) >> 32) & 3;
    let nsec = (ts.nsec.clamp(0, 999_999_999) as u32) << 2;
    (lo, (epoch as u32) | nsec)
}

/// Encode a Linux user `dev_t` into `i_block[0..8]` for CHRDEV/BLKDEV inodes.
pub fn encode_rdev(rdev: u64, i_block: &mut [u8; 60]) {
    let maj = (((rdev >> 32) & 0xffff_f000) | ((rdev >> 8) & 0x0000_0fff)) as u32;
    let min = (((rdev >> 12) & 0xffff_ff00) | (rdev & 0x0000_00ff)) as u32;
    i_block[..8].fill(0);
    if maj < 256 && min < 256 {
        put_le32(i_block, 0, (maj << 8) | min);
    } else {
        let enc = (min & 0xff) | ((maj & 0xfff) << 8) | ((min & 0xfff00) << 12);
        put_le32(i_block, 4, enc);
    }
}

/// Decode ext4 extended timestamp (`ext4_decode_extra_time`).
pub fn decode_extra_time(sec32: u32, extra: Option<u32>) -> HkTimespec {
    let base = i64::from(sec32 as i32);
    let Some(ex) = extra else {
        return HkTimespec { sec: base, nsec: 0 };
    };
    let epoch = i64::from(ex & 3);
    let sec = base + (epoch << 32);
    let nsec = i64::from((ex >> 2).min(999_999_999));
    HkTimespec { sec, nsec }
}

/// Decode Linux old (16-bit) or new (32-bit) device number stored in `i_block[0..8]`
/// for character/block device inodes (`ext4_iget`).
fn decode_rdev(i_block: &[u8; 60]) -> u64 {
    let w0 = le32(i_block, 0);
    let w1 = le32(i_block, 4);
    let (maj, min) = if w0 != 0 {
        // old_decode_dev: 8-bit major, 8-bit minor
        ((w0 >> 8) & 0xff, w0 & 0xff)
    } else {
        // new_decode_dev: bits 8..20 major, bits 0..8 | (bits 20..32 << 8) minor
        ((w1 >> 8) & 0xfff, (w1 & 0xff) | ((w1 >> 12) & 0xfff00))
    };
    // Encode to Linux user dev_t (makedev).
    let maj = u64::from(maj);
    let min = u64::from(min);
    ((maj & 0xffff_f000) << 32)
        | ((maj & 0x0000_0fff) << 8)
        | ((min & 0xffff_ff00) << 12)
        | (min & 0x0000_00ff)
}

impl InodeDisk {
    pub fn parse(sb: &SuperBlockDisk, ino: u32, raw: &[u8]) -> ModResult<Self> {
        let isz = usize::from(sb.inode_size);
        if raw.len() < isz || isz < 128 {
            return Err(EIO);
        }
        let extra_isize = if isz > 128 { le16(raw, 0x80) } else { 0 };
        if 128 + usize::from(extra_isize) > isz {
            return Err(EFSCORRUPTED);
        }
        let generation = le32(raw, 0x64);
        if sb.has_metadata_csum() {
            let stored_lo = u32::from(le16(raw, 0x7c));
            let stored_hi = if isz > 128 && extra_isize >= 4 {
                u32::from(le16(raw, 0x82))
            } else {
                0
            };
            let stored = stored_lo | (stored_hi << 16);
            let calc = crc32c::inode_csum(
                sb.csum_seed,
                ino,
                generation,
                raw,
                isz,
                usize::from(extra_isize),
            );
            let mask = if isz > 128 && extra_isize >= 4 {
                0xffff_ffff
            } else {
                0xffff
            };
            if (stored & mask) != (calc & mask) {
                return Err(EFSCORRUPTED);
            }
        }

        let mode = le16(raw, 0x00);
        let uid = u32::from(le16(raw, 0x02)) | (u32::from(le16(raw, 0x78)) << 16);
        let gid = u32::from(le16(raw, 0x18)) | (u32::from(le16(raw, 0x7a)) << 16);
        let size_lo = u64::from(le32(raw, 0x04));
        let size_hi = u64::from(le32(raw, 0x6c));
        let is_reg = (mode & 0xf000) == 0x8000;
        let size = if is_reg {
            size_lo | (size_hi << 32)
        } else {
            size_lo
        };
        let nlink = u32::from(le16(raw, 0x1a));
        let flags = le32(raw, 0x20);

        let blocks_lo = u64::from(le32(raw, 0x1c));
        let blocks_hi = u64::from(le16(raw, 0x74));
        let blocks_512 = if sb.has_huge_file() {
            let raw_b = blocks_lo | (blocks_hi << 32);
            if flags & iflags::HUGE_FILE != 0 {
                // Stored in units of filesystem blocks; convert to 512-byte sectors.
                raw_b.saturating_mul(u64::from(sb.block_size / 512))
            } else {
                raw_b
            }
        } else {
            blocks_lo
        };

        let file_acl = u64::from(le32(raw, 0x68)) | (u64::from(le16(raw, 0x76)) << 32);

        let has_extra = |off: usize| isz > 128 && 128 + usize::from(extra_isize) >= off + 4;
        let ctime_extra = has_extra(0x84).then(|| le32(raw, 0x84));
        let mtime_extra = has_extra(0x88).then(|| le32(raw, 0x88));
        let atime_extra = has_extra(0x8c).then(|| le32(raw, 0x8c));

        let atime = decode_extra_time(le32(raw, 0x08), atime_extra);
        let ctime = decode_extra_time(le32(raw, 0x0c), ctime_extra);
        let mtime = decode_extra_time(le32(raw, 0x10), mtime_extra);
        let dtime = le32(raw, 0x14);

        let mut i_block = [0u8; 60];
        i_block.copy_from_slice(&raw[0x28..0x64]);

        let ftype = mode & 0xf000;
        let rdev = if ftype == 0x2000 || ftype == 0x6000 {
            decode_rdev(&i_block)
        } else {
            0
        };

        Ok(Self {
            mode,
            uid,
            gid,
            size,
            nlink,
            blocks_512,
            flags,
            generation,
            file_acl,
            atime,
            mtime,
            ctime,
            dtime,
            rdev,
            extra_isize,
            i_block,
        })
    }

    /// Encode this inode into a freshly zeroed `inode_size`-byte buffer (preserving
    /// `ibody_xattr` after `128 + extra_isize`) and compute `i_checksum_lo`/`i_checksum_hi`.
    pub fn encode(&self, sb: &SuperBlockDisk, ino: u32, ibody_xattr: &[u8], out: &mut [u8]) {
        let isz = usize::from(sb.inode_size).min(out.len());
        out[..isz].fill(0);
        put_le16(out, 0x00, self.mode);
        put_le16(out, 0x02, self.uid as u16);
        put_le16(out, 0x78, (self.uid >> 16) as u16);
        put_le16(out, 0x18, self.gid as u16);
        put_le16(out, 0x7a, (self.gid >> 16) as u16);
        put_le32(out, 0x04, self.size as u32);
        if (self.mode & 0xf000) == 0x8000 {
            put_le32(out, 0x6c, (self.size >> 32) as u32);
        }
        let (a_lo, a_ex) = encode_extra_time(self.atime);
        let (c_lo, c_ex) = encode_extra_time(self.ctime);
        let (m_lo, m_ex) = encode_extra_time(self.mtime);
        put_le32(out, 0x08, a_lo);
        put_le32(out, 0x0c, c_lo);
        put_le32(out, 0x10, m_lo);
        put_le32(out, 0x14, self.dtime);
        put_le16(out, 0x1a, self.nlink.min(u32::from(u16::MAX)) as u16);
        let blk_val = if self.flags & iflags::HUGE_FILE != 0 {
            self.blocks_512 / u64::from(sb.block_size / 512)
        } else {
            self.blocks_512
        };
        put_le32(out, 0x1c, blk_val as u32);
        put_le16(out, 0x74, (blk_val >> 32) as u16);
        put_le32(out, 0x20, self.flags);
        out[0x28..0x64].copy_from_slice(&self.i_block);
        put_le32(out, 0x64, self.generation);
        put_le32(out, 0x68, self.file_acl as u32);
        put_le16(out, 0x76, (self.file_acl >> 32) as u16);

        let ex = usize::from(self.extra_isize);
        if isz > 128 && 128 + ex <= isz {
            put_le16(out, 0x80, self.extra_isize);
            if 128 + ex >= 0x88 {
                put_le32(out, 0x84, c_ex);
            }
            if 128 + ex >= 0x8c {
                put_le32(out, 0x88, m_ex);
            }
            if 128 + ex >= 0x90 {
                put_le32(out, 0x8c, a_ex);
            }
            let xstart = 128 + ex;
            let xlen = ibody_xattr.len().min(isz - xstart);
            if xlen > 0 {
                out[xstart..xstart + xlen].copy_from_slice(&ibody_xattr[..xlen]);
            }
        }

        if sb.has_metadata_csum() {
            let c = crc32c::inode_csum(sb.csum_seed, ino, self.generation, out, isz, ex);
            put_le16(out, 0x7c, c as u16);
            if isz > 128 && ex >= 4 {
                put_le16(out, 0x82, (c >> 16) as u16);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_extra_time_epochs() {
        // Year 2026: fits in signed 32-bit epoch 0
        let t = decode_extra_time(1_700_000_000, Some(123_456_789 << 2));
        assert_eq!(t.sec, 1_700_000_000);
        assert_eq!(t.nsec, 123_456_789);
        // Epoch 1 past 2038: sec32 wraps negative as i32, epoch=1 adds 2^32
        let t2 = decode_extra_time(0x8000_0000u32, Some(1 | (500 << 2)));
        assert_eq!(t2.sec, 0x8000_0000i64);
        assert_eq!(t2.nsec, 500);
    }

    #[test]
    fn decode_rdev_old_and_new() {
        let mut blk = [0u8; 60];
        // old: major=1, minor=3 (/dev/null) -> 0x0103
        blk[0..4].copy_from_slice(&0x0103u32.to_le_bytes());
        assert_eq!(decode_rdev(&blk), (1 << 8) | 3);

        // new: major=259, minor=1
        blk[0..4].copy_from_slice(&0u32.to_le_bytes());
        let encoded = (259u32 << 8) | 1u32;
        blk[4..8].copy_from_slice(&encoded.to_le_bytes());
        assert_eq!(decode_rdev(&blk), (259 << 8) | 1);
    }
}
