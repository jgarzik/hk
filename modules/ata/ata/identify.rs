//! ATA `IDENTIFY DEVICE` (0xEC) / `IDENTIFY PACKET DEVICE` (0xA1) 512-byte
//! data parsing (ACS-3 / Linux `include/linux/ata.h`).

/// Word indices into the 256-word IDENTIFY data block.
pub mod word {
    pub const CONFIG: usize = 0;
    pub const SERNO: usize = 10; // 10 words = 20 chars
    pub const FW_REV: usize = 23; // 4 words = 8 chars
    pub const PROD: usize = 27; // 20 words = 40 chars
    pub const CAPABILITY: usize = 49;
    pub const LBA_CAPACITY: usize = 60; // words 60..61
    pub const ATAPI_DMADIR: usize = 62; // bit 15: DMADIR required for ATAPI DMA
    pub const QUEUE_DEPTH: usize = 75;
    pub const SATA_CAP: usize = 76;
    pub const MAJOR_VER: usize = 80;
    pub const CMD_SET_1: usize = 82;
    pub const CMD_SET_2: usize = 83;
    pub const CFSSE: usize = 84;
    pub const CFS_ENABLE_1: usize = 85;
    pub const CSF_DEFAULT: usize = 87;
    pub const LBA48_CAPACITY: usize = 100; // words 100..103
    pub const SECTOR_SIZE: usize = 106;
    pub const WWN: usize = 108; // words 108..111
    pub const LOGICAL_SECTOR_SIZE: usize = 117; // words 117..118
    pub const DATA_SET_MGMT: usize = 169;
    pub const LOGICAL_OFFSET: usize = 209;
    pub const ROT_SPEED: usize = 217;
}

pub const ATA_SECT_SIZE: u32 = 512;

/// Parsed summary of an ATA/ATAPI IDENTIFY block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtaIdentify {
    pub is_atapi: bool,
    pub atapi_dev_type: u8,
    pub atapi_dmadir: bool,
    pub removable: bool,
    pub has_lba: bool,
    pub has_lba48: bool,
    pub has_dma: bool,
    pub has_ncq: bool,
    pub has_flush: bool,
    pub has_flush_ext: bool,
    pub has_fua: bool,
    pub has_wcache: bool,
    pub wcache_enabled: bool,
    pub has_trim: bool,
    pub has_wwn: bool,
    pub queue_depth: u8,
    pub n_sectors: u64,
    pub logical_sector_size: u32,
    pub log2_per_phys: u8,
    pub lowest_aligned: u16,
    pub rotation_rate: u16,
    pub serial: [u8; 20],
    pub fw_rev: [u8; 8],
    pub model: [u8; 40],
    pub wwn: [u8; 8],
}

impl Default for AtaIdentify {
    fn default() -> Self {
        Self {
            is_atapi: false,
            atapi_dev_type: 0,
            atapi_dmadir: false,
            removable: false,
            has_lba: false,
            has_lba48: false,
            has_dma: false,
            has_ncq: false,
            has_flush: false,
            has_flush_ext: false,
            has_fua: false,
            has_wcache: false,
            wcache_enabled: false,
            has_trim: false,
            has_wwn: false,
            queue_depth: 1,
            n_sectors: 0,
            logical_sector_size: ATA_SECT_SIZE,
            log2_per_phys: 0,
            lowest_aligned: 0,
            rotation_rate: 0,
            serial: [b' '; 20],
            fw_rev: [b' '; 8],
            model: [b' '; 40],
            wwn: [0; 8],
        }
    }
}

/// Convert a 512-byte little-endian IDENTIFY buffer into `out` in place without
/// placing a 512-byte `[u16; 256]` array on the kernel stack.
pub fn bytes_to_words_into(raw: &[u8], out: &mut [u16; 256]) {
    let n = (raw.len() / 2).min(256);
    let mut i = 0;
    while i < n {
        out[i] = u16::from_le_bytes([raw[i * 2], raw[i * 2 + 1]]);
        i += 1;
    }
    while i < 256 {
        out[i] = 0;
        i += 1;
    }
}

/// Convert a 512-byte little-endian IDENTIFY buffer to 256 `u16` words.
pub fn bytes_to_words(raw: &[u8; 512]) -> [u16; 256] {
    let mut words = [0u16; 256];
    bytes_to_words_into(raw, &mut words);
    words
}

/// Extract an ATA byte-swapped ASCII string from `id[ofs..]` into `out`,
/// replacing NUL/non-printable bytes with spaces (Linux `ata_id_string`).
pub fn extract_id_string(id: &[u16; 256], word_ofs: usize, out: &mut [u8]) {
    let mut pos = 0;
    let mut w = word_ofs;
    while pos < out.len() && w < 256 {
        let val = id[w];
        let hi = (val >> 8) as u8;
        let lo = (val & 0xff) as u8;
        out[pos] = sanitize_ascii(hi);
        if pos + 1 < out.len() {
            out[pos + 1] = sanitize_ascii(lo);
        }
        pos += 2;
        w += 1;
    }
}

const fn sanitize_ascii(b: u8) -> u8 {
    if b >= 0x20 && b <= 0x7e { b } else { b' ' }
}

const fn id_u32(id: &[u16; 256], n: usize) -> u32 {
    (id[n] as u32) | ((id[n + 1] as u32) << 16)
}

const fn id_u64(id: &[u16; 256], n: usize) -> u64 {
    (id[n] as u64)
        | ((id[n + 1] as u64) << 16)
        | ((id[n + 2] as u64) << 32)
        | ((id[n + 3] as u64) << 48)
}

impl AtaIdentify {
    /// Parse a 256-word IDENTIFY DEVICE / IDENTIFY PACKET DEVICE block.
    pub fn parse(id: &[u16; 256]) -> Self {
        let cfg = id[word::CONFIG];
        // ACS-3 / Linux `ata_id_is_atapi`: bits 15:14 == 10b (excludes 0xFFFF garbage
        // and CFA magic 0x848A).
        let is_atapi = (cfg & 0xC000) == 0x8000 && cfg != 0x848A;
        let atapi_dev_type = if is_atapi {
            ((cfg >> 8) & 0x1F) as u8
        } else {
            0
        };
        // ACS-3 / Linux `ata_id_has_dmadir`: IDENTIFY PACKET word 62 bit 15.
        let atapi_dmadir = is_atapi && (id[word::ATAPI_DMADIR] & (1 << 15)) != 0;
        let removable = (cfg & (1 << 7)) != 0;

        let cap = id[word::CAPABILITY];
        let has_dma = (cap & (1 << 8)) != 0;
        let has_lba = (cap & (1 << 9)) != 0;

        let cs2 = id[word::CMD_SET_2];
        let cs2_valid = (cs2 & 0xC000) == 0x4000;
        // ACS-3 LBA48 capacity occupies bits 0..47 of words 100..103.
        let lba48_cap = id_u64(id, word::LBA48_CAPACITY) & ((1u64 << 48) - 1);
        let has_lba48 = cs2_valid && (cs2 & (1 << 10)) != 0 && lba48_cap != 0;

        let lba28_cap = u64::from(id_u32(id, word::LBA_CAPACITY));
        let n_sectors = if is_atapi {
            0
        } else if has_lba48 {
            lba48_cap
        } else if has_lba {
            lba28_cap
        } else {
            0
        };

        let has_flush = cs2_valid && (cs2 & (1 << 12)) != 0;
        let has_flush_ext = cs2_valid && (cs2 & (1 << 13)) != 0;
        let has_wcache = cs2_valid && (id[word::CMD_SET_1] & (1 << 5)) != 0;

        let csf_def_valid = (id[word::CSF_DEFAULT] & 0xC000) == 0x4000;
        let wcache_enabled = csf_def_valid && (id[word::CFS_ENABLE_1] & (1 << 5)) != 0;

        let cfsse = id[word::CFSSE];
        let has_fua = (cfsse & 0xC000) == 0x4000 && (cfsse & (1 << 6)) != 0;

        let sata_cap = id[word::SATA_CAP];
        let has_ncq = sata_cap != 0 && sata_cap != 0xFFFF && (sata_cap & (1 << 8)) != 0;
        let queue_depth = if has_ncq {
            ((id[word::QUEUE_DEPTH] & 0x1F) as u8) + 1
        } else {
            1
        };

        let sec_sz_word = id[word::SECTOR_SIZE];
        let logical_sector_size = if (sec_sz_word & 0xD000) == 0x5000 {
            let words_per_sec = id_u32(id, word::LOGICAL_SECTOR_SIZE);
            let bytes = words_per_sec.saturating_mul(2);
            if (ATA_SECT_SIZE..=4096).contains(&bytes) && bytes.is_power_of_two() {
                bytes
            } else {
                ATA_SECT_SIZE
            }
        } else {
            ATA_SECT_SIZE
        };

        let log2_per_phys = if (sec_sz_word & 0xE000) == 0x6000 {
            (sec_sz_word & 0x0F) as u8
        } else {
            0
        };

        let lowest_aligned = if log2_per_phys > 1 && (id[word::LOGICAL_OFFSET] & 0xC000) == 0x4000 {
            let first = id[word::LOGICAL_OFFSET] & 0x3FFF;
            if first > 0 {
                (1u16 << log2_per_phys).saturating_sub(first)
            } else {
                0
            }
        } else {
            0
        };

        let has_trim = (id[word::DATA_SET_MGMT] & 1) != 0;
        let has_wwn = (id[word::CSF_DEFAULT] & 0xC100) == 0x4100;
        let mut wwn = [0u8; 8];
        if has_wwn {
            for i in 0..4 {
                let w = id[word::WWN + i];
                wwn[i * 2] = (w >> 8) as u8;
                wwn[i * 2 + 1] = (w & 0xff) as u8;
            }
        }

        let rot = id[word::ROT_SPEED];
        let rotation_rate = if rot == 0x0001 || (0x0401..=0xFFFE).contains(&rot) {
            rot
        } else {
            0
        };

        let mut serial = [b' '; 20];
        let mut fw_rev = [b' '; 8];
        let mut model = [b' '; 40];
        extract_id_string(id, word::SERNO, &mut serial);
        extract_id_string(id, word::FW_REV, &mut fw_rev);
        extract_id_string(id, word::PROD, &mut model);

        Self {
            is_atapi,
            atapi_dev_type,
            atapi_dmadir,
            removable,
            has_lba,
            has_lba48,
            has_dma,
            has_ncq,
            has_flush,
            has_flush_ext,
            has_fua,
            has_wcache,
            wcache_enabled,
            has_trim,
            has_wwn,
            queue_depth,
            n_sectors,
            logical_sector_size,
            log2_per_phys,
            lowest_aligned,
            rotation_rate,
            serial,
            fw_rev,
            model,
            wwn,
        }
    }

    pub fn parse_bytes(raw: &[u8; 512]) -> Self {
        Self::parse(&bytes_to_words(raw))
    }

    /// Return the 4-byte SAT firmware revision (last 4 bytes of `fw_rev` unless all spaces,
    /// else first 4 bytes; `"n/a "` if empty, matching Linux `ata_scsiop_inq_std`).
    pub fn sat_fw_rev(&self) -> [u8; 4] {
        let mut rev = [0u8; 4];
        rev.copy_from_slice(&self.fw_rev[4..8]);
        if rev == *b"    " {
            rev.copy_from_slice(&self.fw_rev[0..4]);
        }
        if rev[0] == 0 || rev[0] == b' ' {
            rev = *b"n/a ";
        }
        rev
    }

    /// Trimmed UTF-8 view of the 40-byte model string.
    pub fn model_str(&self) -> &str {
        core::str::from_utf8(&self.model).unwrap_or("").trim()
    }

    /// Trimmed UTF-8 view of the 20-byte serial string.
    pub fn serial_str(&self) -> &str {
        core::str::from_utf8(&self.serial).unwrap_or("").trim()
    }
}
