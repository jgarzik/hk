//! NVMe 1.4/2.0 command/completion queue entries, admin & NVM I/O builders,
//! and Identify Controller / Namespace parsers.
//!
//! Reference: NVM Express Base Specification 2.0, Sections 4 & 5;
//! NVM Command Set Specification 1.0; Linux `include/linux/nvme.h`.

use core::mem::size_of;

use hk_mod::err::{EACCES, EINVAL, EIO, ENODEV, ENOSPC, EROFS};

/// Admin Submission Queue opcodes (`enum nvme_admin_opcode`).
pub mod admin_op {
    pub const DELETE_SQ: u8 = 0x00;
    pub const CREATE_SQ: u8 = 0x01;
    pub const DELETE_CQ: u8 = 0x04;
    pub const CREATE_CQ: u8 = 0x05;
    pub const IDENTIFY: u8 = 0x06;
    pub const SET_FEATURES: u8 = 0x09;
    pub const GET_FEATURES: u8 = 0x0a;
}

/// NVM I/O Submission Queue opcodes (`enum nvme_opcode`).
pub mod io_op {
    pub const FLUSH: u8 = 0x00;
    pub const WRITE: u8 = 0x01;
    pub const READ: u8 = 0x02;
}

/// Identify Controller / Namespace Structure (`CNS`) selectors.
pub mod cns {
    pub const NAMESPACE: u8 = 0x00;
    pub const CONTROLLER: u8 = 0x01;
    pub const ACTIVE_NS_LIST: u8 = 0x02;
}

/// Admin Feature Identifiers (`FID`).
pub mod feat {
    pub const VOLATILE_WC: u32 = 0x06;
    pub const NUM_QUEUES: u32 = 0x07;
}

/// Queue creation flags (`CDW11` low 16 bits).
pub mod qflags {
    /// Physically contiguous queue buffer (`NVME_QUEUE_PHYS_CONTIG`).
    pub const PHYS_CONTIG: u16 = 1 << 0;
    /// Interrupts enabled on completion queue (`NVME_CQ_IRQ_ENABLED`).
    pub const CQ_IRQ_ENABLED: u16 = 1 << 1;
}

/// NVM Read/Write `CDW12` control flags (upper 16 bits of `CDW12`).
pub mod rw_flags {
    /// Force Unit Access (`NVME_RW_FUA = 1 << 14` in control word = bit 30 of CDW12).
    pub const FUA: u32 = 1 << 30;
    /// Limited Retry (`NVME_RW_LR = 1 << 15` in control word = bit 31 of CDW12).
    pub const LR: u32 = 1 << 31;
}

/// NVMe Completion Queue Entry Status Code Types (`SCT`).
pub mod sct {
    pub const GENERIC: u8 = 0x0;
    pub const COMMAND_SPECIFIC: u8 = 0x1;
    pub const MEDIA_ERROR: u8 = 0x2;
    pub const PATH: u8 = 0x3;
}

/// Common NVMe Status Codes (`SC` within `SCT = 0` or `SCT = 1`).
pub mod sc {
    pub const SUCCESS: u8 = 0x00;
    pub const INVALID_OPCODE: u8 = 0x01;
    pub const INVALID_FIELD: u8 = 0x02;
    pub const INVALID_NS: u8 = 0x0b;
    pub const NS_WRITE_PROTECTED: u8 = 0x20;
    pub const LBA_RANGE: u8 = 0x80;
    pub const CAP_EXCEEDED: u8 = 0x81;
    pub const NS_NOT_READY: u8 = 0x82;
    /// Command-specific (`SCT = 1`): Namespace is read-only (`0x82`).
    pub const CS_READ_ONLY: u8 = 0x82;
    /// Media error (`SCT = 2`): Access denied (`0x86`).
    pub const MEDIA_ACCESS_DENIED: u8 = 0x86;
}

/// 64-byte NVMe Submission Queue Entry (`struct nvme_common_command`).
///
/// Multi-byte fields are stored in little-endian wire order.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct NvmeSqe {
    pub opcode: u8,
    pub flags: u8,
    pub command_id: u16,
    pub nsid: u32,
    pub cdw2: u32,
    pub cdw3: u32,
    pub mptr: u64,
    pub prp1: u64,
    pub prp2: u64,
    pub cdw10: u32,
    pub cdw11: u32,
    pub cdw12: u32,
    pub cdw13: u32,
    pub cdw14: u32,
    pub cdw15: u32,
}

const _: () = assert!(size_of::<NvmeSqe>() == 64);

hk_mod::pod!(NvmeSqe {
    opcode,
    flags,
    command_id,
    nsid,
    cdw2,
    cdw3,
    mptr,
    prp1,
    prp2,
    cdw10,
    cdw11,
    cdw12,
    cdw13,
    cdw14,
    cdw15,
});

impl NvmeSqe {
    /// Set the command identifier (stored in little-endian order).
    #[inline]
    pub const fn with_cid(mut self, cid: u16) -> Self {
        self.command_id = cid.to_le();
        self
    }

    /// Build an Admin `IDENTIFY` command (`CNS = 0` NS, `1` CTRL, `2` active NS list).
    pub const fn identify(cns_val: u8, nsid: u32, prp1_dma: u64) -> Self {
        Self {
            opcode: admin_op::IDENTIFY,
            flags: 0,
            command_id: 0,
            nsid: nsid.to_le(),
            cdw2: 0,
            cdw3: 0,
            mptr: 0,
            prp1: prp1_dma.to_le(),
            prp2: 0,
            cdw10: (cns_val as u32).to_le(),
            cdw11: 0,
            cdw12: 0,
            cdw13: 0,
            cdw14: 0,
            cdw15: 0,
        }
    }

    /// Build an Admin `SET_FEATURES` Number of Queues command (`FID = 0x07`).
    ///
    /// `nr_sq` and `nr_cq` are 1-based queue counts (`1..=65535`).
    pub const fn set_features_num_queues(nr_sq: u16, nr_cq: u16) -> Option<Self> {
        if nr_sq == 0 || nr_cq == 0 {
            return None;
        }
        let cdw11 = ((nr_sq - 1) as u32) | (((nr_cq - 1) as u32) << 16);
        Some(Self {
            opcode: admin_op::SET_FEATURES,
            flags: 0,
            command_id: 0,
            nsid: 0,
            cdw2: 0,
            cdw3: 0,
            mptr: 0,
            prp1: 0,
            prp2: 0,
            cdw10: feat::NUM_QUEUES.to_le(),
            cdw11: cdw11.to_le(),
            cdw12: 0,
            cdw13: 0,
            cdw14: 0,
            cdw15: 0,
        })
    }

    /// Build an Admin `CREATE_IO_CQ` command (physically contiguous, IRQ enabled).
    ///
    /// `qid` must be non-zero; `q_depth` is 1-based (`>= 2`).
    pub const fn create_io_cq(
        qid: u16,
        q_depth: u16,
        cq_dma: u64,
        irq_vector: u16,
    ) -> Option<Self> {
        if qid == 0 || q_depth < 2 || cq_dma == 0 {
            return None;
        }
        let cdw10 = (qid as u32) | (((q_depth - 1) as u32) << 16);
        let flags = qflags::PHYS_CONTIG | qflags::CQ_IRQ_ENABLED;
        let cdw11 = (flags as u32) | ((irq_vector as u32) << 16);
        Some(Self {
            opcode: admin_op::CREATE_CQ,
            flags: 0,
            command_id: 0,
            nsid: 0,
            cdw2: 0,
            cdw3: 0,
            mptr: 0,
            prp1: cq_dma.to_le(),
            prp2: 0,
            cdw10: cdw10.to_le(),
            cdw11: cdw11.to_le(),
            cdw12: 0,
            cdw13: 0,
            cdw14: 0,
            cdw15: 0,
        })
    }

    /// Build an Admin `CREATE_IO_SQ` command (physically contiguous).
    ///
    /// `qid` and `cqid` must be non-zero; `q_depth` is 1-based (`>= 2`).
    pub const fn create_io_sq(qid: u16, q_depth: u16, sq_dma: u64, cqid: u16) -> Option<Self> {
        if qid == 0 || cqid == 0 || q_depth < 2 || sq_dma == 0 {
            return None;
        }
        let cdw10 = (qid as u32) | (((q_depth - 1) as u32) << 16);
        let cdw11 = (qflags::PHYS_CONTIG as u32) | ((cqid as u32) << 16);
        Some(Self {
            opcode: admin_op::CREATE_SQ,
            flags: 0,
            command_id: 0,
            nsid: 0,
            cdw2: 0,
            cdw3: 0,
            mptr: 0,
            prp1: sq_dma.to_le(),
            prp2: 0,
            cdw10: cdw10.to_le(),
            cdw11: cdw11.to_le(),
            cdw12: 0,
            cdw13: 0,
            cdw14: 0,
            cdw15: 0,
        })
    }

    /// Build an Admin `DELETE_IO_SQ` command.
    pub const fn delete_io_sq(qid: u16) -> Option<Self> {
        if qid == 0 {
            return None;
        }
        Some(Self {
            opcode: admin_op::DELETE_SQ,
            flags: 0,
            command_id: 0,
            nsid: 0,
            cdw2: 0,
            cdw3: 0,
            mptr: 0,
            prp1: 0,
            prp2: 0,
            cdw10: (qid as u32).to_le(),
            cdw11: 0,
            cdw12: 0,
            cdw13: 0,
            cdw14: 0,
            cdw15: 0,
        })
    }

    /// Build an Admin `DELETE_IO_CQ` command.
    pub const fn delete_io_cq(qid: u16) -> Option<Self> {
        if qid == 0 {
            return None;
        }
        Some(Self {
            opcode: admin_op::DELETE_CQ,
            flags: 0,
            command_id: 0,
            nsid: 0,
            cdw2: 0,
            cdw3: 0,
            mptr: 0,
            prp1: 0,
            prp2: 0,
            cdw10: (qid as u32).to_le(),
            cdw11: 0,
            cdw12: 0,
            cdw13: 0,
            cdw14: 0,
            cdw15: 0,
        })
    }

    /// Build an NVM `READ` or `WRITE` command (`nlb` is 1-based, `1..=65536`).
    pub const fn io_rw(
        is_write: bool,
        nsid: u32,
        slba: u64,
        nlb: u32,
        prp1_dma: u64,
        prp2_dma: u64,
        fua: bool,
    ) -> Option<Self> {
        if nsid == 0 || nlb == 0 || nlb > 65536 || prp1_dma == 0 {
            return None;
        }
        let mut cdw12 = nlb - 1;
        if fua {
            cdw12 |= rw_flags::FUA;
        }
        Some(Self {
            opcode: if is_write { io_op::WRITE } else { io_op::READ },
            flags: 0,
            command_id: 0,
            nsid: nsid.to_le(),
            cdw2: 0,
            cdw3: 0,
            mptr: 0,
            prp1: prp1_dma.to_le(),
            prp2: prp2_dma.to_le(),
            cdw10: (slba as u32).to_le(),
            cdw11: ((slba >> 32) as u32).to_le(),
            cdw12: cdw12.to_le(),
            cdw13: 0,
            cdw14: 0,
            cdw15: 0,
        })
    }

    /// Build an NVM `FLUSH` command for namespace `nsid`.
    pub const fn io_flush(nsid: u32) -> Option<Self> {
        if nsid == 0 {
            return None;
        }
        Some(Self {
            opcode: io_op::FLUSH,
            flags: 0,
            command_id: 0,
            nsid: nsid.to_le(),
            cdw2: 0,
            cdw3: 0,
            mptr: 0,
            prp1: 0,
            prp2: 0,
            cdw10: 0,
            cdw11: 0,
            cdw12: 0,
            cdw13: 0,
            cdw14: 0,
            cdw15: 0,
        })
    }
}

/// 16-byte NVMe Completion Queue Entry (`struct nvme_completion`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct NvmeCqe {
    pub result: u32,
    pub rsvd: u32,
    pub sq_head: u16,
    pub sq_id: u16,
    pub command_id: u16,
    pub status: u16,
}

const _: () = assert!(size_of::<NvmeCqe>() == 16);

hk_mod::pod!(NvmeCqe {
    result,
    rsvd,
    sq_head,
    sq_id,
    command_id,
    status,
});

impl NvmeCqe {
    /// Command-specific DW0 result in host byte order.
    #[inline]
    pub const fn result_u32(self) -> u32 {
        u32::from_le(self.result)
    }

    /// Submission Queue Head Pointer reported by the controller.
    #[inline]
    pub const fn sq_head(self) -> u16 {
        u16::from_le(self.sq_head)
    }

    /// Submission Queue Identifier that produced this completion.
    #[inline]
    pub const fn sq_id(self) -> u16 {
        u16::from_le(self.sq_id)
    }

    /// Command Identifier of the completed command.
    #[inline]
    pub const fn command_id(self) -> u16 {
        u16::from_le(self.command_id)
    }

    /// Phase Tag bit (`status` bit 0).
    #[inline]
    pub const fn phase(self) -> bool {
        (u16::from_le(self.status) & 1) != 0
    }

    /// 15-bit Status Field (`status >> 1`, phase bit stripped).
    #[inline]
    pub const fn status_field(self) -> u16 {
        u16::from_le(self.status) >> 1
    }

    /// Status Code (`SC`, bits 7:0 of status field).
    #[inline]
    pub const fn status_code(self) -> u8 {
        (self.status_field() & 0xff) as u8
    }

    /// Status Code Type (`SCT`, bits 10:8 of status field).
    #[inline]
    pub const fn status_type(self) -> u8 {
        ((self.status_field() >> 8) & 0x7) as u8
    }

    /// Do Not Retry bit (`DNR`, bit 14 of status field).
    #[inline]
    pub const fn dnr(self) -> bool {
        (self.status_field() & (1 << 14)) != 0
    }

    /// Whether the command completed with Generic Success (`SCT == 0 && SC == 0`).
    #[inline]
    pub const fn is_success(self) -> bool {
        (self.status_field() & 0x07ff) == 0
    }

    /// Map an NVMe completion status to a negative Linux errno (`0` on success).
    pub const fn to_errno(self) -> i32 {
        if self.is_success() {
            return 0;
        }
        match (self.status_type(), self.status_code()) {
            (sct::GENERIC, sc::INVALID_OPCODE | sc::INVALID_FIELD | sc::INVALID_NS) => EINVAL,
            (sct::GENERIC, sc::NS_WRITE_PROTECTED) => EROFS,
            (sct::GENERIC, sc::LBA_RANGE) => EINVAL,
            (sct::GENERIC, sc::CAP_EXCEEDED) => ENOSPC,
            (sct::GENERIC, sc::NS_NOT_READY) => ENODEV,
            (sct::COMMAND_SPECIFIC, sc::CS_READ_ONLY) => EROFS,
            (sct::MEDIA_ERROR, sc::MEDIA_ACCESS_DENIED) => EACCES,
            _ => EIO,
        }
    }
}

/// Decode `SET_FEATURES` Number of Queues (`FID = 0x07`) DW0 result into
/// 1-based `(allocated_sq, allocated_cq)` counts.
#[inline]
pub const fn decode_num_queues_result(dw0: u32) -> (u32, u32) {
    let nsqa = (dw0 & 0xffff) + 1;
    let ncqa = ((dw0 >> 16) & 0xffff) + 1;
    (nsqa, ncqa)
}

/// Pure Completion Queue phase/head ring tracker (no hardware access; unit-testable).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CqCursor {
    pub head: u16,
    pub depth: u16,
    pub phase: bool,
}

impl CqCursor {
    /// New CQ cursor starting at slot 0 expecting initial phase bit `true` (1).
    #[inline]
    pub const fn new(depth: u16) -> Self {
        Self {
            head: 0,
            depth,
            phase: true,
        }
    }

    /// Whether a raw LE `status` halfword at `self.head` indicates a fresh CQE.
    #[inline]
    pub const fn is_ready(&self, status_le: u16) -> bool {
        ((u16::from_le(status_le) & 1) != 0) == self.phase
    }

    /// Advance `head` by one entry, flipping `phase` on wraparound.
    #[inline]
    pub fn advance(&mut self) {
        let next = self.head + 1;
        if next >= self.depth {
            self.head = 0;
            self.phase = !self.phase;
        } else {
            self.head = next;
        }
    }
}

/// Decoded summary of a 4 KiB Identify Controller data structure (`CNS = 0x01`).
///
/// Kept compact so parsing never places a 4 KiB structure on the kernel stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentifyControllerInfo {
    pub vid: u16,
    pub ssvid: u16,
    pub serial: [u8; 20],
    pub serial_len: usize,
    pub model: [u8; 40],
    pub model_len: usize,
    pub firmware: [u8; 8],
    pub firmware_len: usize,
    pub mdts: u8,
    pub cntlid: u16,
    pub ver: u32,
    pub sqes: u8,
    pub cqes: u8,
    pub nn: u32,
    pub oncs: u16,
    pub vwc: u8,
}

impl IdentifyControllerInfo {
    /// Byte size of an NVMe Identify data buffer.
    pub const DATA_SIZE: usize = 4096;

    /// Parse key fields from a 4 KiB Identify Controller byte buffer.
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < Self::DATA_SIZE {
            return None;
        }
        let vid = read_le_u16(buf, 0);
        let ssvid = read_le_u16(buf, 2);
        let (serial, serial_len) = trim_ascii_copy::<20>(&buf[4..24]);
        let (model, model_len) = trim_ascii_copy::<40>(&buf[24..64]);
        let (firmware, firmware_len) = trim_ascii_copy::<8>(&buf[64..72]);
        let mdts = buf[77];
        let cntlid = read_le_u16(buf, 78);
        let ver = read_le_u32(buf, 80);
        let sqes = buf[512];
        let cqes = buf[513];
        let nn = read_le_u32(buf, 516);
        let oncs = read_le_u16(buf, 520);
        let vwc = buf[525];
        Some(Self {
            vid,
            ssvid,
            serial,
            serial_len,
            model,
            model_len,
            firmware,
            firmware_len,
            mdts,
            cntlid,
            ver,
            sqes,
            cqes,
            nn,
            oncs,
            vwc,
        })
    }

    /// Trimmed ASCII serial string.
    #[inline]
    pub fn serial_str(&self) -> &str {
        core::str::from_utf8(&self.serial[..self.serial_len]).unwrap_or("")
    }

    /// Trimmed ASCII model string.
    #[inline]
    pub fn model_str(&self) -> &str {
        core::str::from_utf8(&self.model[..self.model_len]).unwrap_or("")
    }

    /// Trimmed ASCII firmware revision string.
    #[inline]
    pub fn firmware_str(&self) -> &str {
        core::str::from_utf8(&self.firmware[..self.firmware_len]).unwrap_or("")
    }

    /// Whether a Volatile Write Cache is present (`VWC` bit 0).
    #[inline]
    pub const fn has_volatile_write_cache(&self) -> bool {
        (self.vwc & 1) != 0
    }

    /// Maximum Data Transfer Size in bytes (`None` if `MDTS == 0`, i.e., no limit).
    ///
    /// Formula per NVMe spec: `2^MDTS * (2^(12 + CAP.MPSMIN))`.
    pub const fn max_transfer_bytes(&self, mpsmin: u8) -> Option<u64> {
        if self.mdts == 0 {
            return None;
        }
        let shift = 12u32 + (mpsmin as u32) + (self.mdts as u32);
        if shift >= 63 {
            Some(1u64 << 62)
        } else {
            Some(1u64 << shift)
        }
    }
}

/// 4-byte LBA Format descriptor (`struct nvme_lbaf`, offset 128 in Identify NS).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct NvmeLbaf {
    pub ms: u16,
    pub ds: u8,
    pub rp: u8,
}

const _: () = assert!(size_of::<NvmeLbaf>() == 4);

hk_mod::pod!(NvmeLbaf { ms, ds, rp });

impl NvmeLbaf {
    /// Metadata size in bytes per LBA.
    #[inline]
    pub const fn metadata_size(self) -> u16 {
        u16::from_le(self.ms)
    }

    /// Logical block size in bytes (`1 << ds`), or `None` if `ds` is invalid
    /// (NVMe requires `ds >= 9`, i.e., `>= 512` B; we support up to 64 KiB).
    #[inline]
    pub const fn block_size(self) -> Option<u32> {
        if self.ds < 9 || self.ds > 16 {
            None
        } else {
            Some(1u32 << self.ds)
        }
    }
}

/// Decode active LBA format index from `FLBAS` (supports both NVMe 1.x bits 3:0
/// and NVMe 2.0 extended bits 6:5, matching Linux `nvme_lbaf_index`).
#[inline]
pub const fn decode_lbaf_index(flbas: u8) -> usize {
    ((flbas & 0x0f) | ((flbas & 0x60) >> 1)) as usize
}

/// Decoded summary of a 4 KiB Identify Namespace data structure (`CNS = 0x00`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentifyNamespaceInfo {
    /// Namespace size in logical blocks (`0` means inactive / unallocated).
    pub nsze: u64,
    /// Namespace capacity in logical blocks.
    pub ncap: u64,
    /// Namespace utilization in logical blocks.
    pub nuse: u64,
    /// Active LBA format index (`0..=63`).
    pub lbaf_idx: usize,
    /// Active LBA data size shift (`9` = 512 B, `12` = 4096 B).
    pub lbads: u8,
    /// Active logical block size in bytes (`1 << lbads`).
    pub logical_block_size: u32,
    /// Metadata size per LBA in bytes (`0` for standard block I/O).
    pub metadata_size: u16,
    /// Namespace write-protected (`NSATTR` bit 0).
    pub read_only: bool,
    /// Number of 512-byte kernel sectors (`nsze * (lbs / 512)`).
    pub sectors_512: u64,
}

impl IdentifyNamespaceInfo {
    pub const DATA_SIZE: usize = 4096;

    /// Parse an active namespace from a 4 KiB Identify Namespace buffer.
    ///
    /// Returns `None` if the buffer is too short, the namespace has no capacity, the
    /// active LBA format index is out of range, or the LBA data size is invalid.
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < Self::DATA_SIZE {
            return None;
        }
        let nsze = read_le_u64(buf, 0);
        if nsze == 0 {
            return None;
        }
        let ncap = read_le_u64(buf, 8);
        // An unallocated or detached namespace can still report a size.
        if ncap == 0 || ncap > nsze {
            return None;
        }
        let nuse = read_le_u64(buf, 16);
        let nlbaf = buf[25];
        let flbas = buf[26];
        let nsattr = buf[99];

        let max_lbaf = usize::from(nlbaf).min(63);
        let lbaf_idx = decode_lbaf_index(flbas);
        if lbaf_idx > max_lbaf {
            return None;
        }
        let off = 128 + lbaf_idx * 4;
        let lbaf = NvmeLbaf {
            ms: u16::from_le_bytes([buf[off], buf[off + 1]]).to_le(),
            ds: buf[off + 2],
            rp: buf[off + 3],
        };
        let logical_block_size = lbaf.block_size()?;
        let sectors_512 = nsze.checked_mul(u64::from(logical_block_size / 512))?;

        Some(Self {
            nsze,
            ncap,
            nuse,
            lbaf_idx,
            lbads: lbaf.ds,
            logical_block_size,
            metadata_size: lbaf.metadata_size(),
            read_only: (nsattr & 1) != 0,
            sectors_512,
        })
    }
}

/// Parse an Identify Active Namespace ID List (`CNS = 0x02`, 4 KiB = up to 1024
/// `u32` LE entries terminated by `0`) into `out`, returning the number written.
pub fn parse_active_ns_list(buf: &[u8], out: &mut [u32]) -> usize {
    let slots = (buf.len() / 4).min(1024).min(out.len());
    let mut n = 0;
    for i in 0..slots {
        let nsid = read_le_u32(buf, i * 4);
        if nsid == 0 {
            break;
        }
        out[n] = nsid;
        n += 1;
    }
    n
}

#[inline]
fn read_le_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn read_le_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn read_le_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

/// Copy an NVMe ASCII string field, trimming trailing spaces and NUL bytes.
fn trim_ascii_copy<const N: usize>(src: &[u8]) -> ([u8; N], usize) {
    let mut out = [0u8; N];
    let mut len = src.len().min(N);
    while len > 0 && (src[len - 1] == b' ' || src[len - 1] == 0) {
        len -= 1;
    }
    let mut i = 0;
    while i < len {
        let b = src[i];
        out[i] = if (0x20..=0x7e).contains(&b) { b } else { b'?' };
        i += 1;
    }
    (out, len)
}
