//! Shared `#[repr(C)]` SCSI midlayer C-ABI types, protocol constants, CDB
//! builders, and `extern "C"` imports for symbols exported by `scsi.ko`.
//!
//! Pure types + declarations only (not a `.ko` itself). Every `.ko` importing
//! `hk_scsi_*` (`usb_storage.ko`, `ata.ko`) resolves them via
//! `__ksymtab` with build-time DWARF CRCs (`tools/genmodcrc.py`) and standard
//! `depmod(8)` module dependencies.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::vec::Vec;
use core::ffi::c_void;

use hk_mod::drv_abi::HkModWeak;

// ============================================================================
// SCSI protocol constants
// ============================================================================

pub mod opcode {
    pub const TEST_UNIT_READY: u8 = 0x00;
    pub const REQUEST_SENSE: u8 = 0x03;
    pub const INQUIRY: u8 = 0x12;
    pub const START_STOP_UNIT: u8 = 0x1B;
    pub const READ_CAPACITY_10: u8 = 0x25;
    pub const READ_10: u8 = 0x28;
    pub const WRITE_10: u8 = 0x2A;
    pub const SYNCHRONIZE_CACHE_10: u8 = 0x35;
    pub const READ_16: u8 = 0x88;
    pub const WRITE_16: u8 = 0x8A;
    pub const SERVICE_ACTION_IN_16: u8 = 0x9E;
    pub const SAI_READ_CAPACITY_16: u8 = 0x10;
    pub const REPORT_LUNS: u8 = 0xA0;
    pub const MODE_SENSE_6: u8 = 0x1A;
    pub const MODE_SENSE_10: u8 = 0x5A;
}

pub mod device_type {
    pub const DISK: u8 = 0x00;
    pub const TAPE: u8 = 0x01;
    pub const PRINTER: u8 = 0x02;
    pub const PROCESSOR: u8 = 0x03;
    pub const WORM: u8 = 0x04;
    pub const CDROM: u8 = 0x05;
    pub const SCANNER: u8 = 0x06;
    pub const MOD: u8 = 0x07;
    pub const MEDIUM_CHANGER: u8 = 0x08;
    pub const COMM: u8 = 0x09;
    pub const ENCLOSURE: u8 = 0x0D;
    pub const RBC: u8 = 0x0E;
    pub const NO_LUN: u8 = 0x7F;
}

pub mod sam_status {
    pub const GOOD: u8 = 0x00;
    pub const CHECK_CONDITION: u8 = 0x02;
    pub const CONDITION_MET: u8 = 0x04;
    pub const BUSY: u8 = 0x08;
    pub const RESERVATION_CONFLICT: u8 = 0x18;
    pub const TASK_SET_FULL: u8 = 0x28;
    pub const ACA_ACTIVE: u8 = 0x30;
    pub const TASK_ABORTED: u8 = 0x40;
}

pub mod host_status {
    pub const DID_OK: u16 = 0x00;
    pub const DID_NO_CONNECT: u16 = 0x01;
    pub const DID_BUS_BUSY: u16 = 0x02;
    pub const DID_TIME_OUT: u16 = 0x03;
    pub const DID_BAD_TARGET: u16 = 0x04;
    pub const DID_ABORT: u16 = 0x05;
    pub const DID_PARITY: u16 = 0x06;
    pub const DID_ERROR: u16 = 0x07;
    pub const DID_RESET: u16 = 0x08;
    pub const DID_BAD_INTR: u16 = 0x09;
    pub const DID_PASSTHROUGH: u16 = 0x0a;
    pub const DID_SOFT_ERROR: u16 = 0x0b;
    pub const DID_IMM_RETRY: u16 = 0x0c;
    pub const DID_REQUEUE: u16 = 0x0d;
    pub const DID_TRANSPORT_DISRUPTED: u16 = 0x0e;
    pub const DID_TRANSPORT_FAILFAST: u16 = 0x0f;
    pub const DID_TARGET_FAILURE: u16 = 0x10;
    pub const DID_NEXUS_FAILURE: u16 = 0x11;
    pub const DID_ALLOC_FAILURE: u16 = 0x12;
    pub const DID_MEDIUM_ERROR: u16 = 0x13;
}

pub mod sense_key {
    pub const NO_SENSE: u8 = 0x0;
    pub const RECOVERED_ERROR: u8 = 0x1;
    pub const NOT_READY: u8 = 0x2;
    pub const MEDIUM_ERROR: u8 = 0x3;
    pub const HARDWARE_ERROR: u8 = 0x4;
    pub const ILLEGAL_REQUEST: u8 = 0x5;
    pub const UNIT_ATTENTION: u8 = 0x6;
    pub const DATA_PROTECT: u8 = 0x7;
    pub const ABORTED_COMMAND: u8 = 0xB;
}

pub const SCSI_SENSE_BUFFERSIZE: usize = 96;

/// Data transfer direction constants for `HkScsiCmd::direction`.
pub const SCSI_DIR_NONE: u8 = 0;
pub const SCSI_DIR_TO_DEV: u8 = 1;
pub const SCSI_DIR_FROM_DEV: u8 = 2;

// ============================================================================
// CDB, INQUIRY, READ CAPACITY, REPORT LUNS, Sense helpers
// ============================================================================

#[derive(Debug, Clone, Copy)]
pub struct Cdb {
    pub bytes: [u8; 16],
    pub len: u8,
}

impl Cdb {
    pub const fn new(len: u8) -> Self {
        Self {
            bytes: [0; 16],
            len,
        }
    }

    pub fn from_slice(raw: &[u8]) -> Option<Self> {
        if raw.is_empty() || raw.len() > 16 {
            return None;
        }
        let mut bytes = [0u8; 16];
        bytes[..raw.len()].copy_from_slice(raw);
        Some(Self {
            bytes,
            len: raw.len() as u8,
        })
    }

    pub fn test_unit_ready() -> Self {
        let mut c = Self::new(6);
        c.bytes[0] = opcode::TEST_UNIT_READY;
        c
    }

    /// START STOP UNIT: start spinning the disk up and return at once
    /// (IMMED, as Linux sd_spinup_disk)
    pub fn start_unit() -> Self {
        let mut c = Self::new(6);
        c.bytes[0] = opcode::START_STOP_UNIT;
        c.bytes[1] = 1;
        c.bytes[4] = 1;
        c
    }

    pub fn request_sense(alloc_len: u8) -> Self {
        let mut c = Self::new(6);
        c.bytes[0] = opcode::REQUEST_SENSE;
        c.bytes[4] = alloc_len;
        c
    }

    pub fn inquiry(alloc_len: u8) -> Self {
        let mut c = Self::new(6);
        c.bytes[0] = opcode::INQUIRY;
        c.bytes[4] = alloc_len;
        c
    }

    pub fn report_luns(alloc_len: u32) -> Self {
        let mut c = Self::new(12);
        c.bytes[0] = opcode::REPORT_LUNS;
        c.bytes[6..10].copy_from_slice(&alloc_len.to_be_bytes());
        c
    }

    pub fn read_capacity_10() -> Self {
        let mut c = Self::new(10);
        c.bytes[0] = opcode::READ_CAPACITY_10;
        c
    }

    pub fn read_capacity_16() -> Self {
        let mut c = Self::new(16);
        c.bytes[0] = opcode::SERVICE_ACTION_IN_16;
        c.bytes[1] = opcode::SAI_READ_CAPACITY_16;
        c.bytes[10..14].copy_from_slice(&32u32.to_be_bytes());
        c
    }

    pub fn read_10(lba: u32, transfer_length: u16) -> Self {
        let mut c = Self::new(10);
        c.bytes[0] = opcode::READ_10;
        c.bytes[2..6].copy_from_slice(&lba.to_be_bytes());
        c.bytes[7..9].copy_from_slice(&transfer_length.to_be_bytes());
        c
    }

    pub fn write_10(lba: u32, transfer_length: u16) -> Self {
        let mut c = Self::new(10);
        c.bytes[0] = opcode::WRITE_10;
        c.bytes[2..6].copy_from_slice(&lba.to_be_bytes());
        c.bytes[7..9].copy_from_slice(&transfer_length.to_be_bytes());
        c
    }

    pub fn rw_16(write: bool, lba: u64, transfer_length: u32) -> Self {
        let mut c = Self::new(16);
        c.bytes[0] = if write {
            opcode::WRITE_16
        } else {
            opcode::READ_16
        };
        c.bytes[2..10].copy_from_slice(&lba.to_be_bytes());
        c.bytes[10..14].copy_from_slice(&transfer_length.to_be_bytes());
        c
    }

    pub fn rw(write: bool, lba: u64, count: u32, use_16: bool) -> Self {
        if use_16 || lba > u64::from(u32::MAX) || count > u32::from(u16::MAX) {
            Self::rw_16(write, lba, count)
        } else if write {
            Self::write_10(lba as u32, count as u16)
        } else {
            Self::read_10(lba as u32, count as u16)
        }
    }

    /// Write to the medium itself: for a WRITE (10) or (16)
    #[must_use]
    pub fn with_fua(mut self) -> Self {
        self.bytes[1] |= 0x08;
        self
    }

    /// MODE SENSE for the current values of `page`, in its 10 byte form if
    /// `long` (else `len` is below 256); `dbd`: without block descriptors
    pub fn mode_sense(page: u8, dbd: bool, long: bool, len: u16) -> Self {
        let mut c = if long {
            let mut c = Self::new(10);
            c.bytes[0] = opcode::MODE_SENSE_10;
            c.bytes[7..9].copy_from_slice(&len.to_be_bytes());
            c
        } else {
            let mut c = Self::new(6);
            c.bytes[0] = opcode::MODE_SENSE_6;
            c.bytes[4] = len as u8;
            c
        };
        c.bytes[1] = u8::from(dbd) << 3;
        c.bytes[2] = page;
        c
    }

    pub fn synchronize_cache_10() -> Self {
        let mut c = Self::new(10);
        c.bytes[0] = opcode::SYNCHRONIZE_CACHE_10;
        c
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct InquiryData {
    pub peripheral: u8,
    pub rmb: u8,
    pub version: u8,
    pub response_format: u8,
    pub additional_length: u8,
    pub flags: [u8; 3],
    pub vendor: [u8; 8],
    pub product: [u8; 16],
    pub revision: [u8; 4],
}

impl InquiryData {
    pub fn from_bytes(d: &[u8; 36]) -> Self {
        let mut out = Self {
            peripheral: d[0],
            rmb: d[1],
            version: d[2],
            response_format: d[3],
            additional_length: d[4],
            ..Self::default()
        };
        out.flags.copy_from_slice(&d[5..8]);
        out.vendor.copy_from_slice(&d[8..16]);
        out.product.copy_from_slice(&d[16..32]);
        out.revision.copy_from_slice(&d[32..36]);
        out
    }

    pub fn peripheral_qualifier(&self) -> u8 {
        (self.peripheral >> 5) & 0x07
    }

    pub fn device_type(&self) -> u8 {
        self.peripheral & 0x1F
    }

    /// Its medium can be changed (the RMB bit)
    pub fn removable(&self) -> bool {
        self.rmb & 0x80 != 0
    }

    pub fn scsi_level(&self) -> u8 {
        let mut level = self.version & 0x0f;
        if level >= 2 || (level == 1 && (self.response_format & 0x0f) == 1) {
            level += 1;
        }
        level
    }

    pub fn as_bytes(&self) -> [u8; 36] {
        let mut out = [0u8; 36];
        out[0] = self.peripheral;
        out[1] = self.rmb;
        out[2] = self.version;
        out[3] = self.response_format;
        out[4] = self.additional_length;
        out[5..8].copy_from_slice(&self.flags);
        out[8..16].copy_from_slice(&self.vendor);
        out[16..32].copy_from_slice(&self.product);
        out[32..36].copy_from_slice(&self.revision);
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capacity {
    pub blocks: u64,
    pub block_size: u32,
}

/// READ CAPACITY (10)'s answer; none: the disk is larger than it can say
pub fn capacity_10(d: &[u8; 8]) -> Option<Capacity> {
    let last = u32::from_be_bytes([d[0], d[1], d[2], d[3]]);
    (last != u32::MAX).then(|| Capacity {
        blocks: u64::from(last) + 1,
        block_size: u32::from_be_bytes([d[4], d[5], d[6], d[7]]),
    })
}

pub fn capacity_16(d: &[u8; 32]) -> Capacity {
    let last = u64::from_be_bytes(d[0..8].try_into().unwrap_or([0; 8]));
    Capacity {
        blocks: last.saturating_add(1),
        block_size: u32::from_be_bytes([d[8], d[9], d[10], d[11]]),
    }
}

pub fn scsilun_to_int(scsilun: &[u8; 8]) -> u64 {
    let mut lun = 0u64;
    let mut i = 0;
    while i < 8 {
        lun |= (u64::from(scsilun[i]) << ((i + 1) * 8)) | (u64::from(scsilun[i + 1]) << (i * 8));
        i += 2;
    }
    lun
}

pub fn parse_report_luns(data: &[u8]) -> Option<Vec<u64>> {
    if data.len() < 8 {
        return None;
    }
    let list_len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let avail = data.len() - 8;
    let bytes = list_len.min(avail);
    let count = bytes / 8;
    let mut out = Vec::new();
    out.try_reserve_exact(count).ok()?;
    for i in 0..count {
        let off = 8 + i * 8;
        let entry: [u8; 8] = data[off..off + 8].try_into().ok()?;
        out.push(scsilun_to_int(&entry));
    }
    Some(out)
}

/// Extract `(sense_key, asc, ascq)` from fixed (`0x70`/`0x71`) or descriptor (`0x72`/`0x73`) sense.
pub fn parse_sense_hdr(buf: &[u8], len: usize) -> (u8, u8, u8) {
    let n = len.min(buf.len());
    if n < 3 {
        return (0, 0, 0);
    }
    match buf[0] & 0x7f {
        0x70 | 0x71 => {
            let sk = buf[2] & 0x0f;
            let asc = if n > 12 { buf[12] } else { 0 };
            let ascq = if n > 13 { buf[13] } else { 0 };
            (sk, asc, ascq)
        }
        0x72 | 0x73 => {
            let sk = buf[1] & 0x0f;
            let asc = if n > 2 { buf[2] } else { 0 };
            let ascq = if n > 3 { buf[3] } else { 0 };
            (sk, asc, ascq)
        }
        _ => (0, 0, 0),
    }
}

/// Build an 18-byte fixed-format sense buffer.
pub fn build_fixed_sense(sense_key: u8, asc: u8, ascq: u8) -> ([u8; SCSI_SENSE_BUFFERSIZE], u32) {
    let mut buf = [0u8; SCSI_SENSE_BUFFERSIZE];
    buf[0] = 0x70;
    buf[2] = sense_key & 0x0f;
    buf[7] = 10;
    buf[12] = asc;
    buf[13] = ascq;
    (buf, 18)
}

// ============================================================================
// Inter-module C-ABI types (`scsi.ko` <-> `usb_storage.ko`, `ata.ko`)
// ============================================================================

/// Opaque SCSI host handle (`Arc<ScsiHostDev>`).
#[repr(C)]
pub struct HkScsiHost {
    _opaque: [u8; 0],
}

/// One SCSI command across the `scsi` C-ABI.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkScsiCmd {
    pub cdb: [u8; 16],
    pub cdb_len: u8,
    pub direction: u8,
    pub _pad: [u8; 2],
    pub timeout_ms: u32,
    pub data: *mut u8,
    pub data_len: usize,
}

/// Completion result of a SCSI command across the `scsi` C-ABI.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkScsiCompletion {
    pub transferred: usize,
    pub sam_status: u8,
    /// `scsi`: the sense reports the transport's own reset, so the
    /// command may be sent again (Linux `expecting_cc_ua`)
    pub reset_ua: bool,
    pub host_status: u16,
    pub sense_len: u32,
    pub sense: [u8; SCSI_SENSE_BUFFERSIZE],
}

impl Default for HkScsiCompletion {
    fn default() -> Self {
        Self {
            transferred: 0,
            sam_status: sam_status::GOOD,
            reset_ua: false,
            host_status: host_status::DID_OK,
            sense_len: 0,
            sense: [0; SCSI_SENSE_BUFFERSIZE],
        }
    }
}

impl HkScsiCompletion {
    pub fn is_good(&self) -> bool {
        self.host_status == host_status::DID_OK && self.sam_status == sam_status::GOOD
    }
}

/// Which form of MODE SENSE the host's disks take (Linux sdev->use_10_for_ms,
/// skip_ms_page_8, use_192_bytes_for_3f)
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModeSense {
    Six = 0,
    Ten = 1,
    /// As USB mass storage needs it: a disk is asked by MODE SENSE (6) for
    /// 192 bytes of all pages, as Windows does, after a first read; others
    /// as `Ten`
    Usb = 2,
}

/// Transport ops table passed to `hk_scsi_host_alloc`.
///
/// `execute` returns `-EIO` or `-ETIMEDOUT` after it failed a command and
/// reset the bus for it, so each device's next command reports a reset.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkScsiHostOps {
    pub ctx: *mut c_void,
    /// The transport\'s module (a `ModuleOwner`), which an open device of the
    /// host pins; read while the host is being allocated
    pub owner: *const HkModWeak,
    pub execute: unsafe extern "C" fn(
        ctx: *mut c_void,
        target: u8,
        lun: u8,
        cmd: *const HkScsiCmd,
        comp_out: *mut HkScsiCompletion,
    ) -> i32,
    pub drop_ctx: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
    pub num_targets: u8,
    pub mode_sense: ModeSense,
    pub _pad0: [u8; 2],
    pub max_channel: u32,
    pub max_lun: u64,
    pub can_queue: i32,
    pub cmd_per_lun: i16,
    pub sg_tablesize: u16,
}

// ============================================================================
// Symbols exported by `scsi.ko` (`__ksymtab`)
// ============================================================================

#[doc(hidden)]
pub use hk_mod as __hk_mod;

/// Single-source C-ABI symbol table exported by `scsi.ko` (`__ksymtab`).
#[macro_export]
macro_rules! scsi_syms {
    ($($mode:tt)+) => {
        $crate::__hk_mod::__hk_abi::__hk_syms_expand! {
            $($mode)+;
            unsafe fn hk_scsi_host_alloc(
                proc_name: *const u8,
                proc_name_len: usize,
                ops: *const $crate::HkScsiHostOps,
                err_out: *mut i32,
            ) -> *mut $crate::HkScsiHost;
            unsafe fn hk_scsi_host_add(
                host: *mut $crate::HkScsiHost,
                parent: *const $crate::__hk_mod::drv_abi::HkDevice,
            ) -> i32;
            unsafe fn hk_scsi_host_no(host: *const $crate::HkScsiHost) -> u32;
            unsafe fn hk_scsi_host_dev(host: *const $crate::HkScsiHost) -> *const $crate::__hk_mod::drv_abi::HkDevice;
            unsafe fn hk_scsi_host_scan(host: *mut $crate::HkScsiHost) -> i32;
            unsafe fn hk_scsi_host_remove(host: *mut $crate::HkScsiHost);
            unsafe fn hk_scsi_host_put(host: *mut $crate::HkScsiHost);
        }
    };
}

scsi_syms!(@extern_imports);

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::size_of;

    /// A command's length goes with its group: the opcode's top 3 bits
    /// (Linux COMMAND_SIZE)
    #[test]
    fn cdb_lengths() {
        for c in [
            Cdb::test_unit_ready(),
            Cdb::start_unit(),
            Cdb::request_sense(18),
            Cdb::inquiry(36),
            Cdb::read_capacity_10(),
            Cdb::read_capacity_16(),
            Cdb::synchronize_cache_10(),
            Cdb::rw(false, 0, 1, false),
            Cdb::rw(true, 0, 1, true),
        ] {
            let want = [6, 10, 10, 12, 16, 12, 10, 10][usize::from(c.bytes[0] >> 5)];
            assert_eq!(c.len, want, "opcode {:#x}", c.bytes[0]);
        }
    }

    /// START UNIT returns at once (IMMED) and the caller polls: a disk
    /// slower than the command's timeout is not reset while it spins up
    #[test]
    fn start_unit_immed() {
        let c = Cdb::start_unit();
        assert_eq!(c.bytes[..6], [opcode::START_STOP_UNIT, 1, 0, 0, 1, 0]);
    }

    #[test]
    fn scsi_proto_and_abi() {
        assert_eq!(size_of::<InquiryData>(), 36);
        assert_eq!(size_of::<HkScsiCmd>(), 40);
        assert_eq!(size_of::<HkScsiCompletion>(), 112);
        assert_eq!(size_of::<HkScsiHostOps>(), 56);

        let c = Cdb::rw(false, 5, 8, false);
        assert_eq!((c.len, c.bytes[0]), (10, opcode::READ_10));
        let c = Cdb::rw(true, 1 << 32, 8, false);
        assert_eq!((c.len, c.bytes[0]), (16, opcode::WRITE_16));
        assert_eq!(&c.bytes[2..10], &(1u64 << 32).to_be_bytes());
        assert_eq!(&c.bytes[10..14], &8u32.to_be_bytes());
        assert_eq!(Cdb::rw(false, 0, 0x1_0000, false).len, 16);
        assert_eq!(Cdb::rw(false, 0, 1, true).len, 16);

        let mut d = [0u8; 32];
        d[0..8].copy_from_slice(&0x1_2345_6789u64.to_be_bytes());
        d[8..12].copy_from_slice(&4096u32.to_be_bytes());
        let cap = capacity_16(&d);
        assert_eq!((cap.blocks, cap.block_size), (0x1_2345_678a, 4096));
        let cap = capacity_10(&[0xff, 0xff, 0xff, 0xfe, 0, 0, 2, 0]);
        let want = (u64::from(u32::MAX), 512);
        assert_eq!(cap.map(|c| (c.blocks, c.block_size)), Some(want));
        assert_eq!(capacity_10(&[0xff; 8]), None);

        let mut raw = [0u8; 36];
        for (b, i) in raw.iter_mut().zip(0u8..) {
            *b = i;
        }
        assert_eq!(InquiryData::from_bytes(&raw).as_bytes(), raw);

        assert_eq!(
            scsilun_to_int(&[0xd2, 0x04, 0x0b, 0x03, 0, 0, 0, 0]),
            0x0b03d204
        );
        let mut buf = [0u8; 24];
        buf[0..4].copy_from_slice(&16u32.to_be_bytes());
        buf[16..24].copy_from_slice(&[0, 2, 0, 0, 0, 0, 0, 0]);
        assert_eq!(parse_report_luns(&buf).unwrap(), alloc::vec![0, 2]);
        assert!(parse_report_luns(&[0u8; 4]).is_none());

        let (sbuf, slen) = build_fixed_sense(sense_key::ILLEGAL_REQUEST, 0x24, 0x00);
        assert_eq!(
            parse_sense_hdr(&sbuf, slen as usize),
            (sense_key::ILLEGAL_REQUEST, 0x24, 0x00)
        );
    }
}
