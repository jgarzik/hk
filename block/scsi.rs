//! SCSI Command Definitions and Transport Abstraction
//!
//! Provides SCSI command structures, CDB builders, and the ScsiHost trait
//! that transport drivers (SAT, USB Mass Storage) implement.
#![expect(clippy::undocumented_unsafe_blocks)] // TODO(unsafe): SAFETY comments (doc/UNSAFE.md)

use crate::util::kalloc::try_box;
use alloc::sync::Arc;
use alloc::vec::Vec;

/// SCSI operation codes
pub mod opcode {
    /// Test Unit Ready - check if device is ready
    pub const TEST_UNIT_READY: u8 = 0x00;
    /// Request Sense - retrieve sense data after CHECK CONDITION
    pub const REQUEST_SENSE: u8 = 0x03;
    /// Inquiry - get device identification
    pub const INQUIRY: u8 = 0x12;
    /// Read Capacity (10) - get disk size
    pub const READ_CAPACITY_10: u8 = 0x25;
    /// Read (10) - read data
    pub const READ_10: u8 = 0x28;
    /// Write (10) - write data
    pub const WRITE_10: u8 = 0x2A;
    /// Synchronize Cache (10) - flush cache to media
    pub const SYNCHRONIZE_CACHE_10: u8 = 0x35;
    /// Read (16) / Write (16): 64-bit LBA, 32-bit length
    pub const READ_16: u8 = 0x88;
    pub const WRITE_16: u8 = 0x8A;
    /// Service Action In (16); service action READ CAPACITY (16)
    pub const SERVICE_ACTION_IN_16: u8 = 0x9E;
    pub const SAI_READ_CAPACITY_16: u8 = 0x10;
    /// Report LUNs - discover logical units on a target
    pub const REPORT_LUNS: u8 = 0xA0;
}

/// SCSI device types (from INQUIRY response, Linux include/scsi/scsi_proto.h)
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

/// SCSI SAM status codes (Linux include/scsi/scsi_proto.h)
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

/// SCSI host adapter status codes (Linux DID_* in include/scsi/scsi.h)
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

/// Standard SCSI sense buffer size (Linux SCSI_SENSE_BUFFERSIZE)
pub const SCSI_SENSE_BUFFERSIZE: usize = 96;

/// SCSI sense keys for error reporting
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

/// SCSI Command Descriptor Block (CDB)
///
/// Contains the raw command bytes sent to the device.
/// CDB length varies by command: 6, 10, 12, or 16 bytes.
#[derive(Debug, Clone)]
pub struct Cdb {
    /// Raw CDB bytes (max 16)
    pub bytes: [u8; 16],
    /// Actual CDB length
    pub len: usize,
}

impl Cdb {
    /// Create a 6-byte CDB (zeroed)
    pub fn new_6() -> Self {
        Self {
            bytes: [0; 16],
            len: 6,
        }
    }

    /// Create a 10-byte CDB (zeroed)
    pub fn new_10() -> Self {
        Self {
            bytes: [0; 16],
            len: 10,
        }
    }

    /// Create a 12-byte CDB (zeroed)
    pub fn new_12() -> Self {
        Self {
            bytes: [0; 16],
            len: 12,
        }
    }

    /// Create a 16-byte CDB (zeroed)
    pub fn new_16() -> Self {
        Self {
            bytes: [0; 16],
            len: 16,
        }
    }

    /// Build a CDB from raw bytes (1..=16 bytes)
    pub fn from_slice(raw: &[u8]) -> Option<Self> {
        if raw.is_empty() || raw.len() > 16 {
            return None;
        }
        let mut bytes = [0u8; 16];
        bytes[..raw.len()].copy_from_slice(raw);
        Some(Self {
            bytes,
            len: raw.len(),
        })
    }

    /// Build REQUEST SENSE CDB (6-byte, allocation length typically 18 or 96)
    pub fn request_sense(alloc_len: u8) -> Self {
        let mut cdb = Self::new_6();
        cdb.bytes[0] = opcode::REQUEST_SENSE;
        cdb.bytes[4] = alloc_len;
        cdb
    }

    /// Build REPORT LUNS CDB (12-byte, Linux scsi_report_lun_scan)
    pub fn report_luns(alloc_len: u32) -> Self {
        let mut cdb = Self::new_12();
        cdb.bytes[0] = opcode::REPORT_LUNS;
        cdb.bytes[6..10].copy_from_slice(&alloc_len.to_be_bytes());
        cdb
    }

    /// Build READ CAPACITY(16): 32 bytes of capacity data
    pub fn read_capacity_16() -> Self {
        let mut cdb = Self::new_16();
        cdb.bytes[0] = opcode::SERVICE_ACTION_IN_16;
        cdb.bytes[1] = opcode::SAI_READ_CAPACITY_16;
        cdb.bytes[10..14].copy_from_slice(&32u32.to_be_bytes());
        cdb
    }

    /// Build READ(16) or WRITE(16)
    pub fn rw_16(write: bool, lba: u64, transfer_length: u32) -> Self {
        let mut cdb = Self::new_16();
        cdb.bytes[0] = if write {
            opcode::WRITE_16
        } else {
            opcode::READ_16
        };
        cdb.bytes[2..10].copy_from_slice(&lba.to_be_bytes());
        cdb.bytes[10..14].copy_from_slice(&transfer_length.to_be_bytes());
        cdb
    }

    /// The READ/WRITE CDB for `count` blocks at `lba` (Linux
    /// sd_setup_rw_cmnd): 16-byte if the disk needs it (`use_16`) or the
    /// LBA or count does not fit READ(10), else 10-byte
    pub fn rw(write: bool, lba: u64, count: u32, use_16: bool) -> Self {
        if use_16 || lba > u64::from(u32::MAX) || count > u32::from(u16::MAX) {
            Self::rw_16(write, lba, count)
        } else if write {
            Self::write_10(lba as u32, count as u16)
        } else {
            Self::read_10(lba as u32, count as u16)
        }
    }

    /// Build TEST UNIT READY CDB
    pub fn test_unit_ready() -> Self {
        let mut cdb = Self::new_6();
        cdb.bytes[0] = opcode::TEST_UNIT_READY;
        cdb
    }

    /// Build INQUIRY CDB
    ///
    /// # Arguments
    /// * `alloc_len` - Allocation length for response (typically 36 or 96)
    pub fn inquiry(alloc_len: u8) -> Self {
        let mut cdb = Self::new_6();
        cdb.bytes[0] = opcode::INQUIRY;
        cdb.bytes[4] = alloc_len;
        cdb
    }

    /// Build READ CAPACITY(10) CDB
    pub fn read_capacity_10() -> Self {
        let mut cdb = Self::new_10();
        cdb.bytes[0] = opcode::READ_CAPACITY_10;
        cdb
    }

    /// Build READ(10) CDB
    ///
    /// # Arguments
    /// * `lba` - Logical Block Address to start reading from
    /// * `transfer_length` - Number of blocks to read
    pub fn read_10(lba: u32, transfer_length: u16) -> Self {
        let mut cdb = Self::new_10();
        cdb.bytes[0] = opcode::READ_10;
        // LBA is bytes 2-5, big-endian
        cdb.bytes[2..6].copy_from_slice(&lba.to_be_bytes());
        // Transfer length is bytes 7-8, big-endian
        cdb.bytes[7..9].copy_from_slice(&transfer_length.to_be_bytes());
        cdb
    }

    /// Build WRITE(10) CDB
    ///
    /// # Arguments
    /// * `lba` - Logical Block Address to start writing to
    /// * `transfer_length` - Number of blocks to write
    pub fn write_10(lba: u32, transfer_length: u16) -> Self {
        let mut cdb = Self::new_10();
        cdb.bytes[0] = opcode::WRITE_10;
        // LBA is bytes 2-5, big-endian
        cdb.bytes[2..6].copy_from_slice(&lba.to_be_bytes());
        // Transfer length is bytes 7-8, big-endian
        cdb.bytes[7..9].copy_from_slice(&transfer_length.to_be_bytes());
        cdb
    }

    /// Build SYNCHRONIZE CACHE(10) CDB
    pub fn synchronize_cache_10() -> Self {
        let mut cdb = Self::new_10();
        cdb.bytes[0] = opcode::SYNCHRONIZE_CACHE_10;
        cdb
    }
}

/// Data transfer direction for SCSI commands
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataDirection {
    /// No data transfer
    None,
    /// Data transfer to device (write)
    ToDevice,
    /// Data transfer from device (read)
    FromDevice,
}

/// SCSI command with data transfer information
pub struct ScsiCommand {
    /// Command Descriptor Block
    pub cdb: Cdb,
    /// Data transfer direction
    pub direction: DataDirection,
    /// Data buffer pointer (for read/write operations)
    pub data: Option<*mut u8>,
    /// Data buffer length
    pub data_len: usize,
    /// Command timeout in milliseconds
    pub timeout_ms: u32,
}

// SAFETY: ScsiCommand is only used within controlled contexts
// where the data pointer validity is ensured by the caller
unsafe impl Send for ScsiCommand {}
unsafe impl Sync for ScsiCommand {}

impl ScsiCommand {
    /// Create a command with no data transfer
    pub fn no_data(cdb: Cdb, timeout_ms: u32) -> Self {
        Self {
            cdb,
            direction: DataDirection::None,
            data: None,
            data_len: 0,
            timeout_ms,
        }
    }

    /// Create a read command (data from device)
    pub fn read(cdb: Cdb, data: *mut u8, data_len: usize, timeout_ms: u32) -> Self {
        Self {
            cdb,
            direction: DataDirection::FromDevice,
            data: Some(data),
            data_len,
            timeout_ms,
        }
    }

    /// Create a write command (data to device)
    pub fn write(cdb: Cdb, data: *mut u8, data_len: usize, timeout_ms: u32) -> Self {
        Self {
            cdb,
            direction: DataDirection::ToDevice,
            data: Some(data),
            data_len,
            timeout_ms,
        }
    }
}

/// SCSI error types
#[derive(Debug, Clone)]
pub enum ScsiError {
    /// Generic I/O error
    IoError,
    /// Command timed out
    Timeout,
    /// Check Condition status with sense data
    CheckCondition { sense_key: u8, asc: u8, ascq: u8 },
    /// Device not ready
    NotReady,
    /// Medium error (bad sector, etc.)
    MediumError,
    /// Hardware error
    HardwareError,
    /// Illegal request (invalid command/parameter)
    IllegalRequest,
    /// Unit attention (media changed, etc.)
    UnitAttention,
    /// Command not supported by transport
    NotSupported,
    /// Device not present
    NoDevice,
    /// No memory for the command's buffer
    NoMemory,
}

/// Raw SCSI sense buffer captured on CHECK CONDITION
#[derive(Debug, Clone)]
pub struct ScsiSense {
    pub buf: [u8; SCSI_SENSE_BUFFERSIZE],
    pub len: usize,
}

impl Default for ScsiSense {
    fn default() -> Self {
        Self {
            buf: [0; SCSI_SENSE_BUFFERSIZE],
            len: 0,
        }
    }
}

impl ScsiSense {
    /// Construct fixed-format sense data from `(sense_key, asc, ascq)` (Linux
    /// `scsi_build_sense_buffer`).
    pub fn fixed(sense_key: u8, asc: u8, ascq: u8) -> Self {
        let mut s = Self {
            buf: [0; SCSI_SENSE_BUFFERSIZE],
            len: 18,
        };
        s.buf[0] = 0x70;
        s.buf[2] = sense_key & 0x0f;
        s.buf[7] = 10; // additional sense length (18 - 8)
        s.buf[12] = asc;
        s.buf[13] = ascq;
        s
    }

    /// Extract `(sense_key, asc, ascq)` from fixed (`0x70`/`0x71`) or
    /// descriptor (`0x72`/`0x73`) format sense data (Linux `scsi_normalize_sense`).
    pub fn parse_hdr(&self) -> (u8, u8, u8) {
        if self.len < 3 {
            return (0, 0, 0);
        }
        let code = self.buf[0] & 0x7f;
        match code {
            0x70 | 0x71 => {
                let sk = self.buf[2] & 0x0f;
                let asc = if self.len > 12 { self.buf[12] } else { 0 };
                let ascq = if self.len > 13 { self.buf[13] } else { 0 };
                (sk, asc, ascq)
            }
            0x72 | 0x73 => {
                let sk = self.buf[1] & 0x0f;
                let asc = if self.len > 2 { self.buf[2] } else { 0 };
                let ascq = if self.len > 3 { self.buf[3] } else { 0 };
                (sk, asc, ascq)
            }
            _ => (0, 0, 0),
        }
    }
}

/// Rich completion status of a SCSI command (used by SCSI midlayer and `SG_IO`).
#[derive(Debug, Clone)]
pub struct ScsiCompletion {
    /// Bytes actually transferred (requested minus residue)
    pub transferred: usize,
    /// Raw SAM status byte (`sam_status::GOOD`, `sam_status::CHECK_CONDITION`, ...)
    pub sam_status: u8,
    /// Host adapter status (`host_status::DID_OK`, `DID_TIME_OUT`, ...)
    pub host_status: u16,
    /// Sense data populated when `sam_status == sam_status::CHECK_CONDITION`
    pub sense: ScsiSense,
}

impl ScsiCompletion {
    pub fn good(transferred: usize) -> Self {
        Self {
            transferred,
            sam_status: sam_status::GOOD,
            host_status: host_status::DID_OK,
            sense: ScsiSense::default(),
        }
    }

    pub fn is_good(&self) -> bool {
        self.host_status == host_status::DID_OK && self.sam_status == sam_status::GOOD
    }
}

/// Result type for SCSI operations
pub type ScsiResult<T> = Result<T, ScsiError>;

/// SCSI Host trait - transport abstraction
///
/// Implemented by transport drivers like SAT (SCSI-to-ATA Translation)
/// or USB Mass Storage to execute SCSI commands.
pub trait ScsiHost: Send + Sync {
    /// Execute a SCSI command
    ///
    /// # Arguments
    /// * `target` - Target ID (0-15 typically)
    /// * `lun` - Logical Unit Number
    /// * `cmd` - The SCSI command to execute
    ///
    /// # Returns
    /// Number of bytes transferred on success
    fn execute(&self, target: u8, lun: u8, cmd: &ScsiCommand) -> ScsiResult<usize>;

    /// Execute a SCSI command returning full SAM status, host status, residue,
    /// and auto-fetched sense buffer (used by SCSI midlayer and `SG_IO`).
    ///
    /// Default implementation delegates to [`execute`](Self::execute).
    fn execute_cmd(&self, target: u8, lun: u8, cmd: &ScsiCommand) -> ScsiResult<ScsiCompletion> {
        match self.execute(target, lun, cmd) {
            Ok(n) => Ok(ScsiCompletion::good(n)),
            Err(ScsiError::CheckCondition {
                sense_key,
                asc,
                ascq,
            }) => Ok(ScsiCompletion {
                transferred: 0,
                sam_status: sam_status::CHECK_CONDITION,
                host_status: host_status::DID_OK,
                sense: ScsiSense::fixed(sense_key, asc, ascq),
            }),
            Err(e) => Err(e),
        }
    }

    /// Get host adapter name for debugging / sysfs `proc_name`
    fn name(&self) -> &str;

    /// Get number of targets supported (`max_id`)
    fn num_targets(&self) -> u8;

    /// Highest channel number supported (0 = single channel)
    fn max_channel(&self) -> u32 {
        0
    }

    /// Maximum LUN count supported (exclusive upper bound for sequential scan)
    fn max_lun(&self) -> u64 {
        8
    }

    /// Maximum commands the host can queue concurrently
    fn can_queue(&self) -> i32 {
        1
    }

    /// Maximum commands per LUN
    fn cmd_per_lun(&self) -> i16 {
        1
    }

    /// Maximum scatter-gather segments per command
    fn sg_tablesize(&self) -> u16 {
        128
    }
}

/// INQUIRY response data (standard 36 bytes)
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct InquiryData {
    /// Peripheral device type and qualifier
    pub peripheral: u8,
    /// Removable media bit
    pub rmb: u8,
    /// Version
    pub version: u8,
    /// Response data format
    pub response_format: u8,
    /// Additional length
    pub additional_length: u8,
    /// Flags
    pub flags: [u8; 3],
    /// Vendor identification (8 bytes, ASCII)
    pub vendor: [u8; 8],
    /// Product identification (16 bytes, ASCII)
    pub product: [u8; 16],
    /// Product revision (4 bytes, ASCII)
    pub revision: [u8; 4],
}

impl InquiryData {
    /// Get peripheral qualifier (bits 7:5 of byte 0; 0 = connected, 3 = not present)
    pub fn peripheral_qualifier(&self) -> u8 {
        (self.peripheral >> 5) & 0x07
    }

    /// Get peripheral device type (bits 4:0 of byte 0)
    pub fn device_type(&self) -> u8 {
        self.peripheral & 0x1F
    }

    /// Linux `scsi_level` derived from INQUIRY bytes 2 and 3 (Linux
    /// `drivers/scsi/scsi_scan.c:845`).
    pub fn scsi_level(&self) -> u8 {
        let mut level = self.version & 0x0f;
        if level >= 2 || (level == 1 && (self.response_format & 0x0f) == 1) {
            level += 1;
        }
        level
    }

    /// Check if device is a disk
    pub fn is_disk(&self) -> bool {
        self.device_type() == device_type::DISK
    }

    /// Raw 36-byte INQUIRY payload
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

    /// Get vendor string (trimmed)
    pub fn vendor_str(&self) -> &[u8] {
        trim_ascii(&self.vendor)
    }

    /// Get product string (trimmed)
    pub fn product_str(&self) -> &[u8] {
        trim_ascii(&self.product)
    }

    /// Get product revision string (trimmed)
    pub fn revision_str(&self) -> &[u8] {
        trim_ascii(&self.revision)
    }
}

/// Convert an 8-byte SCSI LUN descriptor to a 64-bit integer (Linux
/// `scsilun_to_int` in `drivers/scsi/scsi_common.c`).
pub fn scsilun_to_int(scsilun: &[u8; 8]) -> u64 {
    let mut lun = 0u64;
    let mut i = 0;
    while i < 8 {
        lun |= (u64::from(scsilun[i]) << ((i + 1) * 8)) | (u64::from(scsilun[i + 1]) << (i * 8));
        i += 2;
    }
    lun
}

/// Parse a `REPORT LUNS` response buffer (8-byte header + N 8-byte LUN
/// descriptors) into LUN numbers. Returns `None` if the header is truncated.
pub fn parse_report_luns(data: &[u8]) -> Option<Vec<u64>> {
    if data.len() < 8 {
        return None;
    }
    let list_len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let avail = data.len() - 8;
    let bytes = list_len.min(avail);
    let count = bytes / 8;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let off = 8 + i * 8;
        let entry: [u8; 8] = data[off..off + 8].try_into().ok()?;
        out.push(scsilun_to_int(&entry));
    }
    Some(out)
}

/// READ CAPACITY(10) response data
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ReadCapacityData {
    /// Returned Logical Block Address (last LBA)
    pub last_lba: [u8; 4],
    /// Block length in bytes
    pub block_length: [u8; 4],
}

impl ReadCapacityData {
    /// Get last LBA (big-endian)
    pub fn last_lba(&self) -> u32 {
        u32::from_be_bytes(self.last_lba)
    }

    /// Get block length (big-endian)
    pub fn block_length(&self) -> u32 {
        u32::from_be_bytes(self.block_length)
    }

    /// Get total capacity in blocks
    pub fn total_blocks(&self) -> u64 {
        u64::from(self.last_lba()) + 1
    }
}

/// Trim trailing spaces from ASCII string
fn trim_ascii(s: &[u8]) -> &[u8] {
    let end = s
        .iter()
        .rposition(|&c| c != b' ' && c != 0)
        .map_or(0, |i| i + 1);
    &s[..end]
}

/// Execute TEST UNIT READY and return success/failure
///
/// USB mass storage devices often need time to initialize after connection.
/// This function retries the TEST UNIT READY command multiple times with
/// delays between attempts, which is standard behavior for USB MSC devices.
pub fn test_unit_ready(host: &Arc<dyn ScsiHost>, target: u8, lun: u8) -> ScsiResult<()> {
    // USB mass storage devices may need several attempts to become ready
    const MAX_RETRIES: u32 = 5;
    const RETRY_DELAY_MS: u32 = 100;

    let cmd = ScsiCommand::no_data(Cdb::test_unit_ready(), 5000);

    for attempt in 0..MAX_RETRIES {
        match host.execute(target, lun, &cmd) {
            Ok(_) => return Ok(()),
            Err(e) => {
                if attempt + 1 < MAX_RETRIES {
                    // Wait before retrying
                    for _ in 0..RETRY_DELAY_MS {
                        for _ in 0..10000 {
                            core::hint::spin_loop();
                        }
                    }
                } else {
                    return Err(e);
                }
            }
        }
    }
    Ok(())
}

/// Execute INQUIRY and return response data (read into the heap: the
/// transport may DMA it, never from a kernel stack)
pub fn inquiry(host: &Arc<dyn ScsiHost>, target: u8, lun: u8) -> ScsiResult<InquiryData> {
    let mut data = try_box(InquiryData::default()).map_err(|_| ScsiError::NoMemory)?;

    let cmd = ScsiCommand::read(Cdb::inquiry(36), (&raw mut *data).cast::<u8>(), 36, 5000);

    host.execute(target, lun, &cmd)?;
    Ok(*data)
}

/// A disk's size (Linux sd_read_capacity)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capacity {
    pub blocks: u64,
    pub block_size: u32,
}

/// READ CAPACITY(10), and READ CAPACITY(16) when the last LBA does not
/// fit its 32 bits (it reports 0xffffffff: Linux sd_read_capacity)
pub fn read_capacity(host: &Arc<dyn ScsiHost>, target: u8, lun: u8) -> ScsiResult<Capacity> {
    let mut data = try_box(ReadCapacityData {
        last_lba: [0; 4],
        block_length: [0; 4],
    })
    .map_err(|_| ScsiError::NoMemory)?;
    let cmd = ScsiCommand::read(
        Cdb::read_capacity_10(),
        (&raw mut *data).cast::<u8>(),
        8,
        5000,
    );
    host.execute(target, lun, &cmd)?;
    if data.last_lba() != u32::MAX {
        return Ok(Capacity {
            blocks: data.total_blocks(),
            block_size: data.block_length(),
        });
    }
    let mut d16 = try_box([0u8; 32]).map_err(|_| ScsiError::NoMemory)?;
    let cmd = ScsiCommand::read(Cdb::read_capacity_16(), d16.as_mut_ptr(), 32, 5000);
    host.execute(target, lun, &cmd)?;
    Ok(capacity_16(&d16))
}

/// Execute REQUEST SENSE (18 bytes) and return the captured sense buffer.
pub fn request_sense(host: &Arc<dyn ScsiHost>, target: u8, lun: u8) -> ScsiResult<ScsiSense> {
    let mut buf = try_box([0u8; 18]).map_err(|_| ScsiError::NoMemory)?;
    let cmd = ScsiCommand::read(Cdb::request_sense(18), buf.as_mut_ptr(), 18, 5000);
    let n = host.execute(target, lun, &cmd)?;
    let mut sense = ScsiSense::default();
    let copy_len = n.min(18);
    sense.buf[..copy_len].copy_from_slice(&buf[..copy_len]);
    sense.len = copy_len;
    Ok(sense)
}

/// Execute REPORT LUNS on LUN 0 and return the reported LUN numbers (Linux
/// `scsi_report_lun_scan`).
pub fn report_luns(host: &Arc<dyn ScsiHost>, target: u8) -> ScsiResult<Vec<u64>> {
    // 8-byte header + up to 64 LUN descriptors (520 bytes)
    const BUF_LEN: usize = 8 + 64 * 8;
    let mut buf = try_box([0u8; BUF_LEN]).map_err(|_| ScsiError::NoMemory)?;
    let cmd = ScsiCommand::read(
        Cdb::report_luns(BUF_LEN as u32),
        buf.as_mut_ptr(),
        BUF_LEN,
        5000,
    );
    let n = host.execute(target, 0, &cmd)?;
    parse_report_luns(&buf[..n.min(BUF_LEN)]).ok_or(ScsiError::IoError)
}

/// The READ CAPACITY(16) data: last LBA (8 bytes), block length (4)
pub fn capacity_16(d: &[u8; 32]) -> Capacity {
    let last = u64::from_be_bytes(d[0..8].try_into().unwrap_or([0; 8]));
    Capacity {
        blocks: last.saturating_add(1),
        block_size: u32::from_be_bytes([d[8], d[9], d[10], d[11]]),
    }
}
