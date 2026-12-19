//! A command with its data buffer, borrowed for as long as it can run

use core::marker::PhantomData;

use hk_scsi_abi::{Cdb, HkScsiCmd, SCSI_DIR_FROM_DEV, SCSI_DIR_NONE, SCSI_DIR_TO_DEV};

pub(crate) struct ScsiCmd<'a> {
    raw: HkScsiCmd,
    _data: PhantomData<&'a mut [u8]>,
}

impl<'a> ScsiCmd<'a> {
    fn new(cdb: Cdb, direction: u8, data: *mut u8, data_len: usize, timeout_ms: u32) -> Self {
        let raw = HkScsiCmd {
            cdb: cdb.bytes,
            cdb_len: cdb.len,
            direction,
            _pad: [0; 2],
            timeout_ms,
            data,
            data_len,
        };
        Self {
            raw,
            _data: PhantomData,
        }
    }

    pub fn no_data(cdb: Cdb, timeout_ms: u32) -> Self {
        Self::new(cdb, SCSI_DIR_NONE, core::ptr::null_mut(), 0, timeout_ms)
    }

    pub fn read(cdb: Cdb, data: &'a mut [u8], timeout_ms: u32) -> Self {
        let (p, len) = (data.as_mut_ptr(), data.len());
        Self::new(cdb, SCSI_DIR_FROM_DEV, p, len, timeout_ms)
    }

    /// The transport only reads `data`
    pub fn write(cdb: Cdb, data: &'a [u8], timeout_ms: u32) -> Self {
        let (p, len) = (data.as_ptr().cast_mut(), data.len());
        Self::new(cdb, SCSI_DIR_TO_DEV, p, len, timeout_ms)
    }

    pub fn raw(&self) -> &HkScsiCmd {
        &self.raw
    }

    pub fn opcode(&self) -> u8 {
        self.raw.cdb[0]
    }

    pub fn timeout_ms(&self) -> u32 {
        self.raw.timeout_ms
    }
}
