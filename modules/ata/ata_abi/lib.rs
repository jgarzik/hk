//! Shared ATA/SATA FIS layouts and the `#[repr(C)]` C-ABI between `ata.ko`
//! and the HBA drivers (`ahci.ko`).
//!
//! Pure library crate (not a `.ko` itself). Every `.ko` importing `hk_ata_*`
//! resolves them via `__ksymtab` with build-time DWARF CRCs
//! (`tools/genmodcrc.py`) and standard `depmod(8)` module dependencies.

#![cfg_attr(not(test), no_std)]

pub mod fis;

use core::ffi::c_void;

use hk_mod::drv_abi::HkModWeak;

pub use fis::{AtaDevClass, AtaProtocol, AtaTaskfile, PioSetup, RegD2H, RegH2D, SetDevBits};

// ============================================================================
// Inter-module `#[repr(C)]` C-ABI (`ata.ko` <-> `ahci.ko`)
// ============================================================================

/// Opaque ATA host handle owned by `ata.ko`.
#[repr(C)]
pub struct HkAtaHost {
    _opaque: [u8; 0],
}

/// Error flags returned in `HkAtaCmdResult::err_flags`.
pub mod ata_err_flags {
    pub const OK: u32 = 0;
    pub const DEV: u32 = 1 << 0;
    pub const TIMEOUT: u32 = 1 << 1;
    pub const HBUS: u32 = 1 << 2;
    pub const IF_ERR: u32 = 1 << 3;
    pub const LINK_DOWN: u32 = 1 << 4;
}

/// Command request passed from `ata.ko` to an HBA driver (`ahci.ko`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkAtaCmd {
    pub tf: AtaTaskfile,
    pub atapi_cdb: [u8; 16],
    pub data: *mut u8,
    pub data_len: usize,
    pub timeout_ms: u32,
    /// `ata_cmd_flags`
    pub flags: u32,
}

/// `HkAtaCmd.flags`
pub mod ata_cmd_flags {
    /// The command may move less data in than `data_len`, or none, without
    /// saying so: what it leaves out must read as zeros. Not set for plain
    /// disk reads, whose data is always complete
    pub const CLEAR_IN: u32 = 1 << 0;
}

impl Default for HkAtaCmd {
    fn default() -> Self {
        Self {
            tf: AtaTaskfile::default(),
            atapi_cdb: [0; 16],
            data: core::ptr::null_mut(),
            data_len: 0,
            timeout_ms: 5000,
            flags: 0,
        }
    }
}

/// Command completion returned by an HBA driver (`ahci.ko`) to `ata.ko`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct HkAtaCmdResult {
    pub result_tf: AtaTaskfile,
    pub transferred: usize,
    pub err_flags: u32,
    pub _pad: u32,
}

/// Port link status returned by `HkAtaHostOps::port_probe`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct HkAtaPortProbe {
    pub link_online: bool,
    pub dev_class: u8,
    pub sata_spd: u8,
    pub _pad: u8,
    pub signature: u32,
}

/// `ata.ko` <-> HBA (`ahci.ko`) operations table.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkAtaHostOps {
    pub ctx: *mut c_void,
    /// The HBA driver\'s module (a `ModuleOwner`), which an open device of the
    /// host pins; read while the host is being registered
    pub owner: *const HkModWeak,
    /// Perform COMRESET / hardreset on `port` and return link status + device signature.
    pub port_reset:
        unsafe extern "C" fn(ctx: *mut c_void, port: u8, out: *mut HkAtaPortProbe) -> i32,
    /// Execute one synchronous ATA/ATAPI command on `port`.
    pub exec_cmd: unsafe extern "C" fn(
        ctx: *mut c_void,
        port: u8,
        cmd: *const HkAtaCmd,
        res_out: *mut HkAtaCmdResult,
    ) -> i32,
    /// Optional teardown hook invoked when `HkAtaHost` releases `ctx`.
    pub drop_ctx: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
    pub port_mask: u32,
    pub n_ports: u8,
    pub _pad0: [u8; 3],
    pub can_queue: i32,
    pub sg_tablesize: u16,
    pub _pad1: u16,
}

// ============================================================================
// Symbols exported by `ata.ko` (`__ksymtab`)
// ============================================================================

#[doc(hidden)]
pub use hk_mod as __hk_mod;

/// Single-source C-ABI symbol table exported by `ata.ko` (`__ksymtab`).
#[macro_export]
macro_rules! ata_syms {
    ($($mode:tt)+) => {
        $crate::__hk_mod::__hk_abi::__hk_syms_expand! {
            $($mode)+;
            unsafe fn hk_ata_host_register(
                name: *const u8,
                name_len: usize,
                parent: *const $crate::__hk_mod::drv_abi::HkDevice,
                ops: *const $crate::HkAtaHostOps,
                err_out: *mut i32,
            ) -> *mut $crate::HkAtaHost;
            unsafe fn hk_ata_host_unregister(host: *mut $crate::HkAtaHost);
        }
    };
}

ata_syms!(@extern_imports);

#[cfg(test)]
mod tests {
    use crate::fis::{
        AtaDevClass, AtaProtocol, AtaTaskfile, PioSetup, RegD2H, RegH2D, SetDevBits,
        cmd as ata_cmd, fis_type, sig, status as ata_sts,
    };
    use core::mem::size_of;

    #[test]
    fn struct_sizes_and_alignment() {
        assert_eq!(size_of::<RegH2D>(), RegH2D::SIZE);
        assert_eq!(size_of::<RegD2H>(), RegD2H::SIZE);
        assert_eq!(size_of::<PioSetup>(), PioSetup::SIZE);
        assert_eq!(size_of::<SetDevBits>(), SetDevBits::SIZE);
        assert_eq!(size_of::<AtaTaskfile>(), 20);
    }

    #[test]
    fn fis_roundtrip_and_signatures() {
        let mut tf = AtaTaskfile::new_cmd(ata_cmd::READ_DMA_EXT, AtaProtocol::DmaIn);
        tf.set_lba48(0x0000_1234_5678_9ABC, 0x0102);
        tf.feature = 0x11;
        tf.hob_feature = 0x22;
        tf.ctl = 0x08;
        let fis = tf.to_h2d_fis(3, true);
        let bytes = fis.to_bytes();
        assert_eq!(bytes[0], fis_type::REG_H2D);
        assert_eq!(bytes[1], 0x83);
        assert_eq!(bytes[2], ata_cmd::READ_DMA_EXT);
        assert_eq!(bytes[3], 0x11);
        assert_eq!(bytes[4], 0xBC);
        assert_eq!(bytes[5], 0x9A);
        assert_eq!(bytes[6], 0x78);
        assert_eq!(bytes[8], 0x56);
        assert_eq!(bytes[9], 0x34);
        assert_eq!(bytes[10], 0x12);
        assert_eq!(bytes[11], 0x22);
        assert_eq!(bytes[12], 0x02);
        assert_eq!(bytes[13], 0x01);
        assert_eq!(bytes[15], 0x08);

        let d2h_bytes = [
            fis_type::REG_D2H,
            0x40,
            ata_sts::DRDY | ata_sts::DSC,
            0x00,
            0x12,
            0x34,
            0x56,
            0x40,
            0x78,
            0x9A,
            0xBC,
            0,
            0x04,
            0x00,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        let d2h = RegD2H::from_bytes(&d2h_bytes);
        let rtf = AtaTaskfile::from_d2h_fis(&d2h);
        assert_eq!(rtf.command, ata_sts::DRDY | ata_sts::DSC);
        assert_eq!((rtf.lbal, rtf.lbam, rtf.lbah), (0x12, 0x34, 0x56));
        assert_eq!(
            (rtf.hob_lbal, rtf.hob_lbam, rtf.hob_lbah),
            (0x78, 0x9A, 0xBC)
        );

        let pio_bytes = [
            fis_type::PIO_SETUP,
            0x60,
            ata_sts::DRQ,
            0x00,
            1,
            2,
            3,
            0x40,
            0,
            0,
            0,
            0,
            1,
            0,
            0,
            ata_sts::DRDY,
            0x00,
            0x02,
            0,
            0,
        ];
        let pio = PioSetup::from_bytes(&pio_bytes);
        assert_eq!(pio.transfer_count(), 512);
        assert_eq!(AtaTaskfile::from_pio_setup_fis(&pio).command, ata_sts::DRDY);

        let sdb = SetDevBits::from_bytes(&[fis_type::DEV_BITS, 0x40, 0x50, 0, 0x05, 0, 0, 0]);
        assert_eq!(sdb.sactive(), 5);

        assert_eq!(AtaDevClass::from_signature(sig::ATA), AtaDevClass::Ata);
        assert_eq!(AtaDevClass::from_signature(sig::ATAPI), AtaDevClass::Atapi);
        assert_eq!(AtaDevClass::from_signature(sig::SEMB), AtaDevClass::Semb);
        assert_eq!(AtaDevClass::from_signature(sig::PM), AtaDevClass::Pm);
        assert_eq!(AtaDevClass::from_signature(0xFFFF_FFFF), AtaDevClass::None);
    }
}
