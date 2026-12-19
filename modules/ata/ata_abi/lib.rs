//! Shared ATA/SATA FIS and AHCI register/DMA layouts, and the `#[repr(C)]`
//! `ata.ko` <-> `libahci.ko` <-> `ahci.ko` C-ABI declarations.
//!
//! Pure library crate (not a `.ko` itself). Every `.ko` importing `hk_ata_*` or
//! `hk_ahci_*` resolves them via `__ksymtab` with build-time DWARF CRCs
//! (`tools/genmodcrc.py`) and standard `depmod(8)` module dependencies.

#![cfg_attr(not(test), no_std)]

pub mod ahci;
pub mod fis;

use core::ffi::c_void;

use hk_mod::drv_abi::HkDevice;

pub use fis::{AtaDevClass, AtaProtocol, AtaTaskfile, PioSetup, RegD2H, RegH2D, SetDevBits};

// ============================================================================
// Inter-module `#[repr(C)]` C-ABI (`ata.ko` <-> `libahci.ko` <-> `ahci.ko`)
// ============================================================================

/// Opaque ATA host handle owned by `ata.ko`.
#[repr(C)]
pub struct HkAtaHost {
    _opaque: [u8; 0],
}

/// Opaque AHCI controller handle owned by `libahci.ko`.
#[repr(C)]
pub struct HkAhciCtrl {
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

/// Command request passed from `ata.ko` to an HBA driver (`libahci.ko`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkAtaCmd {
    pub tf: AtaTaskfile,
    pub atapi_cdb: [u8; 16],
    pub data: *mut u8,
    pub data_len: usize,
    pub timeout_ms: u32,
    pub _pad: u32,
}

impl Default for HkAtaCmd {
    fn default() -> Self {
        Self {
            tf: AtaTaskfile::default(),
            atapi_cdb: [0; 16],
            data: core::ptr::null_mut(),
            data_len: 0,
            timeout_ms: 5000,
            _pad: 0,
        }
    }
}

/// Command completion returned by an HBA driver (`libahci.ko`) to `ata.ko`.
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

/// `ata.ko` <-> HBA (`libahci.ko`) operations table.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkAtaHostOps {
    pub ctx: *mut c_void,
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

unsafe extern "C" {
    pub fn hk_ata_host_register(
        name: *const u8,
        name_len: usize,
        parent: *const HkDevice,
        ops: *const HkAtaHostOps,
        err_out: *mut i32,
    ) -> *mut HkAtaHost;

    pub fn hk_ata_host_unregister(host: *mut HkAtaHost);
}

// ============================================================================
// Symbols exported by `libahci.ko` (`__ksymtab`)
// ============================================================================

unsafe extern "C" {
    /// Map ABAR MMIO, perform BOHC handoff, HBA reset, and per-port DMA setup.
    /// Does NOT enable interrupts or register with `ata` yet — caller installs
    /// its IRQ handler using [`hk_ahci_handle_irq`] and then calls [`hk_ahci_start_host`].
    pub fn hk_ahci_init_controller(
        parent: *const HkDevice,
        mmio_phys: u64,
        mmio_len: usize,
        hflags: u32,
        name: *const u8,
        name_len: usize,
        err_out: *mut i32,
    ) -> *mut HkAhciCtrl;

    /// Query the controller's saved/effective implemented port bitmap (`PI`).
    pub fn hk_ahci_port_map(ctrl: *const HkAhciCtrl) -> u32;

    /// Query the controller's cached `HOST_CAP` register.
    pub fn hk_ahci_cap(ctrl: *const HkAhciCtrl) -> u32;

    /// Interrupt handler invoked by `ahci.ko`'s PCI IRQ trampoline.
    /// Returns `true` if this controller had pending interrupt bits (`IRQ_HANDLED`).
    pub fn hk_ahci_handle_irq(ctrl: *const HkAhciCtrl) -> bool;

    /// Enable HBA & port interrupts and register the host with `ata.ko`
    /// (probing ports and scanning SCSI disks).
    pub fn hk_ahci_start_host(ctrl: *mut HkAhciCtrl) -> i32;

    /// Unregister from `ata.ko`, mask all HBA/port IRQs, and halt all port
    /// DMA & FIS-RX engines. Call BEFORE freeing the PCI IRQ registration.
    pub fn hk_ahci_quiesce_controller(ctrl: *mut HkAhciCtrl);

    /// Release the controller handle, freeing all coherent DMA memory and unmapping
    /// BAR5 MMIO. Call AFTER freeing the PCI IRQ registration.
    pub fn hk_ahci_free_controller(ctrl: *mut HkAhciCtrl);
}

#[cfg(test)]
mod tests {
    use crate::ahci::{
        AHCI_CMD_HDR_SZ, AHCI_CMD_TBL_HDR_SZ, AHCI_PRDT_ENTRY_SZ, AHCI_RX_FIS_SZ, AhciCmdHdr,
        AhciCmdTblHdr, AhciPrdtEntry, AhciRxFis, cap, cmd_hdr_opts, effective_port_map,
        max_port_slots, validate_bar_size,
    };
    use crate::fis::{
        AtaDevClass, AtaProtocol, AtaTaskfile, PioSetup, RegD2H, RegH2D, SetDevBits,
        cmd as ata_cmd, fis_type, sig, status as ata_sts,
    };
    use core::mem::{align_of, size_of};

    #[test]
    fn struct_sizes_and_alignment() {
        assert_eq!(size_of::<RegH2D>(), RegH2D::SIZE);
        assert_eq!(size_of::<RegD2H>(), RegD2H::SIZE);
        assert_eq!(size_of::<PioSetup>(), PioSetup::SIZE);
        assert_eq!(size_of::<SetDevBits>(), SetDevBits::SIZE);
        assert_eq!(size_of::<AhciCmdHdr>(), AHCI_CMD_HDR_SZ);
        assert_eq!(size_of::<AhciPrdtEntry>(), AHCI_PRDT_ENTRY_SZ);
        assert_eq!(size_of::<AhciCmdTblHdr>(), AHCI_CMD_TBL_HDR_SZ);
        assert_eq!(align_of::<AhciCmdTblHdr>(), 128);
        assert_eq!(size_of::<AhciRxFis>(), AHCI_RX_FIS_SZ);
        assert_eq!(align_of::<AhciRxFis>(), 256);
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

    #[test]
    fn ahci_layouts_and_helpers() {
        let cap_val = 5 | (31 << 8) | cap::S64A; // 6 ports, 32 slots
        assert_eq!(cap::nr_ports(cap_val), 6);
        assert_eq!(cap::nr_cmd_slots(cap_val), 32);
        assert!(validate_bar_size(0x1000, cap_val, 0x3F));
        assert!(!validate_bar_size(0x300, cap_val, 0x3F));
        assert_eq!(effective_port_map(cap_val, 0x3F), 0x3F);
        assert_eq!(effective_port_map(cap_val, 0), 0x3F);
        assert_eq!(effective_port_map(cap_val, 0xFF), 0x3F);

        // Sparse PI on Intel PCH (e.g. 4 ports at indices 0, 1, 4, 5 -> CAP.NP=3, PI=0x33)
        let sparse_cap = 3 | (31 << 8);
        let sparse_pi = effective_port_map(sparse_cap, 0x33);
        assert_eq!(sparse_pi, 0x33);
        assert_eq!(max_port_slots(sparse_cap, sparse_pi), 6);
        assert!(!validate_bar_size(0x300, sparse_cap, sparse_pi));
        assert!(validate_bar_size(0x400, sparse_cap, sparse_pi));

        let opts = cmd_hdr_opts::build(5, cmd_hdr_opts::WRITE, 0, 4);
        let hdr = AhciCmdHdr::new(opts, 0x0000_0001_2345_6000);
        assert_eq!(u32::from_le(hdr.opts) & 0x1F, 5);
        assert_eq!((u32::from_le(hdr.opts) >> 16) & 0xFFFF, 4);
        assert_eq!(u32::from_le(hdr.ctba), 0x2345_6000);
        assert_eq!(u32::from_le(hdr.ctbau), 0x0000_0001);

        let prd = AhciPrdtEntry::new(0x0000_0002_0010_0000, 4096, true).unwrap();
        assert_eq!(prd.dma_addr(), 0x0000_0002_0010_0000);
        assert_eq!(prd.byte_len(), 4096);
        assert_ne!(
            u32::from_le(prd.dbc_i) & AhciPrdtEntry::IRQ_ON_COMPLETION,
            0
        );
        assert!(AhciPrdtEntry::new(0x1001, 512, false).is_none()); // unaligned
        assert!(AhciPrdtEntry::new(0x1000, 511, false).is_none()); // odd len
        assert!(AhciPrdtEntry::new(0x1000, 0, false).is_none()); // zero len
    }
}
