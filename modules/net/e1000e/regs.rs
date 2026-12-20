//! Intel PCIe Gigabit Ethernet (e1000e: 82571/82572/82573/82574L and
//! ICH/PCH I217/I218/I219) MMIO register definitions, PCI ID table, EEPROM
//! (`EERD`) decoding, MSI-X `IVAR` layout, and `STATUS` link decoding.
//!
//! Register offsets and bit definitions match Linux
//! `drivers/net/ethernet/intel/e1000e/{regs.h,defines.h,82571.h,hw.h}`.

use hk_mod::dma::IoMem;

/// Intel PCI vendor ID.
pub const VENDOR_INTEL: u16 = 0x8086;

/// Minimum BAR0 MMIO window size required by e1000e (Linux `e1000_probe`).
pub const BAR0_MIN_SIZE: usize = 64 * 1024;

/// Maximum BAR0 MMIO window mapped by the driver (covers all MAC/MTA/RAR/GCR regs).
pub const BAR0_MAX_MAP: usize = 128 * 1024;

/// Supported Intel PCIe/PCH Gigabit Ethernet device IDs (`hw.h`).
pub mod dev_id {
    // 82574L / 82574LA (MSI-X capable; QEMU `-device e1000e` emulates 82574L)
    pub const I82574L: u16 = 0x10D3;
    pub const I82574LA: u16 = 0x10F6;

    // 82571 / 82572 / 82573 PCIe discrete GbE
    pub const I82571EB_COPPER: u16 = 0x105E;
    pub const I82571EB_QUAD_COPPER_LP: u16 = 0x10BC;
    pub const I82572EI_COPPER: u16 = 0x107D;
    pub const I82572EI_FIBER: u16 = 0x107E;
    pub const I82572EI: u16 = 0x10B9;
    pub const I82573E: u16 = 0x108B;
    pub const I82573E_IAMT: u16 = 0x108C;
    pub const I82573L: u16 = 0x109A;

    // I217 / I218 / I219 Lynx Point and Skylake+ PCH integrated GbE
    pub const PCH_LPT_I217_LM: u16 = 0x153A;
    pub const PCH_LPT_I217_V: u16 = 0x153B;
    pub const PCH_LPTLP_I218_V: u16 = 0x1559;
    pub const PCH_LPTLP_I218_LM: u16 = 0x155A;
    pub const PCH_I218_LM2: u16 = 0x15A0;
    pub const PCH_I218_V2: u16 = 0x15A1;
    pub const PCH_SPT_I219_LM2: u16 = 0x15B7;
    pub const PCH_SPT_I219_V2: u16 = 0x15B8;
    pub const PCH_SPT_I219_LM4: u16 = 0x15D7;
    pub const PCH_SPT_I219_V4: u16 = 0x15D8;
}

/// Silicon family classification for register/capability differences.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacFamily {
    Mac82571,
    Mac82572,
    Mac82573,
    Mac82574,
    PchLpt,
    PchSpt,
}

/// Hardware capabilities derived from the PCI device ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChipInfo {
    pub device_id: u16,
    pub name: &'static str,
    pub family: MacFamily,
    /// Supports 82574-style MSI-X (`IVAR` at 0x000E4, `EIAC` at 0x000DC, `EITR`).
    /// Note: on PCH controllers 0x000E4 is `FEXTNVM7`, never `IVAR`.
    pub has_msix: bool,
    /// Supports direct EEPROM reads via `EERD` (0x00014).
    /// On PCH controllers 0x00014 is `FEXTNVM5` and NVM lives in ICH flash.
    pub has_eerd: bool,
    /// Integrated ICH/PCH LAN controller (Lynx Point / Skylake+).
    pub is_pch: bool,
}

impl ChipInfo {
    /// Checksums, scatter-gather and TSO are used. Not on the 82571/2 and
    /// the PCHs, whose transmit errata settings (TARC, IOSFPC in Linux
    /// e1000_configure_tx and the init_hw_bits functions) are not made
    pub fn tx_offload(&self) -> bool {
        matches!(self.family, MacFamily::Mac82573 | MacFamily::Mac82574)
    }
}

/// All supported PCI device entries (matches `MODULE_ALIAS` table in `lib.rs`).
pub const SUPPORTED_CHIPS: &[ChipInfo] = &[
    ChipInfo {
        device_id: dev_id::I82574L,
        name: "82574L",
        family: MacFamily::Mac82574,
        has_msix: true,
        has_eerd: true,
        is_pch: false,
    },
    ChipInfo {
        device_id: dev_id::I82574LA,
        name: "82574LA",
        family: MacFamily::Mac82574,
        has_msix: true,
        has_eerd: true,
        is_pch: false,
    },
    ChipInfo {
        device_id: dev_id::I82571EB_COPPER,
        name: "82571EB Copper",
        family: MacFamily::Mac82571,
        has_msix: false,
        has_eerd: true,
        is_pch: false,
    },
    ChipInfo {
        device_id: dev_id::I82571EB_QUAD_COPPER_LP,
        name: "82571EB Quad Copper LP",
        family: MacFamily::Mac82571,
        has_msix: false,
        has_eerd: true,
        is_pch: false,
    },
    ChipInfo {
        device_id: dev_id::I82572EI_COPPER,
        name: "82572EI Copper",
        family: MacFamily::Mac82572,
        has_msix: false,
        has_eerd: true,
        is_pch: false,
    },
    ChipInfo {
        device_id: dev_id::I82572EI_FIBER,
        name: "82572EI Fiber",
        family: MacFamily::Mac82572,
        has_msix: false,
        has_eerd: true,
        is_pch: false,
    },
    ChipInfo {
        device_id: dev_id::I82572EI,
        name: "82572EI",
        family: MacFamily::Mac82572,
        has_msix: false,
        has_eerd: true,
        is_pch: false,
    },
    ChipInfo {
        device_id: dev_id::I82573E,
        name: "82573E",
        family: MacFamily::Mac82573,
        has_msix: false,
        has_eerd: true,
        is_pch: false,
    },
    ChipInfo {
        device_id: dev_id::I82573E_IAMT,
        name: "82573E IAMT",
        family: MacFamily::Mac82573,
        has_msix: false,
        has_eerd: true,
        is_pch: false,
    },
    ChipInfo {
        device_id: dev_id::I82573L,
        name: "82573L",
        family: MacFamily::Mac82573,
        has_msix: false,
        has_eerd: true,
        is_pch: false,
    },
    ChipInfo {
        device_id: dev_id::PCH_LPT_I217_LM,
        name: "I217-LM",
        family: MacFamily::PchLpt,
        has_msix: false,
        has_eerd: false,
        is_pch: true,
    },
    ChipInfo {
        device_id: dev_id::PCH_LPT_I217_V,
        name: "I217-V",
        family: MacFamily::PchLpt,
        has_msix: false,
        has_eerd: false,
        is_pch: true,
    },
    ChipInfo {
        device_id: dev_id::PCH_LPTLP_I218_V,
        name: "I218-V",
        family: MacFamily::PchLpt,
        has_msix: false,
        has_eerd: false,
        is_pch: true,
    },
    ChipInfo {
        device_id: dev_id::PCH_LPTLP_I218_LM,
        name: "I218-LM",
        family: MacFamily::PchLpt,
        has_msix: false,
        has_eerd: false,
        is_pch: true,
    },
    ChipInfo {
        device_id: dev_id::PCH_I218_LM2,
        name: "I218-LM2",
        family: MacFamily::PchLpt,
        has_msix: false,
        has_eerd: false,
        is_pch: true,
    },
    ChipInfo {
        device_id: dev_id::PCH_I218_V2,
        name: "I218-V2",
        family: MacFamily::PchLpt,
        has_msix: false,
        has_eerd: false,
        is_pch: true,
    },
    ChipInfo {
        device_id: dev_id::PCH_SPT_I219_LM2,
        name: "I219-LM2",
        family: MacFamily::PchSpt,
        has_msix: false,
        has_eerd: false,
        is_pch: true,
    },
    ChipInfo {
        device_id: dev_id::PCH_SPT_I219_V2,
        name: "I219-V2",
        family: MacFamily::PchSpt,
        has_msix: false,
        has_eerd: false,
        is_pch: true,
    },
    ChipInfo {
        device_id: dev_id::PCH_SPT_I219_LM4,
        name: "I219-LM4",
        family: MacFamily::PchSpt,
        has_msix: false,
        has_eerd: false,
        is_pch: true,
    },
    ChipInfo {
        device_id: dev_id::PCH_SPT_I219_V4,
        name: "I219-V4",
        family: MacFamily::PchSpt,
        has_msix: false,
        has_eerd: false,
        is_pch: true,
    },
];

/// Identify an Intel e1000e controller by PCI device ID.
pub fn identify_device(device_id: u16) -> Option<ChipInfo> {
    SUPPORTED_CHIPS
        .iter()
        .copied()
        .find(|c| c.device_id == device_id)
}

/// BAR0 MMIO register offsets (`regs.h`, `82571.h`).
pub mod reg {
    pub const CTRL: usize = 0x00000;
    pub const STATUS: usize = 0x00008;
    pub const EECD: usize = 0x00010;
    pub const EERD: usize = 0x00014;
    pub const CTRL_EXT: usize = 0x00018;
    pub const EXTCNF_CTRL: usize = 0xf00;
    pub const SWSM: usize = 0x5b50;
    pub const MDIC: usize = 0x00020;
    pub const FCAL: usize = 0x00028;
    pub const FCAH: usize = 0x0002C;
    pub const FCT: usize = 0x00030;
    pub const VET: usize = 0x00038;

    // Interrupt control
    pub const ICR: usize = 0x000C0;
    pub const ITR: usize = 0x000C4;
    pub const ICS: usize = 0x000C8;
    pub const IMS: usize = 0x000D0;
    pub const IMC: usize = 0x000D8;
    /// 82574L Extended Interrupt Auto Clear.
    pub const EIAC: usize = 0x000DC;
    /// Interrupt Acknowledge Auto Mask.
    pub const IAM: usize = 0x000E0;
    /// 82574L Interrupt Vector Allocation Register (MSI-X).
    pub const IVAR: usize = 0x000E4;
    /// 82574L per-vector Extended Interrupt Throttling (`0..5`).
    #[inline]
    pub const fn eitr(vector: usize) -> usize {
        0x000E8 + vector * 4
    }

    // Receive / transmit control
    pub const RCTL: usize = 0x00100;
    pub const FCTTV: usize = 0x00170;
    pub const TCTL: usize = 0x00400;
    pub const TIPG: usize = 0x00410;
    pub const FCRTL: usize = 0x02160;
    pub const FCRTH: usize = 0x02168;

    // RX queue 0 / 1 descriptor ring
    pub const RDBAL: usize = 0x02800;
    pub const RDBAH: usize = 0x02804;
    pub const RDLEN: usize = 0x02808;
    pub const RDH: usize = 0x02810;
    pub const RDT: usize = 0x02818;
    pub const RDTR: usize = 0x02820;
    pub const RXDCTL: usize = 0x02828;
    pub const RADV: usize = 0x0282C;
    pub const RXDCTL1: usize = 0x02928;

    // TX queue 0 / 1 descriptor ring
    pub const TDBAL: usize = 0x03800;
    pub const TDBAH: usize = 0x03804;
    pub const TDLEN: usize = 0x03808;
    pub const TDH: usize = 0x03810;
    pub const TDT: usize = 0x03818;
    pub const PBA: usize = 0x01000;
    pub const TARC0: usize = 0x03840;
    pub const TIDV: usize = 0x03820;
    pub const TXDCTL: usize = 0x03828;
    pub const TADV: usize = 0x0382C;
    pub const TXDCTL1: usize = 0x03928;

    // Receive filtering & address tables
    pub const RXCSUM: usize = 0x05000;
    pub const RFCTL: usize = 0x05008;
    pub const MTA: usize = 0x05200;
    pub const MTA_COUNT: usize = 128;
    pub const RAL0: usize = 0x05400;
    pub const RAH0: usize = 0x05404;
    pub const RAR_COUNT: usize = 15;
    pub const VFTA: usize = 0x05600;
    pub const VFTA_COUNT: usize = 128;
    pub const GCR: usize = 0x05B00;

    #[inline]
    pub const fn ral(idx: usize) -> usize {
        0x05400 + idx * 8
    }

    #[inline]
    pub const fn rah(idx: usize) -> usize {
        0x05404 + idx * 8
    }

    #[inline]
    pub const fn mta(idx: usize) -> usize {
        MTA + idx * 4
    }

    #[inline]
    pub const fn vfta(idx: usize) -> usize {
        VFTA + idx * 4
    }
}

/// `CTRL` (0x00000) bits.
pub mod ctrl {
    pub const FD: u32 = 1 << 0;
    pub const GIO_MASTER_DISABLE: u32 = 1 << 2;
    pub const LRST: u32 = 1 << 3;
    pub const ASDE: u32 = 1 << 5;
    pub const SLU: u32 = 1 << 6;
    pub const FRCSPD: u32 = 1 << 11;
    pub const FRCDPX: u32 = 1 << 12;
    pub const RST: u32 = 1 << 26;
    pub const RFCE: u32 = 1 << 27;
    pub const TFCE: u32 = 1 << 28;
    pub const VME: u32 = 1 << 30;
    pub const PHY_RST: u32 = 1 << 31;
}

/// `CTRL_EXT` (0x00018) bits.
pub mod ctrl_ext {
    pub const EE_RST: u32 = 1 << 13;
    pub const EIAME: u32 = 1 << 24;
    pub const IAME: u32 = 1 << 27;
    pub const DRV_LOAD: u32 = 1 << 28;
    pub const PBA_CLR: u32 = 1 << 31;
}

/// `STATUS` (0x00008) bits.
pub mod status {
    pub const FD: u32 = 1 << 0;
    pub const LU: u32 = 1 << 1;
    pub const SPEED_MASK: u32 = 0x0000_00C0;
    pub const SPEED_10: u32 = 0x0000_0000;
    pub const SPEED_100: u32 = 0x0000_0040;
    pub const SPEED_1000: u32 = 0x0000_0080;
    pub const GIO_MASTER_ENABLE: u32 = 1 << 19;
}

/// `EECD` (0x00010) bits.
pub mod eecd {
    pub const REQ: u32 = 1 << 6;
    pub const GNT: u32 = 1 << 7;
    pub const PRES: u32 = 1 << 8;
    pub const AUTO_RD: u32 = 1 << 9;
}

/// `EERD` (0x00014) bits for 82571/82572/82573/82574L (`defines.h`).
///
/// Unlike legacy 8254x (`DONE = 1 << 4`, `ADDR_SHIFT = 8`), e1000e uses bit 1
/// (`0x0002`) for `DONE` and bit 2 (`ADDR_SHIFT = 2`) for the 14-bit word address.
pub mod eerd {
    pub const START: u32 = 1 << 0;
    pub const DONE: u32 = 1 << 1;
    pub const ADDR_SHIFT: u32 = 2;
    pub const DATA_SHIFT: u32 = 16;
}

/// `MDIC` (0x00020) bits.
pub mod mdic {
    pub const DATA_MASK: u32 = 0x0000_FFFF;
    pub const REG_SHIFT: u32 = 16;
    pub const PHY_SHIFT: u32 = 21;
    pub const OP_WRITE: u32 = 1 << 26;
    pub const OP_READ: u32 = 1 << 27;
    pub const READY: u32 = 1 << 28;
    pub const ERROR: u32 = 1 << 30;
}

/// `ICR` / `ICS` / `IMS` / `IMC` / `EIAC` interrupt cause and mask bits.
pub mod icr {
    pub const TXDW: u32 = 1 << 0;
    pub const LSC: u32 = 1 << 2;
    pub const RXSEQ: u32 = 1 << 3;
    pub const RXDMT0: u32 = 1 << 4;
    pub const RXO: u32 = 1 << 6;
    pub const RXT0: u32 = 1 << 7;
    pub const MDAC: u32 = 1 << 9;
    pub const SRPD: u32 = 1 << 16;
    pub const ACK: u32 = 1 << 17;
    pub const MNG: u32 = 1 << 18;
    pub const RXQ0: u32 = 1 << 20;
    pub const RXQ1: u32 = 1 << 21;
    pub const TXQ0: u32 = 1 << 22;
    pub const TXQ1: u32 = 1 << 23;
    pub const OTHER: u32 = 1 << 24;
    pub const INT_ASSERTED: u32 = 1 << 31;

    /// Valid bits for 82574L `EIAC` (RXQ0, RXQ1, TXQ0, TXQ1, OTHER).
    pub const EIAC_MASK_82574: u32 = RXQ0 | RXQ1 | TXQ0 | TXQ1 | OTHER;

    /// Standard MSI / INTx `IMS` mask (`IMS_ENABLE_MASK | RXO`).
    pub const IMS_LEGACY_ENABLE: u32 = RXT0 | TXDW | RXDMT0 | RXSEQ | LSC | RXO;

    /// Events routed to the 82574L MSI-X `OTHER` vector (`IMS_OTHER_MASK`).
    pub const IMS_OTHER_MASK: u32 = LSC | RXO | MDAC | SRPD | ACK | MNG;

    /// Full 82574L MSI-X `IMS` mask (RXQ0 + TXQ0 + OTHER causes).
    pub const IMS_MSIX_ENABLE: u32 = RXQ0 | TXQ0 | OTHER | IMS_OTHER_MASK;
}

/// `IVAR` (0x000E4) bits for 82574L MSI-X vector routing.
pub mod ivar {
    pub const VALID: u32 = 0x8;
    pub const VEC_MASK: u32 = 0x7;
    pub const RXQ0_SHIFT: u32 = 0;
    pub const RXQ1_SHIFT: u32 = 4;
    pub const TXQ0_SHIFT: u32 = 8;
    pub const TXQ1_SHIFT: u32 = 12;
    pub const OTHER_SHIFT: u32 = 16;
    /// Cause TX interrupts on every write-back (`BIT(31)` in Linux `e1000_configure_msix`).
    pub const INT_ON_ALL_WB: u32 = 1 << 31;
}

/// `RCTL` (0x00100) bits.
pub mod rctl {
    pub const EN: u32 = 1 << 1;
    pub const SBP: u32 = 1 << 2;
    pub const UPE: u32 = 1 << 3;
    pub const MPE: u32 = 1 << 4;
    pub const LPE: u32 = 1 << 5;
    pub const DTYP_PS: u32 = 1 << 10;
    pub const BAM: u32 = 1 << 15;
    pub const BSIZE_2048: u32 = 0;
    pub const VFE: u32 = 1 << 18;
    pub const BSEX: u32 = 1 << 25;
    pub const SECRC: u32 = 1 << 26;
}

/// `RFCTL` (0x05008) bits.
pub mod rfctl {
    pub const ACK_DIS: u32 = 1 << 12;
    pub const EXTEN: u32 = 1 << 15;
}

/// `RXDCTL` (0x02828) bits.
pub mod rxdctl {
    pub const GRAN: u32 = 1 << 24;
    /// Descriptor granularity, `WTHRESH=1`, `HTHRESH=4`, `PTHRESH=0x20`.
    pub const DEFAULT: u32 = GRAN | (1 << 16) | (4 << 8) | 0x20;
}

/// `TCTL` (0x00400) bits.
pub mod tctl {
    pub const EN: u32 = 1 << 1;
    pub const PSP: u32 = 1 << 3;
    pub const CT_SHIFT: u32 = 4;
    pub const COLD_SHIFT: u32 = 12;
    pub const RTLC: u32 = 1 << 24;

    pub const COLLISION_THRESHOLD: u32 = 15;
    pub const COLLISION_DISTANCE: u32 = 63;

    pub const ENABLE_DEFAULT: u32 =
        EN | PSP | RTLC | (COLLISION_THRESHOLD << CT_SHIFT) | (COLLISION_DISTANCE << COLD_SHIFT);
}

/// `TIPG` (0x00410) default value for copper GbE (`defines.h`).
pub mod tipg {
    pub const IPGT_COPPER: u32 = 8;
    pub const IPGR1: u32 = 8;
    pub const IPGR1_SHIFT: u32 = 10;
    pub const IPGR2: u32 = 6;
    pub const IPGR2_SHIFT: u32 = 20;
    pub const DEFAULT_COPPER: u32 = IPGT_COPPER | (IPGR1 << IPGR1_SHIFT) | (IPGR2 << IPGR2_SHIFT);
}

/// `TXDCTL` (0x03828) bits (`e1000.h`, `defines.h`).
pub mod txdctl {
    pub const COUNT_DESC: u32 = 1 << 22;
    pub const GRAN: u32 = 1 << 24;
    /// Matches Linux `E1000_TXDCTL_DMA_BURST_ENABLE` (`GRAN | COUNT_DESC | WTHRESH=1 | HTHRESH=1 | PTHRESH=0x1F`).
    pub const DMA_BURST_ENABLE: u32 = GRAN | COUNT_DESC | (1 << 16) | (1 << 8) | 0x1F;
}

/// `RAH` (0x05404) bits.
pub mod rah {
    pub const AV: u32 = 1 << 31;
}

/// `GCR` (0x05B00) bits (`82571.h`).
pub mod gcr {
    pub const L1_ACT_WITHOUT_L0S_RX: u32 = 1 << 27;
}

/// Register I/O abstraction implemented by `IoMem` in production and mock NICs in tests.
pub trait RegIo {
    fn read32(&self, off: usize) -> u32;
    fn write32(&self, off: usize, val: u32);
    fn udelay(&self, us: u64);
    fn flash_bar(&self) -> Option<IoMem> {
        None
    }

    /// Posted-write flush (`e1e_flush()` -> `er32(STATUS)`).
    #[inline]
    fn flush(&self) {
        let _ = self.read32(reg::STATUS);
    }
}

/// Production `RegIo` backed by a kernel `IoMem` mapping of BAR0.
#[derive(Clone, Copy)]
pub struct MmioRegIo {
    io: IoMem,
    flash: Option<IoMem>,
}

impl MmioRegIo {
    #[inline]
    pub const fn new(io: IoMem, flash: Option<IoMem>) -> Self {
        Self { io, flash }
    }
}

impl RegIo for MmioRegIo {
    fn flash_bar(&self) -> Option<IoMem> {
        self.flash
    }
    #[inline]
    fn read32(&self, off: usize) -> u32 {
        self.io.read32(off)
    }

    #[inline]
    fn write32(&self, off: usize, val: u32) {
        self.io.write32(off, val);
    }

    #[inline]
    fn udelay(&self, us: u64) {
        #[cfg(not(test))]
        hk_mod::sync::udelay(us);
        #[cfg(test)]
        let _ = us;
    }
}

/// Decoded physical link status from `STATUS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkInfo {
    pub up: bool,
    pub speed: Option<u32>,
    pub full_duplex: bool,
}

/// Decode link state, speed (Mbps), and duplex from the `STATUS` register.
pub const fn decode_status_link(status_reg: u32) -> LinkInfo {
    if status_reg & status::LU == 0 {
        return LinkInfo {
            up: false,
            speed: None,
            full_duplex: false,
        };
    }
    let speed = match status_reg & status::SPEED_MASK {
        status::SPEED_10 => Some(10),
        status::SPEED_100 => Some(100),
        status::SPEED_1000 => Some(1000),
        _ => None,
    };
    LinkInfo {
        up: true,
        speed,
        full_duplex: status_reg & status::FD != 0,
    }
}

/// Encode an `EERD` command word for 82571/82572/82573/82574L (`ADDR_SHIFT = 2`, `START = 1`).
#[inline]
pub const fn encode_eerd_cmd(word_addr: u16) -> u32 {
    ((word_addr as u32) << eerd::ADDR_SHIFT) | eerd::START
}

/// Decode an `EERD` register value; returns `Some(data)` when bit 1 (`DONE`) is set.
#[inline]
pub const fn decode_eerd_word(eerd_val: u32) -> Option<u16> {
    if eerd_val & eerd::DONE != 0 {
        Some((eerd_val >> eerd::DATA_SHIFT) as u16)
    } else {
        None
    }
}

/// Encode 82574L `IVAR` (0x000E4) routing RXQ0, TXQ0, and OTHER to MSI-X vectors.
#[inline]
pub const fn encode_ivar_82574(rx_vec: u8, tx_vec: u8, other_vec: u8, int_on_all_wb: bool) -> u32 {
    let rx = ivar::VALID | ((rx_vec as u32) & ivar::VEC_MASK);
    let tx = ivar::VALID | ((tx_vec as u32) & ivar::VEC_MASK);
    let other = ivar::VALID | ((other_vec as u32) & ivar::VEC_MASK);
    let wb = if int_on_all_wb {
        ivar::INT_ON_ALL_WB
    } else {
        0
    };
    (rx << ivar::RXQ0_SHIFT) | (tx << ivar::TXQ0_SHIFT) | (other << ivar::OTHER_SHIFT) | wb
}

/// Compute the 82574L `EIAC` auto-clear mask for `num_vectors` allocated MSI-X vectors.
///
/// With 3 vectors (RXQ0, TXQ0, OTHER), RXQ0 and TXQ0 auto-clear and auto-mask while
/// OTHER reads `ICR` (matching Linux `e1000_configure_msix`). With 2 vectors, RXQ0
/// auto-clears on vector 0 while vector 1 reads `ICR` for TXQ0+OTHER. With 1 vector,
/// `EIAC` is 0 and `CTRL_EXT.IAME` + `IAM` auto-mask on `ICR` read.
#[inline]
pub const fn eiac_for_msix(num_vectors: usize) -> u32 {
    match num_vectors {
        0 | 1 => 0,
        2 => icr::RXQ0,
        _ => icr::RXQ0 | icr::TXQ0,
    }
}

/// Return whether `mac` is a valid non-zero, non-broadcast unicast Ethernet address.
#[inline]
pub const fn is_valid_unicast_mac(mac: [u8; 6]) -> bool {
    let all_zero = (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) == 0;
    let all_ff = (mac[0] & mac[1] & mac[2] & mac[3] & mac[4] & mac[5]) == 0xFF;
    let multicast = mac[0] & 0x01 != 0;
    !all_zero && !all_ff && !multicast
}

/// Read the 6-byte MAC address from `RAL0`/`RAH0` if valid unicast.
pub fn read_mac_from_rar0(io: &impl RegIo) -> Option<[u8; 6]> {
    let ral = io.read32(reg::RAL0);
    let rah = io.read32(reg::RAH0);
    let mac = [
        ral as u8,
        (ral >> 8) as u8,
        (ral >> 16) as u8,
        (ral >> 24) as u8,
        rah as u8,
        (rah >> 8) as u8,
    ];
    is_valid_unicast_mac(mac).then_some(mac)
}

/// Read a single 16-bit word from the EEPROM via `EERD` (82571..82574L).
pub fn read_eerd_word(io: &impl RegIo, word_addr: u16) -> Option<u16> {
    io.write32(reg::EERD, encode_eerd_cmd(word_addr));
    for _ in 0..2_000 {
        let val = io.read32(reg::EERD);
        if let Some(word) = decode_eerd_word(val) {
            return Some(word);
        }
        io.udelay(5);
    }
    None
}

/// Read the 6-byte MAC address from EEPROM words 0..=2 via `EERD` if valid unicast.
pub fn read_mac_from_eerd(io: &impl RegIo) -> Option<[u8; 6]> {
    let w0 = read_eerd_word(io, 0)?;
    let w1 = read_eerd_word(io, 1)?;
    let w2 = read_eerd_word(io, 2)?;
    let mac = [
        w0 as u8,
        (w0 >> 8) as u8,
        w1 as u8,
        (w1 >> 8) as u8,
        w2 as u8,
        (w2 >> 8) as u8,
    ];
    is_valid_unicast_mac(mac).then_some(mac)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::RefCell;

    struct MockEerdIo {
        words: [u16; 8],
        ral0: u32,
        rah0: u32,
        last_eerd_cmd: RefCell<u32>,
        poll_delay: RefCell<u32>,
    }

    impl RegIo for MockEerdIo {
        fn read32(&self, off: usize) -> u32 {
            match off {
                reg::RAL0 => self.ral0,
                reg::RAH0 => self.rah0,
                reg::EERD => {
                    let mut rem = self.poll_delay.borrow_mut();
                    if *rem > 0 {
                        *rem -= 1;
                        // Legacy bit-4 set without bit-1 must NOT look done on 82574L.
                        return 1 << 4;
                    }
                    let cmd = *self.last_eerd_cmd.borrow();
                    let addr = ((cmd >> eerd::ADDR_SHIFT) & 0x3FFF) as usize;
                    let word = self.words.get(addr).copied().unwrap_or(0xFFFF);
                    (u32::from(word) << eerd::DATA_SHIFT) | eerd::DONE
                }
                _ => 0,
            }
        }

        fn write32(&self, off: usize, val: u32) {
            if off == reg::EERD {
                *self.last_eerd_cmd.borrow_mut() = val;
            }
        }

        fn udelay(&self, _us: u64) {}
    }

    #[test]
    fn pci_id_table_capabilities() {
        let c82574 = identify_device(dev_id::I82574L).expect("82574L");
        assert_eq!(c82574.family, MacFamily::Mac82574);
        assert!(c82574.has_msix);
        assert!(c82574.has_eerd);
        assert!(!c82574.is_pch);

        let c82574la = identify_device(dev_id::I82574LA).expect("82574LA");
        assert!(c82574la.has_msix);
        assert!(c82574la.has_eerd);

        let c82571 = identify_device(dev_id::I82571EB_COPPER).expect("82571EB");
        assert!(!c82571.has_msix);
        assert!(c82571.has_eerd);
        assert!(!c82571.is_pch);

        let c82572 = identify_device(dev_id::I82572EI).expect("82572EI");
        assert!(!c82572.has_msix);
        assert!(c82572.has_eerd);

        let c82573 = identify_device(dev_id::I82573L).expect("82573L");
        assert!(!c82573.has_msix);
        assert!(c82573.has_eerd);

        for &pch_id in &[
            dev_id::PCH_LPT_I217_LM,
            dev_id::PCH_LPT_I217_V,
            dev_id::PCH_LPTLP_I218_V,
            dev_id::PCH_LPTLP_I218_LM,
            dev_id::PCH_I218_LM2,
            dev_id::PCH_I218_V2,
            dev_id::PCH_SPT_I219_LM2,
            dev_id::PCH_SPT_I219_V2,
            dev_id::PCH_SPT_I219_LM4,
            dev_id::PCH_SPT_I219_V4,
        ] {
            let chip = identify_device(pch_id).expect("PCH chip");
            assert!(!chip.has_msix);
            assert!(!chip.has_eerd);
            assert!(chip.is_pch);
        }

        // Legacy 82540EM (e1000.ko) must not match e1000e.
        assert!(identify_device(0x100E).is_none());
    }

    #[test]
    fn eerd_encoding_and_mac_decode() {
        assert_eq!(encode_eerd_cmd(0), 0x0000_0001);
        assert_eq!(encode_eerd_cmd(1), 0x0000_0005);
        assert_eq!(encode_eerd_cmd(2), 0x0000_0009);
        assert_eq!(encode_eerd_cmd(0x3F), (0x3F << 2) | 1);

        // Legacy 8254x DONE bit (bit 4 = 0x10) must NOT satisfy 82574L DONE (bit 1 = 0x02).
        assert_eq!(decode_eerd_word(0x5452_0010), None);
        assert_eq!(decode_eerd_word(0x5452_0002), Some(0x5452));

        let io = MockEerdIo {
            words: [0x5452, 0x1200, 0x5634, 0, 0, 0, 0, 0],
            ral0: u32::from_le_bytes([0x52, 0x54, 0x00, 0x12]),
            rah0: u32::from_le_bytes([0x34, 0x56, 0x00, 0x80]),
            last_eerd_cmd: RefCell::new(0),
            poll_delay: RefCell::new(2),
        };
        assert_eq!(
            read_mac_from_rar0(&io),
            Some([0x52, 0x54, 0x00, 0x12, 0x34, 0x56])
        );
        assert_eq!(
            read_mac_from_eerd(&io),
            Some([0x52, 0x54, 0x00, 0x12, 0x34, 0x56])
        );

        assert!(!is_valid_unicast_mac([0, 0, 0, 0, 0, 0]));
        assert!(!is_valid_unicast_mac([0xFF; 6]));
        assert!(!is_valid_unicast_mac([0x01, 0x00, 0x5E, 0x00, 0x00, 0x01]));
        assert!(is_valid_unicast_mac([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]));
    }

    #[test]
    fn ivar_and_eiac_layout() {
        // Linux 82574L 3-vector layout: RXQ0=0, TXQ0=1, OTHER=2, INT_ON_ALL_WB=1.
        let ivar3 = encode_ivar_82574(0, 1, 2, true);
        assert_eq!(ivar3, 0x800A_0908);
        assert_eq!(ivar3 & 0xF, ivar::VALID);
        assert_eq!((ivar3 >> 8) & 0xF, ivar::VALID | 1);
        assert_eq!((ivar3 >> 16) & 0xF, ivar::VALID | 2);
        assert_ne!(ivar3 & ivar::INT_ON_ALL_WB, 0);

        // Single-vector fallback routes all three causes to vector 0.
        let ivar1 = encode_ivar_82574(0, 0, 0, false);
        assert_eq!(ivar1, 0x0008_0808);

        assert_eq!(eiac_for_msix(3), icr::RXQ0 | icr::TXQ0);
        assert_eq!(eiac_for_msix(2), icr::RXQ0);
        assert_eq!(eiac_for_msix(1), 0);
        assert_eq!(eiac_for_msix(3) & !icr::EIAC_MASK_82574, 0);
    }

    #[test]
    fn status_link_speed_and_duplex_decode() {
        assert_eq!(
            decode_status_link(status::SPEED_1000 | status::FD),
            LinkInfo {
                up: false,
                speed: None,
                full_duplex: false,
            }
        );
        assert_eq!(
            decode_status_link(status::LU | status::SPEED_10),
            LinkInfo {
                up: true,
                speed: Some(10),
                full_duplex: false,
            }
        );
        assert_eq!(
            decode_status_link(status::LU | status::SPEED_100 | status::FD),
            LinkInfo {
                up: true,
                speed: Some(100),
                full_duplex: true,
            }
        );
        assert_eq!(
            decode_status_link(status::LU | status::SPEED_1000 | status::FD),
            LinkInfo {
                up: true,
                speed: Some(1000),
                full_duplex: true,
            }
        );
    }
}
