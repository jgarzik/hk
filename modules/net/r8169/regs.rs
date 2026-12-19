//! Realtek RTL8169/8168/8111/8101 MMIO register definitions, bitmasks,
//! PCI IDs, chip XID identification table, and register I/O abstraction.
//!
//! Verified against Linux `drivers/net/ethernet/realtek/r8169_main.c` and
//! `r8169.h`.

use hk_mod::dma::IoMem;

pub const VENDOR_REALTEK: u16 = 0x10EC;
pub const VENDOR_DLINK: u16 = 0x1186;
pub const VENDOR_AT: u16 = 0x1259;
pub const VENDOR_USR: u16 = 0x16EC;

pub const DEVICE_0E10: u16 = 0x0E10;
pub const DEVICE_2502: u16 = 0x2502;
pub const DEVICE_2600: u16 = 0x2600;
pub const DEVICE_3000: u16 = 0x3000;
pub const DEVICE_5000: u16 = 0x5000;
pub const DEVICE_8129: u16 = 0x8129;
pub const DEVICE_8136: u16 = 0x8136;
pub const DEVICE_8161: u16 = 0x8161;
pub const DEVICE_8162: u16 = 0x8162;
pub const DEVICE_8167: u16 = 0x8167;
pub const DEVICE_8168: u16 = 0x8168;
pub const DEVICE_8169: u16 = 0x8169;
pub const DEVICE_DLINK_4300: u16 = 0x4300;
pub const DEVICE_DLINK_4302: u16 = 0x4302;
pub const DEVICE_AT_C107: u16 = 0xC107;
pub const DEVICE_USR_0116: u16 = 0x0116;

/// Minimum MMIO register window size required by RTL8169/8168 controllers.
pub const REGS_MIN_SIZE: usize = 256;

/// Standard GPHY OCP base address corresponding to MII page 0 (regs 0..31).
pub const OCP_STD_PHY_BASE: u32 = 0xA400;

/// MMIO register byte offsets (Linux `enum rtl_registers`,
/// `rtl8168_8101_registers`, `rtl8168_registers`).
pub mod reg {
    pub const MAC0: usize = 0x00;
    pub const MAC4: usize = 0x04;
    pub const MAR0: usize = 0x08;
    pub const MAR4: usize = 0x0C;
    pub const COUNTER_ADDR_LOW: usize = 0x10;
    pub const COUNTER_ADDR_HIGH: usize = 0x14;
    pub const LED_CTRL: usize = 0x18;
    pub const LED_FREQ: usize = 0x1A;
    pub const EEE_LED: usize = 0x1B;
    pub const TNPDS_LOW: usize = 0x20;
    pub const TNPDS_HIGH: usize = 0x24;
    pub const THPDS_LOW: usize = 0x28;
    pub const THPDS_HIGH: usize = 0x2C;
    pub const FLASH: usize = 0x30;
    pub const ERSR: usize = 0x36;
    pub const CR: usize = 0x37;
    pub const TPPOLL: usize = 0x38;
    pub const IMR: usize = 0x3C;
    pub const ISR: usize = 0x3E;
    pub const TCR: usize = 0x40;
    pub const RCR: usize = 0x44;
    pub const CFG9346: usize = 0x50;
    pub const CONFIG0: usize = 0x51;
    pub const CONFIG1: usize = 0x52;
    pub const CONFIG2: usize = 0x53;
    pub const CONFIG3: usize = 0x54;
    pub const CONFIG4: usize = 0x55;
    pub const CONFIG5: usize = 0x56;
    pub const PHYAR: usize = 0x60;
    pub const CSIDR: usize = 0x64;
    pub const CSIAR: usize = 0x68;
    pub const PHYSTATUS: usize = 0x6C;
    pub const PMCH: usize = 0x6F;
    pub const ERIDR: usize = 0x70;
    pub const ERIAR: usize = 0x74;
    pub const EPHYAR: usize = 0x80;
    pub const OCPDR: usize = 0xB0;
    pub const OCPAR: usize = 0xB4;
    pub const GPHY_OCP: usize = 0xB8;
    pub const DLLPR: usize = 0xD0;
    pub const DBG_REG: usize = 0xD1;
    pub const TWSI: usize = 0xD2;
    pub const MCU: usize = 0xD3;
    pub const RMS: usize = 0xDA;
    pub const EFUSEAR: usize = 0xDC;
    pub const CPLUS_CMD: usize = 0xE0;
    pub const INTR_MITIGATE: usize = 0xE2;
    pub const RDSAR_LOW: usize = 0xE4;
    pub const RDSAR_HIGH: usize = 0xE8;
    /// `MaxTxPacketSize` (8168/8101, 128 B units) / `EarlyTxThres` (8169, 32 B units).
    pub const MTPS: usize = 0xEC;
    pub const MISC: usize = 0xF0;
    pub const MISC_1: usize = 0xF2;
}

/// `ChipCmd` (`CR`, offset `0x37`) bits.
pub mod cr {
    pub const RX_BUF_EMPTY: u8 = 0x01;
    pub const TX_ENB: u8 = 0x04;
    pub const RX_ENB: u8 = 0x08;
    pub const RESET: u8 = 0x10;
    pub const STOP_REQ: u8 = 0x80;
}

/// `TxPoll` (`TPPOLL`, offset `0x38`) bits.
pub mod tppoll {
    pub const FSW_INT: u8 = 0x01;
    pub const NPQ: u8 = 0x40;
    pub const HPQ: u8 = 0x80;
}

/// `IntrMask` (`IMR`, `0x3C`) / `IntrStatus` (`ISR`, `0x3E`) bits.
pub mod intr {
    pub const RX_OK: u16 = 0x0001;
    pub const RX_ERR: u16 = 0x0002;
    pub const TX_OK: u16 = 0x0004;
    pub const TX_ERR: u16 = 0x0008;
    pub const RX_OVERFLOW: u16 = 0x0010;
    pub const LINK_CHG: u16 = 0x0020;
    pub const RX_FIFO_OVER: u16 = 0x0040;
    pub const TX_DESC_UNAVAIL: u16 = 0x0080;
    pub const SW_INT: u16 = 0x0100;
    pub const PCS_TIMEOUT: u16 = 0x4000;
    pub const SYS_ERR: u16 = 0x8000;
    pub const ALL: u16 = 0xFFFF;
}

/// `TxConfig` (`TCR`, offset `0x40`) bits.
pub mod tcr {
    pub const AUTO_FIFO: u32 = 1 << 7;
    pub const DMA_SHIFT: u32 = 8;
    pub const DMA_BURST_UNLIMITED: u32 = 7 << DMA_SHIFT;
    pub const EMPTY: u32 = 1 << 11;
    pub const IFG_SHIFT: u32 = 24;
    pub const IFG_STD: u32 = 0x03 << IFG_SHIFT;
}

/// `RxConfig` (`RCR`, offset `0x44`) bits.
pub mod rcr {
    pub const ACCEPT_ALL_PHYS: u32 = 0x01;
    pub const ACCEPT_MY_PHYS: u32 = 0x02;
    pub const ACCEPT_MULTICAST: u32 = 0x04;
    pub const ACCEPT_BROADCAST: u32 = 0x08;
    pub const ACCEPT_RUNT: u32 = 0x10;
    pub const ACCEPT_ERR: u32 = 0x20;
    pub const ACCEPT_OK_MASK: u32 = 0x0F;
    pub const ACCEPT_MASK: u32 = 0x3F;
    pub const DMA_SHIFT: u32 = 8;
    pub const DMA_BURST_UNLIMITED: u32 = 7 << DMA_SHIFT;
    pub const RX_EARLY_OFF: u32 = 1 << 11;
    pub const FIFO_SHIFT: u32 = 13;
    pub const FIFO_THRESH_NONE: u32 = 7 << FIFO_SHIFT;
    pub const RX_MULTI_EN: u32 = 1 << 14;
    pub const RX128_INT_EN: u32 = 1 << 15;
}

/// `Cfg9346` (`0x50`) values.
pub mod cfg9346 {
    pub const LOCK: u8 = 0x00;
    pub const UNLOCK: u8 = 0xC0;
}

/// `Config2` (`0x53`), `Config3` (`0x54`), `Config5` (`0x56`) bits.
pub mod config {
    pub const CFG2_MSI_ENABLE: u8 = 1 << 5;
    pub const CFG2_CLK_REQ_EN: u8 = 1 << 7;
    pub const CFG3_BEACON_EN: u8 = 1 << 0;
    pub const CFG3_RDY_TO_L23: u8 = 1 << 1;
    pub const CFG5_ASPM_EN: u8 = 1 << 0;
}

/// `CPlusCmd` (`0xE0`) bits.
pub mod cplus {
    pub const INTT_MASK: u16 = 0x0003;
    pub const PCI_MUL_RW: u16 = 1 << 3;
    pub const PCI_DAC: u16 = 1 << 4;
    pub const RX_CHKSUM: u16 = 1 << 5;
    pub const RX_VLAN: u16 = 1 << 6;
    pub const NORMAL_MODE: u16 = 1 << 13;
    pub const EN_ANA_PLL: u16 = 1 << 14;
    pub const MASK: u16 = NORMAL_MODE | RX_VLAN | RX_CHKSUM | INTT_MASK;
}

/// `PHYstatus` (`0x6C`) bits.
pub mod phystat {
    pub const FULL_DUP: u8 = 0x01;
    pub const LINK_STATUS: u8 = 0x02;
    pub const SPEED_10: u8 = 0x04;
    pub const SPEED_100: u8 = 0x08;
    pub const SPEED_1000F: u8 = 0x10;
    pub const RX_FLOW_CTRL: u8 = 0x20;
    pub const TX_FLOW_CTRL: u8 = 0x40;
    pub const TBI_ENABLE: u8 = 0x80;
}

/// `MCU` (`0xD3`) bits.
pub mod mcu {
    pub const LINK_LIST_RDY: u8 = 1 << 1;
    pub const EN_OOB_RESET: u8 = 1 << 2;
    pub const EN_NDP: u8 = 1 << 3;
    pub const RX_EMPTY: u8 = 1 << 4;
    pub const TX_EMPTY: u8 = 1 << 5;
    pub const RXTX_EMPTY: u8 = RX_EMPTY | TX_EMPTY;
    pub const NOW_IS_OOB: u8 = 1 << 7;
}

/// `MISC` (`0xF0`) bits.
pub mod misc {
    pub const RXDV_GATED_EN: u32 = 1 << 19;
}

/// `PHYAR` (`0x60`) bits.
pub mod phyar {
    pub const FLAG: u32 = 0x8000_0000;
    pub const WRITE: u32 = 0x8000_0000;
    pub const REG_SHIFT: u32 = 16;
    pub const REG_MASK: u32 = 0x1F;
    pub const DATA_MASK: u32 = 0xFFFF;
}

/// `ERIAR` (`0x74`) bits.
pub mod eriar {
    pub const FLAG: u32 = 0x8000_0000;
    pub const WRITE_CMD: u32 = 0x8000_0000;
    pub const READ_CMD: u32 = 0x0000_0000;
    pub const TYPE_SHIFT: u32 = 16;
    pub const EXGMAC: u32 = 0x00 << TYPE_SHIFT;
    pub const MSIX: u32 = 0x01 << TYPE_SHIFT;
    pub const OOB: u32 = 0x02 << TYPE_SHIFT;
    pub const MASK_SHIFT: u32 = 12;
    pub const MASK_0001: u32 = 0x1 << MASK_SHIFT;
    pub const MASK_0011: u32 = 0x3 << MASK_SHIFT;
    pub const MASK_1111: u32 = 0xF << MASK_SHIFT;
}

/// `EPHYAR` (`0x80`) bits.
pub mod ephyar {
    pub const FLAG: u32 = 0x8000_0000;
    pub const WRITE_CMD: u32 = 0x8000_0000;
    pub const REG_SHIFT: u32 = 16;
    pub const REG_MASK: u32 = 0x1F;
    pub const DATA_MASK: u32 = 0xFFFF;
}

/// `OCPAR` (`0xB4`) / `GPHY_OCP` (`0xB8`) / `OCPDR` (`0xB0`) bits.
pub mod ocp {
    pub const FLAG: u32 = 0x8000_0000;
    pub const DATA_MASK: u32 = 0xFFFF;
    pub const REG_SHIFT: u32 = 15;
}

/// `MTPS` (`0xEC`) values.
pub mod mtps {
    /// RTL8169: no early transmit (max 32-byte units).
    pub const NO_EARLY_TX: u8 = 0x3F;
    /// RTL8168 (pre-evl): 8064 / 128.
    pub const TX_PACKET_MAX: u8 = (8064u16 >> 7) as u8;
    /// RTL8168evl/8168f/8168g+: early transmit threshold.
    pub const EARLY_SIZE: u8 = 0x27;
}

/// Standard IEEE 802.3 MII PHY registers.
pub mod mii {
    pub const BMCR: u16 = 0x00;
    pub const BMSR: u16 = 0x01;
    pub const PHYSID1: u16 = 0x02;
    pub const PHYSID2: u16 = 0x03;
    pub const ADVERTISE: u16 = 0x04;
    pub const CTRL1000: u16 = 0x09;
    pub const PAGE_SELECT: u16 = 0x1F;

    pub const BMCR_ANRESTART: u16 = 1 << 9;
    pub const BMCR_PDOWN: u16 = 1 << 11;
    pub const BMCR_ANENABLE: u16 = 1 << 12;
    pub const BMCR_RESET: u16 = 1 << 15;

    pub const ADVERTISE_CSMA: u16 = 0x0001;
    pub const ADVERTISE_10HALF: u16 = 0x0020;
    pub const ADVERTISE_10FULL: u16 = 0x0040;
    pub const ADVERTISE_100HALF: u16 = 0x0080;
    pub const ADVERTISE_100FULL: u16 = 0x0100;
    pub const ADVERTISE_PAUSE_CAP: u16 = 0x0400;
    pub const ADVERTISE_PAUSE_ASYM: u16 = 0x0800;
    pub const ADVERTISE_ALL: u16 = ADVERTISE_CSMA
        | ADVERTISE_10HALF
        | ADVERTISE_10FULL
        | ADVERTISE_100HALF
        | ADVERTISE_100FULL
        | ADVERTISE_PAUSE_CAP
        | ADVERTISE_PAUSE_ASYM;

    pub const ADVERTISE_1000FULL: u16 = 0x0200;
}

/// Realtek MAC silicon revision (matching Linux `enum mac_version`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MacVersion {
    Ver02,
    Ver03,
    Ver04,
    Ver05,
    Ver06,
    Ver07,
    Ver08,
    Ver09,
    Ver10,
    Ver14,
    Ver17,
    Ver18,
    Ver19,
    Ver20,
    Ver21,
    Ver22,
    Ver23,
    Ver24,
    Ver25,
    Ver26,
    Ver28,
    Ver29,
    Ver30,
    Ver31,
    Ver32,
    Ver33,
    Ver34,
    Ver35,
    Ver36,
    Ver37,
    Ver38,
    Ver39,
    Ver40,
    Ver41,
    Ver42,
    Ver43,
    Ver44,
    Ver46,
    Ver48,
    Ver51,
    Ver52,
}

impl MacVersion {
    /// PCI (non-PCIe) RTL8169s/sb/sc family.
    pub const fn is_8169(self) -> bool {
        matches!(
            self,
            Self::Ver02 | Self::Ver03 | Self::Ver04 | Self::Ver05 | Self::Ver06
        )
    }

    /// RTL8168evl/f/g/h+ family supporting `TXCFG_AUTO_FIFO` and `EarlySize` MTPS.
    pub const fn is_8168evl_up(self) -> bool {
        matches!(
            self,
            Self::Ver34
                | Self::Ver35
                | Self::Ver36
                | Self::Ver37
                | Self::Ver38
                | Self::Ver40
                | Self::Ver41
                | Self::Ver42
                | Self::Ver43
                | Self::Ver44
                | Self::Ver46
                | Self::Ver48
                | Self::Ver51
                | Self::Ver52
        )
    }

    /// RTL8168g/gu/h/ep/fp family using GPHY OCP (`0xB8`) for MDIO and
    /// RXDV gating + `NOW_IS_OOB` handoff during init/quiesce.
    pub const fn is_8168g_up(self) -> bool {
        (self as u32) >= (Self::Ver40 as u32)
    }

    /// Whether this silicon supports 64-bit coherent DMA addresses.
    pub const fn supports_64bit_dma(self) -> bool {
        (self as u32) >= (Self::Ver18 as u32)
    }

    /// Whether MSI/MSI-X is reliable (legacy INTx required on RTL8169/8101/8168b).
    pub const fn supports_msi(self) -> bool {
        (self as u32) >= (Self::Ver18 as u32)
    }

    /// Whether TX descriptor checksum offload uses v2 (`opts2`) layout.
    pub const fn supports_csum_v2(self) -> bool {
        !matches!(
            self,
            Self::Ver02
                | Self::Ver03
                | Self::Ver04
                | Self::Ver05
                | Self::Ver06
                | Self::Ver10
                | Self::Ver14
                | Self::Ver17
        )
    }

    /// Whether `MAR0..7` multicast hash words must be byte-swapped and reversed.
    pub const fn swaps_mar(self) -> bool {
        !self.is_8169()
    }
}

/// Identified Realtek chip metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChipInfo {
    pub mac_version: MacVersion,
    pub name: &'static str,
    pub fw_name: Option<&'static str>,
}

struct ChipEntry {
    mask: u32,
    val: u32,
    info: ChipInfo,
}

const CHIP_TABLE: &[ChipEntry] = &[
    // RTL8168fp / RTL8117
    ChipEntry {
        mask: 0x7CF,
        val: 0x54B,
        info: ChipInfo {
            mac_version: MacVersion::Ver52,
            name: "RTL8168fp/RTL8117",
            fw_name: None,
        },
    },
    ChipEntry {
        mask: 0x7CF,
        val: 0x54A,
        info: ChipInfo {
            mac_version: MacVersion::Ver52,
            name: "RTL8168fp/RTL8117",
            fw_name: Some("rtl_nic/rtl8168fp-3.fw"),
        },
    },
    // RTL8168ep
    ChipEntry {
        mask: 0x7CF,
        val: 0x502,
        info: ChipInfo {
            mac_version: MacVersion::Ver51,
            name: "RTL8168ep/8111ep",
            fw_name: None,
        },
    },
    // RTL8168h / RTL8168M
    ChipEntry {
        mask: 0x7CF,
        val: 0x541,
        info: ChipInfo {
            mac_version: MacVersion::Ver46,
            name: "RTL8168h/8111h",
            fw_name: Some("rtl_nic/rtl8168h-2.fw"),
        },
    },
    ChipEntry {
        mask: 0x7CF,
        val: 0x6C0,
        info: ChipInfo {
            mac_version: MacVersion::Ver46,
            name: "RTL8168M",
            fw_name: Some("rtl_nic/rtl8168h-2.fw"),
        },
    },
    // RTL8168g family (Dell OptiPlex 3020 = 0x4c0 / 0x4c1)
    ChipEntry {
        mask: 0x7CF,
        val: 0x5C8,
        info: ChipInfo {
            mac_version: MacVersion::Ver44,
            name: "RTL8411b",
            fw_name: Some("rtl_nic/rtl8411-2.fw"),
        },
    },
    ChipEntry {
        mask: 0x7CF,
        val: 0x509,
        info: ChipInfo {
            mac_version: MacVersion::Ver42,
            name: "RTL8168gu/8111gu",
            fw_name: Some("rtl_nic/rtl8168g-3.fw"),
        },
    },
    ChipEntry {
        mask: 0x7CF,
        val: 0x4C1,
        info: ChipInfo {
            mac_version: MacVersion::Ver41,
            name: "RTL8168g/8111g",
            fw_name: Some("rtl_nic/rtl8168g-3.fw"),
        },
    },
    ChipEntry {
        mask: 0x7CF,
        val: 0x4C0,
        info: ChipInfo {
            mac_version: MacVersion::Ver40,
            name: "RTL8168g/8111g",
            fw_name: Some("rtl_nic/rtl8168g-2.fw"),
        },
    },
    // RTL8168f family
    ChipEntry {
        mask: 0x7C8,
        val: 0x488,
        info: ChipInfo {
            mac_version: MacVersion::Ver38,
            name: "RTL8411",
            fw_name: Some("rtl_nic/rtl8411-1.fw"),
        },
    },
    ChipEntry {
        mask: 0x7CF,
        val: 0x481,
        info: ChipInfo {
            mac_version: MacVersion::Ver36,
            name: "RTL8168f/8111f",
            fw_name: Some("rtl_nic/rtl8168f-2.fw"),
        },
    },
    ChipEntry {
        mask: 0x7CF,
        val: 0x480,
        info: ChipInfo {
            mac_version: MacVersion::Ver35,
            name: "RTL8168f/8111f",
            fw_name: Some("rtl_nic/rtl8168f-1.fw"),
        },
    },
    // RTL8168e family
    ChipEntry {
        mask: 0x7C8,
        val: 0x2C8,
        info: ChipInfo {
            mac_version: MacVersion::Ver34,
            name: "RTL8168evl/8111evl",
            fw_name: Some("rtl_nic/rtl8168e-3.fw"),
        },
    },
    ChipEntry {
        mask: 0x7CF,
        val: 0x2C1,
        info: ChipInfo {
            mac_version: MacVersion::Ver32,
            name: "RTL8168e/8111e",
            fw_name: Some("rtl_nic/rtl8168e-1.fw"),
        },
    },
    ChipEntry {
        mask: 0x7C8,
        val: 0x2C0,
        info: ChipInfo {
            mac_version: MacVersion::Ver33,
            name: "RTL8168e/8111e",
            fw_name: Some("rtl_nic/rtl8168e-2.fw"),
        },
    },
    // RTL8168d / dp family
    ChipEntry {
        mask: 0x7CF,
        val: 0x281,
        info: ChipInfo {
            mac_version: MacVersion::Ver25,
            name: "RTL8168d/8111d",
            fw_name: Some("rtl_nic/rtl8168d-1.fw"),
        },
    },
    ChipEntry {
        mask: 0x7C8,
        val: 0x280,
        info: ChipInfo {
            mac_version: MacVersion::Ver26,
            name: "RTL8168d/8111d",
            fw_name: Some("rtl_nic/rtl8168d-2.fw"),
        },
    },
    ChipEntry {
        mask: 0x7CF,
        val: 0x28A,
        info: ChipInfo {
            mac_version: MacVersion::Ver28,
            name: "RTL8168dp/8111dp",
            fw_name: None,
        },
    },
    ChipEntry {
        mask: 0x7CF,
        val: 0x28B,
        info: ChipInfo {
            mac_version: MacVersion::Ver31,
            name: "RTL8168dp/8111dp",
            fw_name: None,
        },
    },
    // RTL8168c / cp family
    ChipEntry {
        mask: 0x7CF,
        val: 0x3C9,
        info: ChipInfo {
            mac_version: MacVersion::Ver23,
            name: "RTL8168cp/8111cp",
            fw_name: None,
        },
    },
    ChipEntry {
        mask: 0x7CF,
        val: 0x3C8,
        info: ChipInfo {
            mac_version: MacVersion::Ver18,
            name: "RTL8168cp/8111cp",
            fw_name: None,
        },
    },
    ChipEntry {
        mask: 0x7C8,
        val: 0x3C8,
        info: ChipInfo {
            mac_version: MacVersion::Ver24,
            name: "RTL8168cp/8111cp",
            fw_name: None,
        },
    },
    ChipEntry {
        mask: 0x7CF,
        val: 0x3C0,
        info: ChipInfo {
            mac_version: MacVersion::Ver19,
            name: "RTL8168c/8111c",
            fw_name: None,
        },
    },
    ChipEntry {
        mask: 0x7CF,
        val: 0x3C2,
        info: ChipInfo {
            mac_version: MacVersion::Ver20,
            name: "RTL8168c/8111c",
            fw_name: None,
        },
    },
    ChipEntry {
        mask: 0x7CF,
        val: 0x3C3,
        info: ChipInfo {
            mac_version: MacVersion::Ver21,
            name: "RTL8168c/8111c",
            fw_name: None,
        },
    },
    ChipEntry {
        mask: 0x7C8,
        val: 0x3C0,
        info: ChipInfo {
            mac_version: MacVersion::Ver22,
            name: "RTL8168c/8111c",
            fw_name: None,
        },
    },
    // RTL8168b family
    ChipEntry {
        mask: 0x7C8,
        val: 0x380,
        info: ChipInfo {
            mac_version: MacVersion::Ver17,
            name: "RTL8168b/8111b",
            fw_name: None,
        },
    },
    // RTL8101/8102/8105/8106 family (100 Mbps)
    ChipEntry {
        mask: 0x7C8,
        val: 0x448,
        info: ChipInfo {
            mac_version: MacVersion::Ver39,
            name: "RTL8106e",
            fw_name: Some("rtl_nic/rtl8106e-1.fw"),
        },
    },
    ChipEntry {
        mask: 0x7C8,
        val: 0x440,
        info: ChipInfo {
            mac_version: MacVersion::Ver37,
            name: "RTL8402",
            fw_name: Some("rtl_nic/rtl8402-1.fw"),
        },
    },
    ChipEntry {
        mask: 0x7CF,
        val: 0x409,
        info: ChipInfo {
            mac_version: MacVersion::Ver29,
            name: "RTL8105e",
            fw_name: Some("rtl_nic/rtl8105e-1.fw"),
        },
    },
    ChipEntry {
        mask: 0x7C8,
        val: 0x408,
        info: ChipInfo {
            mac_version: MacVersion::Ver30,
            name: "RTL8105e",
            fw_name: Some("rtl_nic/rtl8105e-1.fw"),
        },
    },
    ChipEntry {
        mask: 0x7CF,
        val: 0x349,
        info: ChipInfo {
            mac_version: MacVersion::Ver08,
            name: "RTL8102e",
            fw_name: None,
        },
    },
    ChipEntry {
        mask: 0x7CF,
        val: 0x249,
        info: ChipInfo {
            mac_version: MacVersion::Ver08,
            name: "RTL8102e",
            fw_name: None,
        },
    },
    ChipEntry {
        mask: 0x7CF,
        val: 0x348,
        info: ChipInfo {
            mac_version: MacVersion::Ver07,
            name: "RTL8102e",
            fw_name: None,
        },
    },
    ChipEntry {
        mask: 0x7CF,
        val: 0x248,
        info: ChipInfo {
            mac_version: MacVersion::Ver07,
            name: "RTL8102e",
            fw_name: None,
        },
    },
    ChipEntry {
        mask: 0x7CF,
        val: 0x240,
        info: ChipInfo {
            mac_version: MacVersion::Ver14,
            name: "RTL8401",
            fw_name: None,
        },
    },
    ChipEntry {
        mask: 0x7C8,
        val: 0x348,
        info: ChipInfo {
            mac_version: MacVersion::Ver09,
            name: "RTL8102e/RTL8103e",
            fw_name: None,
        },
    },
    ChipEntry {
        mask: 0x7C8,
        val: 0x248,
        info: ChipInfo {
            mac_version: MacVersion::Ver09,
            name: "RTL8102e/RTL8103e",
            fw_name: None,
        },
    },
    ChipEntry {
        mask: 0x7C8,
        val: 0x340,
        info: ChipInfo {
            mac_version: MacVersion::Ver10,
            name: "RTL8101e/RTL8100e",
            fw_name: None,
        },
    },
    // RTL8169s/sb/sc / RTL8110 family (PCI)
    ChipEntry {
        mask: 0xFC8,
        val: 0x980,
        info: ChipInfo {
            mac_version: MacVersion::Ver06,
            name: "RTL8169sc/8110sc",
            fw_name: None,
        },
    },
    ChipEntry {
        mask: 0xFC8,
        val: 0x180,
        info: ChipInfo {
            mac_version: MacVersion::Ver05,
            name: "RTL8169sc/8110sc",
            fw_name: None,
        },
    },
    ChipEntry {
        mask: 0xFC8,
        val: 0x100,
        info: ChipInfo {
            mac_version: MacVersion::Ver04,
            name: "RTL8169sb/8110sb",
            fw_name: None,
        },
    },
    ChipEntry {
        mask: 0xFC8,
        val: 0x040,
        info: ChipInfo {
            mac_version: MacVersion::Ver03,
            name: "RTL8110s",
            fw_name: None,
        },
    },
    ChipEntry {
        mask: 0xFC8,
        val: 0x008,
        info: ChipInfo {
            mac_version: MacVersion::Ver02,
            name: "RTL8169s",
            fw_name: None,
        },
    },
];

/// Extract the 12-bit chip XID from `TxConfig` (`TCR`, offset `0x40`).
#[inline]
pub const fn extract_xid(tx_config: u32) -> u32 {
    (tx_config >> 20) & 0xFCF
}

/// Identify a Realtek chip from its XID and gigabit capability (`supports_gmii`).
pub fn identify_chip(xid: u32, supports_gmii: bool) -> Option<ChipInfo> {
    const RTL8106EUS: ChipInfo = ChipInfo {
        mac_version: MacVersion::Ver43,
        name: "RTL8106eus",
        fw_name: Some("rtl_nic/rtl8106e-2.fw"),
    };
    const RTL8107E: ChipInfo = ChipInfo {
        mac_version: MacVersion::Ver48,
        name: "RTL8107e",
        fw_name: Some("rtl_nic/rtl8107e-2.fw"),
    };

    for entry in CHIP_TABLE {
        if (xid & entry.mask) == entry.val {
            if entry.info.mac_version == MacVersion::Ver42 && !supports_gmii {
                return Some(RTL8106EUS);
            }
            if entry.info.mac_version == MacVersion::Ver46 && !supports_gmii {
                return Some(RTL8107E);
            }
            return Some(entry.info);
        }
    }
    None
}

/// MMIO register + delay interface allowing both real `IoMem` hardware and
/// host-side mock registers to drive the exact same PHY/MAC state machine.
pub trait RegIo {
    fn read8(&self, off: usize) -> u8;
    fn write8(&self, off: usize, val: u8);
    fn read16(&self, off: usize) -> u16;
    fn write16(&self, off: usize, val: u16);
    fn read32(&self, off: usize) -> u32;
    fn write32(&self, off: usize, val: u32);
    fn delay_us(&self, us: u64);
    fn delay_ms(&self, ms: u64);
}

/// Production MMIO register backend over `hk_mod::dma::IoMem`.
#[derive(Clone, Copy)]
pub struct MmioRegIo {
    io: IoMem,
}

impl MmioRegIo {
    #[inline]
    pub const fn new(io: IoMem) -> Self {
        Self { io }
    }
}

impl RegIo for MmioRegIo {
    #[inline]
    fn read8(&self, off: usize) -> u8 {
        self.io.read8(off)
    }

    #[inline]
    fn write8(&self, off: usize, val: u8) {
        self.io.write8(off, val);
    }

    #[inline]
    fn read16(&self, off: usize) -> u16 {
        self.io.read16(off)
    }

    #[inline]
    fn write16(&self, off: usize, val: u16) {
        self.io.write16(off, val);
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
    fn delay_us(&self, us: u64) {
        #[cfg(not(test))]
        hk_mod::sync::udelay(us);
        #[cfg(test)]
        let _ = us;
    }

    #[inline]
    fn delay_ms(&self, ms: u64) {
        #[cfg(not(test))]
        hk_mod::sync::mdelay(ms);
        #[cfg(test)]
        let _ = ms;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identify_rtl8168g_variants() {
        // Dell OptiPlex 3020: RTL8168g/8111g XID 0x4c0
        let txconfig_4c0 = 0x4C0u32 << 20;
        assert_eq!(extract_xid(txconfig_4c0), 0x4C0);
        let c40 = identify_chip(0x4C0, true).unwrap();
        assert_eq!(c40.mac_version, MacVersion::Ver40);
        assert_eq!(c40.name, "RTL8168g/8111g");
        assert_eq!(c40.fw_name, Some("rtl_nic/rtl8168g-2.fw"));
        assert!(c40.mac_version.is_8168g_up());
        assert!(c40.mac_version.is_8168evl_up());
        assert!(c40.mac_version.supports_64bit_dma());
        assert!(c40.mac_version.supports_msi());
        assert!(c40.mac_version.supports_csum_v2());

        // RTL8168g rev 2: XID 0x4c1
        let c41 = identify_chip(0x4C1, true).unwrap();
        assert_eq!(c41.mac_version, MacVersion::Ver41);
        assert_eq!(c41.fw_name, Some("rtl_nic/rtl8168g-3.fw"));
        assert!(c41.mac_version.is_8168g_up());

        // RTL8168gu vs RTL8106eus (non-gmii 0x8136)
        let c42 = identify_chip(0x509, true).unwrap();
        assert_eq!(c42.mac_version, MacVersion::Ver42);
        assert_eq!(c42.fw_name, Some("rtl_nic/rtl8168g-3.fw"));
        let c43 = identify_chip(0x509, false).unwrap();
        assert_eq!(c43.mac_version, MacVersion::Ver43);
        assert_eq!(c43.name, "RTL8106eus");
        assert_eq!(c43.fw_name, Some("rtl_nic/rtl8106e-2.fw"));
    }

    #[test]
    fn identify_legacy_and_other_revisions() {
        let s = identify_chip(0x008, true).unwrap();
        assert_eq!(s.mac_version, MacVersion::Ver02);
        assert!(s.mac_version.is_8169());
        assert!(!s.mac_version.supports_64bit_dma());
        assert!(!s.mac_version.supports_msi());
        assert!(!s.mac_version.supports_csum_v2());
        assert!(!s.mac_version.swaps_mar());

        let b = identify_chip(0x380, true).unwrap();
        assert_eq!(b.mac_version, MacVersion::Ver17);
        assert!(!b.mac_version.supports_64bit_dma());
        assert!(b.mac_version.swaps_mar());

        let h = identify_chip(0x541, true).unwrap();
        assert_eq!(h.mac_version, MacVersion::Ver46);
        assert_eq!(h.fw_name, Some("rtl_nic/rtl8168h-2.fw"));

        let e107 = identify_chip(0x541, false).unwrap();
        assert_eq!(e107.mac_version, MacVersion::Ver48);
        assert_eq!(e107.name, "RTL8107e");

        assert_eq!(identify_chip(0x7FF, true), None);
    }
}
