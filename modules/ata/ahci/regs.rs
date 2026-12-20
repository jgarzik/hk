//! AHCI 1.x HBA global/port register offsets, bitmasks, and coherent DMA
//! command-header / command-table / PRDT / received-FIS layouts (AHCI 1.3.1
//! specification & Linux `drivers/ata/ahci.h`).

/// Architectural AHCI limits and structure sizes.
pub const AHCI_MAX_PORTS: usize = 32;
pub const AHCI_MAX_CMDS: usize = 32;
pub const AHCI_MAX_SG: usize = 168;
pub const AHCI_CMD_HDR_SZ: usize = 32;
pub const AHCI_CMD_LIST_SZ: usize = AHCI_MAX_CMDS * AHCI_CMD_HDR_SZ; // 1024 B
pub const AHCI_RX_FIS_SZ: usize = 256;
pub const AHCI_CMD_TBL_CDB: usize = 0x40;
pub const AHCI_CMD_TBL_HDR_SZ: usize = 0x80;
pub const AHCI_PRDT_ENTRY_SZ: usize = 16;
pub const AHCI_PRDT_MAX_BYTES: usize = 4 * 1024 * 1024; // 4 MiB per PRDT entry

/// Received FIS buffer byte offsets inside `AhciRxFis` (`PxFB`).
pub mod rx_fis_off {
    pub const DMA_SETUP: usize = 0x00;
    pub const PIO_SETUP: usize = 0x20;
    pub const D2H_REG: usize = 0x40;
    pub const SDB: usize = 0x58;
    pub const UNK: usize = 0x60;
}

/// Global HBA MMIO register offsets (BAR5 / ABAR).
pub mod host_reg {
    pub const CAP: usize = 0x00;
    pub const GHC: usize = 0x04;
    pub const IS: usize = 0x08;
    pub const PI: usize = 0x0C;
    pub const VS: usize = 0x10;
    pub const CCC_CTL: usize = 0x14;
    pub const CCC_PORTS: usize = 0x18;
    pub const EM_LOC: usize = 0x1C;
    pub const EM_CTL: usize = 0x20;
    pub const CAP2: usize = 0x24;
    pub const BOHC: usize = 0x28;
    pub const PORT_BASE: usize = 0x100;
    pub const PORT_STRIDE: usize = 0x80;

    #[inline]
    pub const fn port_offset(port: usize) -> usize {
        PORT_BASE + port * PORT_STRIDE
    }
}

/// `HOST_CAP` (`0x00`) bits.
pub mod cap {
    pub const NP_MASK: u32 = 0x1F;
    pub const SXS: u32 = 1 << 5;
    pub const EMS: u32 = 1 << 6;
    pub const CCC: u32 = 1 << 7;
    pub const NCS_SHIFT: u32 = 8;
    pub const NCS_MASK: u32 = 0x1F << 8;
    pub const PSC: u32 = 1 << 13;
    pub const SSC: u32 = 1 << 14;
    pub const PMD: u32 = 1 << 15;
    pub const FBSS: u32 = 1 << 16;
    pub const SPM: u32 = 1 << 17;
    pub const SAM: u32 = 1 << 18;
    pub const SCLO: u32 = 1 << 24;
    pub const SAL: u32 = 1 << 25;
    pub const SALP: u32 = 1 << 26;
    pub const SSS: u32 = 1 << 27;
    pub const SMPS: u32 = 1 << 28;
    pub const SSNTF: u32 = 1 << 29;
    pub const SNCQ: u32 = 1 << 30;
    pub const S64A: u32 = 1 << 31;

    #[inline]
    pub const fn nr_ports(v: u32) -> usize {
        ((v & NP_MASK) as usize) + 1
    }

    #[inline]
    pub const fn nr_cmd_slots(v: u32) -> usize {
        (((v & NCS_MASK) >> NCS_SHIFT) as usize) + 1
    }
}

/// `HOST_GHC` (`0x04`) bits.
pub mod ghc {
    pub const HR: u32 = 1 << 0;
    pub const IE: u32 = 1 << 1;
    pub const MRSM: u32 = 1 << 2;
    pub const AE: u32 = 1 << 31;
}

/// `HOST_CAP2` (`0x24`) bits (valid when `VS >= 0x0001_0200`).
pub mod cap2 {
    pub const BOH: u32 = 1 << 0;
    pub const NVMP: u32 = 1 << 1;
    pub const APST: u32 = 1 << 2;
    pub const SDS: u32 = 1 << 3;
    pub const SADM: u32 = 1 << 4;
    pub const DESO: u32 = 1 << 5;
}

/// `HOST_BOHC` (`0x28`) BIOS/OS handoff bits.
pub mod bohc {
    pub const BOS: u32 = 1 << 0;
    pub const OOS: u32 = 1 << 1;
    pub const SOOE: u32 = 1 << 2;
    pub const OOC: u32 = 1 << 3;
    pub const BB: u32 = 1 << 4;
}

/// Per-port MMIO register offsets relative to `0x100 + port * 0x80`.
pub mod port_reg {
    pub const CLB: usize = 0x00;
    pub const CLBU: usize = 0x04;
    pub const FB: usize = 0x08;
    pub const FBU: usize = 0x0C;
    pub const IS: usize = 0x10;
    pub const IE: usize = 0x14;
    pub const CMD: usize = 0x18;
    pub const TFD: usize = 0x20;
    pub const SIG: usize = 0x24;
    pub const SSTS: usize = 0x28;
    pub const SCTL: usize = 0x2C;
    pub const SERR: usize = 0x30;
    pub const SACT: usize = 0x34;
    pub const CI: usize = 0x38;
    pub const SNTF: usize = 0x3C;
    pub const FBS: usize = 0x40;
    pub const DEVSLP: usize = 0x44;
}

/// `PxIS` / `PxIE` interrupt status and enable bits.
pub mod port_irq {
    pub const D2H_REG_FIS: u32 = 1 << 0;
    pub const PIOS_FIS: u32 = 1 << 1;
    pub const DMAS_FIS: u32 = 1 << 2;
    pub const SDB_FIS: u32 = 1 << 3;
    pub const UNK_FIS: u32 = 1 << 4;
    pub const SG_DONE: u32 = 1 << 5;
    pub const CONNECT: u32 = 1 << 6;
    pub const DMPS: u32 = 1 << 7;
    pub const PHYRDY: u32 = 1 << 22;
    pub const BAD_PMP: u32 = 1 << 23;
    pub const OVERFLOW: u32 = 1 << 24;
    pub const IF_NONFATAL: u32 = 1 << 26;
    pub const IF_ERR: u32 = 1 << 27;
    pub const HBUS_DATA_ERR: u32 = 1 << 28;
    pub const HBUS_ERR: u32 = 1 << 29;
    pub const TF_ERR: u32 = 1 << 30;
    pub const COLD_PRES: u32 = 1 << 31;

    pub const FREEZE: u32 = HBUS_ERR | IF_ERR | CONNECT | PHYRDY | UNK_FIS | BAD_PMP;
    pub const ERROR: u32 = FREEZE | TF_ERR | HBUS_DATA_ERR;
    pub const DEF_MASK: u32 = ERROR | SG_DONE | SDB_FIS | DMAS_FIS | PIOS_FIS | D2H_REG_FIS;
}

/// `PxCMD` register bits.
pub mod port_cmd {
    pub const ST: u32 = 1 << 0;
    pub const SUD: u32 = 1 << 1;
    pub const POD: u32 = 1 << 2;
    pub const CLO: u32 = 1 << 3;
    pub const FRE: u32 = 1 << 4;
    pub const FR: u32 = 1 << 14;
    pub const CR: u32 = 1 << 15;
    pub const PMP: u32 = 1 << 17;
    pub const HPCP: u32 = 1 << 18;
    pub const MPSP: u32 = 1 << 19;
    pub const CPD: u32 = 1 << 20;
    pub const ESP: u32 = 1 << 21;
    pub const FBSCP: u32 = 1 << 22;
    pub const ATAPI: u32 = 1 << 24;
    pub const ALPE: u32 = 1 << 26;
    pub const ASP: u32 = 1 << 27;
    pub const ICC_MASK: u32 = 0xF << 28;
    pub const ICC_ACTIVE: u32 = 0x1 << 28;
}

/// `PxSSTS` / `PxSCTL` SATA PHY fields.
pub mod ssts {
    pub const DET_MASK: u32 = 0x0F;
    pub const DET_NONE: u32 = 0x0;
    pub const DET_PRESENT_NO_PHY: u32 = 0x1;
    pub const DET_ONLINE: u32 = 0x3;

    pub const SPD_SHIFT: u32 = 4;
    pub const SPD_MASK: u32 = 0x0F << 4;

    pub const IPM_SHIFT: u32 = 8;
    pub const IPM_MASK: u32 = 0x0F << 8;
    pub const IPM_ACTIVE: u32 = 0x1;

    pub const SCTL_DET_NONE: u32 = 0x0;
    pub const SCTL_DET_COMRESET: u32 = 0x1;
    pub const SCTL_DET_DISABLE: u32 = 0x4;
    pub const SCTL_IPM_DISABLE_PM: u32 = 0x3 << 8;

    #[inline]
    pub const fn det(v: u32) -> u32 {
        v & DET_MASK
    }

    #[inline]
    pub const fn spd(v: u32) -> u32 {
        (v & SPD_MASK) >> SPD_SHIFT
    }

    #[inline]
    pub const fn ipm(v: u32) -> u32 {
        (v & IPM_MASK) >> IPM_SHIFT
    }

    #[inline]
    pub const fn link_online(v: u32) -> bool {
        det(v) == DET_ONLINE && ipm(v) == IPM_ACTIVE
    }
}

/// Command header option bits (`AhciCmdHdr::opts`).
pub mod cmd_hdr_opts {
    pub const ATAPI: u32 = 1 << 5;
    pub const WRITE: u32 = 1 << 6;
    pub const PREFETCH: u32 = 1 << 7;
    pub const RESET: u32 = 1 << 8;
    pub const BIST: u32 = 1 << 9;
    pub const CLR_BUSY: u32 = 1 << 10;

    #[inline]
    pub const fn build(cfl_dwords: u32, flags: u32, pmport: u8, prdtl: u16) -> u32 {
        (cfl_dwords & 0x1F) | flags | (((pmport & 0x0F) as u32) << 12) | ((prdtl as u32) << 16)
    }
}

/// Controller quirks (Linux AHCI_HFLAG_*), by PCI ID
pub mod hflags {
    pub const NONE: u32 = 0;
    pub const NO_NCQ: u32 = 1 << 0;
    pub const IGN_IRQ_IF_ERR: u32 = 1 << 1;
    pub const ONLY_32BIT: u32 = 1 << 2;
    pub const NO_MSI: u32 = 1 << 3;
    pub const INTEL_PCS_QUIRK: u32 = 1 << 4;
}

/// One entry in the 32-entry Command List (`PxCLB`, 32 bytes each, 1024 bytes total).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AhciCmdHdr {
    /// DW0: CFL[4:0], A[5], W[6], P[7], R[8], B[9], C[10], PMP[15:12], PRDTL[31:16].
    pub opts: u32,
    /// DW1: PRDBC — PRD byte count transferred by HBA (little-endian).
    pub prdbc: u32,
    /// DW2: Command Table Descriptor Base Address (128-byte aligned, bits 6:0 == 0).
    pub ctba: u32,
    /// DW3: Command Table Descriptor Base Address Upper 32-bits.
    pub ctbau: u32,
    /// DW4..DW7: Reserved.
    pub reserved: [u32; 4],
}

impl AhciCmdHdr {
    pub const fn new(opts: u32, cmd_tbl_dma: u64) -> Self {
        Self {
            opts: opts.to_le(),
            prdbc: 0,
            ctba: (cmd_tbl_dma as u32).to_le(),
            ctbau: ((cmd_tbl_dma >> 32) as u32).to_le(),
            reserved: [0; 4],
        }
    }

    pub const fn bytes_transferred(self) -> u32 {
        u32::from_le(self.prdbc)
    }
}

/// One Physical Region Descriptor Table entry (16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AhciPrdtEntry {
    /// Data Base Address (2-byte aligned: bit 0 must be 0).
    pub dba: u32,
    /// Data Base Address Upper 32-bits.
    pub dbau: u32,
    pub reserved: u32,
    /// Bits 21:0 = DBC (byte count - 1, max 4 MiB; bit 0 must be 1 for even count),
    /// bit 31 = I (Interrupt on completion).
    pub dbc_i: u32,
}

impl AhciPrdtEntry {
    pub const IRQ_ON_COMPLETION: u32 = 1 << 31;

    /// Build a PRDT entry for `[dma_addr, dma_addr + byte_len)`.
    /// Returns `None` if `byte_len == 0`, `byte_len > 4 MiB`, `byte_len` is odd,
    /// or `dma_addr` is not 2-byte aligned.
    pub const fn new(dma_addr: u64, byte_len: usize, irq: bool) -> Option<Self> {
        if byte_len == 0
            || byte_len > AHCI_PRDT_MAX_BYTES
            || (byte_len & 1) != 0
            || (dma_addr & 1) != 0
        {
            return None;
        }
        let mut dbc = (byte_len - 1) as u32;
        if irq {
            dbc |= Self::IRQ_ON_COMPLETION;
        }
        Some(Self {
            dba: (dma_addr as u32).to_le(),
            dbau: ((dma_addr >> 32) as u32).to_le(),
            reserved: 0,
            dbc_i: dbc.to_le(),
        })
    }

    pub const fn byte_len(self) -> usize {
        ((u32::from_le(self.dbc_i) & 0x003F_FFFF) as usize) + 1
    }

    pub const fn dma_addr(self) -> u64 {
        (u32::from_le(self.dba) as u64) | ((u32::from_le(self.dbau) as u64) << 32)
    }
}

/// Command Table header preceding the PRDT array (128 bytes, 128-byte aligned).
#[repr(C, align(128))]
#[derive(Debug, Clone, Copy)]
pub struct AhciCmdTblHdr {
    /// Command FIS (up to 64 bytes).
    pub cfis: [u8; 64],
    /// ATAPI Command (12 or 16 bytes, zero-padded).
    pub acmd: [u8; 16],
    /// Reserved.
    pub reserved: [u8; 48],
}

impl Default for AhciCmdTblHdr {
    fn default() -> Self {
        Self {
            cfis: [0; 64],
            acmd: [0; 16],
            reserved: [0; 48],
        }
    }
}

/// Received FIS structure (`PxFB`, 256 bytes, 256-byte aligned).
#[repr(C, align(256))]
#[derive(Debug, Clone, Copy)]
pub struct AhciRxFis {
    /// 0x00: DMA Setup FIS (28 bytes + 4 pad).
    pub dsfis: [u8; 32],
    /// 0x20: PIO Setup FIS (20 bytes + 12 pad).
    pub psfis: [u8; 32],
    /// 0x40: D2H Register FIS (20 bytes + 4 pad).
    pub rfis: [u8; 24],
    /// 0x58: Set Device Bits FIS (8 bytes).
    pub sdbfis: [u8; 8],
    /// 0x60: Unknown FIS (64 bytes).
    pub ufis: [u8; 64],
    /// 0xA0: Reserved (96 bytes).
    pub reserved: [u8; 96],
}

impl Default for AhciRxFis {
    fn default() -> Self {
        Self {
            dsfis: [0; 32],
            psfis: [0; 32],
            rfis: [0; 24],
            sdbfis: [0; 8],
            ufis: [0; 64],
            reserved: [0; 96],
        }
    }
}

/// Compute the effective implemented port mask (`PI`), matching Linux
/// `ahci_save_initial_config`: `CAP.NP + 1` is the count of implemented ports
/// (which may be sparse, e.g. `0x33` on Intel PCH). Only fabricate a contiguous
/// mask if firmware left `PI == 0` or enabled more ports than `CAP.NP + 1`.
pub const fn effective_port_map(cap_val: u32, raw_pi: u32) -> u32 {
    let nr_ports = cap::nr_ports(cap_val);
    let fallback = if nr_ports >= 32 {
        u32::MAX
    } else {
        (1u32 << nr_ports) - 1
    };
    if raw_pi == 0 || (raw_pi.count_ones() as usize) > nr_ports {
        fallback
    } else {
        raw_pi
    }
}

/// Number of port register slots to index (`max(CAP.NP + 1, fls(port_map))`).
pub const fn max_port_slots(cap_val: u32, port_map: u32) -> usize {
    let nr_ports = cap::nr_ports(cap_val);
    let highest = (32 - port_map.leading_zeros()) as usize;
    if highest > nr_ports {
        highest
    } else {
        nr_ports
    }
}

/// Validate that an AHCI MMIO BAR is large enough for all ports up to
/// `max_port_slots(cap_val, port_map)`.
pub const fn validate_bar_size(bar_len: usize, cap_val: u32, port_map: u32) -> bool {
    let slots = max_port_slots(cap_val, port_map);
    let min_len = host_reg::PORT_BASE + slots * host_reg::PORT_STRIDE;
    bar_len >= min_len
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, size_of};

    #[test]
    fn layouts() {
        assert_eq!(size_of::<AhciCmdHdr>(), AHCI_CMD_HDR_SZ);
        assert_eq!(size_of::<AhciPrdtEntry>(), AHCI_PRDT_ENTRY_SZ);
        assert_eq!(size_of::<AhciCmdTblHdr>(), AHCI_CMD_TBL_HDR_SZ);
        assert_eq!(align_of::<AhciCmdTblHdr>(), 128);
        assert_eq!(size_of::<AhciRxFis>(), AHCI_RX_FIS_SZ);
        assert_eq!(align_of::<AhciRxFis>(), 256);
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
