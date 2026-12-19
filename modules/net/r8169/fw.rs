//! Realtek `rtl_fw` binary firmware parser and bounded action interpreter
//! (mirrors Linux `drivers/net/ethernet/realtek/r8169_firmware.c`).
//!
//! Realtek NIC firmware images (`rtl_nic/rtl8168g-2.fw`, etc.) come in two
//! formats:
//! - Headered (`fw_info`): 4-byte zero `magic`, 32-byte ASCII `version`,
//!   `fw_start: le32`, `fw_len: le32` (action count), 1-byte `chksum` such
//!   that the wrapping byte sum of the entire file is `0`.
//! - Legacy raw: non-zero first dword, whole file is little-endian `u32`
//!   action records.

use alloc::string::String;
use alloc::vec::Vec;

/// Fixed version string field size in `struct fw_info` (`RTL_VER_SIZE`).
pub const RTL_VER_SIZE: usize = 32;

/// Packed `struct fw_info` header size (4 + 32 + 4 + 4 + 1 = 45 bytes).
pub const FW_HEADER_SIZE: usize = 45;

/// Size of each firmware action word in bytes.
pub const FW_OPCODE_SIZE: usize = 4;

/// Maximum interpreter steps allowed per firmware apply to prevent infinite
/// loops from malformed `PHY_BJMPN` backward branches.
pub const MAX_FW_STEPS: usize = 65_536;

/// Opcodes encoded in bits `31..28` of each 32-bit action word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FwOpcode {
    PhyRead = 0x0,
    PhyDataOr = 0x1,
    PhyDataAnd = 0x2,
    PhyBjmpn = 0x3,
    PhyMdioChg = 0x4,
    PhyClearReadcount = 0x7,
    PhyWrite = 0x8,
    PhyReadcountEqSkip = 0x9,
    PhyCompEqSkipn = 0xA,
    PhyCompNeqSkipn = 0xB,
    PhyWritePrevious = 0xC,
    PhySkipn = 0xD,
    PhyDelayMs = 0xE,
}

impl FwOpcode {
    pub const fn from_nibble(n: u8) -> Option<Self> {
        match n {
            0x0 => Some(Self::PhyRead),
            0x1 => Some(Self::PhyDataOr),
            0x2 => Some(Self::PhyDataAnd),
            0x3 => Some(Self::PhyBjmpn),
            0x4 => Some(Self::PhyMdioChg),
            0x7 => Some(Self::PhyClearReadcount),
            0x8 => Some(Self::PhyWrite),
            0x9 => Some(Self::PhyReadcountEqSkip),
            0xA => Some(Self::PhyCompEqSkipn),
            0xB => Some(Self::PhyCompNeqSkipn),
            0xC => Some(Self::PhyWritePrevious),
            0xD => Some(Self::PhySkipn),
            0xE => Some(Self::PhyDelayMs),
            _ => None,
        }
    }
}

/// Errors returned while parsing or executing a Realtek firmware image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FwError {
    TooShort,
    BadChecksum,
    BadLength,
    InvalidOpcode(u32),
    InvalidTarget(usize),
    StepLimitExceeded,
    PhyTimeout,
    NoMemory,
}

/// Validated, parsed Realtek firmware action program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedFirmware {
    pub version: String,
    pub actions: Vec<u32>,
}

/// Hardware I/O callbacks used by [`ParsedFirmware::apply`].
pub trait FwIo {
    fn phy_read(&mut self, reg: u16) -> u16;
    fn phy_write(&mut self, reg: u16, val: u16);
    fn mac_mcu_read(&mut self, reg: u16) -> u16;
    fn mac_mcu_write(&mut self, reg: u16, val: u16);
    fn delay_ms(&mut self, ms: u64);
}

impl ParsedFirmware {
    /// Parse and statically validate a raw Realtek firmware image.
    pub fn parse(data: &[u8], fallback_name: &str) -> Result<Self, FwError> {
        if data.len() < FW_OPCODE_SIZE {
            return Err(FwError::TooShort);
        }

        let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let (version, code_bytes, count) = if magic == 0 {
            if data.len() < FW_HEADER_SIZE {
                return Err(FwError::TooShort);
            }
            let sum = data.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
            if sum != 0 {
                return Err(FwError::BadChecksum);
            }
            let ver_raw = &data[4..4 + RTL_VER_SIZE];
            let ver_end = ver_raw
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(ver_raw.len());
            let version = String::from(core::str::from_utf8(&ver_raw[..ver_end]).unwrap_or(""));

            let start = u32::from_le_bytes([data[36], data[37], data[38], data[39]]) as usize;
            let count = u32::from_le_bytes([data[40], data[41], data[42], data[43]]) as usize;
            if start < FW_HEADER_SIZE || start > data.len() {
                return Err(FwError::BadLength);
            }
            let avail_words = (data.len() - start) / FW_OPCODE_SIZE;
            if count == 0 || count > avail_words {
                return Err(FwError::BadLength);
            }
            (version, &data[start..start + count * FW_OPCODE_SIZE], count)
        } else {
            if !data.len().is_multiple_of(FW_OPCODE_SIZE) {
                return Err(FwError::BadLength);
            }
            let count = data.len() / FW_OPCODE_SIZE;
            let ver_end = fallback_name.floor_char_boundary(fallback_name.len().min(RTL_VER_SIZE));
            (String::from(&fallback_name[..ver_end]), data, count)
        };

        let mut actions = Vec::new();
        actions
            .try_reserve_exact(count)
            .map_err(|_| FwError::NoMemory)?;
        let (chunks, _) = code_bytes.as_chunks::<FW_OPCODE_SIZE>();
        for chunk in chunks {
            actions.push(u32::from_le_bytes(*chunk));
        }

        validate_actions(&actions)?;
        Ok(Self { version, actions })
    }

    /// Execute the validated firmware program with a hard step cap.
    pub fn apply(&self, io: &mut impl FwIo) -> Result<usize, FwError> {
        self.apply_with_limit(io, MAX_FW_STEPS)
    }

    /// Execute with an explicit maximum step count (useful for unit testing).
    pub fn apply_with_limit(&self, io: &mut impl FwIo, max_steps: usize) -> Result<usize, FwError> {
        let mut use_mac_mcu = false;
        let mut predata: u16 = 0;
        let mut read_count: u16 = 0;
        let mut pc: usize = 0;
        let mut steps: usize = 0;
        let mut total_delay_ms: u64 = 0;

        while pc < self.actions.len() {
            if steps >= max_steps {
                return Err(FwError::StepLimitExceeded);
            }
            steps += 1;

            let action = self.actions[pc];
            let data = (action & 0xFFFF) as u16;
            let regno = ((action >> 16) & 0x0FFF) as u16;
            let opcode = FwOpcode::from_nibble((action >> 28) as u8)
                .ok_or(FwError::InvalidOpcode(action))?;

            match opcode {
                FwOpcode::PhyRead => {
                    predata = if use_mac_mcu {
                        io.mac_mcu_read(regno)
                    } else {
                        io.phy_read(regno)
                    };
                    read_count = read_count.wrapping_add(1);
                    pc += 1;
                }
                FwOpcode::PhyDataOr => {
                    predata |= data;
                    pc += 1;
                }
                FwOpcode::PhyDataAnd => {
                    predata &= data;
                    pc += 1;
                }
                FwOpcode::PhyBjmpn => {
                    let back = usize::from(regno);
                    if back > pc {
                        return Err(FwError::InvalidTarget(pc));
                    }
                    // Linux: `index -= (regno + 1)` followed by `index++` -> `pc - regno`.
                    pc -= back;
                }
                FwOpcode::PhyMdioChg => {
                    use_mac_mcu = data != 0;
                    pc += 1;
                }
                FwOpcode::PhyClearReadcount => {
                    read_count = 0;
                    pc += 1;
                }
                FwOpcode::PhyWrite => {
                    if use_mac_mcu {
                        io.mac_mcu_write(regno, data);
                    } else {
                        io.phy_write(regno, data);
                    }
                    pc += 1;
                }
                FwOpcode::PhyReadcountEqSkip => {
                    pc += if read_count == data { 2 } else { 1 };
                }
                FwOpcode::PhyCompEqSkipn => {
                    pc += if predata == data {
                        1 + usize::from(regno)
                    } else {
                        1
                    };
                }
                FwOpcode::PhyCompNeqSkipn => {
                    pc += if predata != data {
                        1 + usize::from(regno)
                    } else {
                        1
                    };
                }
                FwOpcode::PhyWritePrevious => {
                    if use_mac_mcu {
                        io.mac_mcu_write(regno, predata);
                    } else {
                        io.phy_write(regno, predata);
                    }
                    pc += 1;
                }
                FwOpcode::PhySkipn => {
                    pc += 1 + usize::from(regno);
                }
                FwOpcode::PhyDelayMs => {
                    // Cap per-op (50 ms) and cumulative (500 ms) busy-wait
                    // so a crafted blob cannot spin indefinitely under RTNL + hw mutex.
                    let rem = 500u64.saturating_sub(total_delay_ms);
                    let ms = u64::from(data).min(50).min(rem);
                    if ms > 0 {
                        io.delay_ms(ms);
                        total_delay_ms += ms;
                    }
                    pc += 1;
                }
            }
        }
        Ok(steps)
    }
}

fn validate_actions(actions: &[u32]) -> Result<(), FwError> {
    let n = actions.len();
    for (idx, &action) in actions.iter().enumerate() {
        let data = action & 0xFFFF;
        let regno = ((action >> 16) & 0x0FFF) as usize;
        let opcode =
            FwOpcode::from_nibble((action >> 28) as u8).ok_or(FwError::InvalidOpcode(action))?;

        match opcode {
            FwOpcode::PhyRead
            | FwOpcode::PhyDataOr
            | FwOpcode::PhyDataAnd
            | FwOpcode::PhyClearReadcount
            | FwOpcode::PhyWrite
            | FwOpcode::PhyWritePrevious
            | FwOpcode::PhyDelayMs => {}
            FwOpcode::PhyMdioChg => {
                if data > 1 {
                    return Err(FwError::InvalidTarget(idx));
                }
            }
            FwOpcode::PhyBjmpn => {
                if regno > idx {
                    return Err(FwError::InvalidTarget(idx));
                }
            }
            FwOpcode::PhyReadcountEqSkip => {
                if idx + 2 >= n {
                    return Err(FwError::InvalidTarget(idx));
                }
            }
            FwOpcode::PhyCompEqSkipn | FwOpcode::PhyCompNeqSkipn | FwOpcode::PhySkipn => {
                if idx + 1 + regno >= n {
                    return Err(FwError::InvalidTarget(idx));
                }
            }
        }
    }
    Ok(())
}

/// Encode a single 32-bit Realtek firmware action word.
#[inline]
pub fn encode_action(op: FwOpcode, regno: u16, data: u16) -> u32 {
    ((op as u32) << 28) | ((u32::from(regno) & 0x0FFF) << 16) | u32::from(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;

    fn build_headered_fw(version: &str, actions: &[u32]) -> Vec<u8> {
        let start: u32 = 64;
        let mut buf = alloc::vec![0u8; start as usize + actions.len() * 4];
        // magic = 0 (already zeroed)
        let vb = version.as_bytes();
        let vn = vb.len().min(RTL_VER_SIZE);
        buf[4..4 + vn].copy_from_slice(&vb[..vn]);
        buf[36..40].copy_from_slice(&start.to_le_bytes());
        buf[40..44].copy_from_slice(&(actions.len() as u32).to_le_bytes());
        for (i, &a) in actions.iter().enumerate() {
            let off = start as usize + i * 4;
            buf[off..off + 4].copy_from_slice(&a.to_le_bytes());
        }
        // Checksum byte at offset 44 makes total byte sum 0 mod 256.
        let sum = buf.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        buf[44] = 0u8.wrapping_sub(sum);
        buf
    }

    struct MockFwIo {
        phy: BTreeMap<u16, u16>,
        mcu: BTreeMap<u16, u16>,
        reads: usize,
        delays: Vec<u64>,
        poll_ready_after: usize,
    }

    impl MockFwIo {
        fn new() -> Self {
            Self {
                phy: BTreeMap::new(),
                mcu: BTreeMap::new(),
                reads: 0,
                delays: Vec::new(),
                poll_ready_after: 0,
            }
        }
    }

    impl FwIo for MockFwIo {
        fn phy_read(&mut self, reg: u16) -> u16 {
            self.reads += 1;
            if self.poll_ready_after > 0 && reg == 0x10 {
                return if self.reads >= self.poll_ready_after {
                    0x8000
                } else {
                    0x0000
                };
            }
            *self.phy.get(&reg).unwrap_or(&0)
        }

        fn phy_write(&mut self, reg: u16, val: u16) {
            self.phy.insert(reg, val);
        }

        fn mac_mcu_read(&mut self, reg: u16) -> u16 {
            *self.mcu.get(&reg).unwrap_or(&0)
        }

        fn mac_mcu_write(&mut self, reg: u16, val: u16) {
            self.mcu.insert(reg, val);
        }

        fn delay_ms(&mut self, ms: u64) {
            self.delays.push(ms);
        }
    }

    #[test]
    fn parse_and_execute_headered_firmware() {
        // Program:
        // 0: PHY_WRITE(0x1f, 0x0a43)
        // 1: PHY_READ(0x12)
        // 2: PHY_DATA_OR(0x0004)
        // 3: PHY_DATA_AND(0xFFFE)
        // 4: PHY_WRITE_PREVIOUS(0x12)
        // 5: PHY_MDIO_CHG(1) -> switch to MAC MCU
        // 6: PHY_WRITE(0x20, 0xBEEF)
        // 7: PHY_MDIO_CHG(0) -> switch back to PHY
        // 8: PHY_DELAY_MS(5)
        // 9: PHY_CLEAR_READCOUNT
        // 10: PHY_READ(0x10) (poll until == 0x8000)
        // 11: PHY_COMP_EQ_SKIPN(skip 1 if == 0x8000 -> jump to 13)
        // 12: PHY_BJMPN(2 -> jump back to 10)
        // 13: PHY_WRITE(0x1f, 0x0000)
        let actions = [
            encode_action(FwOpcode::PhyWrite, 0x1F, 0x0A43),
            encode_action(FwOpcode::PhyRead, 0x12, 0),
            encode_action(FwOpcode::PhyDataOr, 0, 0x0004),
            encode_action(FwOpcode::PhyDataAnd, 0, 0xFFFE),
            encode_action(FwOpcode::PhyWritePrevious, 0x12, 0),
            encode_action(FwOpcode::PhyMdioChg, 0, 1),
            encode_action(FwOpcode::PhyWrite, 0x20, 0xBEEF),
            encode_action(FwOpcode::PhyMdioChg, 0, 0),
            encode_action(FwOpcode::PhyDelayMs, 0, 5),
            encode_action(FwOpcode::PhyClearReadcount, 0, 0),
            encode_action(FwOpcode::PhyRead, 0x10, 0),
            encode_action(FwOpcode::PhyCompEqSkipn, 1, 0x8000),
            encode_action(FwOpcode::PhyBjmpn, 2, 0),
            encode_action(FwOpcode::PhyWrite, 0x1F, 0x0000),
        ];

        let blob = build_headered_fw("rtl8168g-2_0.0.1 04/23/13", &actions);
        let fw = ParsedFirmware::parse(&blob, "rtl8168g-2.fw").unwrap();
        assert_eq!(fw.version, "rtl8168g-2_0.0.1 04/23/13");
        assert_eq!(fw.actions.len(), actions.len());

        let mut io = MockFwIo::new();
        io.phy.insert(0x12, 0x0011);
        // 1 read at pc=1, then 3 poll reads at pc=10 -> ready on 4th total read.
        io.poll_ready_after = 4;
        let steps = fw.apply(&mut io).unwrap();
        assert!(steps > actions.len());
        assert_eq!(io.phy.get(&0x12), Some(&((0x0011 | 0x0004) & 0xFFFE)));
        assert_eq!(io.phy.get(&0x1F), Some(&0x0000));
        assert_eq!(io.mcu.get(&0x20), Some(&0xBEEF));
        assert_eq!(io.delays, alloc::vec![5]);
    }

    #[test]
    fn parse_legacy_raw_format() {
        let actions = [
            encode_action(FwOpcode::PhyWrite, 0x1F, 0x0001),
            encode_action(FwOpcode::PhyWrite, 0x10, 0x1234),
        ];
        let mut raw = Vec::new();
        for a in actions {
            raw.extend_from_slice(&a.to_le_bytes());
        }
        let fw = ParsedFirmware::parse(&raw, "legacy.fw").unwrap();
        assert_eq!(fw.version, "legacy.fw");
        let mut io = MockFwIo::new();
        fw.apply(&mut io).unwrap();
        assert_eq!(io.phy.get(&0x10), Some(&0x1234));
    }

    #[test]
    fn reject_malformed_and_infinite_loop_firmware() {
        // Too short
        assert_eq!(
            ParsedFirmware::parse(&[0, 1, 2], "x"),
            Err(FwError::TooShort)
        );

        // Bad checksum
        let mut bad_ck = build_headered_fw("v1", &[encode_action(FwOpcode::PhyWrite, 1, 2)]);
        bad_ck[44] ^= 0x01;
        assert_eq!(
            ParsedFirmware::parse(&bad_ck, "x"),
            Err(FwError::BadChecksum)
        );

        // Truncated record
        assert_eq!(
            ParsedFirmware::parse(&[0x01, 0x02, 0x03, 0x80, 0xAA], "x"),
            Err(FwError::BadLength)
        );

        // Invalid opcode 0x5
        let bad_op = build_headered_fw("v1", &[0x5000_0000]);
        assert_eq!(
            ParsedFirmware::parse(&bad_op, "x"),
            Err(FwError::InvalidOpcode(0x5000_0000))
        );

        // Bad backward jump target (regno > index)
        let bad_jmp = build_headered_fw("v1", &[encode_action(FwOpcode::PhyBjmpn, 1, 0)]);
        assert_eq!(
            ParsedFirmware::parse(&bad_jmp, "x"),
            Err(FwError::InvalidTarget(0))
        );

        // Bad forward skip past end
        let bad_skip = build_headered_fw("v1", &[encode_action(FwOpcode::PhySkipn, 1, 0)]);
        assert_eq!(
            ParsedFirmware::parse(&bad_skip, "x"),
            Err(FwError::InvalidTarget(0))
        );

        // Bad MDIO_CHG value (> 1)
        let bad_mdio = build_headered_fw("v1", &[encode_action(FwOpcode::PhyMdioChg, 0, 2)]);
        assert_eq!(
            ParsedFirmware::parse(&bad_mdio, "x"),
            Err(FwError::InvalidTarget(0))
        );

        // Valid syntax infinite loop (BJMPN 0 jumps to itself) -> caught by step cap!
        let inf = build_headered_fw("v1", &[encode_action(FwOpcode::PhyBjmpn, 0, 0)]);
        let fw = ParsedFirmware::parse(&inf, "x").unwrap();
        let mut io = MockFwIo::new();
        assert_eq!(
            fw.apply_with_limit(&mut io, 64),
            Err(FwError::StepLimitExceeded)
        );
    }
}
