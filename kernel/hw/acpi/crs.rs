//! ACPI `_CRS` / `_PRS` Resource Template decoder (ACPI 6.5 Section 6.4).
//!
//! Decodes small and large resource descriptors used by PCI Interrupt Link
//! Devices (`PNP0C0F`, consumed by `prt.rs`) and PNP/ACPI platform devices
//! (`PNP0303`, `PNP0501`, `PNP0B00`, etc., consumed by `pnp.rs`).

use alloc::vec::Vec;

/// An interrupt resource decoded from an IRQ or Extended Interrupt descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IrqResource {
    pub gsi: u32,
    pub active_low: bool,
    pub level_triggered: bool,
    pub shared: bool,
}

/// An I/O port range `[base, base + len)` decoded from an I/O or Fixed I/O
/// descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoResource {
    pub base: u16,
    pub len: u16,
}

/// A memory-mapped range `[base, base + len)` decoded from a Memory or Address
/// Space descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemResource {
    pub base: u64,
    pub len: u64,
}

/// Decoded resources from a single `_CRS` or `_PRS` resource template buffer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Resources {
    pub irqs: Vec<IrqResource>,
    pub io_ports: Vec<IoResource>,
    pub mem_ranges: Vec<MemResource>,
}

fn le16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn le32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn le64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

/// Parse an ACPI Resource Template byte buffer into [`Resources`].
///
/// Stops cleanly at an End Tag (`0x78`/`0x79`) or on truncated trailing bytes.
pub fn parse_resources(mut buf: &[u8]) -> Resources {
    let mut out = Resources::default();
    while let Some(&tag) = buf.first() {
        if tag & 0x80 == 0 {
            // Small resource item: bits [6:3] = name, bits [2:0] = length.
            let name = (tag >> 3) & 0x0f;
            let len = usize::from(tag & 0x07);
            let Some(body) = buf.get(1..1 + len) else {
                break;
            };
            buf = &buf[1 + len..];
            match name {
                // End Tag (0x0F)
                0x0f => break,
                // IRQ Format Descriptor (0x04): 2-byte mask, optional flags byte.
                0x04 => parse_small_irq(body, &mut out.irqs),
                // I/O Port Descriptor (0x08): info(1), min(2), max(2), align(1), len(1)
                0x08 => {
                    if let (Some(min_base), Some(&io_len)) = (le16(body, 1), body.get(6))
                        && io_len > 0
                    {
                        out.io_ports.push(IoResource {
                            base: min_base,
                            len: u16::from(io_len),
                        });
                    }
                }
                // Fixed Location I/O Port Descriptor (0x09): base(2), len(1)
                0x09 => {
                    if let (Some(base), Some(&io_len)) = (le16(body, 0), body.get(2))
                        && io_len > 0
                    {
                        out.io_ports.push(IoResource {
                            base,
                            len: u16::from(io_len),
                        });
                    }
                }
                _ => {}
            }
        } else {
            // Large resource item: bits [6:0] = name, next 2 bytes = LE length.
            let name = tag & 0x7f;
            let Some(len) = le16(buf, 1).map(usize::from) else {
                break;
            };
            let Some(body) = buf.get(3..3 + len) else {
                break;
            };
            buf = &buf[3 + len..];
            match name {
                // 24-bit Memory Range Descriptor (0x01)
                0x01 => {
                    if let (Some(min_hi), Some(len_hi)) = (le16(body, 1), le16(body, 7))
                        && len_hi > 0
                    {
                        out.mem_ranges.push(MemResource {
                            base: u64::from(min_hi) << 8,
                            len: u64::from(len_hi) << 8,
                        });
                    }
                }
                // 32-bit Memory Range Descriptor (0x05): info(1), min(4), max(4), align(4), len(4)
                0x05 => {
                    if let (Some(base), Some(mlen)) = (le32(body, 1), le32(body, 13))
                        && mlen > 0
                    {
                        out.mem_ranges.push(MemResource {
                            base: u64::from(base),
                            len: u64::from(mlen),
                        });
                    }
                }
                // 32-bit Fixed Memory Range Descriptor (0x06): info(1), base(4), len(4)
                0x06 => {
                    if let (Some(base), Some(mlen)) = (le32(body, 1), le32(body, 5))
                        && mlen > 0
                    {
                        out.mem_ranges.push(MemResource {
                            base: u64::from(base),
                            len: u64::from(mlen),
                        });
                    }
                }
                // DWord Address Space Descriptor (0x07)
                0x07 => parse_addr_space_32(body, &mut out),
                // Word Address Space Descriptor (0x08)
                0x08 => parse_addr_space_16(body, &mut out),
                // Extended Interrupt Descriptor (0x09)
                0x09 => parse_ext_irq(body, &mut out.irqs),
                // QWord Address Space Descriptor (0x0A)
                0x0a => parse_addr_space_64(body, &mut out),
                _ => {}
            }
        }
    }
    out
}

/// Small IRQ descriptor (`0x22`/`0x23`): 16-bit IRQ mask + optional flags byte.
fn parse_small_irq(body: &[u8], out: &mut Vec<IrqResource>) {
    let Some(mask) = le16(body, 0) else { return };
    // ACPI 6.5 Section 6.4.2.1: when byte 2 is omitted, default is edge-triggered,
    // active-high, exclusive (flags = 0x01).
    let flags = body.get(2).copied().unwrap_or(0x01);
    let level_triggered = flags & 0x01 == 0;
    let active_low = flags & 0x08 != 0;
    let shared = flags & 0x10 != 0;
    for irq in 0..16u32 {
        if mask & (1u16 << irq) != 0 {
            out.push(IrqResource {
                gsi: irq,
                active_low,
                level_triggered,
                shared,
            });
        }
    }
}

/// Large Extended Interrupt Descriptor (`0x89`).
fn parse_ext_irq(body: &[u8], out: &mut Vec<IrqResource>) {
    let (Some(&flags), Some(&count)) = (body.first(), body.get(1)) else {
        return;
    };
    // ACPI 6.5 Section 6.4.3.6:
    // bit 1: 1 = Edge-Triggered, 0 = Level-Triggered
    // bit 2: 1 = Active-Low, 0 = Active-High
    // bit 3: 1 = Shared, 0 = Exclusive
    let level_triggered = flags & 0x02 == 0;
    let active_low = flags & 0x04 != 0;
    let shared = flags & 0x08 != 0;
    for i in 0..usize::from(count) {
        if let Some(gsi) = le32(body, 2 + i * 4) {
            out.push(IrqResource {
                gsi,
                active_low,
                level_triggered,
                shared,
            });
        }
    }
}

fn parse_addr_space_16(body: &[u8], out: &mut Resources) {
    let Some(&res_type) = body.first() else {
        return;
    };
    let (Some(min), Some(len)) = (le16(body, 5), le16(body, 11)) else {
        return;
    };
    if len == 0 {
        return;
    }
    match res_type {
        0 => out.mem_ranges.push(MemResource {
            base: u64::from(min),
            len: u64::from(len),
        }),
        1 => out.io_ports.push(IoResource { base: min, len }),
        _ => {}
    }
}

fn parse_addr_space_32(body: &[u8], out: &mut Resources) {
    let Some(&res_type) = body.first() else {
        return;
    };
    let (Some(min), Some(len)) = (le32(body, 7), le32(body, 19)) else {
        return;
    };
    if len == 0 {
        return;
    }
    match res_type {
        0 => out.mem_ranges.push(MemResource {
            base: u64::from(min),
            len: u64::from(len),
        }),
        1 => {
            if let (Ok(base), Ok(len)) = (u16::try_from(min), u16::try_from(len)) {
                out.io_ports.push(IoResource { base, len });
            }
        }
        _ => {}
    }
}

fn parse_addr_space_64(body: &[u8], out: &mut Resources) {
    let Some(&res_type) = body.first() else {
        return;
    };
    let (Some(min), Some(len)) = (le64(body, 11), le64(body, 35)) else {
        return;
    };
    if len == 0 {
        return;
    }
    if res_type == 0 {
        out.mem_ranges.push(MemResource { base: min, len });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_serial_com1_crs() {
        // QEMU/PC COM1 _CRS: IO(0x3f8..0x3f8, align 1, len 8) + IRQNoFlags(4) + EndTag
        let crs = [
            0x47, 0x01, 0xf8, 0x03, 0xf8, 0x03, 0x01, 0x08, // IO 0x3f8 len 8
            0x22, 0x10, 0x00, // IRQ 4 (edge, active-high)
            0x79, 0x00, // EndTag
        ];
        let r = parse_resources(&crs);
        assert_eq!(
            r.io_ports,
            [IoResource {
                base: 0x3f8,
                len: 8
            }]
        );
        assert_eq!(
            r.irqs,
            [IrqResource {
                gsi: 4,
                active_low: false,
                level_triggered: false,
                shared: false,
            }]
        );
        assert!(r.mem_ranges.is_empty());
    }

    #[test]
    fn decodes_ext_irq_and_fixed_mem32() {
        // Extended IRQ (consumer, level, active-low, shared: flags = 0x1d? wait: bit0=1, bit1=0, bit2=1, bit3=1 -> 0x0d)
        // GSI 16, plus 32-bit fixed memory 0xfed0_0000 len 0x400 (HPET)
        let crs = [
            0x89, 0x06, 0x00, 0x0d, 0x01, 16, 0, 0, 0, // ExtIRQ GSI 16
            0x86, 0x09, 0x00, 0x00, 0x00, 0x00, 0xd0, 0xfe, 0x00, 0x04, 0x00,
            0x00, // Memory32Fixed
            0x79, 0x00,
        ];
        let r = parse_resources(&crs);
        assert_eq!(
            r.irqs,
            [IrqResource {
                gsi: 16,
                active_low: true,
                level_triggered: true,
                shared: true,
            }]
        );
        assert_eq!(
            r.mem_ranges,
            [MemResource {
                base: 0xfed0_0000,
                len: 0x400,
            }]
        );
    }

    #[test]
    fn truncated_buffers_never_panic() {
        let crs = [0x47, 0x01, 0xf8, 0x03, 0x89, 0x06, 0x00, 0x0d];
        let _ = parse_resources(&crs);
        for n in 0..crs.len() {
            let _ = parse_resources(&crs[..n]);
        }
    }
}
