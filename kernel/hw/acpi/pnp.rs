//! ACPI namespace PNP device enumeration (`acpi_bus_scan` subset for x86 PC /
//! Intel PCH platforms such as Dell OptiPlex 3020).
//!
//! Scans DSDT and SSDT `Device (...)` scopes for `_HID` (compressed 32-bit
//! EISA ID or ASCII string ID), optional `_UID`, and static `_CRS` resource
//! descriptors (I/O ports, IRQs, MMIO ranges) without a full AML interpreter.
//!
//! ## Locking
//!
//! `PNP_DEVICES` (`sync::spin::Mutex<Vec<PnpDevice>>`, thread context only,
//! leaf): populated once during boot-time ACPI parsing and queried during
//! platform/driver initialization.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::aml::{self, EXT_DEVICE_OP, EXT_OP_PREFIX, METHOD_OP, NAME_OP, SCOPE_OP};
use super::crs::{self, Resources};
use crate::sync::spin::Mutex;

/// One ACPI/PNP device discovered from DSDT/SSDT `Device (...)` scopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PnpDevice {
    /// 4-character ACPI device node name (trimmed of trailing `_`, e.g. `"COM1"`, `"RTC"`).
    pub name: String,
    /// Hardware ID (`_HID`), e.g. `"PNP0501"`, `"PNP0B00"`, `"PNP0303"`, `"PNP0C0F"`, `"ACPI0003"`.
    pub hid: String,
    /// Optional Unique ID (`_UID`) formatted as string.
    pub uid: Option<String>,
    /// Static `_CRS` resources (I/O ports, IRQs, memory ranges).
    pub resources: Resources,
}

/// Global list of ACPI PNP devices discovered at boot (thread context only, leaf).
static PNP_DEVICES: Mutex<Vec<PnpDevice>> = Mutex::new(Vec::new());

/// Decode a compressed 32-bit ACPI EISA ID (ACPI 6.5 Section 6.1.5) into its
/// canonical 7-character ASCII form (e.g. `0x0105_D041` -> `"PNP0501"`).
pub fn decode_eisa_id(raw: u32) -> Option<String> {
    let b = raw.to_le_bytes();
    // Bit 7 of byte 0 is reserved (must be 0 for valid EISA ID).
    if b[0] & 0x80 != 0 {
        return None;
    }
    let c1 = b'@' + ((b[0] >> 2) & 0x1f);
    let c2 = b'@' + (((b[0] & 0x03) << 3) | ((b[1] >> 5) & 0x07));
    let c3 = b'@' + (b[1] & 0x1f);
    if !c1.is_ascii_uppercase() || !c2.is_ascii_uppercase() || !c3.is_ascii_uppercase() {
        return None;
    }
    Some(format!(
        "{}{}{}{:02X}{:02X}",
        c1 as char, c2 as char, c3 as char, b[2], b[3]
    ))
}

/// Format a 4-byte ACPI `NameSeg` as a trimmed ASCII name (`"RTC_"` -> `"RTC"`).
fn format_seg(seg: [u8; 4]) -> String {
    let end = seg.iter().rposition(|&c| c != b'_').map_or(4, |i| i + 1);
    let s = core::str::from_utf8(&seg[..end]).unwrap_or("????");
    String::from(s)
}

/// Scan one or more AML table bodies (DSDT + SSDTs) and return all `Device`
/// scopes that declare a `_HID`.
pub fn parse_pnp(tables: &[&[u8]]) -> Vec<PnpDevice> {
    let mut out = Vec::new();
    for &aml in tables {
        scan_scope(aml, &mut out, 0);
    }
    out
}

/// Maximum recursion depth to guard against malformed nested AML packages.
const MAX_DEPTH: usize = 16;

/// Walk an AML scope (root table or `Scope (...)` body) looking for `Device`
/// and nested `Scope` blocks.
fn scan_scope(bytes: &[u8], out: &mut Vec<PnpDevice>, depth: usize) {
    if depth >= MAX_DEPTH {
        return;
    }
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == EXT_OP_PREFIX && bytes.get(i + 1) == Some(&EXT_DEVICE_OP) {
            if let Some((body, rest)) = aml::take_pkg(&bytes[i + 2..]) {
                parse_device(body, out, depth + 1);
                i = bytes.len() - rest.len();
                continue;
            }
        } else if bytes[i] == SCOPE_OP
            && let Some((mut body, rest)) = aml::take_pkg(&bytes[i + 1..])
            && aml::name_string(&mut body).is_some()
        {
            scan_scope(body, out, depth + 1);
            i = bytes.len() - rest.len();
            continue;
        }
        i += 1;
    }
}

/// Parse one `Device (NAME) { ... }` body: extracts this device's own `_HID`,
/// `_UID`, and `_CRS` while recursing into any child `Device`/`Scope` blocks
/// without leaking child attributes into the parent.
fn parse_device(mut body: &[u8], out: &mut Vec<PnpDevice>, depth: usize) {
    if depth >= MAX_DEPTH {
        return;
    }
    let Some(dev_name) = aml::name_string(&mut body) else {
        return;
    };
    if dev_name.seg_count == 0 {
        return;
    }

    let mut hid: Option<String> = None;
    let mut uid: Option<String> = None;
    let mut resources = Resources::default();
    let mut children: Vec<&[u8]> = Vec::new();

    let mut i = 0;
    while i < body.len() {
        if body[i] == EXT_OP_PREFIX && body.get(i + 1) == Some(&EXT_DEVICE_OP) {
            if let Some((child_body, rest)) = aml::take_pkg(&body[i + 2..]) {
                children.push(child_body);
                i = body.len() - rest.len();
                continue;
            }
        } else if body[i] == SCOPE_OP {
            if let Some((mut sub, rest)) = aml::take_pkg(&body[i + 1..])
                && aml::name_string(&mut sub).is_some()
            {
                scan_scope(sub, out, depth + 1);
                i = body.len() - rest.len();
                continue;
            }
        } else if body[i] == METHOD_OP {
            // Skip method bodies so local variables/buffers aren't misread as
            // static device properties.
            if let Some((_, rest)) = aml::take_pkg(&body[i + 1..]) {
                i = body.len() - rest.len();
                continue;
            }
        } else if body[i] == NAME_OP {
            let mut s = &body[i + 1..];
            if let Some(name) = aml::name_string(&mut s)
                && name.seg_count == 1
            {
                match &name.tail {
                    b"_HID" => {
                        if let Some(id) = parse_hid_value(&mut s) {
                            hid = Some(id);
                            i = body.len() - s.len();
                            continue;
                        }
                    }
                    b"_UID" => {
                        if let Some(u) = parse_uid_value(&mut s) {
                            uid = Some(u);
                            i = body.len() - s.len();
                            continue;
                        }
                    }
                    b"_CRS" => {
                        if let Some(buf) = aml::buffer(&mut s) {
                            resources = crs::parse_resources(buf);
                            i = body.len() - s.len();
                            continue;
                        }
                    }
                    _ => {}
                }
            }
        }
        i += 1;
    }

    if let Some(hid) = hid {
        out.push(PnpDevice {
            name: format_seg(dev_name.tail),
            hid,
            uid,
            resources,
        });
    }

    for child in children {
        parse_device(child, out, depth + 1);
    }
}

/// Decode a `_HID` data object: either a compressed 32-bit EISA integer or an
/// ASCII string.
fn parse_hid_value(s: &mut &[u8]) -> Option<String> {
    if let Some(raw) = aml::integer(s) {
        return u32::try_from(raw).ok().and_then(decode_eisa_id);
    }
    if let Some(bytes) = aml::string(s) {
        let text = core::str::from_utf8(bytes).ok()?;
        if !text.is_empty() && text.bytes().all(|b| b.is_ascii_graphic()) {
            return Some(String::from(text));
        }
    }
    None
}

/// Decode a `_UID` data object (integer or ASCII string).
fn parse_uid_value(s: &mut &[u8]) -> Option<String> {
    if let Some(raw) = aml::integer(s) {
        return Some(format!("{raw}"));
    }
    if let Some(bytes) = aml::string(s) {
        let text = core::str::from_utf8(bytes).ok()?;
        return Some(String::from(text));
    }
    None
}

/// Store discovered ACPI PNP devices and emit a concise boot-time summary.
pub fn record_devices(devs: Vec<PnpDevice>) {
    if devs.is_empty() {
        return;
    }
    crate::printkln!("ACPI: {} PNP devices enumerated", devs.len());
    for d in &devs {
        // Log key platform PNP devices (serial, RTC, PS/2, PCI host/links, HPET)
        // with their decoded resources.
        if !d.resources.io_ports.is_empty()
            || !d.resources.irqs.is_empty()
            || !d.resources.mem_ranges.is_empty()
        {
            let io_s = d.resources.io_ports.first().map(|r| (r.base, r.len));
            let irq_s = d.resources.irqs.first().map(|r| r.gsi);
            let mem_s = d.resources.mem_ranges.first().map(|r| (r.base, r.len));
            crate::printk!("ACPI:   {} ({})", d.hid, d.name);
            if let Some((base, len)) = io_s {
                crate::printk!(" io={:#x}+{:#x}", base, len);
            }
            if let Some(gsi) = irq_s {
                crate::printk!(" irq={}", gsi);
            }
            if let Some((base, len)) = mem_s {
                crate::printk!(" mem={:#x}+{:#x}", base, len);
            }
            crate::printkln!("");
        }
    }
    *PNP_DEVICES.lock() = devs;
}

/// Return a snapshot of all enumerated ACPI PNP devices.
pub fn devices() -> Vec<PnpDevice> {
    PNP_DEVICES.lock().clone()
}

/// Find all enumerated ACPI PNP devices matching hardware ID `hid`
/// (e.g. `"PNP0501"`, `"PNP0B00"`, `"PNP0303"`).
pub fn find_by_hid(hid: &str) -> Vec<PnpDevice> {
    PNP_DEVICES
        .lock()
        .iter()
        .filter(|d| d.hid == hid)
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hw::acpi::crs::{IoResource, IrqResource, MemResource};

    fn wrap_device(name: &[u8; 4], inner: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(name);
        body.extend_from_slice(inner);
        let len = body.len() + 1;
        assert!(len < 64, "test helper expects < 64 bytes");
        let mut out = alloc::vec![EXT_OP_PREFIX, EXT_DEVICE_OP, len as u8];
        out.extend_from_slice(&body);
        out
    }

    fn wrap_device_long(name: &[u8; 4], inner: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(name);
        body.extend_from_slice(inner);
        // 2-byte PkgLength: lead = 0x40 | (total & 0xf), next = total >> 4
        let total = body.len() + 2;
        let mut out = alloc::vec![
            EXT_OP_PREFIX,
            EXT_DEVICE_OP,
            0x40 | ((total & 0x0f) as u8),
            (total >> 4) as u8
        ];
        out.extend_from_slice(&body);
        out
    }

    fn name_dword(seg: &[u8; 4], val: u32) -> Vec<u8> {
        let mut v = alloc::vec![NAME_OP];
        v.extend_from_slice(seg);
        v.push(aml::DWORD_PREFIX);
        v.extend_from_slice(&val.to_le_bytes());
        v
    }

    fn name_str(seg: &[u8; 4], s: &str) -> Vec<u8> {
        let mut v = alloc::vec![NAME_OP];
        v.extend_from_slice(seg);
        v.push(aml::STRING_PREFIX);
        v.extend_from_slice(s.as_bytes());
        v.push(0);
        v
    }

    fn name_crs(crs_bytes: &[u8]) -> Vec<u8> {
        let mut buf_body = alloc::vec![aml::BYTE_PREFIX, crs_bytes.len() as u8];
        buf_body.extend_from_slice(crs_bytes);
        let mut v = alloc::vec![NAME_OP];
        v.extend_from_slice(b"_CRS");
        v.push(aml::BUFFER_OP);
        v.push((buf_body.len() + 1) as u8);
        v.extend_from_slice(&buf_body);
        v
    }

    #[test]
    fn decodes_standard_eisa_ids() {
        assert_eq!(decode_eisa_id(0x0303_d041).as_deref(), Some("PNP0303")); // PS/2 KBD
        assert_eq!(decode_eisa_id(0x0105_d041).as_deref(), Some("PNP0501")); // 16550 UART
        assert_eq!(decode_eisa_id(0x000b_d041).as_deref(), Some("PNP0B00")); // CMOS RTC
        assert_eq!(decode_eisa_id(0x0f0c_d041).as_deref(), Some("PNP0C0F")); // PCI Link
        assert_eq!(decode_eisa_id(0x080a_d041).as_deref(), Some("PNP0A08")); // PCIe Root
        assert_eq!(decode_eisa_id(0x0301_d041).as_deref(), Some("PNP0103")); // HPET
        // Invalid high bit set
        assert_eq!(decode_eisa_id(0x0000_0080), None);
    }

    #[test]
    fn parses_nested_qemu_style_pnp_devices() {
        // COM1: PNP0501, _UID=1, IO 0x3f8/8, IRQ 4
        let mut com1_inner = name_dword(b"_HID", 0x0105_d041);
        com1_inner.extend_from_slice(&[NAME_OP, b'_', b'U', b'I', b'D', aml::ONE_OP]);
        com1_inner.extend_from_slice(&name_crs(&[
            0x47, 0x01, 0xf8, 0x03, 0xf8, 0x03, 0x01, 0x08, 0x22, 0x10, 0x00, 0x79, 0x00,
        ]));
        let com1 = wrap_device(b"COM1", &com1_inner);

        // RTC_: PNP0B00, IO 0x70/2, IRQ 8
        let mut rtc_inner = name_dword(b"_HID", 0x000b_d041);
        rtc_inner.extend_from_slice(&name_crs(&[
            0x47, 0x01, 0x70, 0x00, 0x70, 0x00, 0x01, 0x02, 0x22, 0x00, 0x01, 0x79, 0x00,
        ]));
        let rtc = wrap_device(b"RTC_", &rtc_inner);

        // HPET: string _HID "ACPI0003" + fixed 32-bit mem 0xfed0_0000/0x400
        let mut ac_inner = name_str(b"_HID", "ACPI0003");
        ac_inner.extend_from_slice(&name_crs(&[
            0x86, 0x09, 0x00, 0x00, 0x00, 0x00, 0xd0, 0xfe, 0x00, 0x04, 0x00, 0x00, 0x79, 0x00,
        ]));
        let ac = wrap_device(b"AC__", &ac_inner);

        // Parent PCI0 (PNP0A08) wrapping COM1, RTC_, AC__
        let mut pci0_inner = name_dword(b"_HID", 0x080a_d041);
        pci0_inner.extend_from_slice(&com1);
        pci0_inner.extend_from_slice(&rtc);
        pci0_inner.extend_from_slice(&ac);
        let pci0 = wrap_device_long(b"PCI0", &pci0_inner);

        let devs = parse_pnp(&[&pci0]);
        assert_eq!(devs.len(), 4);

        // Parent PCI0 must NOT steal children's _CRS
        assert_eq!(devs[0].name, "PCI0");
        assert_eq!(devs[0].hid, "PNP0A08");
        assert!(devs[0].resources.io_ports.is_empty());
        assert!(devs[0].resources.irqs.is_empty());

        assert_eq!(devs[1].name, "COM1");
        assert_eq!(devs[1].hid, "PNP0501");
        assert_eq!(devs[1].uid.as_deref(), Some("1"));
        assert_eq!(
            devs[1].resources.io_ports,
            [IoResource {
                base: 0x3f8,
                len: 8
            }]
        );
        assert_eq!(
            devs[1].resources.irqs,
            [IrqResource {
                gsi: 4,
                active_low: false,
                level_triggered: false,
                shared: false,
            }]
        );

        assert_eq!(devs[2].name, "RTC");
        assert_eq!(devs[2].hid, "PNP0B00");
        assert_eq!(
            devs[2].resources.io_ports,
            [IoResource { base: 0x70, len: 2 }]
        );
        assert_eq!(devs[2].resources.irqs[0].gsi, 8);

        assert_eq!(devs[3].name, "AC");
        assert_eq!(devs[3].hid, "ACPI0003");
        assert_eq!(
            devs[3].resources.mem_ranges,
            [MemResource {
                base: 0xfed0_0000,
                len: 0x400,
            }]
        );
    }

    #[test]
    fn truncated_aml_never_panics() {
        let bad = [
            EXT_OP_PREFIX,
            EXT_DEVICE_OP,
            0x20,
            b'C',
            b'O',
            b'M',
            b'1',
            NAME_OP,
            b'_',
            b'H',
            b'I',
            b'D',
            aml::DWORD_PREFIX,
            0x41,
        ];
        for n in 0..=bad.len() {
            let _ = parse_pnp(&[&bad[..n]]);
        }
    }
}
