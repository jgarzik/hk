//! Minimal AML `_PRT` (PCI Routing Table) parser (ACPI 6.5 Section 6.2.13).
//!
//! Extracts `(PCI device, INTx pin) -> GSI` mappings from DSDT/SSDT AML
//! bytecode without a full AML interpreter. Supports:
//! - Direct GSI entries (`Source == Zero`, `SourceIndex == GSI`, level/active-low)
//! - PCI Interrupt Link Device references (`Source == LNKA..LNKH`), resolved
//!   against the link device's static `_CRS` (or `_PRS` fallback)
//! - `Name (_PRT, Package ...)` as well as `Method (_PRT, ...)` returning
//!   inline packages or referencing named APIC/PIC packages (e.g. `Return (PRTA)`
//!   / `Return (PRTP)` used by QEMU PC/Q35 and Intel PCH DSDTs). When both an
//!   APIC-mode (direct GSI) and PIC-mode (link device) `_PRT` package exist,
//!   the APIC-mode package is preferred for IOAPIC operation.

use alloc::vec::Vec;

use super::aml::{
    self, EXT_DEVICE_OP, EXT_OP_PREFIX, METHOD_OP, NAME_OP, PACKAGE_OP, RETURN_OP, VAR_PACKAGE_OP,
};
use super::crs::{self, IrqResource};

/// One resolved PCI IRQ route from ACPI `_PRT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrtEntry {
    /// PCI device (slot) number (bits [31:16] of `_PRT` Address).
    pub device: u8,
    /// PCI INTx pin in ACPI numbering: `0 = INTA, 1 = INTB, 2 = INTC, 3 = INTD`.
    pub pin: u8,
    /// Global System Interrupt (IOAPIC pin).
    pub gsi: u32,
    /// Polarity: true = active-low (PCI standard), false = active-high.
    pub active_low: bool,
    /// Trigger mode: true = level-triggered (PCI standard), false = edge-triggered.
    pub level_triggered: bool,
}

/// Raw unresolved `_PRT` entry before link-device lookup.
#[derive(Debug, Clone, Copy)]
enum RawSource {
    DirectGsi(u32),
    Link([u8; 4]),
}

#[derive(Debug, Clone, Copy)]
struct RawPrtEntry {
    device: u8,
    pin: u8,
    source: RawSource,
}

/// Link device (`Device (LNKx)`) IRQ resource from `_CRS` (preferred) or `_PRS`.
struct LinkIrq {
    name: [u8; 4],
    irq: IrqResource,
}

/// Named package `Name (SEG4, Package { ... })` recorded during scan.
struct NamedPkg<'a> {
    name: [u8; 4],
    body: &'a [u8],
}

/// Parse `_PRT` routes from one or more AML table bodies (DSDT + SSDTs).
pub fn parse_prt(tables: &[&[u8]]) -> Vec<PrtEntry> {
    let mut named_pkgs: Vec<NamedPkg<'_>> = Vec::new();
    let mut links: Vec<LinkIrq> = Vec::new();

    for &aml in tables {
        collect_named_packages(aml, &mut named_pkgs);
        collect_link_devices(aml, &mut links);
    }

    let mut direct_best: Vec<PrtEntry> = Vec::new();
    let mut link_best: Vec<PrtEntry> = Vec::new();

    for &aml in tables {
        for raw_entries in find_prt_candidates(aml, &named_pkgs) {
            let direct_count = raw_entries
                .iter()
                .filter(|e| matches!(e.source, RawSource::DirectGsi(_)))
                .count();
            let resolved = resolve_entries(&raw_entries, &links);
            if resolved.is_empty() {
                continue;
            }
            if direct_count > 0 {
                if resolved.len() > direct_best.len() {
                    direct_best = resolved;
                }
            } else if resolved.len() > link_best.len() {
                link_best = resolved;
            }
        }
    }

    if !direct_best.is_empty() {
        direct_best
    } else {
        link_best
    }
}

/// Look up `(device, pci_pin)` where `pci_pin` is PCI config-space Interrupt Pin
/// (`1 = INTA .. 4 = INTD`).
pub fn lookup(entries: &[PrtEntry], device: u8, pci_pin: u8) -> Option<PrtEntry> {
    let pin = pci_pin.checked_sub(1)?;
    if pin >= 4 {
        return None;
    }
    entries
        .iter()
        .find(|e| e.device == device && e.pin == pin)
        .copied()
}

/// Collect `Name (SEG4, Package (...) { ... })` definitions in `aml`.
fn collect_named_packages<'a>(aml: &'a [u8], out: &mut Vec<NamedPkg<'a>>) {
    for i in 0..aml.len() {
        if aml[i] != NAME_OP {
            continue;
        }
        let mut s = &aml[i + 1..];
        let Some(name) = aml::name_string(&mut s) else {
            continue;
        };
        if name.seg_count == 0 {
            continue;
        }
        let Some((_, elems)) = aml::package(&mut s) else {
            continue;
        };
        out.push(NamedPkg {
            name: name.tail,
            body: elems,
        });
    }
}

/// Collect PCI Interrupt Link Devices (`Device (LNKx)`) with static `_CRS` or `_PRS`.
fn collect_link_devices(aml: &[u8], out: &mut Vec<LinkIrq>) {
    for i in 0..aml.len().saturating_sub(1) {
        if aml[i] != EXT_OP_PREFIX || aml[i + 1] != EXT_DEVICE_OP {
            continue;
        }
        let Some((mut body, _)) = aml::take_pkg(&aml[i + 2..]) else {
            continue;
        };
        let Some(dev_name) = aml::name_string(&mut body) else {
            continue;
        };
        if dev_name.seg_count == 0 {
            continue;
        }
        // Use static `_CRS` only; `_PRS` lists possible (not programmed) IRQs.
        if let Some(irq) = find_named_crs_irq(body, b"_CRS") {
            out.push(LinkIrq {
                name: dev_name.tail,
                irq,
            });
        }
    }
}

/// Find `Name (<target>, Buffer { ... })` inside a `Device` scope and return its
/// first valid non-zero IRQ resource.
fn find_named_crs_irq(scope: &[u8], target: &[u8; 4]) -> Option<IrqResource> {
    for i in 0..scope.len() {
        if scope[i] != NAME_OP {
            continue;
        }
        let mut s = &scope[i + 1..];
        let Some(name) = aml::name_string(&mut s) else {
            continue;
        };
        if name.tail != *target {
            continue;
        }
        if let Some(buf) = aml::buffer(&mut s) {
            let res = crs::parse_resources(buf);
            if let Some(irq) = res.irqs.into_iter().find(|r| r.gsi > 0) {
                return Some(irq);
            }
        }
    }
    None
}

/// Extract candidate `_PRT` raw entry lists from `Name (_PRT, ...)` and
/// `Method (_PRT, ...)` inside `aml`.
fn find_prt_candidates(aml: &[u8], named_pkgs: &[NamedPkg<'_>]) -> Vec<Vec<RawPrtEntry>> {
    let mut out = Vec::new();
    for i in 0..aml.len() {
        match aml[i] {
            NAME_OP => {
                let mut s = &aml[i + 1..];
                let Some(name) = aml::name_string(&mut s) else {
                    continue;
                };
                if name.tail != *b"_PRT" {
                    continue;
                }
                if let Some((_, elems)) = aml::package(&mut s) {
                    let entries = parse_prt_package(elems);
                    if !entries.is_empty() {
                        out.push(entries);
                    }
                }
            }
            METHOD_OP => {
                let Some((mut body, _)) = aml::take_pkg(&aml[i + 1..]) else {
                    continue;
                };
                let Some(name) = aml::name_string(&mut body) else {
                    continue;
                };
                if name.tail != *b"_PRT" {
                    continue;
                }
                // Skip 1-byte MethodFlags.
                let Some((_, code)) = body.split_first() else {
                    continue;
                };
                scan_prt_method(code, named_pkgs, &mut out);
            }
            _ => {}
        }
    }
    out
}

/// Scan a `Method (_PRT)` body for inline `_PRT` packages and `Return (NAME)`
/// references to named packages.
fn scan_prt_method(code: &[u8], named_pkgs: &[NamedPkg<'_>], out: &mut Vec<Vec<RawPrtEntry>>) {
    for i in 0..code.len() {
        match code[i] {
            PACKAGE_OP | VAR_PACKAGE_OP => {
                let mut s = &code[i..];
                if let Some((_, elems)) = aml::package(&mut s) {
                    let entries = parse_prt_package(elems);
                    if !entries.is_empty() {
                        out.push(entries);
                    }
                }
            }
            RETURN_OP => {
                let mut s = &code[i + 1..];
                if let Some(name) = aml::name_string(&mut s)
                    && name.seg_count > 0
                {
                    for pkg in named_pkgs.iter().filter(|p| p.name == name.tail) {
                        let entries = parse_prt_package(pkg.body);
                        if !entries.is_empty() {
                            out.push(entries);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

/// Parse the element list of a `_PRT` package: a sequence of 4-element packages
/// `{ Address, Pin, Source, SourceIndex }`.
fn parse_prt_package(mut elems: &[u8]) -> Vec<RawPrtEntry> {
    let mut entries = Vec::new();
    while !elems.is_empty() {
        let Some((count, mut inner)) = aml::package(&mut elems) else {
            break;
        };
        if count < 4 {
            continue;
        }
        let Some(addr) = aml::integer(&mut inner) else {
            continue;
        };
        let Some(pin) = aml::integer(&mut inner) else {
            continue;
        };
        if pin >= 4 {
            continue;
        }
        // Source is either integer 0 (direct GSI) or a NameString (Link Device).
        let source = if let Some(src_int) = aml::integer(&mut inner) {
            if src_int != 0 {
                continue;
            }
            let Some(gsi) = aml::integer(&mut inner) else {
                continue;
            };
            RawSource::DirectGsi(gsi as u32)
        } else if let Some(link) = aml::name_string(&mut inner) {
            if link.seg_count == 0 {
                continue;
            }
            // SourceIndex must still be a valid integer (usually 0 for link devices).
            let Some(_) = aml::integer(&mut inner) else {
                continue;
            };
            RawSource::Link(link.tail)
        } else {
            continue;
        };
        let device = ((addr >> 16) & 0x1f) as u8;
        entries.push(RawPrtEntry {
            device,
            pin: pin as u8,
            source,
        });
    }
    entries
}

/// Resolve raw `_PRT` entries into concrete GSIs using `links`.
fn resolve_entries(raw: &[RawPrtEntry], links: &[LinkIrq]) -> Vec<PrtEntry> {
    let mut out = Vec::new();
    for &e in raw {
        match e.source {
            RawSource::DirectGsi(gsi) => out.push(PrtEntry {
                device: e.device,
                pin: e.pin,
                gsi,
                active_low: true,
                level_triggered: true,
            }),
            RawSource::Link(name) => {
                if let Some(l) = links.iter().find(|l| l.name == name) {
                    out.push(PrtEntry {
                        device: e.device,
                        pin: e.pin,
                        gsi: l.irq.gsi,
                        active_low: l.irq.active_low,
                        level_triggered: l.irq.level_triggered,
                    });
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encode a 1-byte PkgLength (< 64) around `body`.
    fn wrap_pkg(op: u8, body: &[u8]) -> Vec<u8> {
        let total = body.len() + 1;
        assert!(total < 64);
        let mut out = alloc::vec![op, total as u8];
        out.extend_from_slice(body);
        out
    }

    fn prt_direct_entry(dev: u8, pin: u8, gsi: u8) -> Vec<u8> {
        let addr = (u32::from(dev) << 16) | 0xffff;
        let mut body = alloc::vec![0x04]; // 4 elements
        body.push(aml::DWORD_PREFIX);
        body.extend_from_slice(&addr.to_le_bytes());
        body.push(if pin == 0 {
            aml::ZERO_OP
        } else if pin == 1 {
            aml::ONE_OP
        } else {
            aml::BYTE_PREFIX
        });
        if pin >= 2 {
            body.push(pin);
        }
        body.push(aml::ZERO_OP); // Source = 0 (direct GSI)
        body.push(aml::BYTE_PREFIX);
        body.push(gsi);
        wrap_pkg(PACKAGE_OP, &body)
    }

    fn prt_link_entry(dev: u8, pin: u8, link: &[u8; 4]) -> Vec<u8> {
        let addr = (u32::from(dev) << 16) | 0xffff;
        let mut body = alloc::vec![0x04];
        body.push(aml::DWORD_PREFIX);
        body.extend_from_slice(&addr.to_le_bytes());
        body.push(aml::BYTE_PREFIX);
        body.push(pin);
        body.extend_from_slice(link);
        body.push(aml::ZERO_OP); // SourceIndex = 0
        wrap_pkg(PACKAGE_OP, &body)
    }

    #[test]
    fn parses_direct_gsi_name_prt() {
        let mut pkg_body = alloc::vec![0x02]; // 2 entries
        pkg_body.extend_from_slice(&prt_direct_entry(1, 0, 16));
        pkg_body.extend_from_slice(&prt_direct_entry(1, 1, 17));
        let mut aml = alloc::vec![NAME_OP];
        aml.extend_from_slice(b"_PRT");
        aml.extend_from_slice(&wrap_pkg(PACKAGE_OP, &pkg_body));

        let entries = parse_prt(&[&aml]);
        assert_eq!(entries.len(), 2);
        assert_eq!(
            lookup(&entries, 1, 1),
            Some(PrtEntry {
                device: 1,
                pin: 0,
                gsi: 16,
                active_low: true,
                level_triggered: true,
            })
        );
        assert_eq!(lookup(&entries, 1, 2).map(|e| e.gsi), Some(17));
        assert_eq!(lookup(&entries, 1, 0), None);
        assert_eq!(lookup(&entries, 2, 1), None);
    }

    #[test]
    fn parses_link_device_crs() {
        // Device (LNKA) { Name (_CRS, Buffer (6) { IRQ (Level, ActiveLow, Shared) { 11 }, EndTag }) }
        let crs_bytes = [0x23, 0x00, 0x08, 0x18, 0x79, 0x00]; // mask = 1<<11 = 0x0800, flags=0x18 (level, active-low, shared)
        let mut buf_body = alloc::vec![aml::BYTE_PREFIX, crs_bytes.len() as u8];
        buf_body.extend_from_slice(&crs_bytes);
        let crs_buf = wrap_pkg(aml::BUFFER_OP, &buf_body);

        let mut dev_body = b"LNKA".to_vec();
        dev_body.push(NAME_OP);
        dev_body.extend_from_slice(b"_CRS");
        dev_body.extend_from_slice(&crs_buf);
        let mut aml = alloc::vec![EXT_OP_PREFIX, EXT_DEVICE_OP];
        aml.push((dev_body.len() + 1) as u8);
        aml.extend_from_slice(&dev_body);

        // Name (_PRT, Package (1) { { 0x0003ffff, 0, LNKA, 0 } })
        let mut prt_body = alloc::vec![0x01];
        prt_body.extend_from_slice(&prt_link_entry(3, 0, b"LNKA"));
        aml.push(NAME_OP);
        aml.extend_from_slice(b"_PRT");
        aml.extend_from_slice(&wrap_pkg(PACKAGE_OP, &prt_body));

        let entries = parse_prt(&[&aml]);
        assert_eq!(
            lookup(&entries, 3, 1),
            Some(PrtEntry {
                device: 3,
                pin: 0,
                gsi: 11,
                active_low: true,
                level_triggered: true,
            })
        );
    }

    #[test]
    fn method_prt_prefers_apic_package_over_pic() {
        // Name (PRTP, Package (1) { { 0x0002ffff, 0, LNKA, 0 } })
        // Name (PRTA, Package (1) { { 0x0002ffff, 0, Zero, 18 } })
        // Method (_PRT, 0, NotSerialized) { Return (PRTP); Return (PRTA) }
        let mut aml = Vec::new();
        // Link device LNKA -> IRQ 10
        let crs_bytes = [0x23, 0x00, 0x04, 0x18, 0x79, 0x00];
        let mut buf_body = alloc::vec![aml::BYTE_PREFIX, crs_bytes.len() as u8];
        buf_body.extend_from_slice(&crs_bytes);
        let mut dev_body = b"LNKA".to_vec();
        dev_body.push(NAME_OP);
        dev_body.extend_from_slice(b"_CRS");
        dev_body.extend_from_slice(&wrap_pkg(aml::BUFFER_OP, &buf_body));
        aml.extend_from_slice(&[EXT_OP_PREFIX, EXT_DEVICE_OP, (dev_body.len() + 1) as u8]);
        aml.extend_from_slice(&dev_body);

        // PRTP
        let mut prtp = alloc::vec![0x01];
        prtp.extend_from_slice(&prt_link_entry(2, 0, b"LNKA"));
        aml.push(NAME_OP);
        aml.extend_from_slice(b"PRTP");
        aml.extend_from_slice(&wrap_pkg(PACKAGE_OP, &prtp));

        // PRTA
        let mut prta = alloc::vec![0x01];
        prta.extend_from_slice(&prt_direct_entry(2, 0, 18));
        aml.push(NAME_OP);
        aml.extend_from_slice(b"PRTA");
        aml.extend_from_slice(&wrap_pkg(PACKAGE_OP, &prta));

        // Method (_PRT, 0) { Return (PRTP); Return (PRTA) }
        let mut mbody = b"_PRT".to_vec();
        mbody.push(0x00); // flags
        mbody.push(RETURN_OP);
        mbody.extend_from_slice(b"PRTP");
        mbody.push(RETURN_OP);
        mbody.extend_from_slice(b"PRTA");
        aml.extend_from_slice(&wrap_pkg(METHOD_OP, &mbody));

        let entries = parse_prt(&[&aml]);
        assert_eq!(lookup(&entries, 2, 1).map(|e| e.gsi), Some(18));
    }

    #[test]
    fn truncated_aml_does_not_panic() {
        let junk = [
            NAME_OP, b'_', b'P', b'R', b'T', PACKAGE_OP, 0x20, 0x01, PACKAGE_OP, 0x10,
        ];
        for n in 0..=junk.len() {
            let _ = parse_prt(&[&junk[..n]]);
        }
    }
}
