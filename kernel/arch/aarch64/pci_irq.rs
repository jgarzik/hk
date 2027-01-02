//! PCI INTx -> GIC interrupt routing from the device tree
//!
//! The PCI host bridge node (`pci-host-ecam-generic`) describes legacy INTx
//! routing with `interrupt-map` / `interrupt-map-mask` (IEEE 1275 PCI
//! binding, Linux of_irq_parse_raw). Each map entry is:
//!
//! ```text
//! <child unit address (3 cells: phys.hi phys.mid phys.lo)>
//! <child interrupt (1 cell: pin, 1 = INTA)>
//! <interrupt-parent phandle>
//! <parent unit address (#address-cells of the parent)>
//! <parent interrupt specifier (#interrupt-cells of the parent)>
//! ```
//!
//! For a GICv3 parent the specifier is `<type number flags>`
//! (`gic::translate`). The table is parsed once at boot; lookups fall back
//! to QEMU virt's fixed swizzle (SPIs 3..6) if there is no usable map.

use alloc::vec::Vec;

use crate::sync::Spinlock;

use super::dtb::fdt::{DeviceTree, Node};
use super::gic::{self, IrqSpec};
use crate::hw::pci::intx::{IntxMapEntry as MapEntry, match_interrupt_map, qemu_virt_swizzle};

/// Parsed routing: (mask phys.hi, mask pin, entries)
struct IntxMap {
    mask_hi: u32,
    mask_pin: u32,
    entries: Vec<MapEntry>,
}

/// Filled at boot from the DTB (process context only)
static INTX_MAP: Spinlock<Option<IntxMap>> = Spinlock::new(None);

fn be32(data: &[u8], cell: usize) -> Option<u32> {
    crate::util::bytes::be32(data, cell.checked_mul(4)?)
}

fn prop_u32(node: &Node<'_>, name: &str) -> Option<u32> {
    node.property(name).and_then(|p| be32(p.data(), 0))
}

/// Parse the PCI host bridge interrupt-map (called while parsing the DTB)
fn parse_intx_map(dt: &DeviceTree<'_>) -> Option<IntxMap> {
    let host = dt
        .find_compatible("pci-host-ecam-generic")
        .into_iter()
        .find(|n| n.is_available())?;
    let (map, mask) = (
        host.property("interrupt-map")?,
        host.property("interrupt-map-mask")?,
    );
    let child_addr_cells = prop_u32(&host, "#address-cells").unwrap_or(3) as usize;
    let child_irq_cells = prop_u32(&host, "#interrupt-cells").unwrap_or(1) as usize;
    if child_addr_cells != 3 || child_irq_cells != 1 {
        return None;
    }
    let mask = mask.data();
    let (mask_hi, mask_pin) = (be32(mask, 0)?, be32(mask, 3)?);

    // The interrupt parent must be an available GIC (we know its specifier format)
    let gic = ["arm,gic-v3", "arm,gic-400", "arm,cortex-a15-gic"]
        .iter()
        .find_map(|c| dt.find_compatible(c).into_iter().find(|n| n.is_available()))?;
    let gic_phandle = prop_u32(&gic, "phandle").or_else(|| prop_u32(&gic, "linux,phandle"))?;
    let parent_addr_cells = prop_u32(&gic, "#address-cells").unwrap_or(0) as usize;
    let parent_irq_cells = prop_u32(&gic, "#interrupt-cells").unwrap_or(3) as usize;
    if parent_irq_cells < 3 {
        return None;
    }

    let data = map.data();
    let entry_cells = 3 + 1 + 1 + parent_addr_cells + parent_irq_cells;
    let mut entries = Vec::new();
    let mut cell = 0;
    while (cell + entry_cells) * 4 <= data.len() {
        let phys_hi = be32(data, cell).unwrap_or(0);
        let pin = be32(data, cell + 3).unwrap_or(0);
        let phandle = be32(data, cell + 4).unwrap_or(0);
        let spec = cell + 5 + parent_addr_cells;
        let spec: Vec<u32> = (spec..spec + 3).filter_map(|c| be32(data, c)).collect();
        cell += entry_cells;
        if phandle != gic_phandle {
            continue; // routed to some other controller: not supported
        }
        let Some(IrqSpec { intid, trigger }) = gic::translate(&spec) else {
            continue;
        };
        entries.push(MapEntry {
            phys_hi: phys_hi & mask_hi,
            pin: pin & mask_pin,
            intid,
            trigger,
        });
    }
    Some(IntxMap {
        mask_hi,
        mask_pin,
        entries,
    })
}

/// Parse the PCI host bridge interrupt-map (called while parsing the DTB)
pub fn init_from_dt(dt: &DeviceTree<'_>) {
    let Some(map) = parse_intx_map(dt) else {
        return;
    };
    crate::printkln!(
        "PCI: {} INTx routes from DT interrupt-map",
        map.entries.len()
    );
    *INTX_MAP.lock() = Some(map);
}

/// GIC INTID for (bus, device, function, pin); pin 1 = INTA, 0 = none
pub fn intx_to_intid(bus: u8, device: u8, function: u8, pin: u8) -> Option<u32> {
    if !(1..=4).contains(&pin) {
        return None;
    }
    let hit = INTX_MAP.lock().as_ref().and_then(|m| {
        match_interrupt_map(
            &m.entries, m.mask_hi, m.mask_pin, bus, device, function, pin,
        )
    });
    // No (matching) interrupt-map: QEMU virt's fixed routing
    let irq = hit.map_or(
        IrqSpec {
            intid: qemu_virt_swizzle(device, pin),
            trigger: gic::IRQ_TYPE_LEVEL_HIGH,
        },
        |e| IrqSpec {
            intid: e.intid,
            trigger: e.trigger,
        },
    );
    gic::map_irq(irq)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::aarch64::dtb::builder::Fdt;

    #[test]
    fn skips_disabled_gic_and_accepts_linux_phandle() {
        // First GIC is disabled; second uses legacy `linux,phandle`.
        let blob = Fdt::new()
            .begin("")
            .begin("intc@0")
            .str("compatible", "arm,gic-v3")
            .str("status", "disabled")
            .cells("phandle", &[1])
            .cells("#interrupt-cells", &[3])
            .end()
            .begin("intc@1")
            .str("compatible", "arm,gic-v3")
            .cells("linux,phandle", &[0x42])
            .cells("#interrupt-cells", &[3])
            .end()
            .begin("pcie@10000000")
            .str("compatible", "pci-host-ecam-generic")
            .cells("#address-cells", &[3])
            .cells("#interrupt-cells", &[1])
            .cells("interrupt-map-mask", &[0x1800, 0, 0, 7])
            // dev 0 INTA -> phandle 0x42, SPI 3, level-high (4)
            .cells("interrupt-map", &[0, 0, 0, 1, 0x42, 0, 3, 4])
            .end()
            .end()
            .build();
        let dt = DeviceTree::from_fdt(&blob).unwrap();
        let map = parse_intx_map(&dt).expect("parsed map");
        assert_eq!(map.entries.len(), 1);
        assert_eq!(map.entries[0].intid, 35);
    }
}
