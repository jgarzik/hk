//! Device Tree parsing for aarch64 hardware discovery
//!
//! This module extracts hardware configuration from the Device Tree Blob (DTB)
//! passed by the bootloader (`DtInfo` and the per-device structs below).

extern crate alloc;

use alloc::vec::Vec;

#[cfg(test)]
pub(super) mod builder;
pub(super) mod fdt;

use self::fdt::{DeviceTree, Node};
use super::cpu::MPIDR_HWID_BITMASK;
use crate::arch::{HwCpuId, phys_to_virt};
use crate::mm::PAGE_SHIFT;
use crate::sync::BootOnce;
use crate::util::cpumask::NR_CPUS;

/// Physical address of the boot DTB (0: none); set once by `set_boot`
static DTB_PHYS: BootOnce<u64> = BootOnce::new();

/// Record the boot DTB
///
/// # Safety
/// `pa` is 0 or the physical address of readable RAM (through the
/// direct map), at least 8 bytes, holding the bootloader's FDT if its
/// magic matches; it stays reserved for the kernel's life.
pub unsafe fn set_boot(pa: u64) {
    DTB_PHYS.set(pa);
}

/// Physical address of the boot DTB (0: none)
pub fn boot_phys() -> u64 {
    DTB_PHYS.get_or(0)
}

/// What the device tree says of the machine's CPUs
#[derive(Debug, PartialEq, Eq)]
pub struct DtInfo {
    /// The CPUs' MPIDR affinities, the boot CPU's first
    pub cpus: Vec<HwCpuId>,
}

/// The machine's CPUs (and PCI INTx routing). Without a usable DTB:
/// the boot CPU alone, as nothing names another
pub fn parse_dtb() -> DtInfo {
    let dt = blob().and_then(|b| DeviceTree::from_fdt(b).ok());
    let boot = super::cpu::hw_id();
    let Some(dt) = dt else {
        crate::printkln!("DTB: none usable, booting CPU {boot:#x} alone");
        return DtInfo {
            cpus: alloc::vec![boot],
        };
    };
    // PCI INTx routing (host bridge interrupt-map)
    super::pci_irq::init_from_dt(&dt);
    let mut cpus = smp_init_cpus(&dt, boot, |hwid, why| {
        crate::printkln!("DTB: CPU {hwid:#x}: {why}");
    });
    if cpus.len() > NR_CPUS {
        crate::printkln!("DTB: {} CPUs, using {NR_CPUS}", cpus.len());
        cpus.truncate(NR_CPUS);
    }
    crate::printkln!("DTB: {} CPUs", cpus.len());
    DtInfo { cpus }
}

/// A GICv3's register regions, as (physical base, size) (Linux
/// Documentation/devicetree/bindings/interrupt-controller/arm,gic-v3.yaml)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GicDt {
    pub dist: (u64, u64),
    /// Redistributor regions: each holds frames for some of the CPUs
    pub rdists: Vec<(u64, u64)>,
    /// Bytes from one redistributor to the next; 0: as GICR_TYPER tells
    pub stride: u64,
}

impl GicDt {
    const QEMU_VIRT_DIST: (u64, u64) = (0x0800_0000, 0x1_0000);

    /// QEMU virt's, for a boot without a usable DTB
    fn qemu_virt() -> Self {
        Self {
            dist: Self::QEMU_VIRT_DIST,
            rdists: alloc::vec![(0x080A_0000, 0xF6_0000)],
            stride: 0,
        }
    }
}

/// The first `arm,gic-v3` node (Linux gic_of_init): `reg` is the
/// distributor, then `#redistributor-regions` (default 1) regions, then
/// the CPU interface frames of the GICv2 compatibility mode
fn parse_gic(dt: &DeviceTree<'_>) -> Option<GicDt> {
    let node = dt
        .find_compatible("arm,gic-v3")
        .into_iter()
        .find(|n| n.is_available())?;
    let nr = node
        .property("#redistributor-regions")
        .and_then(|p| p.as_u32())
        .unwrap_or(1) as usize;
    let mut regs = dt.reg_ranges(&node).into_iter();
    let dist = regs.next()?;
    let rdists: Vec<_> = regs.take(nr).collect();
    if rdists.is_empty() {
        return None;
    }
    let stride = node
        .property("redistributor-stride")
        .and_then(|p| p.as_u64())
        .unwrap_or(0);
    Some(GicDt {
        dist,
        rdists,
        stride,
    })
}

/// The machine's GIC
pub fn gic() -> GicDt {
    blob()
        .and_then(|b| DeviceTree::from_fdt(b).ok())
        .and_then(|dt| parse_gic(&dt))
        .unwrap_or_else(GicDt::qemu_virt)
}

/// The usable CPU nodes and their hardware ids, `reg` read with the
/// `#address-cells` of /cpus (Linux for_each_of_cpu_node,
/// of_get_cpu_hwid); None: no usable `reg`. "disabled" CPUs are listed:
/// they are only off until PSCI starts them
fn cpu_nodes<'a>(dt: &DeviceTree<'a>) -> impl Iterator<Item = (Option<HwCpuId>, Node<'a>)> {
    let cpus = dt.find_node("/cpus");
    let cells = cpus.map_or(0, |n| n.cells().0);
    let is_cpu = |n: &Node<'_>| {
        n.name().split('@').next() == Some("cpu")
            || n.property("device_type").and_then(|p| p.as_str()) == Some("cpu")
    };
    cpus.into_iter()
        .flat_map(|n| n.children())
        .filter(move |n| is_cpu(n) && !n.is_failed())
        .map(move |n| {
            let hwid = n.regs((cells, 0)).next().map(|(id, _)| id);
            (hwid.filter(|id| id & !MPIDR_HWID_BITMASK == 0), n)
        })
}

/// The CPUs to bring up, the boot CPU `boot` first, then the others in
/// device tree order (Linux smp_init_cpus, of_parse_and_init_cpus,
/// smp_cpu_setup). If the tree does not list the boot CPU its ids cannot
/// be trusted, and no other is started. `bad` hears of each id left out
fn smp_init_cpus(
    dt: &DeviceTree<'_>,
    boot: HwCpuId,
    mut bad: impl FnMut(HwCpuId, &str),
) -> Vec<HwCpuId> {
    let mut cpus = alloc::vec![boot];
    let mut bootcpu_valid = false;
    for (hwid, node) in cpu_nodes(dt) {
        let Some(hwid) = hwid else {
            bad(!0, "missing or bad reg property");
            continue;
        };
        if hwid == boot && !bootcpu_valid {
            bootcpu_valid = true;
        } else if cpus.contains(&hwid) {
            bad(hwid, "duplicate reg property");
        } else if node.property("enable-method").and_then(|p| p.as_str()) != Some("psci") {
            bad(hwid, "enable-method is not psci");
        } else {
            cpus.push(hwid);
        }
    }
    if !bootcpu_valid {
        bad(boot, "missing boot CPU, not enabling secondaries");
        cpus.truncate(1);
    }
    cpus
}

/// Total size of the boot FDT blob (header `totalsize`), if
/// the magic matches; reads only the header, so it is usable before the
/// heap exists
pub fn total_size() -> Option<usize> {
    blob().map(|b| b.len())
}

/// The boot FDT blob (read through the direct map), if the header magic
/// matches and the size is sane (1KB-16MB)
fn blob() -> Option<&'static [u8]> {
    let dtb = boot_phys();
    if dtb == 0 {
        return None;
    }
    let p = phys_to_virt(dtb).cast_const();
    // SAFETY: 8 readable bytes at the recorded address (`set_boot`)
    let h = unsafe { core::slice::from_raw_parts(p, 8) };
    if h[..4] != [0xd0, 0x0d, 0xfe, 0xed] {
        return None;
    }
    let size = u32::from_be_bytes([h[4], h[5], h[6], h[7]]) as usize;
    if !(1024..=16 * 1024 * 1024).contains(&size) {
        return None;
    }
    // SAFETY: an FDT (magic checked) of `size` bytes, reserved RAM
    // (`set_boot`)
    Some(unsafe { core::slice::from_raw_parts(p, size) })
}

/// Call `f(base, size)` for every RAM range of every /memory node
/// (each `reg` pair); false if the DTB has none
pub fn for_each_memory(mut f: impl FnMut(u64, u64)) -> bool {
    let Some(dt) = blob().and_then(|b| DeviceTree::from_fdt(b).ok()) else {
        return false;
    };
    let Some(root) = dt.find_node("/") else {
        return false;
    };
    let cells = root.cells();
    let mut any = false;
    let disabled = |c: &Node<'_>| c.property("status").and_then(|p| p.as_str()) == Some("disabled");
    for c in root.children() {
        if (c.name() == "memory" || c.name().starts_with("memory@")) && !disabled(&c) {
            for (base, size) in c.regs(cells).filter(|&(_, size)| size != 0) {
                f(base, size);
                any = true;
            }
        }
    }
    any
}

/// A range the firmware keeps for itself
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FwReserved {
    pub base: u64,
    pub size: u64,
    /// The kernel must not even map it
    pub nomap: bool,
}

/// Call `f` for every range the firmware keeps for itself (Linux
/// early_init_fdt_scan_reserved_mem)
pub fn for_each_firmware_reserved(f: impl FnMut(FwReserved)) {
    if let Some(b) = blob() {
        scan_reserved(b, f);
    }
}

/// `for_each_firmware_reserved` for the blob `b`: the available
/// /reserved-memory children (Linux fdt_scan_reserved_mem), then the FDT
/// memory reservation block
fn scan_reserved(b: &[u8], mut f: impl FnMut(FwReserved)) {
    let dt = DeviceTree::from_fdt(b).ok();
    if let Some(rm) = dt.as_ref().and_then(|dt| dt.find_node("/reserved-memory")) {
        let cells = rm.cells();
        for c in rm.children().filter(Node::is_available) {
            let nomap = c.property("no-map").is_some();
            for (base, size) in c.regs(cells).filter(|&(_, size)| size != 0) {
                f(FwReserved { base, size, nomap });
            }
        }
    }
    let be = |o: usize| -> Option<u64> {
        let v = b.get(o..o.checked_add(8)?)?;
        Some(u64::from_be_bytes(v.try_into().ok()?))
    };
    // off_mem_rsvmap, a u32 at byte 16
    let Some(mut off) = be(16).map(|v| (v >> 32) as usize) else {
        return;
    };
    while let (Some(base), Some(size)) = (be(off), be(off + 8))
        && size != 0
    {
        f(FwReserved {
            base,
            size,
            nomap: false,
        });
        off += 16;
    }
}

/// Initramfs location from DTB
#[derive(Debug, Clone, Copy)]
pub struct InitramfsInfo {
    /// Physical start address of initramfs
    pub start: u64,
    /// Physical end address of initramfs (exclusive)
    pub end: u64,
}

impl InitramfsInfo {
    /// Size of the initramfs in bytes
    pub fn size(&self) -> usize {
        (self.end - self.start) as usize
    }
}

/// Extract initramfs location from DTB /chosen node
///
/// Looks for `linux,initrd-start` and `linux,initrd-end` properties.
pub fn extract_initramfs() -> Option<InitramfsInfo> {
    let dtb_data = blob()?;

    let dt = DeviceTree::from_fdt(dtb_data).ok()?;

    // Find /chosen node
    let chosen = dt.find_node("/chosen")?;

    // Get initrd-start and initrd-end properties
    // These can be either 32-bit or 64-bit depending on the DTB
    let start = chosen.property("linux,initrd-start")?;
    let end = chosen.property("linux,initrd-end")?;

    // Try 64-bit first, fall back to 32-bit
    let start_addr = start.as_u64().or_else(|| start.as_u32().map(u64::from))?;
    let end_addr = end.as_u64().or_else(|| end.as_u32().map(u64::from))?;

    // Sanity check
    if end_addr <= start_addr || (end_addr - start_addr) > 1024 * 1024 * 1024 {
        // Empty or > 1GB - suspicious
        return None;
    }

    Some(InitramfsInfo {
        start: start_addr,
        end: end_addr,
    })
}

/// Extract kernel command line from DTB /chosen node bootargs property
///
/// Returns the command line string if found, or None if not present.
pub fn extract_bootargs() -> Option<&'static str> {
    let dtb_data = blob()?;

    let dt = DeviceTree::from_fdt(dtb_data).ok()?;

    // Find /chosen node
    let chosen = dt.find_node("/chosen")?;

    // Get bootargs property (kernel command line)
    let bootargs = chosen.property("bootargs")?;

    // Convert to string
    bootargs.as_str()
}

/// PL011 stdout console resolved from DT `/chosen/stdout-path`
/// (Linux `early_init_dt_scan_chosen_stdout` / `of_console_check`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StdoutPl011<'a> {
    /// Linux console device name (`"ttyAMA0"`).
    pub name: &'static str,
    /// Optional `:options` suffix from `stdout-path` (e.g. `"115200n8"`).
    pub opts: Option<&'a str>,
    /// CPU-translated physical base address from the node's `reg` property.
    pub base: u64,
}

/// Resolve DT `/chosen/stdout-path` (stripping optional `:options` and
/// following `/aliases` if not starting with `/`) into a PL011 console
/// descriptor with its CPU-translated `reg` base address.
fn parse_stdout_pl011<'a>(dt: &DeviceTree<'a>) -> Option<StdoutPl011<'a>> {
    let raw = dt.chosen_stdout_path()?;
    let (path_or_alias, opts) = match raw.find(':') {
        Some(pos) => (&raw[..pos], Some(&raw[pos + 1..])),
        None => (raw, None),
    };
    let node_path = if path_or_alias.starts_with('/') {
        path_or_alias
    } else {
        dt.find_node("/aliases")?
            .property(path_or_alias)?
            .as_str()?
    };
    let node = dt.find_node(node_path)?;
    if !node.is_available() {
        return None;
    }
    let is_pl011 = node
        .compatible()
        .is_some_and(|c| c.split('\0').any(|s| s == "arm,pl011"))
        || node.name().starts_with("pl011@");
    if !is_pl011 {
        return None;
    }
    let (base, _) = dt.reg_ranges(&node).into_iter().next()?;
    Some(StdoutPl011 {
        name: "ttyAMA0",
        opts,
        base,
    })
}

/// Parse the PSCI conduit method (`"smc"` or `"hvc"`) from a device tree
/// (Linux `psci_dt_init` / `get_set_conduit_method`).
pub fn parse_psci_method<'a>(dt: &'a DeviceTree<'a>) -> Option<&'a str> {
    let check = |n: &Node<'a>| {
        n.is_available()
            .then(|| n.property("method").and_then(|p| p.as_str()))
            .flatten()
    };
    if let Some(node) = dt.find_node("/psci")
        && let Some(m) = check(&node)
    {
        return Some(m);
    }
    for compat in ["arm,psci-1.0", "arm,psci-0.2", "arm,psci"] {
        for node in dt.find_compatible(compat) {
            if let Some(m) = check(&node) {
                return Some(m);
            }
        }
    }
    None
}

/// True if the boot DTB specifies PSCI `method = "smc"` (EL3 firmware conduit).
pub fn psci_method_is_smc() -> bool {
    blob()
        .and_then(|b| DeviceTree::from_fdt(b).ok())
        .is_some_and(|dt| parse_psci_method(&dt) == Some("smc"))
}

/// Resolve `/chosen/stdout-path` from the live boot DTB, if it names a PL011.
pub fn extract_stdout_pl011() -> Option<StdoutPl011<'static>> {
    let dtb_data = blob()?;
    let dt = DeviceTree::from_fdt(dtb_data).ok()?;
    parse_stdout_pl011(&dt)
}

/// Resolve the first available PL031 RTC node's CPU-translated `reg` base.
fn parse_pl031(dt: &DeviceTree<'_>) -> Option<u64> {
    let node = dt
        .find_compatible("arm,pl031")
        .into_iter()
        .find(|n| n.is_available())?;
    dt.reg_ranges(&node)
        .into_iter()
        .next()
        .map(|(base, _)| base)
}

/// Resolve the PL031 RTC physical base from the live boot DTB, if present and
/// available.
pub fn extract_pl031() -> Option<u64> {
    let dtb_data = blob()?;
    let dt = DeviceTree::from_fdt(dtb_data).ok()?;
    parse_pl031(&dt)
}

/// Extract simple-framebuffer info from DTB
///
/// Looks for nodes with compatible = "simple-framebuffer" and extracts
/// the framebuffer parameters (address, size, width, height, stride, format).
pub fn extract_simple_framebuffer() -> Option<crate::gfx::fb::FramebufferInfo> {
    use crate::gfx::fb::{FramebufferInfo, PixelFormat};

    let dtb_data = blob()?;

    let dt = DeviceTree::from_fdt(dtb_data).ok()?;

    // Find simple-framebuffer node
    let fb_nodes = dt.find_compatible("simple-framebuffer");
    let fb_node = fb_nodes.first()?;

    // Get reg property respecting parent #address-cells/#size-cells and ranges
    let (phys_addr, size) = dt.reg_ranges(fb_node).into_iter().next()?;
    if phys_addr == 0 || size == 0 {
        return None;
    }

    // Get width property
    let width = fb_node.property("width")?.as_u32()?;

    // Get height property
    let height = fb_node.property("height")?.as_u32()?;

    // Get stride property
    let stride = fb_node.property("stride")?.as_u32()?;

    // Get format property
    let format_str = fb_node.property("format")?.as_str()?;

    // Parse format string to PixelFormat
    let format = match format_str {
        "a8r8g8b8" | "x8r8g8b8" => PixelFormat::Xrgb8888,
        "a8b8g8r8" | "x8b8g8r8" => PixelFormat::Xbgr8888,
        "r8g8b8a8" => PixelFormat::Xrgb8888, // Close enough
        "b8g8r8a8" => PixelFormat::Xbgr8888, // Close enough
        "r5g6b5" => PixelFormat::Rgb565,
        _ => {
            // Unknown format - try to guess from stride (checked arithmetic)
            if width.checked_mul(4) == Some(stride) {
                PixelFormat::Xrgb8888
            } else if width.checked_mul(2) == Some(stride) {
                PixelFormat::Rgb565
            } else {
                return None;
            }
        }
    };

    Some(FramebufferInfo::new(
        phys_addr, size, width, height, stride, format,
    ))
}

/// Initialize NUMA topology from device tree numa-node-id properties
///
/// Looks for `numa-node-id` properties on `/memory` and `/cpus/cpu@N` nodes.
/// True if NUMA topology was found, false if no NUMA info (caller should
/// use single-node fallback).
pub fn init_numa_topology() -> bool {
    use crate::mm::alloc::numa::{
        LOCAL_DISTANCE, MAX_NUMA_NODES, NUMA_TOPOLOGY, NumaNode, REMOTE_DISTANCE,
    };

    let Some(dtb_data) = blob() else {
        return false;
    };

    let Ok(dt) = DeviceTree::from_fdt(dtb_data) else {
        return false;
    };

    let mut found_numa = false;
    let mut topology = NUMA_TOPOLOGY.lock();

    // Extract memory nodes with numa-node-id
    // Memory nodes can be /memory or /memory@ADDR
    let Some(root) = dt.find_node("/") else {
        return false;
    };

    let root_cells = root.cells();
    for child in root.children() {
        let name = child.name();
        if (name == "memory" || name.starts_with("memory@"))
            && child.is_available()
            && let Some(numa_prop) = child.property("numa-node-id")
            && let Some(node_id) = numa_prop.as_u32()
        {
            let node_id = node_id as usize;
            if node_id < MAX_NUMA_NODES {
                found_numa = true;

                // Get memory regions respecting root #address-cells/#size-cells
                for (base, size) in child.regs(root_cells) {
                    let Some(end) = base.checked_add(size) else {
                        continue;
                    };
                    if size == 0 {
                        continue;
                    }
                    let start_pfn = base >> PAGE_SHIFT;
                    let end_pfn = end >> PAGE_SHIFT;
                    let pages = size >> PAGE_SHIFT;

                    // Get or create node
                    if topology.nodes[node_id].is_none() {
                        topology.nodes[node_id] = Some(NumaNode::new(node_id as u32));
                        topology.node_online_mask |= 1u64 << node_id;
                    }

                    if let Some(ref mut node) = topology.nodes[node_id] {
                        // Extend node's memory range
                        if node.start_pfn == 0 || start_pfn < node.start_pfn {
                            node.start_pfn = start_pfn;
                        }
                        if end_pfn > node.end_pfn {
                            node.end_pfn = end_pfn;
                        }
                        node.present_pages = node.present_pages.saturating_add(pages);
                    }
                }
            }
        }
    }

    // Extract CPU NUMA affinity from /cpus/cpu@N nodes
    for (hwid, cpu) in cpu_nodes(&dt) {
        if let Some(hwid) = hwid
            && let Some(node_id) = cpu.property("numa-node-id").and_then(|p| p.as_u32())
            && (node_id as usize) < MAX_NUMA_NODES
        {
            found_numa = true;
            // By MPIDR affinity: the logical CPU joins at bring-up
            topology.set_hwid_node(hwid, node_id);

            // Ensure node exists
            let slot = &mut topology.nodes[node_id as usize];
            if slot.is_none() {
                *slot = Some(NumaNode::new(node_id));
                topology.node_online_mask |= 1u64 << node_id;
            }
        }
    }

    if !found_numa {
        return false;
    }

    // Update node count
    topology.nr_nodes = topology.node_online_mask.count_ones() as usize;

    // Check for numa-distance-map-v1 (optional)
    // Look for /distance-map compatible = "numa-distance-map-v1"
    let distance_nodes = dt.find_compatible("numa-distance-map-v1");
    if let Some(dist_node) = distance_nodes.first() {
        // distance-matrix property format: <from1 to1 dist1 from2 to2 dist2 ...>
        if let Some(dist_prop) = dist_node.property("distance-matrix") {
            let data = dist_prop.data();
            // Each entry is 3 u32s (12 bytes): from, to, distance
            let entries = data.len() / 12;
            for i in 0..entries {
                let offset = i * 12;
                if offset + 12 <= data.len() {
                    let from = u32::from_be_bytes([
                        data[offset],
                        data[offset + 1],
                        data[offset + 2],
                        data[offset + 3],
                    ]) as usize;
                    let to = u32::from_be_bytes([
                        data[offset + 4],
                        data[offset + 5],
                        data[offset + 6],
                        data[offset + 7],
                    ]) as usize;
                    let dist = u32::from_be_bytes([
                        data[offset + 8],
                        data[offset + 9],
                        data[offset + 10],
                        data[offset + 11],
                    ]);
                    let dist = u8::try_from(dist).unwrap_or(u8::MAX);

                    if from < MAX_NUMA_NODES && to < MAX_NUMA_NODES {
                        topology.set_distance(from, to, dist);
                    }
                }
            }
        }
    } else {
        // No distance map, use defaults
        for from in 0..MAX_NUMA_NODES {
            for to in 0..MAX_NUMA_NODES {
                if from == to {
                    topology.set_distance(from, to, LOCAL_DISTANCE);
                } else {
                    topology.set_distance(from, to, REMOTE_DISTANCE);
                }
            }
        }
    }

    // Mark as initialized
    topology.set_initialized();

    true
}

/// PCI host bridge ECAM and MMIO window discovered from DT
/// `pci-host-ecam-generic`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciEcamInfo {
    pub ecam_phys: u64,
    pub ecam_size: u64,
    pub mmio_start: u64,
    pub mmio_end: u64,
}

/// Extract PCI ECAM base/size and 32-bit MMIO BAR window from the live DTB's
/// `pci-host-ecam-generic` node (`reg`, `bus-range`, `ranges`).
pub fn extract_pci_ecam() -> Option<PciEcamInfo> {
    let dtb_data = blob()?;
    let dt = DeviceTree::from_fdt(dtb_data).ok()?;
    let nodes = dt.find_compatible("pci-host-ecam-generic");
    let pci = nodes.first()?;
    let (Some(ecam_phys), Some(raw_size)) = pci.reg()? else {
        return None;
    };

    // Cap ECAM mapping to bus-range (at least 1 bus = 1 MiB, at most 16 buses
    // = 16 MiB so we don't map 256 MiB of unused buses).
    let mut bus_count = 1u64;
    if let Some(br) = pci.property("bus-range") {
        let d = br.data();
        if d.len() >= 8 {
            let start = u32::from_be_bytes([d[0], d[1], d[2], d[3]]);
            let end = u32::from_be_bytes([d[4], d[5], d[6], d[7]]);
            if end >= start {
                bus_count = (u64::from(end - start) + 1).clamp(1, 16);
            }
        }
    }
    let ecam_size = raw_size.min(bus_count * 0x10_0000).max(0x10_0000);

    // Parse 7-cell (28-byte) Open Firmware PCI `ranges`:
    //   cell 0: phys.hi (bits 25:24 = space code: 01=I/O, 10=32-bit MMIO, 11=64-bit MMIO; bit 30=prefetch)
    //   cells 1..3: 64-bit PCI bus address
    //   cells 3..5: 64-bit CPU physical address
    //   cells 5..7: 64-bit size
    let mut mmio = None;
    if let Some(ranges) = pci.property("ranges") {
        let d = ranges.data();
        let mut off = 0usize;
        while off + 28 <= d.len() {
            let phys_hi = u32::from_be_bytes([d[off], d[off + 1], d[off + 2], d[off + 3]]);
            let cpu_addr = u64::from_be_bytes([
                d[off + 12],
                d[off + 13],
                d[off + 14],
                d[off + 15],
                d[off + 16],
                d[off + 17],
                d[off + 18],
                d[off + 19],
            ]);
            let size = u64::from_be_bytes([
                d[off + 20],
                d[off + 21],
                d[off + 22],
                d[off + 23],
                d[off + 24],
                d[off + 25],
                d[off + 26],
                d[off + 27],
            ]);
            let space = (phys_hi >> 24) & 0x3;
            let prefetch = (phys_hi >> 30) & 0x1 != 0;
            // Prefer non-prefetchable 32-bit MMIO window (space == 2)
            if space == 2
                && !prefetch
                && size > 0
                && let Some(end) = cpu_addr.checked_add(size)
            {
                mmio = Some((cpu_addr, end));
                break;
            }
            off += 28;
        }
    }

    let (mmio_start, mmio_end) = mmio.unwrap_or((0x1000_0000, 0x3F00_0000));
    Some(PciEcamInfo {
        ecam_phys,
        ecam_size,
        mmio_start,
        mmio_end,
    })
}

/// AMBA PrimeCell peripheral discovered from DT (`compatible = "arm,primecell"`).
#[derive(Debug, Clone)]
pub struct PrimeCellDt {
    /// Linux `of_device_make_bus_id` name (e.g. `9000000.pl011`, `9010000.pl031`)
    pub name: alloc::string::String,
    pub base: u64,
    pub size: u64,
    /// GIC INTID
    pub irq: Option<u32>,
    /// Optional `arm,primecell-periphid` override from DT
    pub periphid_override: Option<u32>,
}

/// The line of `node`'s first interrupt (Linux of_irq_get), if it goes
/// to the GIC
fn first_irq(dt: &DeviceTree<'_>, node: &Node<'_>) -> Option<u32> {
    let gic = dt.find_compatible("arm,gic-v3").into_iter().next()?;
    let cell = |n: &str| gic.property(n).and_then(|p| p.as_u32());
    if dt.interrupt_parent(node) != cell("phandle") {
        return None;
    }
    let spec = node.interrupt(0, cell("#interrupt-cells")? as usize)?;
    super::gic::translate(&spec).and_then(super::gic::map_irq)
}

/// Extract all enabled `"arm,primecell"` nodes from the live DTB.
/// Returns `None` if no valid DTB is present (caller may use QEMU virt defaults).
pub fn extract_primecell_devices() -> Option<Vec<PrimeCellDt>> {
    let dtb_data = blob()?;
    let dt = DeviceTree::from_fdt(dtb_data).ok()?;
    let nodes = dt.find_compatible("arm,primecell");
    let mut out = Vec::new();
    for node in nodes {
        if node.property("status").and_then(|p| p.as_str()) == Some("disabled") {
            continue;
        }
        let Some((Some(base), size_opt)) = node.reg() else {
            continue;
        };
        let size = size_opt.unwrap_or(0x1000).max(0x1000);
        let short = node.name().split('@').next().unwrap_or(node.name());
        let name = alloc::format!("{base:x}.{short}");

        let irq = first_irq(&dt, &node);
        let periphid_override = node
            .property("arm,primecell-periphid")
            .and_then(|p| p.as_u32())
            .filter(|&v| v != 0);

        out.push(PrimeCellDt {
            name,
            base,
            size,
            irq,
            periphid_override,
        });
    }
    Some(out)
}

/// GICv3 ITS controller and PCI `msi-map` translation discovered from DTB
/// (`compatible = "arm,gic-v3-its"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ItsDtInfo {
    /// Physical base address of the ITS control frame (`GITS_TRANSLATER` is at `+0x10040`).
    pub phys_base: u64,
    /// Register region size in bytes (at least `0x20000`).
    pub size: u64,
    /// PCI `msi-map` Requester ID base (default 0).
    pub rid_base: u32,
    /// PCI `msi-map` ITS DeviceID base (default 0).
    pub msi_base: u32,
    /// PCI `msi-map` length in Requester IDs (default `0x10000`).
    pub rid_len: u32,
}

/// Extract the first enabled `"arm,gic-v3-its"` node and optional PCI
/// `msi-map` from `dt`.
fn parse_gic_its_from_dt(dt: &DeviceTree<'_>) -> Option<ItsDtInfo> {
    let its = dt
        .find_compatible("arm,gic-v3-its")
        .into_iter()
        .find(|n| n.property("status").and_then(|p| p.as_str()) != Some("disabled"))?;
    let (Some(phys_base), size_opt) = its.reg()? else {
        return None;
    };
    let size = size_opt.unwrap_or(0x2_0000).max(0x2_0000);
    let its_phandle = its.property("phandle").and_then(|p| p.as_u32());

    let (mut rid_base, mut msi_base, mut rid_len) = (0u32, 0u32, 0x1_0000u32);
    if let Some(pci) = dt
        .find_compatible("pci-host-ecam-generic")
        .into_iter()
        .next()
        && let Some(map) = pci.property("msi-map")
    {
        let d = map.data();
        let mut off = 0usize;
        while off + 16 <= d.len() {
            let rb = u32::from_be_bytes([d[off], d[off + 1], d[off + 2], d[off + 3]]);
            let ph = u32::from_be_bytes([d[off + 4], d[off + 5], d[off + 6], d[off + 7]]);
            let mb = u32::from_be_bytes([d[off + 8], d[off + 9], d[off + 10], d[off + 11]]);
            let len = u32::from_be_bytes([d[off + 12], d[off + 13], d[off + 14], d[off + 15]]);
            if its_phandle.is_none() || its_phandle == Some(ph) {
                rid_base = rb;
                msi_base = mb;
                rid_len = len;
                break;
            }
            off += 16;
        }
    }

    Some(ItsDtInfo {
        phys_base,
        size,
        rid_base,
        msi_base,
        rid_len,
    })
}

/// Extract GICv3 ITS configuration from the live boot DTB, if present.
pub fn extract_gic_its() -> Option<ItsDtInfo> {
    let dtb_data = blob()?;
    let dt = DeviceTree::from_fdt(dtb_data).ok()?;
    parse_gic_its_from_dt(&dt)
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::builder::Fdt;

    /// An optional `arm,gic-v3-its` node and a `pci-host-ecam-generic`
    /// node with `msi-map`
    fn build_its_fdt(with_its: bool) -> Vec<u8> {
        let mut f = Fdt::new()
            .begin("")
            .cells("#address-cells", &[2])
            .cells("#size-cells", &[2])
            .begin("pcie@10000000")
            .str("compatible", "pci-host-ecam-generic")
            .cells("msi-map", &[0, 0x8006, 0x100, 0x2000])
            .end();
        if with_its {
            f = f
                .begin("intc@8000000")
                .cells("#address-cells", &[2])
                .cells("#size-cells", &[2])
                .begin("its@8080000")
                .str("compatible", "arm,gic-v3-its")
                .cells("phandle", &[0x8006])
                .cells("reg", &[0, 0x0808_0000, 0, 0x2_0000])
                .end()
                .end();
        }
        f.end().build()
    }

    /// /cpus with `cells` address cells and a node per `(reg, status,
    /// enable-method)`
    fn build_cpus(cells: u32, cpus: &[(&[u32], &str, &str)]) -> Vec<u8> {
        let mut f = Fdt::new()
            .begin("")
            .cells("#address-cells", &[2])
            .cells("#size-cells", &[2])
            .begin("cpus")
            .cells("#address-cells", &[cells])
            .cells("#size-cells", &[0])
            .begin("cpu-map")
            .end();
        for (reg, status, method) in cpus {
            f = f.begin("cpu@x").str("device_type", "cpu").cells("reg", reg);
            f = f.str("status", status).str("enable-method", method).end();
        }
        f.end().end().build()
    }

    /// The CPUs brought up from `blob`, and the complaints
    fn init_cpus(blob: &[u8], boot: HwCpuId) -> (Vec<HwCpuId>, Vec<HwCpuId>) {
        let dt = DeviceTree::from_fdt(blob).unwrap();
        let mut bad = Vec::new();
        (smp_init_cpus(&dt, boot, |id, _| bad.push(id)), bad)
    }

    /// Two-cell ids keep Aff3 and Aff1; the boot CPU is found by its
    /// whole affinity and comes first, the rest stay in tree order
    #[test]
    fn cpus_by_full_affinity() {
        let ok = "okay";
        let blob = build_cpus(
            2,
            &[
                (&[0, 0x0], ok, "psci"),
                (&[0, 0x100], ok, "psci"),
                (&[1, 0x0], "disabled", "psci"),
                (&[0, 0x101], "fail", "psci"),
                (&[0, 0x1], ok, "psci"),
            ],
        );
        let (cpus, bad) = init_cpus(&blob, 0x100);
        assert_eq!(cpus, [0x100, 0x0, 0x1_0000_0000, 0x1]);
        assert!(bad.is_empty());
    }

    #[test]
    fn one_cell_cpus() {
        let blob = build_cpus(1, &[(&[0], "okay", ""), (&[0x10001], "okay", "psci")]);
        assert_eq!(init_cpus(&blob, 0).0, [0, 0x10001]);
    }

    /// Duplicates, ids with bits outside the affinity fields, a `reg` too
    /// short and CPUs PSCI does not start are left out
    #[test]
    fn bad_cpus_are_left_out() {
        let blob = build_cpus(
            2,
            &[
                (&[0, 0], "okay", "psci"),
                (&[0, 0], "okay", "psci"),
                (&[0, 1], "okay", "psci"),
                (&[0, 1], "okay", "psci"),
                (&[0, 0x8000_0002], "okay", "psci"),
                (&[3], "okay", "psci"),
                (&[0, 4], "okay", "spin-table"),
            ],
        );
        let (cpus, bad) = init_cpus(&blob, 0);
        assert_eq!(cpus, [0, 1]);
        assert_eq!(bad, [0, 1, !0, !0, 4]);
    }

    /// A tree that does not know the boot CPU starts no other
    #[test]
    fn missing_boot_cpu() {
        let blob = build_cpus(1, &[(&[0], "okay", "psci"), (&[1], "okay", "psci")]);
        assert_eq!(init_cpus(&blob, 0x100).0, [0x100]);
        let empty = Fdt::new().begin("").end().build();
        assert_eq!(init_cpus(&empty, 7).0, [7]);
    }

    #[test]
    fn firmware_reserved() {
        let blob = Fdt::new()
            .memreserve(0x4000_0000, 0x1000)
            .memreserve(0, 0x2000)
            .begin("")
            .cells("#address-cells", &[2])
            .cells("#size-cells", &[2])
            .begin("reserved-memory")
            .cells("#address-cells", &[2])
            .cells("#size-cells", &[1])
            .prop("ranges", &[])
            .begin("secure@100000000")
            .cells("reg", &[1, 0, 0x3000, 2, 0x1000, 0x1000])
            .prop("no-map", &[])
            .end()
            .begin("fb@50000000")
            .cells("reg", &[0, 0x5000_0000, 0x10_0000])
            .end()
            .begin("off@60000000")
            .str("status", "disabled")
            .cells("reg", &[0, 0x6000_0000, 0x10_0000])
            .prop("no-map", &[])
            .end()
            .begin("dynamic")
            .cells("size", &[0x1000])
            .end()
            .end()
            .end()
            .build();
        let mut got = Vec::new();
        scan_reserved(&blob, |r| got.push((r.base, r.size, r.nomap)));
        assert_eq!(
            got,
            [
                (0x1_0000_0000, 0x3000, true),
                (0x2_0000_1000, 0x1000, true),
                (0x5000_0000, 0x10_0000, false),
                (0x4000_0000, 0x1000, false),
                (0, 0x2000, false),
            ]
        );
        // Nothing reserved, and a blob cut short
        let empty = Fdt::new().begin("").end().build();
        scan_reserved(&empty, |_| panic!());
        scan_reserved(&blob[..18], |_| panic!());
    }

    #[test]
    fn gic_regions() {
        let build = |regions: &[u32], reg: &[u32]| {
            let mut f = Fdt::new()
                .begin("")
                .cells("#address-cells", &[2])
                .cells("#size-cells", &[2])
                .begin("intc@8000000")
                .str("compatible", "arm,gic-v3")
                .cells("reg", reg);
            if !regions.is_empty() {
                f = f
                    .cells("#redistributor-regions", regions)
                    .cells("redistributor-stride", &[0, 0x4_0000]);
            }
            f.end().end().build()
        };
        let parse = |b: &[u8]| parse_gic(&DeviceTree::from_fdt(b).unwrap());
        // Distributor, one redistributor region, then GICC: not one
        let d = [0, 0x0800_0000, 0, 0x1_0000];
        let r = [0, 0x080A_0000, 0, 0xF6_0000];
        let r2 = [0x40, 0, 0, 0x400_0000];
        let one = parse(&build(&[], &[d, r, r2].concat())).unwrap();
        assert_eq!(one, GicDt::qemu_virt());
        let two = parse(&build(&[2], &[d, r, r2].concat())).unwrap();
        assert_eq!(
            two.rdists,
            [(0x080A_0000, 0xF6_0000), (0x40 << 32, 0x400_0000)]
        );
        assert_eq!(two.stride, 0x4_0000);
        assert_eq!(parse(&build(&[], &d)), None);
    }

    #[test]
    fn parses_gic_v3_its_and_msi_map() {
        let blob = build_its_fdt(true);
        let dt = DeviceTree::from_fdt(&blob).unwrap();
        let info = parse_gic_its_from_dt(&dt).unwrap();
        assert_eq!(
            info,
            ItsDtInfo {
                phys_base: 0x0808_0000,
                size: 0x2_0000,
                rid_base: 0,
                msi_base: 0x100,
                rid_len: 0x2000,
            }
        );

        let no_its_blob = build_its_fdt(false);
        let dt2 = DeviceTree::from_fdt(&no_its_blob).unwrap();
        assert_eq!(parse_gic_its_from_dt(&dt2), None);
    }

    #[test]
    fn parses_stdout_pl011_direct_alias_ranges_and_non_pl011() {
        // Direct path to a PL011 at a non-default base
        let direct = Fdt::new()
            .begin("")
            .cells("#address-cells", &[2])
            .cells("#size-cells", &[2])
            .begin("chosen")
            .str("stdout-path", "/pl011@1c090000")
            .end()
            .begin("pl011@1c090000")
            .str("compatible", "arm,pl011\0arm,primecell")
            .cells("reg", &[0, 0x1c09_0000, 0, 0x1000])
            .end()
            .end()
            .build();
        let dt = DeviceTree::from_fdt(&direct).unwrap();
        assert_eq!(
            parse_stdout_pl011(&dt),
            Some(StdoutPl011 {
                name: "ttyAMA0",
                opts: None,
                base: 0x1c09_0000,
            })
        );

        // /aliases indirection + :options + bus ranges translation (child 0x1000 -> CPU 0x0900_1000)
        let aliased = Fdt::new()
            .begin("")
            .cells("#address-cells", &[2])
            .cells("#size-cells", &[2])
            .begin("chosen")
            .str("stdout-path", "serial0:115200n8")
            .end()
            .begin("aliases")
            .str("serial0", "/soc/uart@1000")
            .end()
            .begin("soc")
            .cells("#address-cells", &[1])
            .cells("#size-cells", &[1])
            .cells("ranges", &[0x0, 0, 0x0900_0000, 0x1_0000])
            .begin("uart@1000")
            .str("compatible", "arm,pl011")
            .cells("reg", &[0x1000, 0x1000])
            .end()
            .end()
            .end()
            .build();
        let dt = DeviceTree::from_fdt(&aliased).unwrap();
        assert_eq!(
            parse_stdout_pl011(&dt),
            Some(StdoutPl011 {
                name: "ttyAMA0",
                opts: Some("115200n8"),
                base: 0x0900_1000,
            })
        );

        // Disabled PL011 stdout-path returns None
        let disabled = Fdt::new()
            .begin("")
            .cells("#address-cells", &[2])
            .cells("#size-cells", &[2])
            .begin("chosen")
            .str("stdout-path", "/pl011@1c090000")
            .end()
            .begin("pl011@1c090000")
            .str("compatible", "arm,pl011")
            .str("status", "disabled")
            .cells("reg", &[0, 0x1c09_0000, 0, 0x1000])
            .end()
            .end()
            .build();
        let dt = DeviceTree::from_fdt(&disabled).unwrap();
        assert_eq!(parse_stdout_pl011(&dt), None);

        // Non-PL011 stdout-path returns None
        let other = Fdt::new()
            .begin("")
            .cells("#address-cells", &[2])
            .cells("#size-cells", &[2])
            .begin("chosen")
            .str("stdout-path", "/serial@10000000")
            .end()
            .begin("serial@10000000")
            .str("compatible", "ns16550a")
            .cells("reg", &[0, 0x1000_0000, 0, 0x100])
            .end()
            .end()
            .build();
        let dt = DeviceTree::from_fdt(&other).unwrap();
        assert_eq!(parse_stdout_pl011(&dt), None);
    }

    #[test]
    fn psci_conduit_method_parsing() {
        let smc = Fdt::new()
            .begin("")
            .begin("psci")
            .str("compatible", "arm,psci-1.0")
            .str("method", "smc")
            .end()
            .end()
            .build();
        let dt = DeviceTree::from_fdt(&smc).unwrap();
        assert_eq!(parse_psci_method(&dt), Some("smc"));

        let hvc = Fdt::new()
            .begin("")
            .begin("psci")
            .str("compatible", "arm,psci-0.2")
            .str("method", "hvc")
            .end()
            .end()
            .build();
        let dt = DeviceTree::from_fdt(&hvc).unwrap();
        assert_eq!(parse_psci_method(&dt), Some("hvc"));

        let disabled = Fdt::new()
            .begin("")
            .begin("psci")
            .str("compatible", "arm,psci-1.0")
            .str("status", "disabled")
            .str("method", "smc")
            .end()
            .end()
            .build();
        let dt = DeviceTree::from_fdt(&disabled).unwrap();
        assert_eq!(parse_psci_method(&dt), None);
    }

    #[test]
    fn pl031_dt_discovery() {
        let ok = Fdt::new()
            .begin("")
            .cells("#address-cells", &[2])
            .cells("#size-cells", &[2])
            .begin("pl031@9010000")
            .str("compatible", "arm,pl031\0arm,primecell")
            .cells("reg", &[0, 0x0901_0000, 0, 0x1000])
            .end()
            .end()
            .build();
        let dt = DeviceTree::from_fdt(&ok).unwrap();
        assert_eq!(parse_pl031(&dt), Some(0x0901_0000));

        let disabled = Fdt::new()
            .begin("")
            .cells("#address-cells", &[2])
            .cells("#size-cells", &[2])
            .begin("pl031@9010000")
            .str("compatible", "arm,pl031\0arm,primecell")
            .str("status", "disabled")
            .cells("reg", &[0, 0x0901_0000, 0, 0x1000])
            .end()
            .end()
            .build();
        let dt = DeviceTree::from_fdt(&disabled).unwrap();
        assert_eq!(parse_pl031(&dt), None);

        let absent = Fdt::new()
            .begin("")
            .cells("#address-cells", &[2])
            .cells("#size-cells", &[2])
            .end()
            .build();
        let dt = DeviceTree::from_fdt(&absent).unwrap();
        assert_eq!(parse_pl031(&dt), None);
    }
}
