//! Device Tree parsing for aarch64 hardware discovery
//!
//! This module extracts hardware configuration from the Device Tree Blob (DTB)
//! passed by the bootloader (`DtInfo` and the per-device structs below).

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::{HwCpuId, phys_to_virt};
use crate::dt::DeviceTree;

/// Physical address of the boot DTB (0: none); set once by `set_boot`
static DTB_PHYS: AtomicU64 = AtomicU64::new(0);

/// Record the boot DTB
///
/// # Safety
/// `pa` is 0 or the physical address of readable RAM (through the
/// direct map), at least 8 bytes, holding the bootloader's FDT if its
/// magic matches; it stays reserved for the kernel's life.
pub unsafe fn set_boot(pa: u64) {
    DTB_PHYS.store(pa, Ordering::Relaxed);
}

/// Physical address of the boot DTB (0: none)
pub fn boot_phys() -> u64 {
    DTB_PHYS.load(Ordering::Relaxed)
}

/// What the device tree says of the machine's interrupt controller and
/// CPUs
#[derive(Debug, PartialEq, Eq)]
pub struct DtInfo {
    /// Physical base of the GIC distributor
    pub gic_base: u64,
    /// The CPUs' MPIDR affinities
    pub cpus: Vec<HwCpuId>,
}

impl DtInfo {
    /// QEMU virt's, for a boot without a usable DTB
    pub fn qemu_virt() -> Self {
        Self {
            gic_base: 0x0800_0000,
            cpus: (0..4).collect(),
        }
    }
}

/// Parse the DTB's hardware description; None without a usable one
pub fn parse_dtb() -> Option<DtInfo> {
    let dt = DeviceTree::from_fdt(blob()?).ok()?;

    // Extract GIC distributor base address
    let gic_base = extract_gic_base(&dt)?;

    // PCI INTx routing (host bridge interrupt-map)
    super::pci_irq::init_from_dt(&dt);

    let cpus = extract_cpus(&dt);
    (!cpus.is_empty()).then_some(DtInfo { gic_base, cpus })
}

/// Extract GIC distributor base address from DTB
fn extract_gic_base(dt: &DeviceTree<'_>) -> Option<u64> {
    // Look for GICv3: compatible = "arm,gic-v3"
    let gic_nodes = dt.find_compatible("arm,gic-v3");
    if let Some(gic) = gic_nodes.first()
        && let Some((Some(addr), _)) = gic.reg()
    {
        return Some(addr);
    }

    // Fallback: Look for GICv2 variants
    for compat in &["arm,gic-400", "arm,cortex-a15-gic", "arm,cortex-a9-gic"] {
        let nodes = dt.find_compatible(compat);
        if let Some(gic) = nodes.first()
            && let Some((Some(addr), _)) = gic.reg()
        {
            return Some(addr);
        }
    }

    None
}

/// Extract CPU list from DTB /cpus node
fn extract_cpus(dt: &DeviceTree<'_>) -> Vec<HwCpuId> {
    let mut cpus = Vec::new();

    let Some(cpus_node) = dt.find_node("/cpus") else {
        return cpus;
    };

    for cpu_child in cpus_node.children() {
        // Check device_type property (should be "cpu")
        let is_cpu = cpu_child
            .property("device_type")
            .and_then(|p| p.as_str())
            .map(|s| s == "cpu")
            .unwrap_or(false);

        if !is_cpu {
            // Also check if node name starts with "cpu@"
            let name = cpu_child.name();
            if !name.starts_with("cpu@") && name != "cpu" {
                continue;
            }
        }

        // Get CPU ID from reg property
        let cpu_id: u32 = if let Some(reg_prop) = cpu_child.property("reg") {
            reg_prop.as_u32().unwrap_or(0)
        } else {
            continue; // Skip CPUs without reg property
        };

        // Check if CPU is enabled (status != "disabled")
        let enabled = cpu_child
            .property("status")
            .and_then(|s| s.as_str())
            .map(|s| s != "disabled")
            .unwrap_or(true);

        if enabled {
            cpus.push(HwCpuId::from(cpu_id));
        }
    }

    // Sort by CPU ID for consistency
    cpus.sort_unstable();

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
    let disabled =
        |c: &crate::dt::Node<'_>| c.property("status").and_then(|p| p.as_str()) == Some("disabled");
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

/// Call `f(base, size)` for every range the firmware keeps for itself:
/// the FDT memory reservation block and each /reserved-memory child
/// (Linux early_init_fdt_scan_reserved_mem; `no-map` ranges are only
/// reserved, they stay in the linear map)
pub fn for_each_firmware_reserved(mut f: impl FnMut(u64, u64)) {
    let Some(b) = blob() else {
        return;
    };
    let be64 = |o: usize| u64::from_be_bytes(b[o..o + 8].try_into().unwrap_or([0; 8]));
    let mut off = u32::from_be_bytes([b[16], b[17], b[18], b[19]]) as usize;
    while off + 16 <= b.len() {
        let (base, size) = (be64(off), be64(off + 8));
        if base == 0 && size == 0 {
            break;
        }
        f(base, size);
        off += 16;
    }
    let Ok(dt) = DeviceTree::from_fdt(b) else {
        return;
    };
    if let Some(rm) = dt.find_node("/reserved-memory") {
        let cells = rm.cells();
        for c in rm.children() {
            c.regs(cells).for_each(|(base, size)| f(base, size));
        }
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

/// Resolve DT `/chosen/stdout-path` (stripping optional `:options` and
/// following `/aliases` if not starting with `/`) into a preferred console
/// name and options (Linux `of_console_check`).
pub fn extract_stdout_console() -> Option<(&'static str, Option<&'static str>)> {
    let dtb_data = blob()?;
    let dt = DeviceTree::from_fdt(dtb_data).ok()?;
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
    let is_pl011 = node
        .compatible()
        .is_some_and(|c| c.split('\0').any(|s| s == "arm,pl011"))
        || node.name().starts_with("pl011@");
    is_pl011.then_some(("ttyAMA0", opts))
}

/// Extract simple-framebuffer info from DTB
///
/// Looks for nodes with compatible = "simple-framebuffer" and extracts
/// the framebuffer parameters (address, size, width, height, stride, format).
pub fn extract_simple_framebuffer() -> Option<crate::gfx::FramebufferInfo> {
    use crate::gfx::{FramebufferInfo, PixelFormat};

    let dtb_data = blob()?;

    let dt = DeviceTree::from_fdt(dtb_data).ok()?;

    // Find simple-framebuffer node
    let fb_nodes = dt.find_compatible("simple-framebuffer");
    let fb_node = fb_nodes.first()?;

    // Get reg property (address and size)
    let (Some(phys_addr), Some(size)) = fb_node.reg()? else {
        return None;
    };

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
            // Unknown format - try to guess from stride
            if stride == width * 4 {
                PixelFormat::Xrgb8888
            } else if stride == width * 2 {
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
    use crate::mm::numa::{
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

    for child in root.children() {
        let name = child.name();
        if (name == "memory" || name.starts_with("memory@"))
            && let Some(numa_prop) = child.property("numa-node-id")
            && let Some(node_id) = numa_prop.as_u32()
        {
            let node_id = node_id as usize;
            if node_id < MAX_NUMA_NODES {
                found_numa = true;

                // Get memory region from reg property
                if let Some((Some(base), Some(size))) = child.reg() {
                    let start_pfn = base / 4096;
                    let end_pfn = (base + size) / 4096;
                    let pages = size / 4096;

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
                        node.present_pages += pages;
                    }
                }
            }
        }
    }

    // Extract CPU NUMA affinity from /cpus/cpu@N nodes
    if let Some(cpus_node) = dt.find_node("/cpus") {
        for cpu_child in cpus_node.children() {
            let name = cpu_child.name();
            if !name.starts_with("cpu@") && name != "cpu" {
                continue;
            }

            // Check if this is actually a CPU node
            let is_cpu = cpu_child
                .property("device_type")
                .and_then(|p| p.as_str())
                .map(|s| s == "cpu")
                .unwrap_or(name.starts_with("cpu@") || name == "cpu");

            if !is_cpu {
                continue;
            }

            // Its MPIDR affinity, from reg (one or two cells)
            let hwid = match cpu_child.property("reg") {
                Some(reg) if reg.data().len() >= 8 => reg.as_u64().unwrap_or(0),
                Some(reg) => u64::from(reg.as_u32().unwrap_or(0)),
                None => continue,
            };
            let hwid = hwid & super::cpu::MPIDR_HWID_BITMASK;

            // Get numa-node-id if present
            if let Some(numa_prop) = cpu_child.property("numa-node-id")
                && let Some(node_id) = numa_prop.as_u32()
            {
                let node_id = node_id as usize;
                if node_id < MAX_NUMA_NODES {
                    found_numa = true;
                    // By MPIDR affinity: the logical CPU joins at bring-up
                    topology.set_hwid_node(hwid, node_id as u32);

                    // Ensure node exists
                    if topology.nodes[node_id].is_none() {
                        topology.nodes[node_id] = Some(NumaNode::new(node_id as u32));
                        topology.node_online_mask |= 1u64 << node_id;
                    }
                }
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
                    ]) as u8;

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
    /// Translated GIC INTID (`GIC_SPI=0` -> `irq + 32`, `GIC_PPI=1` -> `irq + 16`)
    pub irq: Option<u32>,
    /// Optional `arm,primecell-periphid` override from DT
    pub periphid_override: Option<u32>,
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

        // Decode standard 3-cell ARM GIC interrupt specifier: <type irq flags>
        let irq = node.property("interrupts").and_then(|p| {
            let d = p.data();
            if d.len() < 12 {
                return None;
            }
            let ty = u32::from_be_bytes([d[0], d[1], d[2], d[3]]);
            let num = u32::from_be_bytes([d[4], d[5], d[6], d[7]]);
            match ty {
                0 => num.checked_add(32), // GIC_SPI
                1 => num.checked_add(16), // GIC_PPI
                _ => None,
            }
        });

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
pub fn parse_gic_its_from_dt(dt: &DeviceTree<'_>) -> Option<ItsDtInfo> {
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

    /// Build a minimal valid FDT containing an optional `arm,gic-v3-its` node
    /// and a `pci-host-ecam-generic` node with `msi-map`.
    fn build_its_fdt(with_its: bool) -> alloc::vec::Vec<u8> {
        let mut strings = alloc::vec::Vec::new();
        let mut add_str = |s: &str| -> u32 {
            let off = strings.len() as u32;
            strings.extend_from_slice(s.as_bytes());
            strings.push(0);
            off
        };
        let s_addr = add_str("#address-cells");
        let s_size = add_str("#size-cells");
        let s_compat = add_str("compatible");
        let s_reg = add_str("reg");
        let s_phandle = add_str("phandle");
        let s_msimap = add_str("msi-map");

        let mut st = alloc::vec::Vec::new();
        let push_u32 = |v: &mut alloc::vec::Vec<u8>, x: u32| v.extend_from_slice(&x.to_be_bytes());
        let pad4 = |v: &mut alloc::vec::Vec<u8>| {
            while v.len() % 4 != 0 {
                v.push(0);
            }
        };
        let begin_node = |v: &mut alloc::vec::Vec<u8>, name: &str| {
            push_u32(v, 1);
            v.extend_from_slice(name.as_bytes());
            v.push(0);
            pad4(v);
        };
        let end_node = |v: &mut alloc::vec::Vec<u8>| push_u32(v, 2);
        let prop = |v: &mut alloc::vec::Vec<u8>, name_off: u32, data: &[u8]| {
            push_u32(v, 3);
            push_u32(v, data.len() as u32);
            push_u32(v, name_off);
            v.extend_from_slice(data);
            pad4(v);
        };

        // Root node
        begin_node(&mut st, "");
        prop(&mut st, s_addr, &2u32.to_be_bytes());
        prop(&mut st, s_size, &2u32.to_be_bytes());

        // PCIe host bridge with msi-map = <0 0x8006 0x100 0x2000>
        begin_node(&mut st, "pcie@10000000");
        prop(&mut st, s_compat, b"pci-host-ecam-generic\0");
        let mut mmap = alloc::vec::Vec::new();
        push_u32(&mut mmap, 0);
        push_u32(&mut mmap, 0x8006);
        push_u32(&mut mmap, 0x100);
        push_u32(&mut mmap, 0x2000);
        prop(&mut st, s_msimap, &mmap);
        end_node(&mut st);

        if with_its {
            begin_node(&mut st, "intc@8000000");
            prop(&mut st, s_addr, &2u32.to_be_bytes());
            prop(&mut st, s_size, &2u32.to_be_bytes());
            begin_node(&mut st, "its@8080000");
            prop(&mut st, s_compat, b"arm,gic-v3-its\0");
            prop(&mut st, s_phandle, &0x8006u32.to_be_bytes());
            let mut reg = alloc::vec::Vec::new();
            reg.extend_from_slice(&0x0808_0000u64.to_be_bytes());
            reg.extend_from_slice(&0x0002_0000u64.to_be_bytes());
            prop(&mut st, s_reg, &reg);
            end_node(&mut st);
            end_node(&mut st);
        }

        end_node(&mut st);
        push_u32(&mut st, 9); // FDT_END

        // Header (40 bytes) + empty memrsvmap (16 bytes) + struct + strings
        let off_mem_rsvmap = 40u32;
        let off_dt_struct = off_mem_rsvmap + 16;
        let off_dt_strings = off_dt_struct + st.len() as u32;
        let totalsize = off_dt_strings + strings.len() as u32;

        let mut fdt = alloc::vec::Vec::new();
        push_u32(&mut fdt, 0xd00d_feed);
        push_u32(&mut fdt, totalsize);
        push_u32(&mut fdt, off_dt_struct);
        push_u32(&mut fdt, off_dt_strings);
        push_u32(&mut fdt, off_mem_rsvmap);
        push_u32(&mut fdt, 17); // version
        push_u32(&mut fdt, 16); // last_comp_version
        push_u32(&mut fdt, 0); // boot_cpuid_phys
        push_u32(&mut fdt, strings.len() as u32);
        push_u32(&mut fdt, st.len() as u32);
        fdt.extend_from_slice(&[0u8; 16]); // memrsvmap terminator
        fdt.extend_from_slice(&st);
        fdt.extend_from_slice(&strings);
        fdt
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
}
