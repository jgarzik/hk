//! Device tree parsing and management
//!
//! This module provides Flattened Device Tree (FDT) parsing
//! and a device registry for hardware discovery.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

#[cfg(test)]
pub mod builder;
pub mod registry;

use registry::{DeviceInfo, DeviceRegistry};

/// FDT magic number
const FDT_MAGIC: u32 = 0xd00dfeed;

/// FDT structure block tokens
const FDT_BEGIN_NODE: u32 = 0x00000001;
const FDT_END_NODE: u32 = 0x00000002;
const FDT_PROP: u32 = 0x00000003;
const FDT_NOP: u32 = 0x00000004;
const FDT_END: u32 = 0x00000009;

/// Deepest node visited (Linux FDT_MAX_DEPTH): nodes at depth
/// `FDT_MAX_DEPTH - 1` and below are skipped, as Linux
/// unflatten_dt_nodes does, so the recursive walks stay bounded however
/// deep a blob nests
const FDT_MAX_DEPTH: usize = 64;

/// Error types for FDT parsing
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DtError {
    /// Invalid magic number
    BadMagic,
    /// Invalid version
    BadVersion,
    /// Data is truncated
    Truncated,
    /// Invalid structure
    InvalidStructure,
    /// Invalid string reference
    InvalidString,
}

/// Parsed device tree - contains metadata for parsing
#[derive(Clone, Copy)]
struct FdtInfo {
    struct_offset: usize,
    struct_size: usize,
    strings_offset: usize,
}

/// Parsed device tree
pub struct DeviceTree<'a> {
    data: &'a [u8],
    info: FdtInfo,
}

impl<'a> DeviceTree<'a> {
    /// Parse a Flattened Device Tree blob
    pub fn from_fdt(data: &'a [u8]) -> Result<Self, DtError> {
        if data.len() < 40 {
            return Err(DtError::Truncated);
        }

        // Parse header (big-endian)
        let magic = read_be32(data, 0);
        if magic != FDT_MAGIC {
            return Err(DtError::BadMagic);
        }

        let totalsize = read_be32(data, 4) as usize;
        if data.len() < totalsize {
            return Err(DtError::Truncated);
        }

        let struct_offset = read_be32(data, 8) as usize;
        let strings_offset = read_be32(data, 12) as usize;
        let version = read_be32(data, 20);
        let struct_size = read_be32(data, 36) as usize;

        // We support version 17 (the common one)
        if version < 17 {
            return Err(DtError::BadVersion);
        }

        // The struct and strings regions must lie within the blob, so
        // every later offset the parser derives from them is in bounds
        let struct_end = struct_offset
            .checked_add(struct_size)
            .ok_or(DtError::Truncated)?;
        if struct_end > totalsize || strings_offset > totalsize {
            return Err(DtError::Truncated);
        }

        let info = FdtInfo {
            struct_offset,
            struct_size,
            strings_offset,
        };

        Ok(Self { data, info })
    }

    /// Get the root node
    pub fn root(&self) -> Option<Node<'a>> {
        let mut offset = self.info.struct_offset;

        // Skip any NOPs at the start
        while offset < self.info.struct_offset + self.info.struct_size {
            let token = read_be32(self.data, offset);
            if token == FDT_NOP {
                offset += 4;
                continue;
            }
            if token == FDT_BEGIN_NODE {
                return Some(Node {
                    data: self.data,
                    info: self.info,
                    offset,
                    depth: 0,
                });
            }
            break;
        }
        None
    }

    /// Find a node by path (e.g., "/serial@3f8")
    pub fn find_node(&self, path: &str) -> Option<Node<'a>> {
        if path.is_empty() || path == "/" {
            return self.root();
        }

        let path = path.strip_prefix('/').unwrap_or(path);
        let mut current = self.root()?;

        for component in path.split('/') {
            if component.is_empty() {
                continue;
            }
            current = current.children().find(|child| {
                let name = child.name();
                name == component || name.split('@').next() == Some(component)
            })?;
        }

        Some(current)
    }

    /// Find all nodes with a given compatible string
    pub fn find_compatible(&self, compatible: &str) -> Vec<Node<'a>> {
        let mut result = Vec::new();
        if let Some(root) = self.root() {
            find_compatible_recursive(&root, compatible, &mut result);
        }
        result
    }

    /// The nodes above `node`, from the root to its parent
    fn ancestors(&self, node: &Node<'a>) -> Vec<Node<'a>> {
        let mut path = Vec::new();
        let mut cur = self.root();
        while let Some(n) = cur.filter(|n| n.offset < node.offset) {
            path.push(n);
            // Nodes lie in address order, each child past the one before
            cur = n.children().take_while(|c| c.offset <= node.offset).last();
        }
        path
    }

    /// Every (address, size) of `node`'s `reg` as the CPU sees it: the
    /// cells of its parent, translated through the `ranges` of every bus
    /// above it (Linux of_address_to_resource). A range some bus does not
    /// map is left out (Linux OF_BAD_ADDR)
    pub fn reg_ranges(&self, node: &Node<'a>) -> Vec<(u64, u64)> {
        let path = self.ancestors(node);
        let Some(parent) = path.last() else {
            return Vec::new();
        };
        let translate = |addr| {
            path.windows(2)
                .rev()
                .try_fold(addr, |a, w| w[1].bus_to_parent(a, w[0].cells().0))
        };
        node.regs(parent.cells())
            .filter_map(|(addr, size)| Some((translate(addr)?, size)))
            .collect()
    }

    /// The phandle of `node`'s interrupt parent: its own
    /// `interrupt-parent`, else the nearest one above (Linux
    /// of_irq_find_parent)
    pub fn interrupt_parent(&self, node: &Node<'a>) -> Option<u32> {
        let mut path = self.ancestors(node);
        path.push(*node);
        path.iter()
            .rev()
            .find_map(|n| n.property("interrupt-parent"))
            .and_then(|p| p.as_u32())
    }

    /// Get the chosen/stdout-path property
    pub fn chosen_stdout_path(&self) -> Option<&'a str> {
        let chosen = self.find_node("/chosen")?;
        let prop = chosen.property("stdout-path")?;
        prop.as_str()
    }

    /// Build a device registry from this device tree
    pub fn build_registry(&self) -> DeviceRegistry {
        let mut registry = DeviceRegistry::default();

        if let Some(root) = self.root() {
            build_registry_recursive(&root, String::new(), &mut registry);
        }

        registry
    }
}

fn find_compatible_recursive<'a>(node: &Node<'a>, compatible: &str, result: &mut Vec<Node<'a>>) {
    if let Some(compat) = node.compatible() {
        // Compatible can have multiple null-separated strings
        for c in compat.split('\0') {
            if c == compatible {
                result.push(*node);
                break;
            }
        }
    }

    for child in node.children() {
        find_compatible_recursive(&child, compatible, result);
    }
}

fn build_registry_recursive(node: &Node<'_>, path: String, registry: &mut DeviceRegistry) {
    let name = node.name();
    let node_path = if path.is_empty() || path == "/" {
        format!("/{}", name)
    } else {
        format!("{}/{}", path, name)
    };

    // Only add nodes that have a compatible property
    if let Some(compatible) = node.compatible() {
        // Take the first compatible string
        let compat = compatible.split('\0').next().unwrap_or("");

        let (base_addr, size) = node.reg().unwrap_or((None, None));
        let interrupts = node.interrupts();
        let clock_frequency = node.clock_frequency();

        let info = DeviceInfo {
            name: String::from(name),
            compatible: String::from(compat),
            base_addr,
            size,
            interrupts,
            clock_frequency,
        };

        registry.add(node_path.clone(), info);
    }

    // Recurse into children
    let child_path = if name.is_empty() {
        String::new()
    } else {
        node_path
    };
    for child in node.children() {
        build_registry_recursive(&child, child_path.clone(), registry);
    }
}

/// A node in the device tree
#[derive(Clone, Copy)]
pub struct Node<'a> {
    data: &'a [u8],
    info: FdtInfo,
    offset: usize,
    depth: usize,
}

impl<'a> Node<'a> {
    /// Get the node name
    pub fn name(&self) -> &'a str {
        // Skip the FDT_BEGIN_NODE token
        let name_start = self.offset + 4;

        // Find null terminator
        let mut name_end = name_start;
        while name_end < self.data.len() && self.data[name_end] != 0 {
            name_end += 1;
        }

        core::str::from_utf8(&self.data[name_start..name_end]).unwrap_or("")
    }

    /// Get a property by name
    pub fn property(&self, name: &str) -> Option<Property<'a>> {
        self.properties().find(|prop| prop.name() == name)
    }

    /// Get the compatible property
    pub fn compatible(&self) -> Option<&'a str> {
        self.property("compatible")?.as_str()
    }

    /// Get the reg property (base_addr, size)
    pub fn reg(&self) -> Option<(Option<u64>, Option<u64>)> {
        let prop = self.property("reg")?;
        let data = prop.data();

        if data.len() >= 8 {
            // Assuming #address-cells = 2, #size-cells = 2
            let addr = Some(read_be64(data, 0));
            let size = if data.len() >= 16 {
                Some(read_be64(data, 8))
            } else if data.len() >= 12 {
                Some(u64::from(read_be32(data, 8)))
            } else {
                None
            };
            Some((addr, size))
        } else if data.len() >= 4 {
            // Simple case: 32-bit address only
            Some((Some(u64::from(read_be32(data, 0))), None))
        } else {
            None
        }
    }

    /// `#address-cells` and `#size-cells` this node gives its children
    /// (defaults 2 and 1, devicetree spec 2.3.5)
    pub fn cells(&self) -> (usize, usize) {
        let get = |n, d| {
            self.property(n)
                .and_then(|p| p.as_u32())
                .map_or(d, |v| v as usize)
        };
        (get("#address-cells", 2), get("#size-cells", 1))
    }

    /// Bus address `addr` of this bus's children in its parent's address
    /// space, whose addresses take `pac` cells (Linux of_translate_one):
    /// unchanged through an empty `ranges`, None without a mapping
    fn bus_to_parent(&self, addr: u64, pac: usize) -> Option<u64> {
        let data = self.property("ranges")?.data();
        if data.is_empty() {
            return Some(addr);
        }
        let (ac, sc) = self.cells();
        if ![ac, pac, sc].iter().all(|c| (1..=2).contains(c)) {
            return None;
        }
        data.chunks_exact((ac + pac + sc) * 4).find_map(|r| {
            let off = addr.checked_sub(read_cells(r, 0, ac))?;
            let size = read_cells(r, (ac + pac) * 4, sc);
            (off < size).then(|| read_cells(r, ac * 4, pac).checked_add(off))?
        })
    }

    /// `status` is "okay", or absent (Linux of_device_is_available)
    pub fn is_available(&self) -> bool {
        self.property("status")
            .is_none_or(|p| matches!(p.as_str(), Some("okay" | "ok")))
    }

    /// `status` is "fail" or "fail-..." (Linux __of_device_is_fail)
    pub fn is_failed(&self) -> bool {
        self.property("status")
            .and_then(|p| p.as_str())
            .is_some_and(|s| s == "fail" || s.starts_with("fail-"))
    }

    /// Interrupt specifier `n` of `interrupts`, each `cells` cells
    pub fn interrupt(&self, n: usize, cells: usize) -> Option<Vec<u32>> {
        let data = self.property("interrupts")?.data();
        let spec = data.chunks_exact(cells.checked_mul(4)?.max(4)).nth(n)?;
        Some((0..cells).map(|c| read_be32(spec, c * 4)).collect())
    }

    /// Every (address, size) pair of `reg`, with the parent's cell counts
    /// (addresses take 1 or 2, sizes 0 to 2: CPU ids have none)
    pub fn regs(&self, cells: (usize, usize)) -> impl Iterator<Item = (u64, u64)> + 'a {
        let (ac, sc) = cells;
        let data = self.property("reg").map_or(&[][..], |p| p.data());
        let step = (ac + sc) * 4;
        let ok = (1..=2).contains(&ac) && sc <= 2;
        let n = if ok { data.len() / step } else { 0 };
        (0..n).map(move |i| {
            let at = i * step;
            (read_cells(data, at, ac), read_cells(data, at + ac * 4, sc))
        })
    }

    /// Get the interrupts property
    pub fn interrupts(&self) -> Option<Vec<u32>> {
        let prop = self.property("interrupts")?;
        let data = prop.data();

        let count = data.len() / 4;
        let mut result = Vec::with_capacity(count);

        for i in 0..count {
            result.push(read_be32(data, i * 4));
        }

        if result.is_empty() {
            None
        } else {
            Some(result)
        }
    }

    /// Get the clock-frequency property
    pub fn clock_frequency(&self) -> Option<u32> {
        let prop = self.property("clock-frequency")?;
        let data = prop.data();
        (data.len() >= 4).then(|| read_be32(data, 0))
    }

    /// Iterate over properties of this node
    pub fn properties(&self) -> PropertyIter<'a> {
        // Skip BEGIN_NODE token and name (including null terminator and padding)
        let name_start = self.offset + 4;
        let mut name_end = name_start;
        while name_end < self.data.len() && self.data[name_end] != 0 {
            name_end += 1;
        }
        // Skip null terminator and align to 4 bytes
        let props_start = align4(name_end + 1);

        PropertyIter {
            data: self.data,
            info: self.info,
            offset: props_start,
        }
    }

    /// Iterate over children of this node
    pub fn children(&self) -> ChildIter<'a> {
        // Skip BEGIN_NODE token and name
        let name_start = self.offset + 4;
        let mut name_end = name_start;
        while name_end < self.data.len() && self.data[name_end] != 0 {
            name_end += 1;
        }
        let mut offset = align4(name_end + 1);

        // Skip properties
        while offset < self.info.struct_offset + self.info.struct_size {
            let token = read_be32(self.data, offset);
            match token {
                FDT_PROP => {
                    let len = read_be32(self.data, offset + 4) as usize;
                    offset = align4(offset + 12 + len);
                }
                FDT_NOP => {
                    offset += 4;
                }
                _ => break,
            }
        }

        ChildIter {
            data: self.data,
            info: self.info,
            offset,
            depth: self.depth + 1,
        }
    }
}

/// A property in a device tree node
#[derive(Clone, Copy)]
pub struct Property<'a> {
    data: &'a [u8],
    info: FdtInfo,
    offset: usize,
}

impl<'a> Property<'a> {
    /// Get the property name
    pub fn name(&self) -> &'a str {
        let name_offset = read_be32(self.data, self.offset + 8);
        let start = self.info.strings_offset + name_offset as usize;
        if start >= self.data.len() {
            return "";
        }

        // Find null terminator
        let mut end = start;
        while end < self.data.len() && self.data[end] != 0 {
            end += 1;
        }

        core::str::from_utf8(&self.data[start..end]).unwrap_or("")
    }

    /// Get the property data
    pub fn data(&self) -> &'a [u8] {
        let len = read_be32(self.data, self.offset + 4) as usize;
        let data_start = self.offset + 12;
        self.data
            .get(data_start..)
            .and_then(|s| s.get(..len))
            .unwrap_or(&[])
    }

    /// Try to interpret as a string
    pub fn as_str(&self) -> Option<&'a str> {
        let data = self.data();
        // Remove trailing null if present
        let data = if data.last() == Some(&0) {
            &data[..data.len() - 1]
        } else {
            data
        };
        core::str::from_utf8(data).ok()
    }

    /// Try to interpret as a u32
    pub fn as_u32(&self) -> Option<u32> {
        let data = self.data();
        (data.len() >= 4).then(|| read_be32(data, 0))
    }

    /// Try to interpret as a u64
    pub fn as_u64(&self) -> Option<u64> {
        let data = self.data();
        (data.len() >= 8).then(|| read_be64(data, 0))
    }
}

/// Iterator over properties
pub struct PropertyIter<'a> {
    data: &'a [u8],
    info: FdtInfo,
    offset: usize,
}

impl<'a> Iterator for PropertyIter<'a> {
    type Item = Property<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.offset >= self.info.struct_offset + self.info.struct_size {
                return None;
            }

            let token = read_be32(self.data, self.offset);
            match token {
                FDT_PROP => {
                    let prop = Property {
                        data: self.data,
                        info: self.info,
                        offset: self.offset,
                    };
                    let len = read_be32(self.data, self.offset + 4) as usize;
                    self.offset = align4(self.offset + 12 + len);
                    return Some(prop);
                }
                FDT_NOP => {
                    self.offset += 4;
                }
                _ => return None,
            }
        }
    }
}

/// Iterator over child nodes
pub struct ChildIter<'a> {
    data: &'a [u8],
    info: FdtInfo,
    offset: usize,
    depth: usize,
}

impl<'a> Iterator for ChildIter<'a> {
    type Item = Node<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.depth >= FDT_MAX_DEPTH - 1 {
            return None;
        }
        loop {
            if self.offset >= self.info.struct_offset + self.info.struct_size {
                return None;
            }

            let token = read_be32(self.data, self.offset);
            match token {
                FDT_BEGIN_NODE => {
                    let node = Node {
                        data: self.data,
                        info: self.info,
                        offset: self.offset,
                        depth: self.depth,
                    };
                    // Advance past this node entirely
                    self.offset = skip_node(self.data, &self.info, self.offset);
                    return Some(node);
                }
                FDT_NOP => {
                    self.offset += 4;
                }
                FDT_END_NODE | FDT_END => {
                    return None;
                }
                _ => {
                    // Unexpected token
                    return None;
                }
            }
        }
    }
}

/// Skip over an entire node (including all children)
fn skip_node(data: &[u8], info: &FdtInfo, mut offset: usize) -> usize {
    // Skip BEGIN_NODE token
    offset += 4;

    // Skip name
    while offset < data.len() && data[offset] != 0 {
        offset += 1;
    }
    offset = align4(offset + 1);

    let mut depth = 1;
    while depth > 0 && offset < info.struct_offset + info.struct_size {
        let token = read_be32(data, offset);
        match token {
            FDT_BEGIN_NODE => {
                depth += 1;
                offset += 4;
                // Skip name
                while offset < data.len() && data[offset] != 0 {
                    offset += 1;
                }
                offset = align4(offset + 1);
            }
            FDT_END_NODE => {
                depth -= 1;
                offset += 4;
            }
            FDT_PROP => {
                let len = read_be32(data, offset + 4) as usize;
                offset = align4(offset + 12 + len);
            }
            FDT_NOP => {
                offset += 4;
            }
            FDT_END => {
                break;
            }
            _ => {
                offset += 4;
            }
        }
    }
    offset
}

/// A big-endian number of up to 2 cells at `offset`; 0 for none
fn read_cells(data: &[u8], offset: usize, cells: usize) -> u64 {
    match cells {
        0 => 0,
        1 => u64::from(read_be32(data, offset)),
        _ => read_be64(data, offset),
    }
}

/// Read a big-endian u32; FDT_END (a terminator) when out of range, so a
/// walk over a truncated or malformed blob ends instead of panicking
fn read_be32(data: &[u8], offset: usize) -> u32 {
    match data.get(offset..).and_then(|s| s.get(..4)) {
        Some(b) => u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
        None => FDT_END,
    }
}

/// Read a big-endian u64; 0 when out of range
fn read_be64(data: &[u8], offset: usize) -> u64 {
    match data.get(offset..).and_then(|s| s.get(..8)) {
        Some(b) => u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
        None => 0,
    }
}

/// Align to 4-byte boundary (saturating, so a malformed length cannot
/// wrap the offset)
fn align4(n: usize) -> usize {
    n.saturating_add(3) & !3
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A valid 40-byte header with the given fields (big-endian)
    fn header(totalsize: u32, struct_off: u32, strings_off: u32, struct_size: u32) -> [u8; 64] {
        let mut h = [0u8; 64];
        h[0..4].copy_from_slice(&FDT_MAGIC.to_be_bytes());
        h[4..8].copy_from_slice(&totalsize.to_be_bytes());
        h[8..12].copy_from_slice(&struct_off.to_be_bytes());
        h[12..16].copy_from_slice(&strings_off.to_be_bytes());
        h[20..24].copy_from_slice(&17u32.to_be_bytes()); // version
        h[36..40].copy_from_slice(&struct_size.to_be_bytes());
        h
    }

    #[test]
    fn rejects_malformed_without_panic() {
        // Too short
        assert!(matches!(
            DeviceTree::from_fdt(&[0u8; 8]),
            Err(DtError::Truncated)
        ));
        // Bad magic
        assert!(matches!(
            DeviceTree::from_fdt(&[0xffu8; 64]),
            Err(DtError::BadMagic)
        ));
        // totalsize beyond the buffer
        let h = header(1 << 20, 40, 48, 8);
        assert!(matches!(DeviceTree::from_fdt(&h), Err(DtError::Truncated)));
        // struct region past the end (offset + size wraps/overflows)
        let h = header(64, 40, 48, u32::MAX);
        assert!(matches!(DeviceTree::from_fdt(&h), Err(DtError::Truncated)));
        // strings offset past the end
        let h = header(64, 40, 1000, 8);
        assert!(matches!(DeviceTree::from_fdt(&h), Err(DtError::Truncated)));
    }

    /// `reg` is read with the parent's cells and translated through every
    /// bus above it; a bus with no mapping hides its children
    #[test]
    fn reg_is_translated() {
        let blob = builder::Fdt::new()
            .begin("")
            .cells("#address-cells", &[2])
            .cells("#size-cells", &[2])
            .begin("soc")
            .cells("#address-cells", &[1])
            .cells("#size-cells", &[1])
            .cells("ranges", &[0x1000, 0x8, 0, 0x2000])
            .begin("dev@1000")
            .str("compatible", "x,dev")
            .cells("reg", &[0x1800, 0x100, 0x9000, 0x100])
            .begin("sub@0")
            .str("compatible", "x,sub")
            .cells("#address-cells", &[1])
            .end()
            .end()
            .end()
            .begin("flat")
            .cells("#address-cells", &[2])
            .cells("#size-cells", &[1])
            .prop("ranges", &[])
            .begin("dev@2")
            .str("compatible", "x,flat")
            .cells("reg", &[0x1, 0x2, 0x3])
            .end()
            .end()
            .begin("i2c")
            .cells("#address-cells", &[1])
            .cells("#size-cells", &[1])
            .begin("dev@3")
            .str("compatible", "x,hidden")
            .cells("reg", &[0x3, 0x1])
            .end()
            .end()
            .end()
            .build();
        let dt = DeviceTree::from_fdt(&blob).unwrap();
        let reg = |c| dt.reg_ranges(&dt.find_compatible(c)[0]);
        // 0x9000 is past the bus's window
        assert_eq!(reg("x,dev"), [(0x8_0000_0800, 0x100)]);
        assert_eq!(reg("x,flat"), [(0x1_0000_0002, 3)]);
        assert!(reg("x,hidden").is_empty());
        assert!(reg("x,sub").is_empty());
        assert!(dt.reg_ranges(&dt.root().unwrap()).is_empty());
    }

    #[test]
    fn interrupts() {
        let blob = builder::Fdt::new()
            .begin("")
            .cells("interrupt-parent", &[1])
            .begin("a")
            .cells("interrupts", &[0, 5, 4, 1, 14, 8])
            .end()
            .begin("b")
            .cells("interrupt-parent", &[2])
            .begin("c")
            .end()
            .end()
            .end()
            .build();
        let dt = DeviceTree::from_fdt(&blob).unwrap();
        let a = dt.find_node("/a").unwrap();
        assert_eq!(dt.interrupt_parent(&a), Some(1));
        assert_eq!(a.interrupt(0, 3), Some(alloc::vec![0, 5, 4]));
        assert_eq!(a.interrupt(1, 3), Some(alloc::vec![1, 14, 8]));
        assert_eq!(a.interrupt(2, 3), None);
        let c = dt.find_node("/b/c").unwrap();
        assert_eq!(dt.interrupt_parent(&c), Some(2));
        assert_eq!(c.interrupt(0, 3), None);
    }

    #[test]
    fn status() {
        let blob = builder::Fdt::new()
            .begin("")
            .begin("a")
            .end()
            .begin("b")
            .str("status", "okay")
            .end()
            .begin("c")
            .str("status", "disabled")
            .end()
            .begin("d")
            .str("status", "fail-sss")
            .end()
            .end()
            .build();
        let dt = DeviceTree::from_fdt(&blob).unwrap();
        let of = |p| {
            let n = dt.find_node(p).unwrap();
            (n.is_available(), n.is_failed())
        };
        assert_eq!(of("/a"), (true, false));
        assert_eq!(of("/b"), (true, false));
        assert_eq!(of("/c"), (false, false));
        assert_eq!(of("/d"), (false, true));
    }

    /// Levels below `n` reachable through children()
    fn below(n: &Node<'_>) -> usize {
        n.children().map(|c| 1 + below(&c)).max().unwrap_or(0)
    }

    #[test]
    fn depth_is_capped() {
        // root plus 200 nested nodes named "n"
        let mut s = alloc::vec::Vec::new();
        for _ in 0..201 {
            s.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
            s.extend_from_slice(b"n\0\0\0");
        }
        for _ in 0..201 {
            s.extend_from_slice(&FDT_END_NODE.to_be_bytes());
        }
        s.extend_from_slice(&FDT_END.to_be_bytes());
        let end = (64 + s.len()) as u32;
        let mut blob = header(end, 64, end, s.len() as u32).to_vec();
        blob.extend_from_slice(&s);
        let dt = DeviceTree::from_fdt(&blob).unwrap();
        let root = dt.root().unwrap();
        assert_eq!(below(&root), FDT_MAX_DEPTH - 2);
        assert!(dt.find_compatible("x").is_empty());
        dt.build_registry();
    }

    #[test]
    fn readers_are_bounds_checked() {
        let d = [0u8; 4];
        assert_eq!(read_be32(&d, 8), FDT_END);
        assert_eq!(read_be32(&d, usize::MAX), FDT_END);
        assert_eq!(read_be64(&d, 2), 0);
        assert_eq!(align4(usize::MAX), usize::MAX & !3);
    }
}
