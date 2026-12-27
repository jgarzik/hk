//! Flattened device trees for unit tests (Linux libfdt's fdt_sw)

use alloc::vec::Vec;

use super::fdt::{FDT_BEGIN_NODE, FDT_END, FDT_END_NODE, FDT_MAGIC, FDT_PROP};

/// A tree under construction: nodes open with `begin` and close with
/// `end`, properties before child nodes
#[derive(Default)]
pub struct Fdt {
    /// Memory reservation block entries
    rsv: Vec<u8>,
    st: Vec<u8>,
    strings: Vec<u8>,
}

impl Fdt {
    pub fn new() -> Self {
        Self::default()
    }

    fn push(&mut self, v: u32) {
        self.st.extend_from_slice(&v.to_be_bytes());
    }

    fn pad(&mut self) {
        self.st.resize(self.st.len().next_multiple_of(4), 0);
    }

    /// A `/memreserve/` entry
    pub fn memreserve(mut self, base: u64, size: u64) -> Self {
        self.rsv.extend_from_slice(&base.to_be_bytes());
        self.rsv.extend_from_slice(&size.to_be_bytes());
        self
    }

    pub fn begin(mut self, name: &str) -> Self {
        self.push(FDT_BEGIN_NODE);
        self.st.extend_from_slice(name.as_bytes());
        self.st.push(0);
        self.pad();
        self
    }

    pub fn end(mut self) -> Self {
        self.push(FDT_END_NODE);
        self
    }

    pub fn prop(mut self, name: &str, data: &[u8]) -> Self {
        let off = self.strings.len() as u32;
        self.strings.extend_from_slice(name.as_bytes());
        self.strings.push(0);
        self.push(FDT_PROP);
        self.push(data.len() as u32);
        self.push(off);
        self.st.extend_from_slice(data);
        self.pad();
        self
    }

    pub fn str(self, name: &str, val: &str) -> Self {
        let mut v = val.as_bytes().to_vec();
        v.push(0);
        self.prop(name, &v)
    }

    pub fn cells(self, name: &str, cells: &[u32]) -> Self {
        let v: Vec<u8> = cells.iter().flat_map(|c| c.to_be_bytes()).collect();
        self.prop(name, &v)
    }

    /// The blob: header, reservation block, structure, strings
    pub fn build(mut self) -> Vec<u8> {
        const HEADER: usize = 40;
        self.push(FDT_END);
        self.rsv.extend_from_slice(&[0; 16]);
        let st = HEADER + self.rsv.len();
        let strings = st + self.st.len();
        let total = strings + self.strings.len();
        let header = [
            FDT_MAGIC,
            total as u32,
            st as u32,
            strings as u32,
            HEADER as u32,
            17, // version
            16, // last compatible version
            0,  // boot_cpuid_phys
            self.strings.len() as u32,
            self.st.len() as u32,
        ];
        let mut out: Vec<u8> = header.iter().flat_map(|w| w.to_be_bytes()).collect();
        out.extend_from_slice(&self.rsv);
        out.extend_from_slice(&self.st);
        out.extend_from_slice(&self.strings);
        out
    }
}
