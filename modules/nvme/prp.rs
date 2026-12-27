//! NVMe Physical Region Page (PRP1 / PRP2 / PRP-list) builder.
//!
//! Reference: NVM Express Base Specification 2.0, Section 4.1.1;
//! Linux `drivers/nvme/host/pci.c` (`nvme_pci_setup_data_prp`).
//!
//! Rules enforced for 4 KiB controller memory pages (`CC.MPS = 0`):
//! - `PRP1` may have any byte offset within the first 4 KiB page.
//! - Every subsequent page in the transfer MUST be 4 KiB page-aligned (`addr & 0xfff == 0`).
//! - Intermediate segment boundaries MUST be 4 KiB page-aligned (no page gaps).
//! - Transfers fitting in 1 page set `PRP2 = 0`.
//! - Transfers spanning 2 pages set `PRP2` directly to page 2's DMA address.
//! - Transfers spanning `>= 3` pages place remaining page addresses in one or more
//!   4 KiB PRP list pages (`512` `u64` entries per page; when chained across multiple
//!   PRP list pages, entry `511` of each non-last list page points to the next list page).

use hk_mod::abi::PAGE_SIZE;
use hk_mod::dma::DmaRing;

/// NVMe controller page size (`CC.MPS = 0`, 4 KiB).
pub const PRP_PAGE_SIZE: usize = PAGE_SIZE;
/// Offset mask within a 4 KiB PRP page (`0xfff`).
pub const PRP_PAGE_MASK: u64 = (PRP_PAGE_SIZE as u64) - 1;
/// Number of 64-bit PRP entries in one 4 KiB PRP list page (`512`).
pub const PRPS_PER_PAGE: usize = PRP_PAGE_SIZE / 8;

/// Failure modes when constructing PRPs for a scatter-gather DMA segment list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrpError {
    /// Segment list is empty or has a zero-length / zero-address segment.
    InvalidSegment,
    /// Intermediate segment boundary is not 4 KiB page-aligned (PRP cannot represent page gaps).
    PageGap,
    /// DMA address arithmetic overflowed `u64`.
    Overflow,
    /// Caller did not supply enough 4 KiB PRP list pages.
    InsufficientListPages,
}

/// Output of building PRP1 / PRP2 for a single NVMe command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrpBuild {
    pub prp1: u64,
    pub prp2: u64,
    pub total_bytes: usize,
    pub list_pages_used: usize,
}

/// One writable 4 KiB PRP list page (abstracted over `DmaRing<u64>` for host unit tests).
pub trait PrpListPage {
    /// Page-aligned DMA address of this 4 KiB PRP list page.
    fn page_dma_addr(&self) -> u64;
    /// Write entry `idx` (`0..512`) in little-endian wire order.
    fn write_entry(&mut self, idx: usize, dma_le: u64);
    /// Synchronize written entries for device DMA visibility (`dma_wmb`).
    fn sync_for_device(&self);
}

impl PrpListPage for DmaRing<u64> {
    #[inline]
    fn page_dma_addr(&self) -> u64 {
        self.dma_addr().raw()
    }

    #[inline]
    fn write_entry(&mut self, idx: usize, dma_le: u64) {
        self.write(idx, dma_le);
    }

    #[inline]
    fn sync_for_device(&self) {
        DmaRing::sync_for_device(self);
    }
}

/// Coalesce physically contiguous DMA segments in `raw` into `out`.
///
/// Adjacent segments where `prev.addr + prev.len == next.addr` merge into a
/// single segment so contiguous sub-page pieces (e.g. merged 512 B buffer heads
/// in the same frame) do not trigger a false PRP page gap.
///
/// Returns `(coalesced_count, total_bytes)`.
pub fn coalesce_segments(
    raw: &[(u64, usize)],
    out: &mut [(u64, usize)],
) -> Result<(usize, usize), PrpError> {
    if raw.is_empty() || out.len() < raw.len() {
        return Err(PrpError::InvalidSegment);
    }
    let mut count = 0usize;
    let mut total = 0usize;
    for &(addr, len) in raw {
        if addr == 0 || len == 0 {
            return Err(PrpError::InvalidSegment);
        }
        let _end = addr.checked_add(len as u64).ok_or(PrpError::Overflow)?;
        total = total.checked_add(len).ok_or(PrpError::Overflow)?;
        if count > 0 {
            let (prev_addr, prev_len) = out[count - 1];
            if prev_addr.checked_add(prev_len as u64) == Some(addr) {
                out[count - 1].1 = prev_len.checked_add(len).ok_or(PrpError::Overflow)?;
                continue;
            }
        }
        out[count] = (addr, len);
        count += 1;
    }
    Ok((count, total))
}

/// Number of 4 KiB PRP list pages needed for `rem_pages` remaining pages after `PRP1`.
#[inline]
pub const fn prp_list_pages_needed(rem_pages: usize) -> usize {
    if rem_pages <= 1 {
        0
    } else if rem_pages <= PRPS_PER_PAGE {
        1
    } else {
        1 + (rem_pages - PRPS_PER_PAGE).div_ceil(PRPS_PER_PAGE - 1)
    }
}

/// Validate PRP alignment on coalesced segments and compute `(total_bytes, rem_pages)`.
pub fn validate_prp_segments(segs: &[(u64, usize)]) -> Result<(usize, usize), PrpError> {
    if segs.is_empty() {
        return Err(PrpError::InvalidSegment);
    }
    let mut total = 0usize;
    for (i, &(addr, len)) in segs.iter().enumerate() {
        if addr == 0 || len == 0 {
            return Err(PrpError::InvalidSegment);
        }
        if i > 0 && (addr & PRP_PAGE_MASK) != 0 {
            return Err(PrpError::PageGap);
        }
        let end = addr.checked_add(len as u64).ok_or(PrpError::Overflow)?;
        if i + 1 < segs.len() && (end & PRP_PAGE_MASK) != 0 {
            return Err(PrpError::PageGap);
        }
        total = total.checked_add(len).ok_or(PrpError::Overflow)?;
    }

    let first_off = (segs[0].0 & PRP_PAGE_MASK) as usize;
    let first_cap = PRP_PAGE_SIZE - first_off;
    let rem_bytes = total.saturating_sub(first_cap);
    let rem_pages = rem_bytes.div_ceil(PRP_PAGE_SIZE);
    Ok((total, rem_pages))
}

/// Build `PRP1`, `PRP2`, and any required PRP list pages for coalesced DMA segments.
///
/// `list_pages` must contain at least `prp_list_pages_needed(rem_pages)` 4 KiB
/// page-aligned entries (`0` for 1- or 2-page transfers).
pub fn build_prp<P: PrpListPage>(
    segs: &[(u64, usize)],
    list_pages: &mut [P],
) -> Result<PrpBuild, PrpError> {
    let (total_bytes, rem_pages) = validate_prp_segments(segs)?;
    let prp1 = segs[0].0;

    if rem_pages == 0 {
        return Ok(PrpBuild {
            prp1,
            prp2: 0,
            total_bytes,
            list_pages_used: 0,
        });
    }

    let needed = prp_list_pages_needed(rem_pages);
    if list_pages.len() < needed {
        return Err(PrpError::InsufficientListPages);
    }
    for lp in list_pages.iter().take(needed) {
        let dma = lp.page_dma_addr();
        if dma == 0 || (dma & PRP_PAGE_MASK) != 0 {
            return Err(PrpError::InvalidSegment);
        }
    }

    let mut iter = RemainingPages::new(segs);

    if rem_pages == 1 {
        let page2 = iter.next().ok_or(PrpError::InvalidSegment)?;
        return Ok(PrpBuild {
            prp1,
            prp2: page2,
            total_bytes,
            list_pages_used: 0,
        });
    }

    let prp2 = list_pages[0].page_dma_addr();
    let mut page_idx = 0usize;
    let mut entry_idx = 0usize;
    let mut left = rem_pages;

    for page_dma in iter {
        // When on the last slot of a list page and more than one data page remains,
        // chain to the next PRP list page per NVMe Base Spec Section 4.1.1.
        if entry_idx == PRPS_PER_PAGE - 1 && left > 1 {
            let next_list_dma = list_pages[page_idx + 1].page_dma_addr();
            list_pages[page_idx].write_entry(entry_idx, next_list_dma.to_le());
            list_pages[page_idx].sync_for_device();
            page_idx += 1;
            entry_idx = 0;
        }
        list_pages[page_idx].write_entry(entry_idx, page_dma.to_le());
        entry_idx += 1;
        left -= 1;
    }

    debug_assert_eq!(left, 0);
    debug_assert_eq!(page_idx + 1, needed);
    list_pages[page_idx].sync_for_device();

    Ok(PrpBuild {
        prp1,
        prp2,
        total_bytes,
        list_pages_used: needed,
    })
}

/// Iterator yielding every page-aligned DMA address after `PRP1` for validated segments.
struct RemainingPages<'a> {
    segs: &'a [(u64, usize)],
    seg_idx: usize,
    cur_addr: u64,
    cur_rem: usize,
}

impl<'a> RemainingPages<'a> {
    fn new(segs: &'a [(u64, usize)]) -> Self {
        let (addr0, len0) = segs[0];
        let off0 = (addr0 & PRP_PAGE_MASK) as usize;
        let first_take = len0.min(PRP_PAGE_SIZE - off0);
        let rem0 = len0 - first_take;
        if rem0 > 0 {
            Self {
                segs,
                seg_idx: 0,
                cur_addr: addr0 + (first_take as u64),
                cur_rem: rem0,
            }
        } else if segs.len() > 1 {
            Self {
                segs,
                seg_idx: 1,
                cur_addr: segs[1].0,
                cur_rem: segs[1].1,
            }
        } else {
            Self {
                segs,
                seg_idx: segs.len(),
                cur_addr: 0,
                cur_rem: 0,
            }
        }
    }
}

impl Iterator for RemainingPages<'_> {
    type Item = u64;

    fn next(&mut self) -> Option<Self::Item> {
        if self.seg_idx >= self.segs.len() || self.cur_rem == 0 {
            return None;
        }
        let page = self.cur_addr;
        let take = self.cur_rem.min(PRP_PAGE_SIZE);
        self.cur_rem -= take;
        if self.cur_rem > 0 {
            self.cur_addr += PRP_PAGE_SIZE as u64;
        } else {
            self.seg_idx += 1;
            if self.seg_idx < self.segs.len() {
                self.cur_addr = self.segs[self.seg_idx].0;
                self.cur_rem = self.segs[self.seg_idx].1;
            }
        }
        Some(page)
    }
}
