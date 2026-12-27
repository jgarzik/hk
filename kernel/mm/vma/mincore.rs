//! mincore (Linux mm/mincore.c)
//!
//! One byte per page says whether the page is in core: mapped, or in a
//! cache from where mapping it needs no page-in. A page with no entry
//! in the tables is looked up in its file's page cache, and a swap
//! entry's page in the swap cache. The range is done in chunks of at
//! most one VMA, each copied out with the mm lock dropped.

extern crate alloc;

use super::Vma;
use crate::mm::cache::filemap;
use crate::mm::pgtable::PgTables;
use crate::mm::reclaim::swap::swap_entry::SwapEntry;
use crate::mm::reclaim::swap::swap_state;
use crate::mm::{PAGE_SIZE, offset_in_page};
use crate::uaccess::{UserPtr, access_ok};
use crate::util::error::{KernelError, KernelResult};

/// mincore(2): one byte per page of [addr, addr + length) goes to
/// `vec`, bit 0 set if the page is in core. An unaligned start is
/// EINVAL, a range outside user space ENOMEM, a `vec` outside it
/// EFAULT. A hole stops it with ENOMEM, the chunks before it already
/// copied.
pub fn sys_mincore(addr: u64, length: u64, vec: UserPtr<u8>) -> KernelResult<()> {
    if offset_in_page(addr) != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if !access_ok(addr, length as usize) {
        return Err(KernelError::OutOfMemory);
    }
    // No overflow: the range is inside user space
    let pages = length.div_ceil(PAGE_SIZE);
    if !access_ok(vec.addr(), pages as usize) {
        return Err(KernelError::BadAddress);
    }
    let mm = crate::task::current::current()
        .mm()
        .ok_or(KernelError::OutOfMemory)?;
    let (mut addr, mut pages, mut vec) = (addr, pages, vec.addr());
    let mut buf = alloc::vec![0u8; PAGE_SIZE as usize];
    while pages > 0 {
        let n = do_mincore(&mm, addr, pages.min(PAGE_SIZE), &mut buf)?;
        crate::uaccess::copy_to_user(vec, &buf[..n])?;
        pages -= n as u64;
        vec += n as u64;
        addr += n as u64 * PAGE_SIZE;
    }
    Ok(())
}

/// Residency of up to `pages` pages from `addr`, within the VMA holding
/// it (Linux do_mincore), into `buf`: the number of pages done; ENOMEM
/// if `addr` is in a hole. All of them are reported in core to a caller
/// who may not know (`can_do_mincore`).
fn do_mincore(
    mm: &crate::mm::Mm,
    addr: u64,
    pages: u64,
    buf: &mut [u8],
) -> Result<usize, KernelError> {
    let map = mm.mmap_read_killable()?;
    let vma = map.find_vma(addr).ok_or(KernelError::OutOfMemory)?;
    let end = vma.end().min(addr + pages * PAGE_SIZE);
    let n = ((end - addr) / PAGE_SIZE) as usize;
    if !can_do_mincore(vma) {
        buf[..n].fill(1);
        return Ok(n);
    }
    let cache = vma.inode();
    // The file page mapped at `addr` (Linux linear_page_index; a VMA's
    // `pgoff` here is its anonymous index, its file offset is `offset`)
    let index = (vma.offset() + (addr - vma.start())) / PAGE_SIZE;
    let t = PgTables::new(mm, &map);
    for (i, b) in buf[..n].iter_mut().enumerate() {
        let at = addr + i as u64 * PAGE_SIZE;
        *b = u8::from(match slot(t, at) {
            Slot::Mapped => true,
            Slot::Swap(e) => mincore_swap(e),
            Slot::None => cache
                .as_ref()
                .is_some_and(|c| filemap::mincore_page(c.i_mapping(), index + i as u64)),
        });
    }
    Ok(n)
}

/// What the page tables hold for one page
enum Slot {
    /// Nothing: the page, if any, is in its file's page cache
    None,
    /// A page in memory
    Mapped,
    /// A swap entry
    Swap(SwapEntry),
}

/// The entry for `addr` in `t` (Linux mincore_pte_range): a 2MB page
/// and a present entry, protnone included, are a page in memory, and
/// so is any entry that is neither empty nor a swap entry
fn slot(t: PgTables<'_>, addr: u64) -> Slot {
    let Some(p) = t.pte(addr) else {
        return match t.pmd(addr) {
            Some(p) if p.huge() => Slot::Mapped,
            _ => Slot::None,
        };
    };
    match p.get() {
        0 => Slot::None,
        pte if SwapEntry::is_swap_pte(pte) => Slot::Swap(SwapEntry::from_pte(pte)),
        _ => Slot::Mapped,
    }
}

/// The page of swap entry `e` is in the swap cache and uptodate (Linux
/// mincore_swap)
fn mincore_swap(e: SwapEntry) -> bool {
    swap_state::lookup(e).is_some_and(|f| filemap::uptodate(f.phys_u64()))
}

/// The caller may learn which pages of `vma` are in core (Linux
/// can_do_mincore): always for anonymous memory; of a file only its
/// owner (or CAP_FOWNER) and those who could open it for writing, since
/// what is in a shared page cache tells what others read
fn can_do_mincore(vma: &Vma) -> bool {
    use crate::fs::dac::{MAY_WRITE, owner_or_capable, permission};
    let Some(inode) = vma.file().and_then(|f| f.get_inode()) else {
        return true;
    };
    crate::task::with_current_cred(|c| owner_or_capable(c, &inode))
        || permission(&inode, MAY_WRITE).is_ok()
}
