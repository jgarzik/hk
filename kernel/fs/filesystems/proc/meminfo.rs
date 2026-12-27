//! `/proc/meminfo` generator (Linux `fs/proc/meminfo.c`).

use core::fmt::Write;

use crate::fs::KernelError;
use crate::fs::seq_file::SeqBuf;

/// `/proc/meminfo` (Linux `meminfo_proc_show` subset: 16-column labels, kB values).
pub(super) fn show_meminfo(m: &mut SeqBuf) -> Result<(), KernelError> {
    let fa = &crate::FRAME_ALLOCATOR;
    let total = fa.stats().total_bytes >> 10;
    let free = (fa.free_frames() as u64 * crate::mm::PAGE_SIZE) >> 10;
    let slab = (crate::mm::alloc::slab::slab_bytes() as u64) >> 10;
    let (swap_total, swap_free) = crate::mm::reclaim::swap::swapfile::swap_totals();
    let swap_cached = crate::mm::reclaim::swap::swap_state::total_cached();
    use crate::mm::cache::filemap;
    let file = filemap::nr_file_pages() * 4;
    let buffers = crate::block::bdev::nr_blockdev_pages() * 4;
    let dirty = filemap::nr_dirty() * 4;
    let unevict = filemap::nr_unevictable() * 4;
    let shmem = filemap::nr_shmem() * 4;
    let [inact_anon, act_anon, inact_file, act_file] = crate::mm::reclaim::lru::LRUVEC
        .counts()
        .map(|n| (n as u64) * 4);
    let active = act_anon + act_file;
    let inactive = inact_anon + inact_file;
    let reserve = fa.total_reserve() as u64 * 4;
    let cache = file.saturating_sub(unevict + dirty + shmem);
    let avail = (free + cache).saturating_sub(reserve);
    for (label, kb) in [
        ("MemTotal:", total),
        ("MemFree:", free),
        ("MemAvailable:", avail),
        ("Buffers:", buffers),
        ("Cached:", file.saturating_sub(buffers)),
        ("SwapCached:", swap_cached * 4),
        ("Active:", active),
        ("Inactive:", inactive),
        ("Active(anon):", act_anon),
        ("Inactive(anon):", inact_anon),
        ("Active(file):", act_file),
        ("Inactive(file):", inact_file),
        ("Unevictable:", unevict),
        ("SwapTotal:", swap_total * 4),
        ("SwapFree:", swap_free * 4),
        ("Dirty:", dirty),
        ("Writeback:", 0),
        ("Shmem:", shmem),
        ("Slab:", slab),
    ] {
        let _ = writeln!(m, "{label:<16}{kb:>8} kB");
    }
    Ok(())
}
