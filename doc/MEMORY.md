# hk Memory Layout

hk uses Linux's virtual memory layout: the lower half of every address
space belongs to user space, the kernel lives in the upper half. Kernel
code reaches RAM through the direct map (`phys_to_virt` / `virt_to_phys`,
Linux `__va` / `__pa`); physical addresses are never dereferenced.

## x86-64 (4-level paging, 48-bit virtual)

Linux: `Documentation/arch/x86/x86_64/mm.rst`.

| Virtual range | Size | Contents |
|---|---|---|
| `0000000000000000 - 00007fffffffefff` | 128 TB | user space (`TASK_SIZE`) |
| `ffff888000000000 - ...` | RAM | direct map of all RAM (`PAGE_OFFSET`) |
| `ffffc90000000000 - ffffc9003fffffff` | 1 GB | ioremap window (`VMALLOC_START`) |
| `ffffc90040000000 - ffffc9005fffffff` | 512 MB | kernel stacks, 64 KB slots (`VMSTACK_START`) |
| `ffffc90100000000 - ffffc904ffffffff` | 16 GB | vmalloc window (`VMALLOC_AREA`) |
| `ffffea0000000000 - ...` | 1/64 of RAM | struct page array (`VMEMMAP_START`) |
| `ffffffff80000000 - ...` | image | kernel image (`__START_KERNEL_map`, -2 GB) |
| `ffffffffc0000000 - ffffffffc3ffffff` | 64 MB | loadable `.ko` modules (`MODULES_VADDR`) |

- **Kernel image**: GRUB loads it at physical 16 MB; it is linked at
  `0xffffffff80000000 + physical` (the kernel code model). Text is
  read-only and executable, rodata read-only, data and bss writable;
  nothing is both writable and executable (`arch/x86_64/kmap.rs`).
- **Direct map**: the RAM memblock knows (multiboot memory map type
  available), to the page, plus the first 1 MB; 1 GB pages where the CPU
  has them, 2 MB pages, and 4 KB pages at the edges. Holes and reserved
  ranges are not mapped (ACPI tables go through ioremap). The image's
  text and read-only data are read-only here too. One builder serves
  both arches (`mm/pgtable/swapper.rs`): the image first, with tables
  from a small static pool, then RAM lowest first, with tables from the
  RAM mapped so far.
- **Kernel half sharing**: PML4 entries 256-511 are built once
  (`kmap::init`) and copied into each new address space; the lower
  tables are shared, so kernel mappings added later (ioremap) are seen
  everywhere (see `doc/LOCKING.md`, Kernel Page Tables).
- **Boot**: `arch/x86_64/boot.S` runs at the physical load address with
  temporary tables that identity-map 0-4 GB and map the image high; it jumps
  to the high-half `_start`, whose first act is `kmap::init`, switching to
  the kernel table (no low mappings). The AP trampoline (copied to
  physical 0x8000) enables paging on the boot table (identity map plus
  the kernel half) and `ap_entry` switches to the kernel table.
- **Kernel memory**: the heap is the slab allocator (`mm/alloc/slab.rs`,
  kmalloc caches 8 B-8 KB, pages above; named caches for VMAs,
  dentries, inodes, buffer heads and TCP TIME_WAIT entries, chosen by
  exact layout) over the page allocator,
  through the direct map (a 256 KB boot arena in the image serves boot
  until the page allocator is up); DMA buffers are physically
  contiguous frame runs, also through the direct map. Kernel stacks
  (`mm/alloc/vmstack.rs`, Linux VMAP_STACK) are 16 KB of single pages at the
  start of a 64 KB slot of their own area, the rest of the slot
  unmapped: an overflow faults in that gap (a double fault, on its IST
  stack) and panics with "kernel stack overflow". Each CPU's IRQ stack
  (`arch/x86_64/irq_stack.rs`) is one of them. They are not in the
  direct map, so no DMA from the stack.

## arm64 (4KB granule, 48-bit virtual)

Linux: `Documentation/arch/arm64/memory.rst`.

| Virtual range | Size | Contents |
|---|---|---|
| `0000000000000000 - 0000ffffffffffff` | 256 TB | user space (TTBR0, `TASK_SIZE`) |
| `ffff000000000000 - ...` | RAM | linear map of RAM (`PAGE_OFFSET` + phys) |
| `ffff800040100000 - ...` | image | kernel image (`KIMAGE_OFFSET` + phys) |
| `ffff800044000000 - ffff800047ffffff` | 64 MB | loadable `.ko` modules (`MODULES_VADDR`) |
| `ffff800100000000 - ffff80013fffffff` | 1 GB | ioremap window (`VMALLOC_START`) |
| `ffff800140000000 - ffff80015fffffff` | 512 MB | kernel stacks, 64 KB slots (`VMSTACK_START`) |
| `ffff800200000000 - ffff80023fffffff` | 1 GB | device window: physical 0-1 GB as Device-nGnRnE (`io_va`) |
| `ffff800400000000 - ffff8007ffffffff` | 16 GB | vmalloc window (`VMALLOC_AREA`) |
| `fffffc0000000000 - ...` | 1/64 of RAM | struct page array (`VMEMMAP_START`) |

- **Kernel stacks**: as on x86 (`mm/alloc/vmstack.rs`). Every EL1 stack is
  at most 32 KB at a 64 KB-aligned base (the BSP boot stack too), so
  the exception entry finds an overflow by bit 15 of SP (Linux
  kernel_ventry) and continues on this CPU's overflow stack to panic.
- **TTBR0** holds only user mappings; a kernel thread leaves the last
  one loaded, or runs with an empty table (Linux `reserved_pg_dir`). Every user leaf has PXN (never
  executable at EL1, as Linux sets on all user mappings; x86 relies on
  SMEP) and UXN unless PROT_EXEC; kernel leaves have UXN. User leaves
  are non-global (nG) and tagged with their address space's ASID (in
  TTBR0, 16-bit when the CPU has it, else 8-bit; allocated by
  generation, `arch/aarch64/asid.rs`); kernel leaves are global; ASID 0 is the
  empty table's. A context switch does no TLB or
  instruction-cache maintenance: a page the kernel fills or copies is
  synced to the instruction caches when it is (or becomes) executable
  (`paging::sync_page` / `sync_icache`, Linux __sync_icache_dcache:
  DC CVAU over the range unless CTR_EL0.IDC, then IC IVAU by line, or
  one IC IALLUIS for a range over 64KB (2MB pages) or an I-cache that is
  not PIPT and may alias; none if CTR_EL0.DIC): exec's segments, file and anonymous faults of
  executable mappings (a zeroed page too: its frame's old code may be
  cached), shared memory, copy-on-write copies, swap-in, mprotect to
  executable, relocations and ptrace/process_vm writes. **TTBR1** is the kernel table, built
  once by `kmap::init` and never switched per process.
- **Kernel image**: QEMU loads the ELF at physical 0x40100000 and
  enters at the physical entry point with the MMU off. `arch/aarch64/boot.S`
  is position independent until it enables the MMU on coarse boot tables
  (the image in 2 MB blocks, in TTBR0 as an identity map and in TTBR1 at
  both its addresses; the DTB and the device window in TTBR1), then
  jumps to the linked address. No other RAM is mapped until `kmap::init`
  builds the linear map. W^X as on x86.
- **Linear map**: as the x86 direct map, by the same builder, of the
  RAM in every DTB `/memory` node less what memblock holds as no-map.
  The image is mapped first, then TTBR1 is switched from the boot
  tables (`__replace_ttbr1`, Linux `cpu_replace_ttbr1`), then RAM.
- **Device window**: an early fixmap for QEMU virt's fixed devices
  (GIC, PL011, PL031) and PCI MMIO below 1 GB; `ioremap` returns
  window addresses for that range and maps anything else (PCI ECAM)
  into the ioremap window.
- **APs**: PSCI `CPU_ON` enters `ap_entry_point` (physical) with the
  boot data's physical address; it enables the MMU with the kernel
  TTBR1 and the identity map, jumps high, and `ap_rust_entry` drops the
  identity map.

## Physical memory (both arches)

- **memblock** (`mm/alloc/memblock.rs`, Linux mm/memblock.c): at boot the
  arch reports every firmware RAM range the direct map covers
  (`memblock_init` in each `kmap.rs`: multiboot2 available ranges on
  x86, every DTB `/memory` reg on arm64) and reserves what is in use:
  the kernel image, boot modules and multiboot info, the DTB, the
  initrd, the FDT reservation block and `/reserved-memory` (arm64), the
  first 1 MB (x86: BIOS data, AP trampoline), the boot framebuffer and
  early allocations (top down). Every free
  range (memory minus reserved) is then handed to the frame allocator
  once; MemTotal counts those pages (Linux totalram_pages).
- **struct page** (`mm/alloc/page.rs`, `mm/alloc/sparse.rs`, Linux SPARSEMEM_VMEMMAP): every pfn
  of a 128 MB section holding RAM has a 64-byte `Page` at
  `VMEMMAP_START + pfn * 64`, in memory memblock gives at boot (a
  section's 2 MB of struct pages is one 2 MB block mapping, 4 KB pages
  if memblock has no free aligned 2 MB; sections without RAM are not
  backed, `pfn_valid` checks a section bitmap). Pages memblock kept start `PG_RESERVED` and are
  never freed. Flags, map count, mapping (an anonymous page's AnonVma,
  which it holds a reference on) and list links live there.
- **Zones** (`mm/alloc/pgdat.rs`, Linux pg_data_t): one node, RAM below 4GB
  in ZONE_DMA32 and the rest in ZONE_NORMAL (no ZONE_DMA); either may
  be empty. An allocation takes from ZONE_NORMAL first, then from
  ZONE_DMA32; one with `Gfp::DMA32` from ZONE_DMA32 only. What could
  use ZONE_NORMAL leaves `lowmem_reserve` pages (ZONE_NORMAL's size /
  256) in ZONE_DMA32 beyond its watermark. Reclaim and kswapd work for
  the zones an allocation may use: a `Gfp::DMA32` one reclaims pages
  below 4GB only.
- **Bounce buffers** (`mm/dma/swiotlb.rs`, Linux swiotlb): with RAM above
  4GB (or `swiotlb=force`) 64 MB below 4GB are kept from the frame
  allocator at boot (less if that much is not free) and do not count in
  MemTotal. A streaming DMA mapping of memory above the device's mask is
  made there, copied on map and unmap; at most 252 KB each
  (`dma_max_mapping_size`). `swiotlb=<2KB slabs>[,<areas>][,force|noforce]`
  as Linux.
- **Page allocator** (`mm/alloc/page_alloc.rs`, Linux buddy allocator), per
  zone: free blocks of 2^0..2^10 pages on per-order lists in struct page,
  merged with their buddy on free; order-0 pages pass through per-CPU lists
  (batch = managed/1024 capped, /4, rounded to 2^n-1; high = 4 batches).
  Callers allocate and own pages through typed `OwnedFrame`, `Folio`, and
  `PhysAddr` APIs (`mm/alloc/`, `mm/addr.rs`); reference counts are struct
  page atomics, and 2 MB huge pages are compound pages counted on the head.
  MemFree counts the per-CPU lists too (Linux's NR_FREE_PAGES does not).

## User address space (both arches)

- `mmap_min_addr` is 65536 (Linux vm.mmap_min_addr default): below it a
  fixed mapping fails with EPERM unless the task has CAP_SYS_RAWIO, and
  no mapping is ever placed there.
- Executables load at their linked address (non-PIE `ET_EXEC`, e.g.
  busybox at 0x400000) or, for PIE, at `ELF_ET_DYN_BASE`
  (0x555555554000 on x86-64, 0xaaaaaaaa0000 on arm64; no ASLR). Each
  PT_LOAD segment and the stack are VMAs (`/proc/<pid>/maps`).
- `brk` starts at the page after the last segment.
- The stack ends at `STACK_TOP` (0x7ffffffff000 on x86-64, 2^48 on
  arm64) and grows down up to RLIMIT_STACK; the initial stack holds
  argc/argv/envp and the Linux auxiliary vector (AT_PHDR, AT_RANDOM,
  AT_EXECFN, AT_HWCAP, ...).
- `mmap` without a hint allocates top-down from below the stack gap
  (STACK_TOP less RLIMIT_STACK, at least 128 MB); hints are used when
  the whole range is free and mappable.
- Page faults on user addresses (user mode, or a kernel uaccess) go to
  the generic `mm::vma::fault::handle_mm_fault` on both arches: the VMA must
  allow the access (Linux access_error: a read needs any of
  PROT_READ/WRITE/EXEC, a write PROT_WRITE, an instruction fetch
  PROT_EXEC), then a missing page is mapped (zeroed, a 2MB page for a
  MADV_HUGEPAGE area, or a copy of the file data), a swap entry read
  back, or a write-protected page made writable (copied first if still
  shared copy-on-write). Unresolved: SIGSEGV or SIGBUS for a user
  access, EFAULT for a kernel uaccess.
- Out of memory: pages for user data (pipe buffers included) and user
  page tables stop at the zones' low watermarks (vm.min_free_kbytes,
  Linux's formula, split by zone size, `mm/alloc/pgdat.rs`); kernel allocations, the heap
  included, go on to min; `__GFP_HIGH` ones to half of it, atomic ones
  (the heap in interrupt context) a quarter lower. A fault that finds
  free memory at low reclaims (direct reclaim: swaps the oldest
  anonymous pages out, `mm/reclaim/vmscan.rs`), with no spinlock held, then
  drains the per-CPU lists and retries while reclaim frees pages. When
  reclaim frees nothing, the allocator itself (`Pgdat::may_oom`, Linux
  __alloc_pages_may_oom; any allocation that may sleep, of order 3 or
  less) or a memcg charge at its limit runs the OOM killer and tries
  again: `mm/reclaim/oom_kill.rs`
  (`out_of_memory`) scores candidates by `oom_badness` (`oom_score_adj`
  + RSS/swap/pgtables, skipping the global init, kthreads, `-1000` and
  the child of a vfork; the init of another PID namespace is a
  candidate like any other process, Linux oom_unkillable_task) and
  kills the highest-scoring victim with SIGKILL, logged as
  `Out of memory: Killed process <pid> (<comm>)`; a caller or a chosen
  task that is already exiting is only marked the victim. Every thread
  of the victim allocates from half of the minimum reserve (Linux
  ALLOC_OOM) and fails rather than wait for a kill. Other processes
  sharing the victim's address space are killed with it. A victim
  that has not exited two seconds later is reaped (`oom_reaper`,
  Linux's): its private mappings are zapped under its `mmap_lock`
  (read, trylock), later faults on them are SIGBUS (MMF_UNSTABLE),
  and the address space is hidden from the OOM killer, so the next
  round finds memory or another victim. `Gfp::NOFAIL` never comes
  back without pages from a caller that may sleep (Linux
  __GFP_NOFAIL): it goes round, with half of the minimum reserve
  each time and all of it once the OOM killer has run. The heap
  passes it for every allocation that has no error path, which is
  all of them but the `try_*` and `kmem` forms
  (`util::kalloc::may_fail`); its contiguous attempt for a block
  that vmalloc can serve too is `Gfp::NORETRY` instead (Linux
  kvmalloc), and the single pages vmalloc then takes are NOFAIL. A
  page read back from swap keeps its slot as a clean copy, unless swap
  is over half full (Linux `vm_swap_full`). A page fault that still
  comes back without memory is taken again (Linux
  pagefault_out_of_memory). `mlock` that cannot fault its range in
  fails with `EAGAIN`. A kernel uaccess that finds no memory fails
  with `EFAULT` (Linux `kernelmode_fixup_or_oops`). Past `RLIMIT_AS`,
  `mmap`/`mremap` fail with `ENOMEM` and `brk` keeps the break.
- `access_ok` accepts a range only if it ends at or below `TASK_SIZE`;
  SMAP (x86) and PAN (arm64) catch stray kernel accesses to user memory.


## Address space lifetime (both arches)

An address space is an `Mm` (Linux mm_struct, `mm/mm_types.rs`): its
top-level table (x86 PML4, arm64 TTBR0 L0) and its `VmaMap` (`mm/vma/map.rs`),
which stores VMAs in an ordered tree with preallocated nodes (`RbTree<u64, Arc<Vma>>`)
with typed `VmFlags`/`Prot`
bitflags and private metadata behind `Vma.core` (`mm/vma/mod.rs`). Locking
and the reference rules are in `doc/LOCKING.md` (Address Spaces).

- **Two counts, as in Linux.** `users` (mm_users): the tasks running in
  it (threads and a vfork parent share one) and short-lived pinned users
  (ptrace, process_vm_*, a /proc/<pid>/maps read). The `Arc` count
  (mm_count) keeps the struct and the top-level table.
- **Frame references.** Every present user PTE holds one reference on its
  frame: a fault allocates with count 1, fork increfs each frame it
  shares, a shared object (shared anonymous memory, a SysV shm segment)
  holds its own on each of its pages, splitting a 2MB page gives each 4KB frame the head's count.
  Unmapping drops the reference and the last one frees the frame. Frames
  outside the allocator (MMIO) have no count and are never freed.
- **Pins (Linux FOLL_PIN, `mm/vma/gup.rs`).** Direct I/O pins the caller's
  pages for the device: 1024 references per pin on the 4KB page (a 2MB
  mapping is split first), dropped when the I/O is done, the page
  dirtied first after a read. Block-device direct I/O (`block/dio.rs`)
  sends bios straight to and from them, a bio's worth (256 pages)
  pinned at a time; the submitter dirties and unpins them after its
  wait, in thread context. A page with that many references is
  "maybe pinned": fork gives the child a copy of such a page the parent
  owns alone (the parent keeps the page, writable), reclaim never swaps
  one out, and munmap or exit leave it allocated until its last unpin.
  A private mapping's own page carries `PG_ANON_EXCL` (Linux
  PageAnonExclusive): a write fault or mprotect makes it writable in
  place whatever its count (once out of the swap cache), so the
  process keeps seeing the page the device uses. A pin of a page still shared copy-on-write first gives
  the mapping its own (a write pin through a write fault, a read pin of
  an anonymous page through an unshare).
- **Reverse map (Linux anon_vma, `mm/vma/anon_vma.rs`).** Every private
  anonymous VMA (mmap, brk, the image and stack) has an `AnonVma`, shared by
  fork's copies and the pieces of a split, whose chain lists `Avc` entries
  holding `Weak<Vma>` references. Reverse-map walks snapshot live VMA range,
  `pgoff`, `locked`, and `exec` state directly through `Vma.core` (so
  `mprotect`, `mlock`, and `madvise` mutations are immediately visible with
  no stale cached copies or relinking). An anonymous page records its
  `AnonVma` and linear index (`pgoff + (addr - start) / 4KB`), so the
  reverse map finds its address in each VMA of the chain directly. Pages
  exec copies the image into are not on the reverse map. Every user page's
  map count, a file's too, counts the PTEs mapping it.
- **Shared anonymous memory.** A MAP_SHARED|MAP_ANONYMOUS mapping (or a
  shared one of /dev/zero) maps a file of its size on the kernel's
  tmpfs (Linux shmem_zero_setup: "/dev/zero (deleted)" in maps): every
  VMA mapping it (fork's copies, split pieces, mremap) faults the same
  page-cache page in, so pages first touched after fork are shared too,
  and MADV_DONTNEED keeps the data (MADV_REMOVE punches the hole for
  every mapping). Its size is fixed at mmap (a page past it, after
  mremap grew the mapping, is SIGBUS, as on Linux). A SysV shm segment
  is such a file too ("SYSV<key>"): shmat maps it lazily, and each
  attach VMA holds a `ShmAttach` counted in shm_nattch (Linux shm_open
  / shm_close), so fork, split, munmap, shmdt, exit and exec keep the
  count, and the last detach of a removed (SHM_DEST) segment destroys
  it. memfd_create's files live on the same tmpfs.
- **File mappings.** A MAP_SHARED mapping of a ramfs file maps the
  file's page-cache pages (`InodeOps::map_page`, Linux filemap_fault):
  every mapping, fork's copies and read()/write() see the same data, and
  a page past the one holding the end of the file is SIGBUS. Other
  filesystems, and MAP_PRIVATE mappings, get a private copy of the data
  at fault time.
- **fork (Linux dup_mmap / copy_page_range).** Each VMA is copied with its
  PTEs: a MAP_SHARED mapping keeps sharing its pages (writes stay
  visible both ways); a private one shares them copy-on-write (both
  PTEs read-only and marked COW, also for pages read-only at fork, so a
  later mprotect(PROT_WRITE) cannot make the shared page writable),
  except a maybe-pinned page the parent owns alone, which the child
  gets a copy of (Linux copy_present_page). A
  2MB page is split into 4KB PTEs in the parent first; a swap PTE is
  copied, its slot counting one more reference (Linux swap_duplicate). MADV_DONTFORK VMAs are left out of the
  child, MADV_WIPEONFORK ones start empty there, and memory locks
  (VM_LOCKED, locked_vm, MCL_FUTURE) are not inherited.
- **Page-table updates (break-before-make).** An entry that maps a
  page is changed in place only for its permissions. To map another
  page (a copy-on-write break) or another size (a 2MB page split into
  512 4KB PTEs; its table allocated first, so a failed split changes
  nothing), it is cleared (a split: marked splitting, which walkers
  wait out) and its TLB entry flushed first, then the new entry written
  (ARM ARM break-before-make; Linux ptep_clear_flush, pmdp_invalidate).
- **Teardown (Linux exit_mmap).** When `users` drops to zero (last task
  exits, or the old image at exec), the VMAs and their rmap chains go,
  the user half is detached from the top-level table and the TLB
  flushed, then every user leaf is released (4KB pages, 2MB pages, swap
  slots) and every lower table frame (all levels) freed. The kernel half
  (x86 PML4 256-511, shared) and TTBR1 are never touched.
- **Top-level table (Linux __mmdrop).** Freed with the last `Arc`: an
  exiting task keeps one until its CPU has switched to another task
  (the next task frees it with the dead task's kernel stack).
- **exec** builds the new image in a fresh `Mm` (an error frees it),
  switches the task to it, then drops its user reference on the old one,
  which is torn down only if no vfork parent or other thread uses it.
- **munmap / MAP_FIXED / brk shrink / shmdt** split VMAs at the range
  edges and release what the entries inside hold (`mm/vma/memory.rs`
  `zap_range`: pages, protnone ones included, and swap slots), the pages
  only after one TLB flush of the range (`mm/pgtable/gather.rs` `Gather`,
  Linux mmu_gather); then the VMAs leave their reverse-map chains, and
  the page tables whose whole span lies in the gap
  between the neighbouring VMAs are unlinked and freed after the same flush
  (`mm/vma/memory.rs` `free_pgtables`, Linux free_pgtables; mremap does it
  for the range it moved away from).
- **mprotect (Linux change_protection)** changes the VMAs and rewrites
  the PTEs already mapped in the range (`pte_modify`), then flushes the
  range's TLB. With no access left (PROT_NONE) an entry becomes
  protnone: not present to the MMU (x86: PRESENT clear, software bit
  10; arm64: VALID clear, software bit 58), so every access faults
  (SIGSEGV with SEGV_ACCERR, from the VMA), but it keeps its frame and
  frame reference: fork shares it copy-on-write, munmap/exit free it,
  the rmap finds it, remote access without force (process_vm_*) is
  refused (by the VMA, and the entry does not translate), mincore
  reports it resident, and a later mprotect restores access with the
  data intact. A forced remote access (ptrace PEEK/POKE; Linux
  FOLL_FORCE) reads and writes the frame of a protnone entry, and
  faults a page that is not there yet in with the VMA's protection: a
  4KB protnone entry, never a 2MB page (a VMA with no access is not
  THP-eligible for a fault), so the task's own access still faults.
  A 2MB page partly inside the range, or made PROT_NONE, is split
  first, before anything changes (ENOMEM leaves the mapping as it
  was). A private page becomes writable only if no one else maps it
  (else at its write fault, copied).
- **Range arguments (Linux semantics, errno for errno).** madvise,
  mlock/munlock, mprotect and msync walk the VMAs of their range in
  turn: a VMA that refuses the operation stops it with its error, the
  VMAs before it keeping the change; a hole is ENOMEM (after the rest
  for madvise and msync, which go on past it; at the hole for mlock,
  munlock, mprotect and MS_ASYNC-only msync). madvise flag advice and
  mlock split VMAs at the range edges (locked_vm counts exactly the
  pages locked); undoing the change merges them again. munmap needs
  its range inside user space (EINVAL), mincore too (ENOMEM; it copies
  out one chunk of at most a VMA and PAGE_SIZE pages at a time, so a
  hole stops it after the chunks before). mincore
  (`mm/vma/mincore.rs`) reports a page in core that is mapped, that
  is unmapped but uptodate in its file's page cache, or that is
  swapped out with its page still uptodate in the swap cache (a tmpfs
  page too); of a file the caller neither owns nor could open for
  writing it reports every page in core (Linux can_do_mincore). A
  rounded length that wraps is EINVAL (madvise, munmap, mlock), ENOMEM
  (mprotect, msync) or a no-op (a length that wraps to 0 in
  mlock/munlock and msync), as in Linux. brk refuses (keeps the break) a break that wraps when
  rounded, lies past TASK_SIZE or RLIMIT_DATA, comes within a page of
  the next mapping, shrinks a heap no longer mapped, or, after
  mlockall(MCL_FUTURE), would lock more than RLIMIT_MEMLOCK allows;
  after it the heap grows locked (counted in locked_vm) and
  populated. A special mapping (driver pages, an AIO ring) is never
  locked or counted, by mlock, mlockall or MAP_LOCKED.
  Every walk over a user-supplied range goes VMA by VMA (holes are
  jumped, not stepped through page by page: population for mlock,
  mlockall and MAP_POPULATE too), and the shared 4-level user page-table
  walker (`mm/pgtable/walker.rs`) refuses addresses at or past `TASK_SIZE`,
  so no range reaches the kernel half (x86 PML4 256-511) or aliases a user
  entry (arm64).
- **mremap move (Linux move_page_tables)** allocates first: the old
  range's 2MB pages are split and the new range's page tables
  allocated before any VMA or entry changes (ENOMEM then leaves the
  old mapping intact); then, under the same mm lock hold, the old VMA
  (split at the old range's edges) is retired, the new one inserted,
  the entries (pages, protnone, swap) moved into it with their frame
  references, and the old range's TLB flushed. Shrinking unmaps the
  tail like munmap.
- **Debug check (feature `mmcheck`, in `make check LOCKDEP=1`).** After
  each mprotect, munmap (and what is built on it), mremap and madvise, still
  under the mm lock, `mm::check::verify` walks the user page tables:
  the VMAs must be sorted and disjoint, and every entry mapping a page
  (protnone included) must lie in a VMA allowing at least what the
  entry allows, and none may be executable by the kernel (arm64 PXN);
  a violation prints `MMCHECK:FAIL`. A page freed while its map count is
  not 0, or unmapped with the count at 0, panics (Linux bad_page).
- **Reclaim and swap (Linux mm/vmscan.c, swapfile.c, swap_state.c).**
  Private anonymous, file, and shmem pages sit on the 4-list LRU
  (`mm/reclaim/lru.rs`). Reclaim (`mm/reclaim/vmscan.rs` unified
  `shrink_folio_list`; `MADV_PAGEOUT`, `kswapd0`, and direct reclaim)
  unmaps and frees clean file pages or allocates swap slots for anonymous
  and shmem pages, replaces every PTE mapping them through the reverse map,
  writes them out, and removes them via shared `remove_mapping`; a page
  still mapped somewhere, memory-locked, or DMA-pinned stays. A slot counts
  its swap PTEs and its cache page; fork shares slots, munmap and exit give
  them back, a fault reads the page into the swap cache and maps it
  (writable at once only on a write fault that leaves no one else needing
  the slot), and swapoff reads every page back.
- `/proc/meminfo` reports MemTotal and MemFree from the frame allocator
  (exact free count), MemAvailable (free less the zones' high
  watermarks and reserves, Linux totalreserve_pages, plus the clean page
  cache), the swap totals and
  swap cache, and the slab caches' pages (Slab).
