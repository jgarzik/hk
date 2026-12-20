//! hk kernel entry point
//!
//! This is the main kernel binary that ties together all components.

#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
// Auto-trait (Send/Sync) proofs of the object graph nest past the
// default 128 (a file's SIGIO owner holds a struct pid, which reaches
// the task graph)
#![recursion_limit = "256"]
// Host unit tests (`make test`) build only a subset; skip dead-code noise
#![cfg_attr(
    test,
    allow(
        dead_code,
        unused,
        reason = "host tests build kernel code they do not call"
    )
)]

extern crate alloc;

// Core modules (formerly in core/ subdir)
pub mod base;
pub mod block;
pub mod console;
pub mod cpu;
pub mod entry;
pub mod irq;
pub mod irq_stack;
mod ksysfs;
pub mod printk;
pub mod selftest;
pub mod smp;
pub mod sync;
pub mod syscall;
pub mod sysctl;
pub mod system_state;
pub mod time;
pub mod trace;
pub mod uaccess;

// Device subsystems
pub mod dt;
pub mod gfx;
pub mod hw;
pub mod input;
pub mod io;
pub mod net;
pub mod tty;
pub mod util;

// printkln macro is re-exported at crate root via #[macro_export]

// Multiboot2 header is in boot.S

mod arch;
pub mod bpf;
pub mod cgroup;
mod cmdline;
pub mod fs;
pub mod ipc;
pub mod keys;
mod kmsg;
pub mod mm;
pub mod module;
pub mod ns;
mod power;
mod random;
pub mod seccomp;
pub mod signal;
pub mod task;

#[cfg(not(test))]
use ::core::panic::PanicInfo;

// Import architecture traits for trait method calls
use crate::arch::ArchBusOps;
use crate::arch::ArchPageTable;
use crate::arch::CurrentArch;
use crate::arch::{
    CpuOps, ExceptionOps, HaltOps, InitramfsOps, LocalTimerOps, MemoryLayoutOps, PlatformOps,
    PowerOps, SmpOps, TimekeeperOps, VfsInitOps,
};

use crate::hw::dma::{DirectDmaOps, dma_init};

#[expect(unused_imports)]
use fs::inode::AsAny; // Trait needed for .as_any() on dyn InodeData

/// Kernel heap: boot arena, then slab (host unit tests use the std
/// allocator)
#[cfg_attr(not(test), global_allocator)]
static ALLOCATOR: mm::heap::KernelAlloc = mm::heap::KernelAlloc::new();

/// Global frame allocator
static FRAME_ALLOCATOR: mm::frame_alloc::FrameAllocator =
    mm::frame_alloc::FrameAllocator::new(&mm::frame_alloc::DMA32_PCP, &mm::frame_alloc::NORMAL_PCP);

/// Global DMA operations (direct mapping backend)
static DIRECT_DMA_OPS: DirectDmaOps = DirectDmaOps::new(&FRAME_ALLOCATOR);

use crate::mm::STACK_TOP as USER_STACK_TOP;

/// NUMA topology from firmware (ACPI SRAT/SLIT on x86-64, DT
/// numa-node-id on aarch64), else one node
fn init_numa_topology() {
    if CurrentArch::numa_init() {
        return;
    }
    let total_pages = mm::memblock::MEMBLOCK.lock().memory.total() / 4096;
    mm::numa::init_single_node_fallback(total_pages);
}

/// Discover the boot framebuffer from firmware (multiboot2 tag on
/// x86-64, DT simple-framebuffer on aarch64): stored in
/// BOOT_FRAMEBUFFER, its memory reserved
fn discover_boot_framebuffer() {
    use gfx::BOOT_FRAMEBUFFER;

    if let Some(info) = CurrentArch::boot_framebuffer() {
        printkln!(
            "FB: {}x{} @ {:#x} ({} bytes, pitch={})",
            info.width,
            info.height,
            info.phys_addr,
            info.size,
            info.pitch
        );

        // Keep it from the frame allocator (when it is in RAM)
        mm::memblock::reserve(info.phys_addr, info.size);

        // Store for later use by graphics subsystem
        BOOT_FRAMEBUFFER.call_once(|| info);
    }
}

/// Main kernel function (unified for all architectures)
pub(crate) fn kmain() -> ! {
    boot_memory();
    init_numa_topology();
    CurrentArch::init_exceptions();

    let mut frame_alloc = mm::frame_alloc::FrameAllocRef(&FRAME_ALLOCATOR);
    boot_platform_smp(&mut frame_alloc);
    hw::swiotlb::init();
    CurrentArch::power_enable();
    crate::net::init();

    let init = boot_scheduler(&mut frame_alloc);
    boot_vfs_and_drivers(&init);
    boot_initramfs();

    gfx::init();
    printkln!("KERNEL_READY");
    crate::sync::waitqueue::run_locking_tests();
    crate::selftest::start();
    fs::open::console_on_rootfs();
    run_init()
}

/// Phase 1: firmware memory map, vmemmap, frame allocator, slab, DMA, ioremap,
/// and early framebuffer.
fn boot_memory() {
    CurrentArch::memblock_init();
    discover_boot_framebuffer();
    hw::swiotlb::reserve();
    let (lo, hi) = mm::memblock::MEMBLOCK.lock().span();
    mm::page::vmemmap_init();
    FRAME_ALLOCATOR.init(lo, hi - lo);
    mm::memblock::MEMBLOCK
        .lock()
        .for_each_free(|start, end| FRAME_ALLOCATOR.free_range(start, end));
    FRAME_ALLOCATOR.init_done();
    printkln!("MEM: boot arena {} kB in use", ALLOCATOR.arena_used() >> 10);
    ALLOCATOR.slab_ready();
    printkln!("MEM: {} MB", FRAME_ALLOCATOR.stats().total_bytes >> 20);

    dma_init(&DIRECT_DMA_OPS);
    crate::mm::ioremap::init();
    // SAFETY: once, at boot, after ioremap is up and the boot framebuffer
    // is reserved
    unsafe { gfx::earlyfb::init() };
}

/// Phase 3: ACPI/DT platform discovery, per-CPU areas, local interrupt
/// controller, SMP bring-up, local timer, timekeeper, and CRNG.
fn boot_platform_smp(frame_alloc: &mut mm::frame_alloc::FrameAllocRef<'_>) {
    let Some(platform) = CurrentArch::platform_info() else {
        panic!("no usable ACPI tables or device tree");
    };
    let me = CurrentArch::current_hw_cpu_id();
    let bsp_missing = !platform.cpus.contains(&me);
    crate::cpu::setup_areas((platform.cpus.len() + usize::from(bsp_missing)) as u32);

    if let Some(power_info) = &platform.power_info {
        CurrentArch::power_init(power_info);
    }

    // SAFETY: the interrupt controller's registers from ACPI/DTB
    let ic_virt =
        match unsafe { crate::mm::ioremap::ioremap(platform.interrupt_controller_base, 4096) } {
            Ok(v) => v,
            Err(e) => {
                printkln!("SMP: Failed to ioremap interrupt controller: {:?}", e);
                return;
            }
        };
    // SAFETY: the controller just mapped, on the BSP, once
    unsafe { CurrentArch::init_local_interrupt_controller(ic_virt as u64) };

    let online = CurrentArch::smp_init(&platform, frame_alloc);
    smp::init(online as u32);
    mm::numa::print_topology();

    let ticks_per_ms = CurrentArch::calibrate_and_start_timer(CurrentArch::TIMER_VECTOR, 10);
    printkln!("TIMER: {} ticks/ms, {} CPUs", ticks_per_ms, online);

    if let Some(clock) = CurrentArch::init_clock_source() {
        let freq = CurrentArch::clock_frequency(&clock);
        let rtc_time = CurrentArch::read_rtc();
        crate::time::TIMEKEEPER.init(rtc_time, freq, CurrentArch::read_cycles);
        printkln!("CLOCK: {} Hz, RTC={}", freq, rtc_time);
        crate::random::init();
    }

    CurrentArch::enable_ap_scheduling();
    smp::set_active(crate::cpu::this_id());
}

/// Phase 4: create PID 1, start core kernel threads (RCU, timers, workqueue,
/// softnet), enable interrupts, and enter `SystemState::Scheduling`.
fn boot_scheduler(frame_alloc: &mut mm::frame_alloc::FrameAllocRef<'_>) -> task::tasklist::TaskRef {
    let Some(mut user_pt) = ArchPageTable::new_user(frame_alloc) else {
        printkln!("ERR: page table alloc");
        CurrentArch::halt_loop();
    };
    user_pt.copy_kernel_mappings();
    let kernel_stack = mm::vmstack::alloc()
        .expect("Failed to allocate kernel stack for init")
        .leak()
        + task::percpu::KERNEL_STACK_SIZE as u64;

    cgroup::cgroup_init_early();
    task::percpu::init();
    let init = task::percpu::create_user_task(task::percpu::UserTaskConfig {
        pgid: 0,
        sid: 0,
        kstack_top: kernel_stack,
        user_stack_top: USER_STACK_TOP,
        page_table: user_pt,
    })
    .expect("Failed to create user task");

    crate::sync::rcu::start();
    task::percpu::init_ap_schedulers();
    crate::sync::rcu::spawn_core_kthreads();
    crate::time::timer::start_ktimers();
    crate::task::stop_machine::start();
    crate::task::workqueue::init();
    crate::net::start_threads();
    CurrentArch::enable_interrupts();
    system_state::set_system_state(system_state::SystemState::Scheduling);
    init
}

/// Phase 5: VFS caches, mount tree, pseudo-filesystems, sysfs/module/chrdev
/// core initcalls, bus probes, shrinkers/kswapd, and PID 1's root fs.
fn boot_vfs_and_drivers(init: &task::tasklist::TaskRef) {
    let pages = FRAME_ALLOCATOR.stats().total_bytes / 4096;
    fs::dentry::dcache_init(pages);
    fs::file::files_init();
    fs::mount::mnt_hash_init(pages);
    fs::mntput::mnt_init();
    mnt_init();
    pseudo_init(&fs::pseudo::BDEV);
    pseudo_init(&fs::pseudo::NSFS);
    cgroup::cgroup_init();
    fs::ramfs::devtmpfs::init();
    base::driver_init();
    ksysfs::init();
    module::init();
    fs::debugfs::init();
    fs::tracefs::init();
    trace::init();
    pseudo_init(&fs::pseudo::SOCKFS);
    base::topology_init();
    net::sysfs::net_sysfs_init();
    pseudo_init(&fs::pseudo::PIPEFS);
    if let Err(e) = fs::anon_inodes::anon_inode_init() {
        printkln!("ERR: anon_inodefs: {:?}", e);
    }
    chr_dev_init();
    // SAFETY: once, at boot, after ioremap is up and the boot framebuffer
    // is reserved
    unsafe { gfx::fbcon::init_fbcon() };
    input::init();
    tty::vt::keyboard::kbd_init();

    mm::writeback::default_bdi_init();
    block::genhd::genhd_init();
    base::amba::amba_init();
    hw::rtc::rtc_init();
    CurrentArch::platform_init();
    hw::pci::pci_scan();
    trace::register_system(&trace::compat::TRACE_SYSTEM);

    mm::shrinker::init();
    mm::swap::vmscan::start_kswapd();
    mm::fault_inject::init_debugfs();

    if let Some(fs) = crate::fs::FsStruct::new_root() {
        crate::fs::init_task_fs(init, fs);
    }
    CurrentArch::init_vfs_extras();
}

/// Phase 6: unpack initramfs into rootfs and release the boot archive.
fn boot_initramfs() {
    let initrd = CurrentArch::get_initramfs();
    let root_dentry = crate::ns::init_mnt_ns()
        .root_path()
        .expect("VFS root not initialized")
        .dentry
        .clone();
    match fs::ramfs::cpio::unpack_cpio(initrd.data(), &root_dentry) {
        Ok(n) => printkln!("initramfs: {} files", n),
        Err(e) => {
            printkln!("ERR: initramfs: {:?}", e);
            CurrentArch::halt_loop();
        }
    }
    initrd.free();
    init_flush_fput();
}

/// Run the first user program in pid 1 (Linux init/main.c kernel_init):
/// `rdinit=` (default /init) if it exists, then `init=` (a failure is
/// fatal), then /sbin/init, /etc/init, /bin/init and /bin/sh. Each runs
/// through execve with argv {path, the command line's extra words} and
/// envp {HOME=/, TERM=linux, its extra name=value words}.
fn run_init() -> ! {
    // Linux kernel_init, before run_init_process
    system_state::set_system_state(system_state::SystemState::Running);
    // The process Ctrl-Alt-Del signals (Linux kernel_init: cad_pid)
    if let Some(p) = crate::task::pid::find_vpid(1) {
        crate::power::set_cad_pid(p);
    }
    let args = cmdline::init_args(cmdline::saved());
    let rdinit = args.rdinit.as_deref().unwrap_or("/init");
    if fs::lookup_path(rdinit.as_bytes()).is_ok() {
        let e = try_init(rdinit, &args);
        printkln!("Failed to execute {} (error {})", rdinit, e.to_errno_neg());
    }
    if let Some(init) = args.init.as_deref() {
        let e = try_init(init, &args);
        panic!(
            "Requested init {} failed (error {}).",
            init,
            e.to_errno_neg()
        );
    }
    for path in ["/sbin/init", "/etc/init", "/bin/init", "/bin/sh"] {
        let e = try_init(path, &args);
        if e != util::error::KernelError::NotFound {
            printkln!(
                "Starting init: {} exists but couldn't execute it (error {})",
                path,
                e.to_errno_neg()
            );
        }
    }
    panic!("No working init found.  Try passing init= option to kernel.");
}

/// execve `path` as init; returns only on failure, with its error
fn try_init(path: &str, args: &cmdline::InitArgs) -> util::error::KernelError {
    use task::exec::ArgStrings;
    let mut argv = ArgStrings::new();
    let mut envp = ArgStrings::new();
    let args_ok = core::iter::once(path)
        .chain(args.argv.iter().map(|a| a.as_ref()))
        .try_for_each(|a| argv.push(a.as_bytes()))
        .and_then(|()| {
            ["HOME=/", "TERM=linux"]
                .into_iter()
                .chain(args.envp.iter().map(|e| e.as_ref()))
                .try_for_each(|e| envp.push(e.as_bytes()))
        });
    if let Err(e) = args_ok {
        return e;
    }
    let mut frame_alloc = mm::frame_alloc::FrameAllocRef(&FRAME_ALLOCATOR);
    // From the kernel: no syscall in its frame (Linux kernel_execve)
    match task::exec::do_execve(
        path.as_bytes().to_vec(),
        argv,
        envp,
        u64::MAX,
        &mut frame_alloc,
    ) {
        Ok(never) => match never {},
        Err(e) => e,
    }
}

/// The files closed so far are released (Linux init/do_mounts.h
/// init_flush_fput, at the end of do_populate_rootfs): pid 1's queued
/// on it, and those on the delayed list
fn init_flush_fput() {
    fs::file::flush_delayed_fput();
    task::task_work::task_work_run();
}

/// The VFS core (Linux mnt_init): filesystem types, kernfs/sysfs, the
/// mount tree with /dev
fn mnt_init() {
    use fs::{init_fs_registry, ramfs_create_dir};

    init_fs_registry();
    fs::kernfs::sysfs::init();
    // The kernel's tmpfs (Linux shmem_init, before init_rootfs and
    // init_mount_tree)
    if let Err(e) = fs::ramfs::tmpfs::shmem_init() {
        printkln!("ERR: tmpfs: {:?}", e);
    }
    let root_mount = match fs::mount::init_mount_tree() {
        Ok(m) => m,
        Err(e) => {
            printkln!("ERR: rootfs: {:?}", e);
            return;
        }
    };
    fs::DCACHE.set_root(root_mount.root.clone());
    let _ = ramfs_create_dir(&root_mount.root, b"dev");
}

/// Mount a pseudo filesystem for the kernel (Linux kern_mount)
fn pseudo_init(p: &'static fs::pseudo::Pseudo) {
    if let Err(e) = p.init() {
        printkln!("ERR: pseudo fs: {:?}", e);
    }
}

/// Memory and tty character devices (Linux chr_dev_init, fs_initcall)
fn chr_dev_init() {
    use crate::fs::chardev::DevId;

    crate::fs::chardev::register_builtin_chardevs();

    // Linux chr_dev_init ends in tty_init
    crate::tty::init_tty_chardevs();

    // The rootfs's /dev/console, opened for init before anything mounts
    // devtmpfs (Linux default_rootfs)
    if let Ok(dev) = fs::lookup_path(b"/dev") {
        let console = DevId::new(crate::fs::chardev::major::TTYAUX, 1);
        let _ = fs::ramfs_create_chrdev(&dev, b"console", console, 0o600);
    }

    printkln!("VFS: ok");
}

/// Panic handler (only for bare metal)
#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    // Disable interrupts to prevent further issues
    CurrentArch::disable_interrupts();

    // Enable panic-safe printk (uses try_lock to avoid deadlock)
    crate::printk::set_oops_in_progress();

    printkln!("\n========================================");
    printkln!("!!! KERNEL PANIC !!!");
    printkln!("========================================");

    // Print CPU ID if available
    if let Some(cpu_id) = crate::cpu::try_this_id() {
        printkln!("CPU: {}", cpu_id);
    }

    // Print panic location
    if let Some(location) = info.location() {
        printkln!("Location: {}:{}", location.file(), location.line());
    }

    // Print panic message
    // Formatted messages (panic!("... {:#x}", v)) have no static str:
    // print through Display, or e.g. the faulting address is lost
    printkln!("Message: {}", info.message());

    // Architecture-specific register dump and backtrace
    CurrentArch::dump_stack();

    // Print printk buffer stats
    let (used, total, overflow) = crate::printk::stats();
    printkln!(
        "\nPrintk buffer: {}/{} bytes{}",
        used,
        total,
        if overflow { " (OVERFLOW)" } else { "" }
    );

    printkln!("========================================");
    printkln!("System halted.");

    // Halt forever
    CurrentArch::halt_loop()
}
