use super::TestResult;
use crate::mm::PAGE_SIZE;

/// Every CPU translates, caches and checks memory alike, with the fixed
/// control register as boot code sets it: nothing of the firmware's or
/// of a CPU's reset state is left (caches off, no write protection)
pub(super) fn control_registers() -> TestResult {
    use crate::arch::{CpuOps, CurrentArch};
    use core::sync::atomic::{AtomicU64, Ordering};

    struct Check {
        want: [u64; 4],
        odd: [AtomicU64; 4],
    }
    fn compare(c: &Check) {
        let have = CurrentArch::control_state();
        for ((odd, want), have) in c.odd.iter().zip(c.want).zip(have) {
            odd.fetch_or(want ^ have, Ordering::Relaxed);
        }
    }

    let mut want = CurrentArch::control_state();
    want[0] = 0;
    let check = Check {
        want,
        odd: [const { AtomicU64::new(0) }; 4],
    };
    crate::smp::on_each_cpu_ref(compare, &check);

    const NAMES: [&str; 4] = ["ctl_fixed", "ctl_1", "ctl_2", "ctl_3"];
    for (name, odd) in NAMES.into_iter().zip(&check.odd) {
        match odd.load(Ordering::Relaxed) {
            0 => {}
            bits => return Err((name, bits)),
        }
    }
    Ok(())
}

/// Verify write-combining attribute tables (x86 IA32_PAT / arm64 MAIR_EL1),
/// `ioremap_wc` mapping/unmapping, and bulk `IoMem` copies on real hardware.
pub(super) fn ioremap_wc() -> TestResult {
    <crate::arch::CurrentArch as crate::arch::IoremapOps>::verify_wc_attrs()?;

    let frame = crate::FRAME_ALLOCATOR
        .alloc_frame()
        .ok_or(("ioremap_wc_alloc", 0))?;
    let direct_va = crate::arch::phys_to_virt(frame.phys_u64()).cast_const();
    // Clean+invalidate any dirty WB cache lines from prior direct-map use
    // before establishing a WC / Normal-NC alias (arm64 cache coherency).
    <crate::arch::CurrentArch as crate::arch::DmaSyncOps>::dma_map(
        direct_va,
        PAGE_SIZE as usize,
        crate::mm::dma::DmaDirection::Bidirectional,
    );
    // SAFETY: `frame` is freshly allocated, cache-cleaned, and exclusively
    // owned by this test; it is not accessed through the direct map while the
    // WC mapping exists.
    let Ok(ptr) = (unsafe { crate::mm::pgtable::ioremap::ioremap_wc(frame.phys_u64(), PAGE_SIZE) })
    else {
        <crate::arch::CurrentArch as crate::arch::DmaSyncOps>::dma_unmap(
            direct_va,
            PAGE_SIZE as usize,
            crate::mm::dma::DmaDirection::Bidirectional,
        );
        return Err(("ioremap_wc_map", 0));
    };
    let r = (|| {
        let base = core::ptr::NonNull::new(ptr).ok_or(("ioremap_wc_null", 0))?;
        // SAFETY: `ptr` maps the page `frame`, unmapped below after `io` drops.
        let io = unsafe { crate::mm::pgtable::mmio::IoMem::new(base, PAGE_SIZE as usize) };
        let src: [u8; 31] = core::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(5));
        io.copy_to(5, &src);
        let mut got = [0u8; 31];
        io.copy_from(5, &mut got);
        if got != src {
            return Err(("ioremap_wc_copy", 1));
        }
        io.memset(64, 0x5A, 29);
        let mut m = [0u8; 29];
        io.copy_from(64, &mut m);
        if m != [0x5A; 29] {
            return Err(("ioremap_wc_memset", 2));
        }
        io.fill32(128, 0xCAFE_BABE, 10);
        if io.read32(128) != 0xCAFE_BABE || io.read32(128 + 36) != 0xCAFE_BABE {
            return Err(("ioremap_wc_fill32", 3));
        }
        io.copy_within(5, 256, 31);
        io.copy_from(256, &mut got);
        if got != src {
            return Err(("ioremap_wc_copy_within", 4));
        }
        Ok(())
    })();
    // SAFETY: `ptr` was returned by `ioremap_wc(frame, PAGE_SIZE)` and `io` is gone.
    unsafe { crate::mm::pgtable::ioremap::iounmap(ptr, PAGE_SIZE) };
    // Invalidate direct-map cache lines before returning `frame` to WB pool.
    <crate::arch::CurrentArch as crate::arch::DmaSyncOps>::dma_unmap(
        direct_va,
        PAGE_SIZE as usize,
        crate::mm::dma::DmaDirection::Bidirectional,
    );
    drop(frame);
    r
}

/// Boot self-test of `base::firmware`: missing file returns `-ENOENT`, invalid
/// traversal name returns `-EINVAL`, and a file under `/lib/firmware/` on the
/// initramfs rootfs loads cleanly with exact payload bytes.
pub(super) fn firmware() -> TestResult {
    use crate::base::firmware::{firmware_request_nowarn, release_firmware, request_firmware};
    use crate::fs::InodeMode;
    use crate::fs::filesystems::ramfs::{ramfs_create_dir, ramfs_create_file_with_timestamp};
    use crate::fs::inode::Timespec;
    use crate::util::error::KernelError;

    if firmware_request_nowarn("hk_nonexistent_selftest.fw").err() != Some(KernelError::NotFound) {
        return Err(("fw_enoent", 1));
    }
    if firmware_request_nowarn("../etc/passwd").err() != Some(KernelError::InvalidArgument) {
        return Err(("fw_einval", 2));
    }

    // Create /lib/firmware/hk_selftest.fw on ramfs rootfs if /lib is on ramfs.
    if let Some(root) = crate::ns::init_mnt_ns().root_path() {
        let lib_dir = crate::fs::kern_path(b"/lib", crate::fs::LookupFlags::open())
            .map(|p| p.dentry.clone())
            .or_else(|_| ramfs_create_dir(&root.dentry, b"lib"));
        if let Ok(lib) = lib_dir {
            let fw_dir = crate::fs::kern_path(b"/lib/firmware", crate::fs::LookupFlags::open())
                .map(|p| p.dentry.clone())
                .or_else(|_| ramfs_create_dir(&lib, b"firmware"));
            if let Ok(fw_dir) = fw_dir {
                const PAYLOAD: &[u8] = b"HKFW-SELFTEST-01";
                let created = ramfs_create_file_with_timestamp(
                    &fw_dir,
                    b"hk_selftest.fw",
                    PAYLOAD,
                    InodeMode::regular(0o644),
                    0,
                    0,
                    Timespec::default(),
                );
                if created.is_ok() {
                    let fw = request_firmware("hk_selftest.fw").map_err(|_| ("fw_load", 3))?;
                    if fw.data() != PAYLOAD {
                        release_firmware(fw);
                        return Err(("fw_data", 4));
                    }
                    release_firmware(fw);
                }
            }
        }
    }
    Ok(())
}
