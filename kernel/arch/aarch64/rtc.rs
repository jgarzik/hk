//! ARM PL031 Real-Time Clock (RTC) AMBA PrimeCell Driver (Linux `rtc-pl031`)
//!
//! The PL031 stores wall-clock time as seconds since the Unix epoch.
//! - Early boot reads from QEMU virt's fixed IO mapping (`0x0901_0000`) to seed
//!   kernel wall-clock time before `ioremap` / AMBA bus exist.
//! - Once `AMBA_BUS` probes `PL031_DRIVER` (`0x00041031`), it maps the device's
//!   DT-discovered `base` and registers `/sys/class/rtc/rtc0` + `/dev/rtc0`
//!   supporting both `RTC_RD_TIME` (`RTCDR`) and `RTC_SET_TIME` (`RTCLR`).

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::any::Any;
use core::ptr::NonNull;

use crate::base::amba::{AmbaId, AmbaIds, adev, amba_bus};
use crate::base::{Bound, Device, Driver, DriverReg, FnDriverOps};
use crate::mm::pgtable::mmio::{IoMem, IoRemap};
use crate::sync::BootOnce;
use crate::time::rtc::{RtcDevice, RtcOps, rtc_device_register};
use crate::util::error::KernelError;
use crate::util::kalloc::{try_arc, try_box};

/// Fallback PL031 physical base on QEMU virt when booting without a DTB.
pub const QEMU_VIRT_PL031_PHYS: u64 = 0x0901_0000;
const PL031_LEN: usize = 0x1000;

/// Register offsets
const RTCDR: usize = 0x000; // Data Register (read-only current time)
const RTCLR: usize = 0x008; // Load Register (write to set current time)
const RTCCR: usize = 0x00C; // Control Register

/// Early-boot PL031 MMIO window bound from DTB (or QEMU virt fallback without
/// a DTB). Absent on boards without an early-mapped PL031.
static EARLY_RTC: BootOnce<IoMem> = BootOnce::new();

/// Read the current time from the early PL031 RTC (0 if none is bound).
pub fn read_rtc() -> i64 {
    EARLY_RTC.get().map_or(0, |r| i64::from(r.read32(RTCDR)))
}

/// Bind and enable the early PL031 RTC at physical address `phys`.
///
/// Addresses outside the early 1 GiB device window (`IO_SIZE`) are skipped
/// here and mapped via `ioremap` when the AMBA `rtc-pl031` driver probes.
pub fn init(phys: u64) {
    let Some(end) = phys.checked_add(PL031_LEN as u64) else {
        return;
    };
    if end > super::paging::IO_SIZE {
        return;
    }
    let va = super::paging::io_va(phys) as usize;
    // SAFETY: `phys + PL031_LEN <= IO_SIZE` (checked above), so `io_va(phys)`
    // is a non-zero permanent device-MMIO mapping in both the boot and swapper
    // page tables for the kernel's lifetime.
    let regs = unsafe {
        IoMem::new(
            NonNull::new_unchecked(crate::util::addr::fixed(va)),
            PL031_LEN,
        )
    };
    EARLY_RTC.set(regs);
    if let Some(rtc) = EARLY_RTC.get() {
        let ctrl = rtc.read32(RTCCR);
        if ctrl & 1 == 0 {
            rtc.write32(RTCCR, ctrl | 1);
        }
    }
}

static PL031_AMBA_IDS: [AmbaId; 1] = [AmbaId {
    id: 0x0004_1031,
    mask: 0x000f_ffff,
}];

/// The PL031 AMBA driver (Linux `rtc-pl031`)
static PL031_DRIVER: spin::Once<DriverReg> = spin::Once::new();

/// Register the built-in `rtc-pl031` AMBA driver.
pub fn register_pl031_driver() {
    PL031_DRIVER.call_once(|| {
        Driver::register(
            "rtc-pl031",
            amba_bus().clone(),
            None,
            crate::util::kalloc::arc_nofail(AmbaIds(&PL031_AMBA_IDS)),
            crate::util::kalloc::box_nofail(FnDriverOps(pl031_probe)),
            None,
        )
        .expect("rtc-pl031 driver")
    });
}

struct Pl031Ops {
    io: IoRemap,
}

impl RtcOps for Pl031Ops {
    fn read_time(&self) -> Result<i64, KernelError> {
        Ok(i64::from(self.io.read32(RTCDR)))
    }

    fn set_time(&self, secs: i64) -> Result<(), KernelError> {
        let v = u32::try_from(secs).map_err(|_| KernelError::InvalidArgument)?;
        self.io.write32(RTCLR, v);
        Ok(())
    }
}

struct Pl031Bound {
    rtc: RtcDevice,
}

impl Bound for Pl031Bound {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn remove(&self) {
        self.rtc.remove();
    }
}

fn pl031_probe(dev: &Arc<Device>) -> Result<Box<dyn Bound>, KernelError> {
    let a = adev(dev).ok_or(KernelError::NoDevice)?;
    let slot = try_box(core::mem::MaybeUninit::<Pl031Bound>::uninit())?;
    let size = usize::try_from(a.size.max(PL031_LEN as u64)).unwrap_or(PL031_LEN);
    // SAFETY: AMBA/DT-discovered PL031 MMIO register block.
    let io = unsafe { IoRemap::new(a.base, size) }.ok_or(KernelError::OutOfMemory)?;
    let ctrl = io.read32(RTCCR);
    if ctrl & 1 == 0 {
        io.write32(RTCCR, ctrl | 1);
    }
    let ops = try_arc(Pl031Ops { io })?;
    let rtc = rtc_device_register(dev, "rtc-pl031", ops)?;
    Ok(Box::write(slot, Pl031Bound { rtc }))
}
