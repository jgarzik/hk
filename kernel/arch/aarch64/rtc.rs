//! ARM PL031 Real-Time Clock (RTC) AMBA PrimeCell Driver (Linux `rtc-pl031`)
//!
//! The PL031 stores wall-clock time as seconds since the Unix epoch.
//! - Early boot reads from QEMU virt's fixed IO mapping (`0x0901_0000`) to seed
//!   kernel wall-clock time before `ioremap` / AMBA bus exist.
//! - Once `AMBA_BUS` probes `PL031_DRIVER` (`0x00041031`), it maps the device's
//!   DT-discovered `base` and registers `/sys/class/rtc/rtc0` + `/dev/rtc0`
//!   supporting both `RTC_RD_TIME` (`RTCDR`) and `RTC_SET_TIME` (`RTCLR`).
#![expect(clippy::undocumented_unsafe_blocks)] // TODO(unsafe): SAFETY comments (doc/UNSAFE.md)

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::any::Any;
use core::ptr;

use crate::base::amba::{AMBA_BUS, AmbaId, AmbaIds, adev};
use crate::base::{Bound, Device, Driver};
use crate::hw::rtc::{RtcDevice, RtcOps, rtc_device_register};
use crate::util::error::KernelError;
use crate::util::kalloc::{try_arc, try_box};

/// PL031 base address on QEMU virt platform (early boot before DT/AMBA probe)
const PL031_BASE: usize = super::paging::io_va(0x0901_0000) as usize;

/// Register offsets
const RTCDR: usize = 0x000; // Data Register (read-only current time)
const RTCLR: usize = 0x008; // Load Register (write to set current time)
const RTCCR: usize = 0x00C; // Control Register

/// Read the current time from the PL031 RTC (early boot)
pub fn read_rtc() -> i64 {
    let time = unsafe { ptr::read_volatile((PL031_BASE + RTCDR) as *const u32) };
    i64::from(time)
}

/// Initialize the PL031 RTC (ensure bit 0 in RTCCR is set)
pub fn init() {
    unsafe {
        let ctrl = ptr::read_volatile((PL031_BASE + RTCCR) as *const u32);
        if ctrl & 1 == 0 {
            ptr::write_volatile((PL031_BASE + RTCCR) as *mut u32, ctrl | 1);
        }
    }
}

static PL031_AMBA_IDS: [AmbaId; 1] = [AmbaId {
    id: 0x0004_1031,
    mask: 0x000f_ffff,
}];

/// The PL031 AMBA driver (Linux `rtc-pl031`)
pub static PL031_DRIVER: Driver = Driver::new(
    "rtc-pl031",
    &AMBA_BUS,
    None,
    &AmbaIds(&PL031_AMBA_IDS),
    pl031_probe,
);

struct Pl031Ops {
    virt: usize,
    size: u64,
}

impl Drop for Pl031Ops {
    fn drop(&mut self) {
        unsafe { crate::mm::ioremap::iounmap(self.virt as *mut u8, self.size) };
    }
}

impl RtcOps for Pl031Ops {
    fn read_time(&self) -> Result<i64, KernelError> {
        let secs = unsafe { ptr::read_volatile((self.virt + RTCDR) as *const u32) };
        Ok(i64::from(secs))
    }

    fn set_time(&self, secs: i64) -> Result<(), KernelError> {
        let v = u32::try_from(secs).map_err(|_| KernelError::InvalidArgument)?;
        unsafe {
            ptr::write_volatile((self.virt + RTCLR) as *mut u32, v);
        }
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
    let size = a.size.max(0x1000);
    let virt = unsafe { crate::mm::ioremap::ioremap(a.base, size) }? as usize;
    unsafe {
        let ctrl = ptr::read_volatile((virt + RTCCR) as *const u32);
        if ctrl & 1 == 0 {
            ptr::write_volatile((virt + RTCCR) as *mut u32, ctrl | 1);
        }
    }
    let ops = match try_arc(Pl031Ops { virt, size }) {
        Ok(o) => o,
        Err(e) => {
            unsafe { crate::mm::ioremap::iounmap(virt as *mut u8, size) };
            return Err(e);
        }
    };
    let rtc = rtc_device_register(dev, "rtc-pl031", ops)?;
    Ok(Box::write(slot, Pl031Bound { rtc }))
}
