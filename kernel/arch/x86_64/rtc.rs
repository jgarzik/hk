//! CMOS Real-Time Clock (RTC) driver
//!
//! The RTC is a battery-backed clock that maintains wall-clock time when
//! the system is powered off. This driver reads the RTC at boot to seed
//! the kernel's wall-clock time.
//!
//! The RTC is accessed via CMOS ports 0x70 (address) and 0x71 (data).

use super::io::PortRange;
use crate::sync::IrqSpinlock;

/// Serializes CMOS index/data port (`0x70`/`0x71`) pairs across CPUs
/// (Linux `rtc_lock`). Leaf lock.
static RTC_LOCK: IrqSpinlock<()> = IrqSpinlock::new(());

/// CMOS ports: the index register, then the data register
// SAFETY: the CMOS/RTC index and data ports, driven by this file alone
// (under `RTC_LOCK`)
const CMOS: PortRange = unsafe { PortRange::new(0x70, 2) };
const CMOS_ADDR: u16 = 0;
const CMOS_DATA: u16 = 1;

/// RTC register addresses
const RTC_SECONDS: u8 = 0x00;
const RTC_MINUTES: u8 = 0x02;
const RTC_HOURS: u8 = 0x04;
const RTC_DAY: u8 = 0x07;
const RTC_MONTH: u8 = 0x08;
const RTC_YEAR: u8 = 0x09;
const RTC_STATUS_A: u8 = 0x0A;
const RTC_STATUS_B: u8 = 0x0B;

/// Read a CMOS register
fn cmos_read(reg: u8) -> u8 {
    // Disable NMI by setting bit 7, then select register
    CMOS.outb(CMOS_ADDR, reg | 0x80);
    CMOS.inb(CMOS_DATA)
}

/// Check if RTC update is in progress
fn update_in_progress() -> bool {
    cmos_read(RTC_STATUS_A) & 0x80 != 0
}

/// Convert BCD to binary
fn bcd_to_bin(bcd: u8) -> u8 {
    (bcd >> 4) * 10 + (bcd & 0x0F)
}

/// Read current time from RTC
///
/// Returns seconds since Unix epoch (1970-01-01 00:00:00 UTC)
pub fn read_rtc() -> i64 {
    let (mut sec, mut min, mut hour, day, month, mut year, status_b) = {
        let _g = RTC_LOCK.lock();
        // Wait for update-in-progress to clear
        // The RTC may be updating its registers, so we need to wait
        while update_in_progress() {
            core::hint::spin_loop();
        }

        // Read all time registers
        let mut sec = cmos_read(RTC_SECONDS);
        let mut min = cmos_read(RTC_MINUTES);
        let mut hour = cmos_read(RTC_HOURS);
        let day = cmos_read(RTC_DAY);
        let month = cmos_read(RTC_MONTH);
        let year = cmos_read(RTC_YEAR);

        // Read again and verify (in case update started during read)
        while update_in_progress() {
            core::hint::spin_loop();
        }

        let sec2 = cmos_read(RTC_SECONDS);
        let min2 = cmos_read(RTC_MINUTES);
        let hour2 = cmos_read(RTC_HOURS);

        // If values changed, read again
        if sec != sec2 || min != min2 || hour != hour2 {
            sec = cmos_read(RTC_SECONDS);
            min = cmos_read(RTC_MINUTES);
            hour = cmos_read(RTC_HOURS);
        }

        // Check if BCD mode (bit 2 of status B = 0 means BCD)
        let status_b = cmos_read(RTC_STATUS_B);
        (sec, min, hour, day, month, year, status_b)
    };
    let is_bcd = status_b & 0x04 == 0;
    let is_24hour = status_b & 0x02 != 0;

    if is_bcd {
        sec = bcd_to_bin(sec);
        min = bcd_to_bin(min);
        // Handle AM/PM bit in 12-hour mode before BCD conversion
        let pm = hour & 0x80 != 0;
        hour = bcd_to_bin(hour & 0x7F);
        if !is_24hour {
            hour = hour12(hour, pm);
        }
        year = bcd_to_bin(year);
    } else if !is_24hour {
        let pm = hour & 0x80 != 0;
        hour = hour12(hour & 0x7F, pm);
    }

    // Convert to binary values
    let day = if is_bcd { bcd_to_bin(day) } else { day };
    let month = if is_bcd { bcd_to_bin(month) } else { month };

    // Assume 21st century (year 00-99 -> 2000-2099)
    let year_full = 2000 + i64::from(year);

    // A time the clock cannot hold starts the system at 0 (Linux
    // rtc_valid_tm, then mach_get_cmos_time)
    crate::time::rtc::ymd_hms_to_unix(
        year_full,
        i64::from(month),
        i64::from(day),
        i64::from(hour),
        i64::from(min),
        i64::from(sec),
    )
    .unwrap_or(0)
}

/// A 12-hour clock's hour in 24 hours: 12 AM is 0, 12 PM is 12
fn hour12(hour: u8, pm: bool) -> u8 {
    hour % 12 + if pm { 12 } else { 0 }
}

/// Platform driver exposing the x86 CMOS RTC via `/sys/class/rtc/rtc0` and
/// `/dev/rtc0` (Linux `rtc_cmos`).
static RTC_CMOS_DRIVER: spin::Once<crate::base::DriverReg> = spin::Once::new();

/// Register the built-in `rtc_cmos` platform driver.
pub fn register_rtc_cmos_driver() {
    RTC_CMOS_DRIVER.call_once(|| {
        crate::base::Driver::register(
            "rtc_cmos",
            crate::base::platform::platform_bus().clone(),
            None,
            crate::util::kalloc::arc_nofail(crate::base::platform::Names(&["rtc_cmos"])),
            crate::util::kalloc::box_nofail(crate::base::FnDriverOps(rtc_cmos_probe)),
            None,
        )
        .expect("rtc_cmos driver")
    });
}

struct CmosRtcOps;

impl crate::time::rtc::RtcOps for CmosRtcOps {
    fn read_time(&self) -> Result<i64, crate::util::error::KernelError> {
        Ok(read_rtc())
    }
}

struct CmosRtcBound {
    rtc: crate::time::rtc::RtcDevice,
}

impl crate::base::Bound for CmosRtcBound {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    fn remove(&self) {
        self.rtc.remove();
    }
}

fn rtc_cmos_probe(
    dev: &alloc::sync::Arc<crate::base::Device>,
) -> Result<alloc::boxed::Box<dyn crate::base::Bound>, crate::util::error::KernelError> {
    let slot = crate::util::kalloc::try_box(core::mem::MaybeUninit::<CmosRtcBound>::uninit())?;
    let ops = crate::util::kalloc::try_arc(CmosRtcOps)?;
    let rtc = crate::time::rtc::rtc_device_register(dev, "rtc_cmos", ops)?;
    Ok(alloc::boxed::Box::write(slot, CmosRtcBound { rtc }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hours_and_dates() {
        assert_eq!(hour12(12, false), 0);
        assert_eq!(hour12(12, true), 12);
        assert_eq!(hour12(1, true), 13);
        assert_eq!(hour12(11, false), 11);
    }
}
