//! ARM AMBA / PrimeCell Bus (Linux `drivers/amba/bus.c`)
//!
//! Exposes `/sys/bus/amba` for ARM PrimeCell peripherals (PL011 UART, PL031 RTC,
//! etc.). Each registered device reads its hardware Peripheral ID (`0xFE0..0xFEC`)
//! and PrimeCell ID (`0xFF0..0xFFC`, magic `0xB105F00D`) unless overridden by
//! DT `arm,primecell-periphid`, publishes its `id` sysfs attribute (`%08x\n`),
//! and emits `AMBA_ID=%08x` and `MODALIAS=amba:d%08X` in uevents.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;
use core::ptr::read_volatile;

use spin::Once;

use super::bus::{BusOps, BusReg, BusType};
use super::core::{Device, DeviceInfo, device_create};
use super::driver::Driver;
use crate::fs::KernelError;
use crate::fs::filesystems::kernfs;
use crate::util::kalloc::{box_nofail, try_arc};

/// Standard ARM PrimeCell Component ID (CID0..CID3 = 0x0D, 0xF0, 0x05, 0xB1).
#[cfg_attr(
    all(target_arch = "x86_64", not(test)),
    expect(dead_code, reason = "aarch64 only")
)]
pub const AMBA_CID: u32 = 0xb105_f00d;

/// One match entry for an AMBA driver (`(dev.periphid & mask) == id`, Linux
/// `struct amba_id`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AmbaId {
    pub id: u32,
    pub mask: u32,
}

/// AMBA driver match table stored in `Driver.ids`.
pub struct AmbaIds(pub &'static [AmbaId]);

struct AmbaBusOps;

impl BusOps for AmbaBusOps {
    fn matches(&self, dev: &Arc<Device>, drv: &Arc<Driver>) -> bool {
        amba_match(dev, drv)
    }

    fn uevent(&self, dev: &Arc<Device>, env: &mut Vec<Vec<u8>>) {
        amba_uevent(dev, env);
    }
}

/// `/sys/bus/amba` (Linux `amba_bustype`).
static AMBA_BUS: Once<BusReg> = Once::new();

/// Borrow the registered `/sys/bus/amba` bus.
#[cfg_attr(target_arch = "x86_64", expect(dead_code, reason = "aarch64 only"))]
pub fn amba_bus() -> &'static Arc<BusType> {
    AMBA_BUS.get().expect("amba_init").bus()
}

/// Data attached to each `AMBA_BUS` `Device` (Linux `struct amba_device`).
pub struct AmbaDevice {
    #[cfg_attr(target_arch = "x86_64", expect(dead_code, reason = "aarch64 only"))]
    pub base: u64,
    #[cfg_attr(target_arch = "x86_64", expect(dead_code, reason = "aarch64 only"))]
    pub size: u64,
    #[cfg_attr(target_arch = "x86_64", expect(dead_code, reason = "aarch64 only"))]
    pub irq: Option<u32>,
    pub periphid: u32,
}

/// Borrow the [`AmbaDevice`] behind a `Device` on `AMBA_BUS`.
pub fn adev(dev: &Device) -> Option<&AmbaDevice> {
    dev.data::<AmbaDevice>()
}

/// Register `/sys/bus/amba` (Linux `amba_init`).
pub fn amba_init() {
    AMBA_BUS
        .call_once(|| BusType::register("amba", box_nofail(AmbaBusOps), None).expect("amba bus"));
}

fn amba_match(dev: &Device, drv: &Driver) -> bool {
    let Some(a) = adev(dev) else {
        return false;
    };
    let Some(AmbaIds(ids)) = drv.ids.downcast_ref::<AmbaIds>() else {
        return false;
    };
    ids.iter()
        .any(|entry| entry.mask != 0 && (a.periphid & entry.mask) == (entry.id & entry.mask))
}

fn amba_uevent(dev: &Device, env: &mut Vec<Vec<u8>>) {
    let Some(a) = adev(dev) else {
        return;
    };
    env.push(format!("AMBA_ID={:08x}", a.periphid).into_bytes());
    env.push(format!("MODALIAS=amba:d{:08X}", a.periphid).into_bytes());
}

#[cfg_attr(target_arch = "x86_64", expect(dead_code, reason = "aarch64 only"))]
fn amba_attrs(dev: &Arc<Device>) -> Result<(), KernelError> {
    let Some(a) = adev(dev) else {
        return Ok(());
    };
    let id = a.periphid;
    // Linux drivers/amba/bus.c:94: amba_attr_func(id, "%08x\n", dev->periphid);
    dev.create_file(
        b"id",
        0o444,
        kernfs::show(move |o| {
            let _ = writeln!(o, "{id:08x}");
        }),
    )?;
    Ok(())
}

/// Read PrimeCell Peripheral ID (`0xFE0..0xFEC`) and Component ID
/// (`0xFF0..0xFFC`) from the mapped register block of length `size` (>= 0x1000).
///
/// # Safety
/// `base` must point to a mapped MMIO region of at least `size` (>= 0x1000) bytes.
#[cfg_attr(
    all(target_arch = "x86_64", not(test)),
    expect(dead_code, reason = "aarch64 only")
)]
pub unsafe fn read_primecell_ids(base: *const u8, size: usize) -> (u32, u32) {
    if size < 0x1000 || !size.is_multiple_of(4) || !(base as usize).is_multiple_of(4) {
        return (0, 0);
    }
    let off = size - 0x20;
    let mut pid = 0u32;
    let mut cid = 0u32;
    for i in 0..4usize {
        // SAFETY: caller guarantees `base` covers `size` bytes of MMIO
        let p = unsafe { read_volatile(base.add(off + i * 4).cast::<u32>()) } & 0xff;
        // SAFETY: `off + 0x10 + i * 4` is within `size` bytes of MMIO
        let c = unsafe { read_volatile(base.add(off + 0x10 + i * 4).cast::<u32>()) } & 0xff;
        pid |= p << (i * 8);
        cid |= c << (i * 8);
    }
    (pid, cid)
}

/// Register an AMBA PrimeCell device on `/sys/bus/amba` (Linux
/// `amba_device_add`). If `periphid_override` is `Some(id)` (e.g. from DT
/// `arm,primecell-periphid`), that ID is used directly; otherwise the hardware
/// PID/CID registers at `base + size - 0x20` are probed via `ioremap`.
#[cfg_attr(target_arch = "x86_64", expect(dead_code, reason = "aarch64 only"))]
pub fn amba_device_register(
    name: String,
    base: u64,
    size: u64,
    irq: Option<u32>,
    periphid_override: Option<u32>,
) -> Result<Arc<Device>, KernelError> {
    let map_size = size.max(0x1000);
    let (periphid, cid) = if let Some(pid) = periphid_override {
        (pid, AMBA_CID)
    } else {
        // SAFETY: MMIO region discovered from DTB / platform description
        let virt = unsafe { crate::mm::pgtable::ioremap::ioremap(base, map_size) }?;
        // SAFETY: `virt` maps `map_size` (>= 0x1000) bytes of device MMIO
        let ids = unsafe { read_primecell_ids(virt.cast_const(), map_size as usize) };
        // SAFETY: `virt` was just mapped with `map_size` by `ioremap`
        unsafe { crate::mm::pgtable::ioremap::iounmap(virt, map_size) };
        ids
    };

    if periphid_override.is_none() && (cid != AMBA_CID || periphid == 0) {
        crate::printkln!(
            "amba {}: invalid PrimeCell IDs pid={:#010x} cid={:#010x}",
            name,
            periphid,
            cid
        );
        return Err(KernelError::NoDevice);
    }

    let data = try_arc(AmbaDevice {
        base,
        size: map_size,
        irq,
        periphid,
    })?;
    device_create(DeviceInfo {
        name,
        bus: Some(amba_bus().clone()),
        data: Some(data),
        attrs: Some(&amba_attrs),
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primecell_id_decode_and_match() {
        let mut regs = alloc::vec![0u32; 0x1000 / 4];
        // PL011 PID = 0x00041011, CID = 0xB105F00D
        let base_idx = (0x1000 - 0x20) / 4;
        regs[base_idx] = 0x11;
        regs[base_idx + 1] = 0x10;
        regs[base_idx + 2] = 0x04;
        regs[base_idx + 3] = 0x00;
        regs[base_idx + 4] = 0x0d;
        regs[base_idx + 5] = 0xf0;
        regs[base_idx + 6] = 0x05;
        regs[base_idx + 7] = 0xb1;
        // SAFETY: `regs` is a valid 4096-byte buffer
        let (pid, cid) = unsafe { read_primecell_ids(regs.as_ptr().cast::<u8>(), 0x1000) };
        assert_eq!(pid, 0x0004_1011);
        assert_eq!(cid, AMBA_CID);

        // Mask matching (PL011 rev bits in upper 12 bits)
        let pl011 = AmbaId {
            id: 0x0004_1011,
            mask: 0x000f_ffff,
        };
        assert_eq!(0x0024_1011 & pl011.mask, pl011.id & pl011.mask);
        assert_ne!(0x0004_1031 & pl011.mask, pl011.id & pl011.mask);
    }
}
