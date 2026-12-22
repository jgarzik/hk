//! Virtual console screen memory devices (`/dev/vcs*`, `/dev/vcsu*`, `/dev/vcsa*`)
//! (Linux `drivers/tty/vt/vc_screen.c`).
//!
//! Major 7 (`major::VCS`):
//! - Minors `0..64`: `/dev/vcs`, `/dev/vcs1..vcs63` (1 byte glyph per cell)
//! - Minors `64..128`: `/dev/vcsu`, `/dev/vcsu1..vcsu63` (4-byte LE Unicode per cell)
//! - Minors `128..192`: `/dev/vcsa`, `/dev/vcsa1..vcsa63` (4-byte `[rows, cols, x, y]`
//!   header + 2-byte LE `(glyph, attr)` cells)
//!
//! Minor `0` / `64` / `128` always follows `FG_CONSOLE`; minor `N` / `64+N` / `128+N`
//! (`1..=63`) accesses VC `N - 1` (`ENXIO` if unallocated).

use alloc::format;
use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use spin::Once;

use crate::base::{Class, ClassReg, Device, DeviceInfo, NoopClassOps, device_create};
use crate::fs::File;
use crate::fs::chardev::{CharDevice, DevId, major, register_chardev};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::io::poll::{POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM, PollTable};
use crate::sync::Spinlock;
use crate::util::error::KernelError;
use crate::util::kalloc::{arc_nofail, box_nofail};

use super::consolemap::{glyph_to_uni, uni_to_glyph};
use super::{CONSOLE_SEM, FG_CONSOLE, MAX_NR_CONSOLES, VC_TABLE};

/// `/sys/class/vc` class (Linux `vc_class`).
static VC_CLASS: Once<ClassReg> = Once::new();

fn vc_class() -> &'static Arc<Class> {
    VC_CLASS.get().expect("vcs_init").class()
}

/// Live `/sys/class/vc/{vcsN,vcsuN,vcsaN}` class devices for dynamically
/// allocated VCs (`N >= 2`, i.e., `vc_idx >= 1`).
type VcsNodes = [Option<[Arc<Device>; 3]>; MAX_NR_CONSOLES];
static VCS_DEVICES: Spinlock<VcsNodes> = Spinlock::new([const { None }; MAX_NR_CONSOLES]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VcsKind {
    /// `/dev/vcs*` (minors 0..64): raw glyph bytes.
    Vcs,
    /// `/dev/vcsu*` (minors 64..128): 32-bit LE Unicode codepoints.
    Vcsu,
    /// `/dev/vcsa*` (minors 128..192): 4-byte header + 16-bit LE `(glyph, attr)`.
    Vcsa,
}

struct VcsCharDevice {
    kind: VcsKind,
    /// `0` = follow `fg_console`; `1..=63` = VC `cons - 1`.
    cons: usize,
}

impl VcsCharDevice {
    fn resolve_vc_idx(&self) -> usize {
        if self.cons == 0 {
            FG_CONSOLE.load(Ordering::Acquire)
        } else {
            self.cons - 1
        }
    }
}

impl CharDevice for VcsCharDevice {
    fn name(&self) -> &str {
        match self.kind {
            VcsKind::Vcs => "vcs",
            VcsKind::Vcsu => "vcsu",
            VcsKind::Vcsa => "vcsa",
        }
    }

    fn can_poll(&self) -> bool {
        true
    }

    fn open(&self, _file: &File) -> Result<(), KernelError> {
        let vc_idx = self.resolve_vc_idx();
        let _g = CONSOLE_SEM.lock();
        if VC_TABLE.lock()[vc_idx].is_none() {
            return Err(KernelError::NoDeviceOrAddress);
        }
        Ok(())
    }

    fn read(&self, file: &File, to: &mut IovDest<'_>) -> Result<usize, KernelError> {
        let pos = file.get_pos() as usize;
        let want = to.len();
        if want == 0 {
            return Ok(0);
        }

        let vc_idx = self.resolve_vc_idx();
        let _g = CONSOLE_SEM.lock();
        let Some(vc) = VC_TABLE.lock()[vc_idx].clone() else {
            return Err(KernelError::NoDeviceOrAddress);
        };
        let total = {
            let st = vc.draw.lock();
            let cells = st.cols * st.rows;
            match self.kind {
                VcsKind::Vcs => cells,
                VcsKind::Vcsu => cells * 4,
                VcsKind::Vcsa => 4 + cells * 2,
            }
        };
        if pos >= total {
            return Ok(0);
        }
        let n = want.min(total - pos);
        // Allocate output buffer under CONSOLE_SEM (sleeping) before acquiring Vc.draw (IrqSpinlock).
        let mut out = alloc::vec::Vec::new();
        out.try_reserve_exact(n)
            .map_err(|_| KernelError::OutOfMemory)?;
        let st = vc.draw.lock();

        match self.kind {
            VcsKind::Vcs => {
                for &cell in &st.screen[pos..pos + n] {
                    out.push((cell & 0xff) as u8);
                }
            }
            VcsKind::Vcsu => {
                let mut cur = pos;
                let end = pos + n;
                while cur < end {
                    let idx = cur / 4;
                    let byte_off = cur % 4;
                    let bytes = st.uni[idx].to_le_bytes();
                    let take = (4 - byte_off).min(end - cur);
                    out.extend_from_slice(&bytes[byte_off..byte_off + take]);
                    cur += take;
                }
            }
            VcsKind::Vcsa => {
                let hdr = [
                    st.rows.min(255) as u8,
                    st.cols.min(255) as u8,
                    st.x.min(255) as u8,
                    st.y.min(255) as u8,
                ];
                let mut cur = pos;
                let end = pos + n;
                while cur < end {
                    if cur < 4 {
                        let take = (4 - cur).min(end - cur);
                        out.extend_from_slice(&hdr[cur..cur + take]);
                        cur += take;
                    } else {
                        let rel = cur - 4;
                        let idx = rel / 2;
                        let byte_off = rel % 2;
                        let bytes = st.screen[idx].to_le_bytes();
                        let take = (2 - byte_off).min(end - cur);
                        out.extend_from_slice(&bytes[byte_off..byte_off + take]);
                        cur += take;
                    }
                }
            }
        }
        drop(st);
        drop(_g);

        let copied = to.copy_to(&out)?;
        file.set_pos((pos + copied) as u64);
        Ok(copied)
    }

    fn write(&self, file: &File, from: &mut IovSource<'_>) -> Result<usize, KernelError> {
        let pos = file.get_pos() as usize;
        let want = from.len().min(256 * 1024);
        if want == 0 {
            return Ok(0);
        }
        let mut src = alloc::vec::Vec::new();
        src.try_reserve_exact(want)
            .map_err(|_| KernelError::OutOfMemory)?;
        src.resize(want, 0);
        let got = from.copy_from(&mut src)?;
        src.truncate(got);

        let vc_idx = self.resolve_vc_idx();
        let g = CONSOLE_SEM.lock();
        let Some(vc) = VC_TABLE.lock()[vc_idx].clone() else {
            return Err(KernelError::NoDeviceOrAddress);
        };
        let sw = vc.ctl(&g).sw;
        let mut st = vc.draw.lock();
        let cols = st.cols;
        let cells = cols * st.rows;
        let total = match self.kind {
            VcsKind::Vcs => cells,
            VcsKind::Vcsu => cells * 4,
            VcsKind::Vcsa => 4 + cells * 2,
        };
        if pos >= total {
            return Ok(0);
        }
        let n = src.len().min(total - pos);
        match self.kind {
            VcsKind::Vcs => {
                for (i, &b) in src[..n].iter().enumerate() {
                    let idx = pos + i;
                    let attr = st.screen[idx] & 0xff00;
                    st.screen[idx] = attr | u16::from(b);
                    st.uni[idx] = glyph_to_uni(b);
                    st.mark_dirty_row(idx / cols);
                }
            }
            VcsKind::Vcsu => {
                let mut cur = pos;
                let end = pos + n;
                let mut off = 0usize;
                while cur < end {
                    let idx = cur / 4;
                    let byte_off = cur % 4;
                    let take = (4 - byte_off).min(end - cur);
                    let mut bytes = st.uni[idx].to_le_bytes();
                    bytes[byte_off..byte_off + take].copy_from_slice(&src[off..off + take]);
                    let ch = u32::from_le_bytes(bytes);
                    st.uni[idx] = ch;
                    let attr = st.screen[idx] & 0xff00;
                    st.screen[idx] = attr | u16::from(uni_to_glyph(ch));
                    st.mark_dirty_row(idx / cols);
                    cur += take;
                    off += take;
                }
            }
            VcsKind::Vcsa => {
                let mut cur = pos;
                let end = pos + n;
                let mut off = 0usize;
                let mut new_x = st.x;
                let mut new_y = st.y;
                let mut moved = false;
                while cur < end {
                    if cur < 4 {
                        match cur {
                            2 => {
                                new_x = usize::from(src[off]);
                                moved = true;
                            }
                            3 => {
                                new_y = usize::from(src[off]);
                                moved = true;
                            }
                            _ => {}
                        }
                        cur += 1;
                        off += 1;
                    } else {
                        let rel = cur - 4;
                        let idx = rel / 2;
                        let byte_off = rel % 2;
                        let take = (2 - byte_off).min(end - cur);
                        let mut bytes = st.screen[idx].to_le_bytes();
                        bytes[byte_off..byte_off + take].copy_from_slice(&src[off..off + take]);
                        let cell = u16::from_le_bytes(bytes);
                        st.screen[idx] = cell;
                        st.uni[idx] = glyph_to_uni((cell & 0xff) as u8);
                        st.mark_dirty_row(idx / cols);
                        cur += take;
                        off += take;
                    }
                }
                if moved {
                    st.gotoxy(new_x, new_y);
                }
            }
        }
        if vc_idx == FG_CONSOLE.load(Ordering::Acquire) {
            st.flush_to(sw);
        }
        drop(st);
        drop(g);
        file.set_pos((pos + n) as u64);
        Ok(n)
    }

    fn llseek(&self, file: &File, offset: i64, whence: i32) -> Result<u64, KernelError> {
        let vc_idx = self.resolve_vc_idx();
        let _g = CONSOLE_SEM.lock();
        let Some(vc) = VC_TABLE.lock()[vc_idx].clone() else {
            return Err(KernelError::NoDeviceOrAddress);
        };
        let total = {
            let st = vc.draw.lock();
            let cells = st.cols * st.rows;
            match self.kind {
                VcsKind::Vcs => cells,
                VcsKind::Vcsu => cells * 4,
                VcsKind::Vcsa => 4 + cells * 2,
            }
        };
        drop(_g);
        crate::fs::file::generic_llseek(file, total as u64, offset, whence)
    }

    fn poll(&self, _file: &File, _pt: Option<&mut PollTable<'_>>) -> u16 {
        POLLIN | POLLRDNORM | POLLOUT | POLLWRNORM
    }
}

/// Register major 7 chardevs (`vcs`/`vcsu`/`vcsa` + `1..=63`) and create boot
/// `/dev/{vcs,vcsu,vcsa,vcs1,vcsu1,vcsa1}` nodes (Linux `vcs_init`).
pub fn vcs_init() {
    VC_CLASS.call_once(|| {
        Class::register("vc", box_nofail(NoopClassOps), false, None).expect("vc class")
    });

    for cons in 0..=MAX_NR_CONSOLES {
        let m = cons as u16;
        let _ = register_chardev(
            DevId::new(major::VCS, m),
            arc_nofail(VcsCharDevice {
                kind: VcsKind::Vcs,
                cons,
            }),
        );
        let _ = register_chardev(
            DevId::new(major::VCS, 64 + m),
            arc_nofail(VcsCharDevice {
                kind: VcsKind::Vcsu,
                cons,
            }),
        );
        let _ = register_chardev(
            DevId::new(major::VCS, 128 + m),
            arc_nofail(VcsCharDevice {
                kind: VcsKind::Vcsa,
                cons,
            }),
        );
    }

    for (name, minor) in [
        ("vcs", 0u16),
        ("vcsu", 64),
        ("vcsa", 128),
        ("vcs1", 1),
        ("vcsu1", 65),
        ("vcsa1", 129),
    ] {
        let _ = device_create(DeviceInfo {
            class: Some(vc_class().clone()),
            devt: Some(DevId::new(major::VCS, minor)),
            ..DeviceInfo::named(name)
        });
    }
}

/// Create `/dev/vcsN`, `/dev/vcsuN`, `/dev/vcsaN` (`N = vc_idx + 1 >= 2`) when
/// VC `vc_idx` is allocated (Linux `vcs_make_sysfs`, called under `CONSOLE_SEM`).
pub fn vcs_make_sysfs(vc_idx: usize) {
    if vc_idx == 0 || vc_idx >= MAX_NR_CONSOLES {
        return;
    }
    if VCS_DEVICES.lock()[vc_idx].is_some() {
        return;
    }
    let n = vc_idx + 1;
    let d1 = device_create(DeviceInfo {
        class: Some(vc_class().clone()),
        devt: Some(DevId::new(major::VCS, n as u16)),
        ..DeviceInfo::named(&format!("vcs{}", n))
    });
    let d2 = device_create(DeviceInfo {
        class: Some(vc_class().clone()),
        devt: Some(DevId::new(major::VCS, (64 + n) as u16)),
        ..DeviceInfo::named(&format!("vcsu{}", n))
    });
    let d3 = device_create(DeviceInfo {
        class: Some(vc_class().clone()),
        devt: Some(DevId::new(major::VCS, (128 + n) as u16)),
        ..DeviceInfo::named(&format!("vcsa{}", n))
    });
    match (d1, d2, d3) {
        (Ok(a), Ok(b), Ok(c)) => {
            let old = VCS_DEVICES.lock()[vc_idx].replace([a, b, c]);
            drop(old);
        }
        (r1, r2, r3) => {
            if let Ok(a) = r1 {
                a.del();
            }
            if let Ok(b) = r2 {
                b.del();
            }
            if let Ok(c) = r3 {
                c.del();
            }
        }
    }
}

/// Remove `/dev/vcsN`, `/dev/vcsuN`, `/dev/vcsaN` (`N = vc_idx + 1 >= 2`) when
/// VC `vc_idx` is deallocated (Linux `vcs_remove_sysfs`, called under `CONSOLE_SEM`).
pub fn vcs_remove_sysfs(vc_idx: usize) {
    if vc_idx == 0 || vc_idx >= MAX_NR_CONSOLES {
        return;
    }
    let devs = VCS_DEVICES.lock()[vc_idx].take();
    if let Some([a, b, c]) = devs {
        a.del();
        b.del();
        c.del();
    }
}
