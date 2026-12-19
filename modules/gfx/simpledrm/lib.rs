//! Loadable SimpleDRM Driver (`simpledrm.ko`, Linux
//! `drivers/gpu/drm/tiny/simpledrm.c`).
//!
//! Exposes a firmware-initialized linear framebuffer (Multiboot2 / UEFI GOP on
//! x86-64 or DTB `simple-framebuffer` on aarch64) as a DRM/KMS `/dev/dri/cardN`
//! device through the versioned kernel/driver C-ABI (`hk_boot_fb_info`,
//! `hk_ioremap_wc`, `hk_drm_register`).
//!
//! Userspace dumb buffers are RAM-backed shadow surfaces managed by
//! `kernel/gfx/mod_drm.rs`; `SETCRTC` and `DIRTYFB` blit damaged rectangles
//! into the write-combining firmware framebuffer with aligned volatile stores.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use hk_mod::dma::IoMem;
use hk_mod::drm::format as drm_fmt;
use hk_mod::drv_abi::HkBootFbInfo;

/// Maximum framebuffer dimension accepted from firmware (matches `mod_drm.rs`).
pub const MAX_FB_DIM: u32 = 8192;

/// Active scanout window inside a source dumb buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanoutWindow {
    pub src_x: u32,
    pub src_y: u32,
    pub width: u32,
    pub height: u32,
}

/// Clipped 2D rectangle to copy from a dumb buffer to the firmware framebuffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlitRect {
    pub src_x: u32,
    pub src_y: u32,
    pub dst_x: u32,
    pub dst_y: u32,
    pub width: u32,
    pub height: u32,
}

/// Compute 4-byte-aligned dumb buffer row pitch matching `kernel/gfx/mod_drm.rs`.
pub const fn dumb_pitch(width: u32, bpp: u32) -> Option<u32> {
    let Some(raw) = width.checked_mul(bpp) else {
        return None;
    };
    let Some(aligned) = raw.checked_add(3) else {
        return None;
    };
    Some(aligned & !3)
}

/// Validate firmware boot framebuffer metadata, returning bytes per pixel.
pub fn validate_boot_fb(fb: &HkBootFbInfo) -> Option<u32> {
    if fb.phys_addr == 0
        || fb.width == 0
        || fb.height == 0
        || fb.width > MAX_FB_DIM
        || fb.height > MAX_FB_DIM
    {
        return None;
    }
    let bpp = drm_fmt::bytes_per_pixel(fb.format)?;
    let min_pitch = fb.width.checked_mul(bpp)?;
    if fb.pitch < min_pitch {
        return None;
    }
    let min_size = u64::from(fb.pitch).checked_mul(u64::from(fb.height))?;
    if fb.size < min_size
        || fb.phys_addr.checked_add(fb.size).is_none()
        || usize::try_from(fb.size).is_err()
    {
        return None;
    }
    Some(bpp)
}

/// Clip a damaged source rect `(dmg_x, dmg_y, dmg_w, dmg_h)` against the active
/// scanout window and firmware framebuffer dimensions.
#[allow(clippy::too_many_arguments)]
pub fn compute_blit_rect(
    fb_w: u32,
    fb_h: u32,
    src_w: u32,
    src_h: u32,
    win: ScanoutWindow,
    dmg_x: u32,
    dmg_y: u32,
    dmg_w: u32,
    dmg_h: u32,
) -> Option<BlitRect> {
    let vis_w = win.width.min(fb_w).min(src_w.saturating_sub(win.src_x));
    let vis_h = win.height.min(fb_h).min(src_h.saturating_sub(win.src_y));
    let ix0 = dmg_x.max(win.src_x);
    let iy0 = dmg_y.max(win.src_y);
    let ix1 = dmg_x
        .saturating_add(dmg_w)
        .min(win.src_x.saturating_add(vis_w));
    let iy1 = dmg_y
        .saturating_add(dmg_h)
        .min(win.src_y.saturating_add(vis_h));
    if ix0 >= ix1 || iy0 >= iy1 {
        return None;
    }
    Some(BlitRect {
        src_x: ix0,
        src_y: iy0,
        dst_x: ix0 - win.src_x,
        dst_y: iy0 - win.src_y,
        width: ix1 - ix0,
        height: iy1 - iy0,
    })
}

/// Copy pixel rectangle `rect` from scatter-gather RAM runs into a linear
/// write-combining framebuffer using aligned volatile transfers.
pub fn blit_sg_rect(
    src_runs: &[IoMem],
    src_pitch: u32,
    dst: &IoMem,
    dst_pitch: u32,
    bpp: u32,
    rect: BlitRect,
) {
    let row_bytes = (rect.width as usize).saturating_mul(bpp as usize);
    if row_bytes == 0 || rect.height == 0 {
        return;
    }
    let mut chunk = [0u8; 1024];
    let mut run_idx = 0usize;
    let mut run_start = 0usize;

    for row in 0..rect.height {
        let mut src_off = (rect.src_y as usize)
            .saturating_add(row as usize)
            .saturating_mul(src_pitch as usize)
            .saturating_add((rect.src_x as usize).saturating_mul(bpp as usize));
        let mut dst_off = (rect.dst_y as usize)
            .saturating_add(row as usize)
            .saturating_mul(dst_pitch as usize)
            .saturating_add((rect.dst_x as usize).saturating_mul(bpp as usize));
        let mut rem = row_bytes;

        while run_idx < src_runs.len()
            && run_start.saturating_add(src_runs[run_idx].len()) <= src_off
        {
            run_start = run_start.saturating_add(src_runs[run_idx].len());
            run_idx += 1;
        }

        while rem > 0 && run_idx < src_runs.len() {
            let run = &src_runs[run_idx];
            let Some(in_run) = src_off.checked_sub(run_start) else {
                break;
            };
            let avail = run.len().saturating_sub(in_run);
            let dst_avail = dst.len().saturating_sub(dst_off);
            let take = rem.min(avail).min(dst_avail).min(chunk.len());
            if take == 0 {
                break;
            }
            run.copy_from(in_run, &mut chunk[..take]);
            dst.copy_to(dst_off, &chunk[..take]);
            src_off += take;
            dst_off += take;
            rem -= take;
            if in_run + take >= run.len() {
                run_start = run_start.saturating_add(run.len());
                run_idx += 1;
            }
        }
    }
}

#[cfg(not(test))]
mod ko {
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use core::ptr::NonNull;
    use core::sync::atomic::{AtomicPtr, Ordering};

    use hk_mod::dma::{IoMem, IoRemap, phys_to_virt};
    use hk_mod::drm::{DrmDev, DrmOps, boot_fb_info};
    use hk_mod::drv_abi::HkDrmSgEntry;
    use hk_mod::err::{EINVAL, ENODEV, ENOMEM, ModResult};
    use hk_mod::sync::SleepMutex;
    use hk_mod::{printkln, try_box};

    use super::{ScanoutWindow, blit_sg_rect, compute_blit_rect, dumb_pitch, validate_boot_fb};

    struct Resource {
        id: u32,
        width: u32,
        height: u32,
        pitch: u32,
        runs: Vec<IoMem>,
    }

    #[derive(Clone, Copy)]
    struct ActiveScanout {
        res_id: u32,
        win: ScanoutWindow,
    }

    struct SimpleDrmState {
        resources: Vec<Resource>,
        active: Option<ActiveScanout>,
    }

    struct SimpleDrmOps {
        fb_map: IoRemap,
        fb_width: u32,
        fb_height: u32,
        fb_pitch: u32,
        fb_format: u32,
        fb_bpp: u32,
        state: SleepMutex<SimpleDrmState>,
    }

    impl DrmOps for SimpleDrmOps {
        fn create_resource(
            &self,
            resource_id: u32,
            width: u32,
            height: u32,
            format: u32,
            sg: &[HkDrmSgEntry],
        ) -> i32 {
            if resource_id == 0 || width == 0 || height == 0 || sg.is_empty() {
                return EINVAL;
            }
            if format != self.fb_format {
                return EINVAL;
            }
            let Some(pitch) = dumb_pitch(width, self.fb_bpp) else {
                return EINVAL;
            };
            let Some(needed) = u64::from(pitch).checked_mul(u64::from(height)) else {
                return EINVAL;
            };

            let mut runs = Vec::new();
            if runs.try_reserve_exact(sg.len()).is_err() {
                return ENOMEM;
            }
            let mut total = 0u64;
            for entry in sg {
                if entry.len == 0 {
                    continue;
                }
                let Some(base) = NonNull::new(phys_to_virt(entry.addr)) else {
                    return EINVAL;
                };
                // SAFETY: `ModDrmDev` keeps the `SharedRegion` backing frames
                // pinned until after `destroy_resource(resource_id)` returns.
                let io = unsafe { IoMem::new(base, entry.len as usize) };
                total = total.saturating_add(u64::from(entry.len));
                runs.push(io);
            }
            if total < needed {
                return EINVAL;
            }

            let mut st = self.state.lock();
            if st.resources.iter().any(|r| r.id == resource_id) {
                return EINVAL;
            }
            if st.resources.try_reserve(1).is_err() {
                return ENOMEM;
            }
            st.resources.push(Resource {
                id: resource_id,
                width,
                height,
                pitch,
                runs,
            });
            0
        }

        fn destroy_resource(&self, resource_id: u32) {
            let mut st = self.state.lock();
            if st.active.is_some_and(|a| a.res_id == resource_id) {
                st.active = None;
            }
            if let Some(pos) = st.resources.iter().position(|r| r.id == resource_id) {
                st.resources.swap_remove(pos);
            }
        }

        fn set_scanout(
            &self,
            scanout_id: u32,
            resource_id: u32,
            x: u32,
            y: u32,
            w: u32,
            h: u32,
        ) -> i32 {
            if scanout_id != 0 {
                return EINVAL;
            }
            let mut st = self.state.lock();
            if resource_id == 0 {
                st.active = None;
                return 0;
            }
            if !st.resources.iter().any(|r| r.id == resource_id) {
                return EINVAL;
            }
            st.active = Some(ActiveScanout {
                res_id: resource_id,
                win: ScanoutWindow {
                    src_x: x,
                    src_y: y,
                    width: w,
                    height: h,
                },
            });
            0
        }

        fn flush_2d(&self, resource_id: u32, x: u32, y: u32, w: u32, h: u32) -> i32 {
            let st = self.state.lock();
            let Some(active) = st.active else {
                return 0;
            };
            if active.res_id != resource_id {
                return 0;
            }
            let Some(res) = st.resources.iter().find(|r| r.id == resource_id) else {
                return 0;
            };
            let Some(rect) = compute_blit_rect(
                self.fb_width,
                self.fb_height,
                res.width,
                res.height,
                active.win,
                x,
                y,
                w,
                h,
            ) else {
                return 0;
            };
            blit_sg_rect(
                &res.runs,
                res.pitch,
                &self.fb_map,
                self.fb_pitch,
                self.fb_bpp,
                rect,
            );
            0
        }
    }

    static STATE: AtomicPtr<DrmDev> = AtomicPtr::new(core::ptr::null_mut());

    fn init_inner() -> ModResult<Box<DrmDev>> {
        let fb = boot_fb_info().ok_or(ENODEV)?;
        let fb_bpp = validate_boot_fb(&fb).ok_or(EINVAL)?;
        let fb_len = usize::try_from(fb.size).map_err(|_| ENOMEM)?;

        // SAFETY: `fb` describes the firmware-reserved linear framebuffer
        // published by `BOOT_FRAMEBUFFER` outside the buddy allocator.
        let fb_map = unsafe { IoRemap::new_wc(fb.phys_addr, fb_len) }.ok_or(ENOMEM)?;

        let state = SleepMutex::try_new(
            SimpleDrmState {
                resources: Vec::new(),
                active: None,
            },
            1,
        )?;
        let ops = SimpleDrmOps {
            fb_map,
            fb_width: fb.width,
            fb_height: fb.height,
            fb_pitch: fb.pitch,
            fb_format: fb.format,
            fb_bpp,
            state,
        };

        // Leave early boot `fbcon` (`token == 0`) attached directly to the
        // firmware framebuffer so native GPU drivers can still take over later.
        let drm = DrmDev::register(
            "simpledrm",
            "DRM driver for simple-framebuffer platform devices",
            fb.width,
            fb.height,
            fb.format,
            60,
            false,
            ops,
        )?;

        printkln!(
            "simpledrm: {}x{} (pitch={}, fmt={}) at {:#x} registered (/dev/dri/card{})",
            fb.width,
            fb.height,
            fb.pitch,
            fb.format,
            fb.phys_addr,
            drm.minor()
        );
        try_box(drm)
    }

    extern "C" fn simpledrm_init() -> i32 {
        match init_inner() {
            Ok(dev) => {
                STATE.store(Box::into_raw(dev), Ordering::Release);
                0
            }
            Err(e) => e,
        }
    }

    extern "C" fn simpledrm_exit() {
        let p = STATE.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !p.is_null() {
            // SAFETY: `p` came from `Box::into_raw` in `simpledrm_init`.
            drop(unsafe { Box::from_raw(p) });
        }
    }

    hk_mod::define_module! {
        name: "simpledrm",
        license: "MIT",
        description: "Simple framebuffer DRM/KMS driver",
        alias: "platform:simple-framebuffer",
        alias: "of:N*T*Csimple-framebuffer",
        init: simpledrm_init,
        exit: Some(simpledrm_exit),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use core::ptr::NonNull;

    #[test]
    fn boot_fb_validation_and_pitch() {
        let good = HkBootFbInfo {
            phys_addr: 0xfd00_0000,
            size: 1024 * 768 * 4,
            width: 1024,
            height: 768,
            pitch: 1024 * 4,
            format: drm_fmt::XRGB8888,
        };
        assert_eq!(validate_boot_fb(&good), Some(4));

        let padded_rgb565 = HkBootFbInfo {
            phys_addr: 0x8000_0000,
            size: 700 * 480,
            width: 320,
            height: 480,
            pitch: 700,
            format: drm_fmt::RGB565,
        };
        assert_eq!(validate_boot_fb(&padded_rgb565), Some(2));

        assert_eq!(
            validate_boot_fb(&HkBootFbInfo {
                phys_addr: 0,
                ..good
            }),
            None
        );
        assert_eq!(
            validate_boot_fb(&HkBootFbInfo {
                pitch: 1024 * 4 - 4,
                ..good
            }),
            None
        );
        assert_eq!(
            validate_boot_fb(&HkBootFbInfo {
                size: good.size - 1,
                ..good
            }),
            None
        );
        assert_eq!(validate_boot_fb(&HkBootFbInfo { format: 99, ..good }), None);

        assert_eq!(dumb_pitch(100, 4), Some(400));
        assert_eq!(dumb_pitch(5, 3), Some(16));
        assert_eq!(dumb_pitch(5, 2), Some(12));
        assert_eq!(dumb_pitch(u32::MAX, 4), None);
    }

    #[test]
    fn compute_blit_rect_clips_pan_and_damage() {
        let win = ScanoutWindow {
            src_x: 10,
            src_y: 20,
            width: 100,
            height: 50,
        };
        // Damage partially overlapping scanout window.
        let r = compute_blit_rect(100, 50, 200, 120, win, 5, 15, 30, 20).unwrap();
        assert_eq!(
            r,
            BlitRect {
                src_x: 10,
                src_y: 20,
                dst_x: 0,
                dst_y: 0,
                width: 25,
                height: 15,
            }
        );
        // Damage completely outside scanout window.
        assert_eq!(
            compute_blit_rect(100, 50, 200, 120, win, 0, 0, 10, 20),
            None
        );
        assert_eq!(
            compute_blit_rect(100, 50, 200, 120, win, 110, 20, 10, 10),
            None
        );
    }

    #[test]
    fn blit_sg_rect_across_split_runs_and_padded_pitch() {
        // Source: 8x6 XRGB8888 (pitch = 32, total = 192 bytes) split across 3 SG runs.
        let bpp = 4u32;
        let src_w = 8u32;
        let src_h = 6u32;
        let src_pitch = src_w * bpp;
        let mut flat = vec![0u8; (src_pitch * src_h) as usize];
        for y in 0..src_h {
            for x in 0..src_w {
                let off = (y * src_pitch + x * bpp) as usize;
                let px = ((y << 16) | (x << 8) | 0x5Au32).to_ne_bytes();
                flat[off..off + 4].copy_from_slice(&px);
            }
        }
        let mut run0 = flat[0..53].to_vec();
        let mut run1 = flat[53..129].to_vec();
        let mut run2 = flat[129..192].to_vec();
        // SAFETY: `run0..run2` live for the duration of this test.
        let runs = [
            unsafe { IoMem::new(NonNull::new(run0.as_mut_ptr()).unwrap(), run0.len()) },
            unsafe { IoMem::new(NonNull::new(run1.as_mut_ptr()).unwrap(), run1.len()) },
            unsafe { IoMem::new(NonNull::new(run2.as_mut_ptr()).unwrap(), run2.len()) },
        ];

        // Destination: 6x4 with extra stride padding (pitch = 36 bytes).
        let dst_w = 6u32;
        let dst_h = 4u32;
        let dst_pitch = 36u32;
        let mut dst_buf = vec![0xEEu8; (dst_pitch * dst_h) as usize];
        // SAFETY: `dst_buf` lives for the duration of this test.
        let dst_io =
            unsafe { IoMem::new(NonNull::new(dst_buf.as_mut_ptr()).unwrap(), dst_buf.len()) };

        // Pan to (src_x=2, src_y=1), dirty rect (src_x=3..7, src_y=2..5) -> dst (1..5, 1..4).
        let win = ScanoutWindow {
            src_x: 2,
            src_y: 1,
            width: dst_w,
            height: dst_h,
        };
        let rect = compute_blit_rect(dst_w, dst_h, src_w, src_h, win, 3, 2, 4, 3).unwrap();
        assert_eq!(
            rect,
            BlitRect {
                src_x: 3,
                src_y: 2,
                dst_x: 1,
                dst_y: 1,
                width: 4,
                height: 3,
            }
        );

        blit_sg_rect(&runs, src_pitch, &dst_io, dst_pitch, bpp, rect);

        for dy in 0..dst_h {
            for dx in 0..dst_w {
                let off = (dy * dst_pitch + dx * bpp) as usize;
                let got = &dst_buf[off..off + 4];
                if (1..5).contains(&dx) && (1..4).contains(&dy) {
                    let sx = dx + 2;
                    let sy = dy + 1;
                    let want = ((sy << 16) | (sx << 8) | 0x5Au32).to_ne_bytes();
                    assert_eq!(got, &want, "mismatch at dst ({dx},{dy})");
                } else {
                    assert_eq!(got, &[0xEE; 4], "untouched pixel clobbered at ({dx},{dy})");
                }
            }
            // Verify stride padding bytes stay untouched.
            let pad_start = (dy * dst_pitch + dst_w * bpp) as usize;
            let pad_end = ((dy + 1) * dst_pitch) as usize;
            assert!(dst_buf[pad_start..pad_end].iter().all(|&b| b == 0xEE));
        }
    }
}
