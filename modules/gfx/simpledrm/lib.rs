//! Loadable SimpleDRM Driver (`simpledrm.ko`, Linux
//! `drivers/gpu/drm/sysfb/simpledrm.c`).
//!
//! Exposes a firmware-initialized linear framebuffer (Multiboot2 / UEFI GOP on
//! x86-64 or DTB `simple-framebuffer` on aarch64) as a DRM/KMS `/dev/dri/cardN`
//! device through the versioned kernel/driver C-ABI (`hk_boot_fb_info`,
//! `hk_ioremap_wc`, `hk_drm_register`).
//!
//! Stateless primary-plane blitter: userspace dumb buffers and framebuffer
//! lifecycles are managed by `kernel/gfx/core.rs`, and `DrmOps::plane_update`
//! blits damaged rectangles directly from pinned framebuffer SG pages into the
//! write-combining firmware framebuffer with aligned volatile stores.

#![cfg_attr(not(test), no_std)]

#[cfg(test)]
extern crate alloc;

use hk_mod::dma::IoMem;
use hk_mod::drm::{DrmRect, HkBootFbInfo, format as drm_fmt};

/// Maximum framebuffer dimension accepted from firmware (matches `gfx/core.rs`).
pub const MAX_FB_DIM: u32 = 8192;

/// Clipped 2D rectangle to copy from a framebuffer to the firmware framebuffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlitRect {
    pub src_x: u32,
    pub src_y: u32,
    pub dst_x: u32,
    pub dst_y: u32,
    pub width: u32,
    pub height: u32,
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

/// Clip a damaged source rectangle against the active plane viewport `src` and
/// firmware framebuffer dimensions `(fb_w, fb_h)`.
pub fn compute_blit_rect(
    fb_w: u32,
    fb_h: u32,
    src_w: u32,
    src_h: u32,
    src: DrmRect,
    damage: DrmRect,
) -> Option<BlitRect> {
    let vis_w = src.width.min(fb_w).min(src_w.saturating_sub(src.x));
    let vis_h = src.height.min(fb_h).min(src_h.saturating_sub(src.y));
    let ix0 = damage.x.max(src.x);
    let iy0 = damage.y.max(src.y);
    let ix1 = damage
        .x
        .saturating_add(damage.width)
        .min(src.x.saturating_add(vis_w));
    let iy1 = damage
        .y
        .saturating_add(damage.height)
        .min(src.y.saturating_add(vis_h));
    if ix0 >= ix1 || iy0 >= iy1 {
        return None;
    }
    Some(BlitRect {
        src_x: ix0,
        src_y: iy0,
        dst_x: ix0 - src.x,
        dst_y: iy0 - src.y,
        width: ix1 - ix0,
        height: iy1 - iy0,
    })
}

/// Copy pixel rectangle `rect` from scatter-gather RAM runs into a linear
/// write-combining framebuffer using aligned volatile transfers (zero heap
/// allocation).
pub fn blit_sg_rect<T>(
    src_runs: &[T],
    mut map_run: impl FnMut(&T) -> Option<IoMem>,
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
    let mut cur_run: Option<IoMem> = None;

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

        while rem > 0 {
            let run = loop {
                if let Some(ref io) = cur_run {
                    if run_start.saturating_add(io.len()) <= src_off {
                        run_start = run_start.saturating_add(io.len());
                        run_idx += 1;
                        cur_run = None;
                        continue;
                    }
                    break io;
                }
                if run_idx >= src_runs.len() {
                    return;
                }
                match map_run(&src_runs[run_idx]) {
                    Some(io) if !io.is_empty() => {
                        cur_run = Some(io);
                    }
                    _ => {
                        run_idx += 1;
                    }
                }
            };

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
                cur_run = None;
            }
        }
    }
}

#[cfg(not(test))]
mod ko {
    use core::ptr::NonNull;

    use hk_mod::dma::{IoMem, IoRemap, phys_to_virt};
    use hk_mod::drm::{DrmDev, DrmOps, DrmPlaneUpdate, boot_fb_info};
    use hk_mod::err::{EINVAL, ENODEV, ENOMEM, ModResult};
    use hk_mod::printkln;

    use super::{blit_sg_rect, compute_blit_rect, validate_boot_fb};

    /// Stateless primary-plane blitter over the firmware framebuffer.
    struct SimpleDrmOps {
        fb_map: IoRemap,
        fb_width: u32,
        fb_height: u32,
        fb_pitch: u32,
        fb_format: u32,
        fb_bpp: u32,
    }

    impl DrmOps for SimpleDrmOps {
        fn plane_update(&self, update: &DrmPlaneUpdate<'_>) -> ModResult<()> {
            if update.crtc_idx != 0 {
                return Err(EINVAL);
            }
            let fb = &update.fb;
            if fb.width == 0 || fb.height == 0 || fb.sg.is_empty() {
                return Err(EINVAL);
            }
            if fb.format != self.fb_format {
                return Err(EINVAL);
            }
            let min_pitch = fb.width.checked_mul(self.fb_bpp).ok_or(EINVAL)?;
            if fb.pitch < min_pitch {
                return Err(EINVAL);
            }
            let needed = u64::from(fb.pitch)
                .checked_mul(u64::from(fb.height))
                .ok_or(EINVAL)?;
            let mut total = 0u64;
            for entry in fb.sg {
                if entry.len != 0 && phys_to_virt(entry.addr).is_null() {
                    return Err(EINVAL);
                }
                total = total.saturating_add(u64::from(entry.len));
            }
            if total < needed {
                return Err(EINVAL);
            }

            let Some(rect) = compute_blit_rect(
                self.fb_width,
                self.fb_height,
                fb.width,
                fb.height,
                update.src,
                update.damage,
            ) else {
                return Ok(());
            };
            blit_sg_rect(
                fb.sg,
                |entry| {
                    if entry.len == 0 {
                        return None;
                    }
                    let base = NonNull::new(phys_to_virt(entry.addr))?;
                    // SAFETY: `DrmCore` pins the framebuffer's `SharedRegion` backing
                    // pages for the entire duration of `plane_update`.
                    Some(unsafe { IoMem::new(base, entry.len as usize) })
                },
                fb.pitch,
                &self.fb_map,
                self.fb_pitch,
                self.fb_bpp,
                rect,
            );
            Ok(())
        }
    }

    fn simpledrm_init() -> ModResult<DrmDev> {
        let fb = boot_fb_info().ok_or(ENODEV)?;
        let fb_bpp = validate_boot_fb(&fb).ok_or(EINVAL)?;
        let fb_len = usize::try_from(fb.size).map_err(|_| ENOMEM)?;

        // SAFETY: `fb` describes the firmware-reserved linear framebuffer
        // published by `BOOT_FRAMEBUFFER` outside the buddy allocator.
        let fb_map = unsafe { IoRemap::new_wc(fb.phys_addr, fb_len) }.ok_or(ENOMEM)?;

        let ops = SimpleDrmOps {
            fb_map,
            fb_width: fb.width,
            fb_height: fb.height,
            fb_pitch: fb.pitch,
            fb_format: fb.format,
            fb_bpp,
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
        Ok(drm)
    }

    hk_mod::define_module! {
        name: "simpledrm",
        license: "MIT",
        description: "Simple framebuffer DRM/KMS driver",
        alias: "platform:simple-framebuffer",
        alias: "of:N*T*Csimple-framebuffer",
        state: DrmDev,
        init: simpledrm_init,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use core::ptr::NonNull;

    #[test]
    fn boot_fb_validation() {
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
    }

    #[test]
    fn compute_blit_rect_clips_pan_and_damage() {
        let src = DrmRect {
            x: 10,
            y: 20,
            width: 100,
            height: 50,
        };
        // Damage partially overlapping scanout window.
        let r = compute_blit_rect(
            100,
            50,
            200,
            120,
            src,
            DrmRect {
                x: 5,
                y: 15,
                width: 30,
                height: 20,
            },
        )
        .unwrap();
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
            compute_blit_rect(
                100,
                50,
                200,
                120,
                src,
                DrmRect {
                    x: 0,
                    y: 0,
                    width: 10,
                    height: 20,
                },
            ),
            None
        );
        assert_eq!(
            compute_blit_rect(
                100,
                50,
                200,
                120,
                src,
                DrmRect {
                    x: 110,
                    y: 20,
                    width: 10,
                    height: 10,
                },
            ),
            None
        );
    }

    #[test]
    fn blit_sg_rect_across_split_runs_and_padded_pitch() {
        // Source: 8x6 XRGB8888 (pitch = 32, total = 192 bytes) split across 3 SG runs
        // plus an empty run to exercise zero-length run skipping.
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
        let mut run_empty = alloc::vec::Vec::new();
        let mut run1 = flat[53..129].to_vec();
        let mut run2 = flat[129..192].to_vec();
        let raw_runs: [(*mut u8, usize); 4] = [
            (run0.as_mut_ptr(), run0.len()),
            (run_empty.as_mut_ptr(), 0),
            (run1.as_mut_ptr(), run1.len()),
            (run2.as_mut_ptr(), run2.len()),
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
        let src = DrmRect {
            x: 2,
            y: 1,
            width: dst_w,
            height: dst_h,
        };
        let rect = compute_blit_rect(
            dst_w,
            dst_h,
            src_w,
            src_h,
            src,
            DrmRect {
                x: 3,
                y: 2,
                width: 4,
                height: 3,
            },
        )
        .unwrap();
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

        blit_sg_rect(
            &raw_runs,
            |&(ptr, len)| {
                if len == 0 {
                    return None;
                }
                // SAFETY: `run0..run2` live for the duration of this test.
                Some(unsafe { IoMem::new(NonNull::new(ptr).unwrap(), len) })
            },
            src_pitch,
            &dst_io,
            dst_pitch,
            bpp,
            rect,
        );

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
