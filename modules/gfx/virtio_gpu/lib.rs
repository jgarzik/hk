//! Loadable VirtIO GPU 2D Driver (`virtio_gpu.ko`, Linux
//! `drivers/gpu/drm/virtio/`, VirtIO 1.2 §5.7).
//!
//! Binds VirtIO device ID 16 (`VIRTIO_ID_GPU`), queries display geometry via
//! `VIRTIO_GPU_CMD_GET_DISPLAY_INFO`, registers a kernel 2D DRM/KMS & `fbcon`
//! scanout device via `hk_mod::drm::DrmDev`, and executes 2D host commands
//! (`RESOURCE_CREATE_2D`, `RESOURCE_ATTACH_BACKING` with scatter-gather memory
//! entries, `SET_SCANOUT`, `TRANSFER_TO_HOST_2D`, `RESOURCE_FLUSH`,
//! `RESOURCE_UNREF`) over `controlq` (vq 0) with interrupt-driven completion.

#![cfg_attr(not(test), no_std)]

#[cfg(not(test))]
extern crate alloc;

/// VirtIO GPU 2D command and response types (VirtIO 1.2 §5.7.6.7).
pub mod cmd {
    pub const GET_DISPLAY_INFO: u32 = 0x0100;
    pub const RESOURCE_CREATE_2D: u32 = 0x0101;
    pub const RESOURCE_UNREF: u32 = 0x0102;
    pub const SET_SCANOUT: u32 = 0x0103;
    pub const RESOURCE_FLUSH: u32 = 0x0104;
    pub const TRANSFER_TO_HOST_2D: u32 = 0x0105;
    pub const RESOURCE_ATTACH_BACKING: u32 = 0x0106;

    pub const RESP_OK_NODATA: u32 = 0x1100;
    pub const RESP_OK_DISPLAY_INFO: u32 = 0x1101;
}

/// VirtIO GPU pixel formats (byte-order naming; `XRGB8888` in LE memory is `B8G8R8X8`).
pub mod gpu_fmt {
    pub const B8G8R8A8_UNORM: u32 = 1;
    pub const B8G8R8X8_UNORM: u32 = 2;
    pub const R8G8B8X8_UNORM: u32 = 134;
}

/// Maximum VirtIO GPU scanouts (`VIRTIO_GPU_MAX_SCANOUTS`).
pub const MAX_SCANOUTS: usize = 16;

/// Wire header (`struct virtio_gpu_ctrl_hdr`, 24 bytes LE).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct VirtioGpuCtrlHdr {
    pub type_: u32,
    pub flags: u32,
    pub fence_id: u64,
    pub ctx_id: u32,
    pub ring_idx: u8,
    pub padding: [u8; 3],
}

impl VirtioGpuCtrlHdr {
    pub const fn new(type_: u32) -> Self {
        Self {
            type_: type_.to_le(),
            flags: 0,
            fence_id: 0,
            ctx_id: 0,
            ring_idx: 0,
            padding: [0; 3],
        }
    }
}

/// 2D pixel rectangle (`struct virtio_gpu_rect`, 16 bytes LE).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioGpuRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl VirtioGpuRect {
    pub const fn new(x: u32, y: u32, width: u32, height: u32) -> Self {
        Self {
            x: x.to_le(),
            y: y.to_le(),
            width: width.to_le(),
            height: height.to_le(),
        }
    }
}

/// One scanout entry in `VIRTIO_GPU_RESP_OK_DISPLAY_INFO` (24 bytes LE).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct VirtioGpuDisplayOne {
    pub r: VirtioGpuRect,
    pub enabled: u32,
    pub flags: u32,
}

/// Display info response (`struct virtio_gpu_resp_display_info`, 408 bytes LE).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct VirtioGpuRespDisplayInfo {
    pub hdr: VirtioGpuCtrlHdr,
    pub pmodes: [VirtioGpuDisplayOne; MAX_SCANOUTS],
}

/// `VIRTIO_GPU_CMD_RESOURCE_CREATE_2D` (40 bytes LE).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct VirtioGpuResourceCreate2d {
    pub hdr: VirtioGpuCtrlHdr,
    pub resource_id: u32,
    pub format: u32,
    pub width: u32,
    pub height: u32,
}

/// `VIRTIO_GPU_CMD_RESOURCE_UNREF` (32 bytes LE).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct VirtioGpuResourceUnref {
    pub hdr: VirtioGpuCtrlHdr,
    pub resource_id: u32,
    pub padding: u32,
}

/// `VIRTIO_GPU_CMD_SET_SCANOUT` (48 bytes LE).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct VirtioGpuSetScanout {
    pub hdr: VirtioGpuCtrlHdr,
    pub r: VirtioGpuRect,
    pub scanout_id: u32,
    pub resource_id: u32,
}

/// `VIRTIO_GPU_CMD_RESOURCE_FLUSH` (48 bytes LE).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct VirtioGpuResourceFlush {
    pub hdr: VirtioGpuCtrlHdr,
    pub r: VirtioGpuRect,
    pub resource_id: u32,
    pub padding: u32,
}

/// `VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D` (56 bytes LE).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct VirtioGpuTransferToHost2d {
    pub hdr: VirtioGpuCtrlHdr,
    pub r: VirtioGpuRect,
    pub offset: u64,
    pub resource_id: u32,
    pub padding: u32,
}

/// `VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING` header (32 bytes LE).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct VirtioGpuResourceAttachBacking {
    pub hdr: VirtioGpuCtrlHdr,
    pub resource_id: u32,
    pub nr_entries: u32,
}

/// Backing memory scatter-gather entry (`struct virtio_gpu_mem_entry`, 16 bytes LE).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct VirtioGpuMemEntry {
    pub addr: u64,
    pub length: u32,
    pub padding: u32,
}

hk_mod::pod!(
    VirtioGpuCtrlHdr {
        type_,
        flags,
        fence_id,
        ctx_id,
        ring_idx,
        padding,
    };
    VirtioGpuRect {
        x,
        y,
        width,
        height,
    };
    VirtioGpuDisplayOne { r, enabled, flags };
    VirtioGpuResourceCreate2d {
        hdr,
        resource_id,
        format,
        width,
        height,
    };
    VirtioGpuResourceUnref {
        hdr,
        resource_id,
        padding,
    };
    VirtioGpuSetScanout {
        hdr,
        r,
        scanout_id,
        resource_id,
    };
    VirtioGpuResourceFlush {
        hdr,
        r,
        resource_id,
        padding,
    };
    VirtioGpuTransferToHost2d {
        hdr,
        r,
        offset,
        resource_id,
        padding,
    };
    VirtioGpuResourceAttachBacking {
        hdr,
        resource_id,
        nr_entries,
    };
    VirtioGpuMemEntry {
        addr,
        length,
        padding,
    };
);

/// Tracked VirtIO GPU host 2D resource owned privately by `virtio_gpu`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpuResource {
    pub id: u32,
    pub pitch: u32,
    pub bpp: u32,
}

/// Allocate the next non-zero VirtIO GPU resource ID, skipping `0` and any
/// currently active ID on 32-bit wraparound.
pub fn alloc_resource_id(next: &mut u32, active: &[GpuResource]) -> Option<u32> {
    let start = (*next).max(1);
    let mut candidate = start;
    loop {
        let next_val = candidate.wrapping_add(1).max(1);
        if !active.iter().any(|r| r.id == candidate) {
            *next = next_val;
            return Some(candidate);
        }
        candidate = next_val;
        if candidate == start {
            return None;
        }
    }
}

/// Map kernel `hk_mod::drm::format` tag to VirtIO GPU 2D format + bytes/pixel.
pub const fn map_gpu_format(abi_fmt: u32) -> Option<(u32, u32)> {
    match abi_fmt {
        0 => Some((gpu_fmt::B8G8R8X8_UNORM, 4)),
        1 => Some((gpu_fmt::R8G8B8X8_UNORM, 4)),
        _ => None,
    }
}

/// Validate one scanout mode entry, returning `(width, height)` if enabled and
/// within sane 2D framebuffer bounds (`32..=8192`).
pub fn valid_scanout_mode(pm: &VirtioGpuDisplayOne) -> Option<(u32, u32)> {
    let enabled = u32::from_le(pm.enabled);
    let w = u32::from_le(pm.r.width);
    let h = u32::from_le(pm.r.height);
    (enabled != 0 && (32..=8192).contains(&w) && (32..=8192).contains(&h)).then_some((w, h))
}

/// Pick the first enabled scanout `(scanout_id, width, height)` within
/// `0..num_scanouts` from a display info response, falling back to
/// `(0, 1024, 768)` if none is enabled (matching Linux `virtgpu_display.c`).
pub fn pick_primary_mode(info: &VirtioGpuRespDisplayInfo, num_scanouts: u32) -> (u32, u32, u32) {
    let limit = (num_scanouts as usize).min(info.pmodes.len());
    for (idx, pm) in info.pmodes[..limit].iter().enumerate() {
        if let Some((w, h)) = valid_scanout_mode(pm) {
            return (idx as u32, w, h);
        }
    }
    (0, 1024, 768)
}

#[cfg(not(test))]
mod driver {
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::mem::{offset_of, size_of};
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    use hk_mod::dev::DeviceRef;
    use hk_mod::dma::{DmaAddr, DmaBox, Pod, dma_rmb, dma_wmb};
    use hk_mod::drm::{DrmDev, DrmFbInfo, DrmOps, DrmPlaneUpdate, DrmSgEntry, format as drm_fmt};
    use hk_mod::err::{EINVAL, EIO, ENODEV, ENOMEM, ETIMEDOUT, ModResult};
    use hk_mod::sync::{Completion, IrqSpinlock, SleepMutex};
    use hk_mod::{printkln, try_arc};
    use hk_virtio_abi::{
        HkVirtioId, Sg, VIRTIO_DEV_ANY_ID, VirtioDevRef, VirtioDriverOps, VirtioDriverReg,
        VirtioIrq, Virtqueue, id,
    };

    use super::{
        GpuResource, MAX_SCANOUTS, VirtioGpuCtrlHdr, VirtioGpuDisplayOne, VirtioGpuMemEntry,
        VirtioGpuRect, VirtioGpuResourceAttachBacking, VirtioGpuResourceCreate2d,
        VirtioGpuResourceFlush, VirtioGpuResourceUnref, VirtioGpuRespDisplayInfo,
        VirtioGpuSetScanout, VirtioGpuTransferToHost2d, alloc_resource_id, cmd, map_gpu_format,
        valid_scanout_mode,
    };

    const CONTROLQ: u16 = 0;
    const CURSORQ: u16 = 1;
    const CMD_DMA_BYTES: usize = 32 * 1024;
    const RESP_DMA_BYTES: usize = 4096;
    const CMD_TIMEOUT_MS: u64 = 5000;

    /// Byte offset of `virtio_gpu_config.num_scanouts` in VirtIO config space.
    const CFG_NUM_SCANOUTS: u32 = 8;

    /// Serialized command buffers and private host resource table (under `SleepMutex`).
    struct CtrlState {
        cmd_buf: Option<DmaBox>,
        resp_buf: Option<DmaBox>,
        /// Next private VirtIO 2D `resource_id` (`>= 1`).
        next_res_id: u32,
        /// Active VirtIO host 2D resources (pitch/bpp used for `TRANSFER_TO_HOST_2D`).
        resources: Vec<GpuResource>,
    }

    struct GpuQueues {
        ctrl_vq: Option<Virtqueue>,
        cursor_vq: Option<Virtqueue>,
    }

    struct GpuCore {
        vdev: VirtioDevRef,
        ctrl: SleepMutex<CtrlState>,
        vqs: IrqSpinlock<GpuQueues>,
        done: Completion,
        unloading: AtomicBool,
        reset_failed: AtomicBool,
        primary_scanout: AtomicU32,
    }

    impl GpuCore {
        /// Submit a single synchronous controlq command from pre-populated DMA
        /// buffers `(cmd_dma, cmd_len)` -> `(resp_dma, resp_len)` and return the
        /// decoded response header `type_`.
        ///
        /// If the command times out and `vdev.reset()` fails, marks
        /// `reset_failed = true` and leaks `st.cmd_buf`/`st.resp_buf` so the
        /// wedged device cannot DMA into freed pages.
        fn exec_raw(
            &self,
            st: &mut CtrlState,
            cmd_dma: DmaAddr,
            cmd_len: u32,
            resp_len: u32,
        ) -> ModResult<u32> {
            if self.unloading.load(Ordering::Acquire) {
                return Err(ENODEV);
            }
            let resp_dma = {
                let resp = st.resp_buf.as_ref().ok_or(ENODEV)?;
                resp.zero_range(0, resp_len as usize);
                resp.dma_addr()
            };
            self.done.reinit();
            dma_wmb();

            let out_sg = [Sg::new(cmd_dma, cmd_len)];
            let in_sg = [Sg::new(resp_dma, resp_len)];
            {
                let mut q = self.vqs.lock();
                let Some(vq) = q.ctrl_vq.as_mut() else {
                    return Err(ENODEV);
                };
                if vq.add(&out_sg, &in_sg, 1).is_err() {
                    return Err(EIO);
                }
                vq.kick();
            }

            if !self.done.wait_timeout_ms(CMD_TIMEOUT_MS) {
                // Stop hardware DMA before returning so any temporary backing/cmd
                // DMA buffer is never freed while still referenced by `controlq`.
                self.unloading.store(true, Ordering::Release);
                if self.vdev.reset().is_err() {
                    self.reset_failed.store(true, Ordering::Release);
                    if let Some(b) = st.cmd_buf.take() {
                        core::mem::forget(b);
                    }
                    if let Some(b) = st.resp_buf.take() {
                        core::mem::forget(b);
                    }
                }
                return Err(ETIMEDOUT);
            }
            if self.unloading.load(Ordering::Acquire) {
                return Err(ENODEV);
            }
            dma_rmb();
            let hdr: VirtioGpuCtrlHdr = st.resp_buf.as_ref().ok_or(ENODEV)?.read_volatile(0);
            Ok(u32::from_le(hdr.type_))
        }

        /// Submit a POD command `req` expecting `VIRTIO_GPU_RESP_OK_NODATA`.
        fn exec_nodata<T: Pod>(&self, st: &mut CtrlState, req: &T) -> ModResult<()> {
            let cmd_len = size_of::<T>();
            let cmd_dma = {
                let cmd_buf = st.cmd_buf.as_ref().ok_or(ENODEV)?;
                if cmd_len > cmd_buf.size() {
                    return Err(ENOMEM);
                }
                cmd_buf.copy_from_slice(0, req.as_bytes());
                cmd_buf.dma_addr()
            };
            let rtype = self.exec_raw(
                st,
                cmd_dma,
                cmd_len as u32,
                size_of::<VirtioGpuCtrlHdr>() as u32,
            )?;
            if rtype == cmd::RESP_OK_NODATA {
                Ok(())
            } else {
                Err(EIO)
            }
        }

        fn query_display_info(&self, num_scanouts: u32) -> ModResult<(u32, u32, u32)> {
            let mut st = self.ctrl.lock();
            let req = VirtioGpuCtrlHdr::new(cmd::GET_DISPLAY_INFO);
            let cmd_len = size_of::<VirtioGpuCtrlHdr>();
            let cmd_dma = {
                let cmd_buf = st.cmd_buf.as_ref().ok_or(ENODEV)?;
                cmd_buf.write_volatile(0, req);
                cmd_buf.dma_addr()
            };
            let resp_len = size_of::<VirtioGpuRespDisplayInfo>();
            let rtype = self.exec_raw(&mut st, cmd_dma, cmd_len as u32, resp_len as u32)?;
            if rtype != cmd::RESP_OK_DISPLAY_INFO {
                return Err(EIO);
            }
            // Read scanout modes directly from DMA `resp_buf` without copying
            // the 408-byte `VirtioGpuRespDisplayInfo` onto the kernel stack.
            let resp = st.resp_buf.as_ref().ok_or(ENODEV)?;
            let pmodes_off = offset_of!(VirtioGpuRespDisplayInfo, pmodes);
            let limit = (num_scanouts as usize).min(MAX_SCANOUTS);
            for idx in 0..limit {
                let pm: VirtioGpuDisplayOne =
                    resp.read_volatile(pmodes_off + idx * size_of::<VirtioGpuDisplayOne>());
                if let Some((w, h)) = valid_scanout_mode(&pm) {
                    return Ok((idx as u32, w, h));
                }
            }
            Ok((0, 1024, 768))
        }

        fn scanout_id(&self, crtc_idx: u32) -> u32 {
            if crtc_idx == 0 {
                self.primary_scanout.load(Ordering::Acquire)
            } else {
                crtc_idx
            }
        }

        fn attach_backing(
            &self,
            st: &mut CtrlState,
            resource_id: u32,
            sg: &[DrmSgEntry],
        ) -> ModResult<()> {
            if sg.is_empty() {
                return Err(EINVAL);
            }
            let base_cmd_sz = st.cmd_buf.as_ref().ok_or(ENODEV)?.size();
            let nr_entries = u32::try_from(sg.len()).map_err(|_| EINVAL)?;
            let hdr_sz = size_of::<VirtioGpuResourceAttachBacking>();
            let ent_sz = size_of::<VirtioGpuMemEntry>();
            let total = hdr_sz
                .checked_add(sg.len().checked_mul(ent_sz).ok_or(ENOMEM)?)
                .ok_or(ENOMEM)?;
            let total_u32 = u32::try_from(total).map_err(|_| ENOMEM)?;
            let hdr = VirtioGpuResourceAttachBacking {
                hdr: VirtioGpuCtrlHdr::new(cmd::RESOURCE_ATTACH_BACKING),
                resource_id: resource_id.to_le(),
                nr_entries: nr_entries.to_le(),
            };

            let mut temp_dma: Option<DmaBox> = None;
            let cmd_dma = if total <= base_cmd_sz {
                let cmd_buf = st.cmd_buf.as_ref().ok_or(ENODEV)?;
                cmd_buf.write_volatile(0, hdr);
                for (i, e) in sg.iter().enumerate() {
                    cmd_buf.write_volatile(
                        hdr_sz + i * ent_sz,
                        VirtioGpuMemEntry {
                            addr: e.addr.to_le(),
                            length: e.len.to_le(),
                            padding: 0,
                        },
                    );
                }
                cmd_buf.dma_addr()
            } else {
                let d = DmaBox::alloc(self.vdev.dma_mask(), total, false).ok_or(ENOMEM)?;
                d.write_volatile(0, hdr);
                for (i, e) in sg.iter().enumerate() {
                    d.write_volatile(
                        hdr_sz + i * ent_sz,
                        VirtioGpuMemEntry {
                            addr: e.addr.to_le(),
                            length: e.len.to_le(),
                            padding: 0,
                        },
                    );
                }
                let addr = d.dma_addr();
                temp_dma = Some(d);
                addr
            };

            let res = self.exec_raw(st, cmd_dma, total_u32, size_of::<VirtioGpuCtrlHdr>() as u32);
            if let Some(d) = temp_dma {
                if self.reset_failed.load(Ordering::Acquire) {
                    core::mem::forget(d);
                } else {
                    drop(d);
                }
            }
            let rtype = res?;
            if rtype == cmd::RESP_OK_NODATA {
                Ok(())
            } else {
                Err(EIO)
            }
        }
    }

    struct GpuIrq {
        core: Arc<GpuCore>,
    }

    impl VirtioIrq for GpuIrq {
        fn vq_interrupt(&self, vq: Option<u16>) {
            if vq.is_none() || vq == Some(CONTROLQ) {
                let mut completed = false;
                {
                    let mut q = self.core.vqs.lock();
                    if let Some(ctrl_vq) = q.ctrl_vq.as_mut() {
                        while ctrl_vq.get().is_some() {
                            completed = true;
                        }
                    }
                }
                if completed {
                    self.core.done.complete();
                }
            }
            if (vq.is_none() || vq == Some(CURSORQ))
                && let Some(cur_vq) = self.core.vqs.lock().cursor_vq.as_mut()
            {
                while cur_vq.get().is_some() {}
            }
        }

        fn config_changed(&self) {}
    }

    struct GpuDrmOps {
        core: Arc<GpuCore>,
    }

    impl DrmOps for GpuDrmOps {
        fn fb_create(&self, fb: &DrmFbInfo<'_>) -> ModResult<u64> {
            if fb.width == 0 || fb.height == 0 || fb.sg.is_empty() {
                return Err(EINVAL);
            }
            let (gpu_format, bpp) = map_gpu_format(fb.format).ok_or(EINVAL)?;
            let min_pitch = fb.width.checked_mul(bpp).ok_or(EINVAL)?;
            if fb.pitch < min_pitch || !fb.pitch.is_multiple_of(bpp) {
                return Err(EINVAL);
            }
            let needed = u64::from(fb.pitch)
                .checked_mul(u64::from(fb.height))
                .ok_or(EINVAL)?;
            let total: u64 = fb
                .sg
                .iter()
                .fold(0u64, |acc, e| acc.saturating_add(u64::from(e.len)));
            if total < needed {
                return Err(EINVAL);
            }
            let stride_px = fb.pitch / bpp;

            let mut st = self.core.ctrl.lock();
            st.resources.try_reserve(1).map_err(|_| ENOMEM)?;
            let resource_id = {
                let s = &mut *st;
                alloc_resource_id(&mut s.next_res_id, &s.resources).ok_or(ENOMEM)?
            };
            let create = VirtioGpuResourceCreate2d {
                hdr: VirtioGpuCtrlHdr::new(cmd::RESOURCE_CREATE_2D),
                resource_id: resource_id.to_le(),
                format: gpu_format.to_le(),
                width: stride_px.to_le(),
                height: fb.height.to_le(),
            };
            self.core.exec_nodata(&mut st, &create)?;
            if let Err(e) = self.core.attach_backing(&mut st, resource_id, fb.sg) {
                let unref = VirtioGpuResourceUnref {
                    hdr: VirtioGpuCtrlHdr::new(cmd::RESOURCE_UNREF),
                    resource_id: resource_id.to_le(),
                    padding: 0,
                };
                let _ = self.core.exec_nodata(&mut st, &unref);
                return Err(e);
            }
            st.resources.push(GpuResource {
                id: resource_id,
                pitch: fb.pitch,
                bpp,
            });
            Ok(u64::from(resource_id))
        }

        fn fb_destroy(&self, fb_priv: u64) {
            let Ok(resource_id) = u32::try_from(fb_priv) else {
                return;
            };
            if resource_id == 0 {
                return;
            }
            let mut st = self.core.ctrl.lock();
            if let Some(pos) = st.resources.iter().position(|r| r.id == resource_id) {
                st.resources.swap_remove(pos);
            }
            let unref = VirtioGpuResourceUnref {
                hdr: VirtioGpuCtrlHdr::new(cmd::RESOURCE_UNREF),
                resource_id: resource_id.to_le(),
                padding: 0,
            };
            let _ = self.core.exec_nodata(&mut st, &unref);
        }

        fn plane_update(&self, update: &DrmPlaneUpdate<'_>) -> ModResult<()> {
            let resource_id = u32::try_from(update.fb_priv).map_err(|_| EINVAL)?;
            if resource_id == 0 {
                return Err(EINVAL);
            }
            let sid = self.core.scanout_id(update.crtc_idx);
            let mut st = self.core.ctrl.lock();
            let res = st
                .resources
                .iter()
                .find(|r| r.id == resource_id)
                .copied()
                .ok_or(EINVAL)?;
            let has_damage = update.damage.width > 0 && update.damage.height > 0;
            let dmg_rect = VirtioGpuRect::new(
                update.damage.x,
                update.damage.y,
                update.damage.width,
                update.damage.height,
            );
            // Match Linux `virtio_gpu_primary_plane_update`: transfer damaged
            // pixels to host first, bind scanout when FB/viewport changed,
            // then flush the damaged region to the display.
            if has_damage {
                let offset = u64::from(update.damage.y)
                    .saturating_mul(u64::from(res.pitch))
                    .saturating_add(u64::from(update.damage.x).saturating_mul(u64::from(res.bpp)));
                let xfer = VirtioGpuTransferToHost2d {
                    hdr: VirtioGpuCtrlHdr::new(cmd::TRANSFER_TO_HOST_2D),
                    r: dmg_rect,
                    offset: offset.to_le(),
                    resource_id: resource_id.to_le(),
                    padding: 0,
                };
                self.core.exec_nodata(&mut st, &xfer)?;
            }
            if update.fb_changed {
                let scanout = VirtioGpuSetScanout {
                    hdr: VirtioGpuCtrlHdr::new(cmd::SET_SCANOUT),
                    r: VirtioGpuRect::new(
                        update.src.x,
                        update.src.y,
                        update.src.width,
                        update.src.height,
                    ),
                    scanout_id: sid.to_le(),
                    resource_id: resource_id.to_le(),
                };
                self.core.exec_nodata(&mut st, &scanout)?;
            }
            if has_damage {
                let flush = VirtioGpuResourceFlush {
                    hdr: VirtioGpuCtrlHdr::new(cmd::RESOURCE_FLUSH),
                    r: dmg_rect,
                    resource_id: resource_id.to_le(),
                    padding: 0,
                };
                // Once `SET_SCANOUT` has committed (`fb_changed`), ignore
                // non-fatal `RESOURCE_FLUSH` errors (unless the device was
                // reset/unloaded) so `DrmCore` never desynchronizes its active
                // FB from the host scanout, matching Linux `virtgpu_plane.c`.
                if let Err(e) = self.core.exec_nodata(&mut st, &flush)
                    && (!update.fb_changed || self.core.unloading.load(Ordering::Acquire))
                {
                    return Err(e);
                }
            }
            Ok(())
        }

        fn crtc_disable(&self, crtc_idx: u32) -> ModResult<()> {
            let sid = self.core.scanout_id(crtc_idx);
            let mut st = self.core.ctrl.lock();
            let req = VirtioGpuSetScanout {
                hdr: VirtioGpuCtrlHdr::new(cmd::SET_SCANOUT),
                r: VirtioGpuRect::new(0, 0, 0, 0),
                scanout_id: sid.to_le(),
                resource_id: 0,
            };
            self.core.exec_nodata(&mut st, &req)
        }
    }

    struct GpuBound {
        core: Arc<GpuCore>,
        drm: DrmDev,
    }

    fn del_vqs(core: &GpuCore) {
        let (cq, kq) = {
            let mut q = core.vqs.lock();
            (q.ctrl_vq.take(), q.cursor_vq.take())
        };
        if core.reset_failed.load(Ordering::Acquire) {
            // Device ignored reset; leak ring DMA memory so hardware cannot DMA into freed pages.
            core::mem::forget((cq, kq));
        } else {
            let _ = core.vdev.del_vqs(cq.into_iter().chain(kq));
        }
    }

    fn probe_inner(vdev: &VirtioDevRef) -> ModResult<GpuBound> {
        let num_scanouts = vdev
            .read_config(|d| d.cfg32(CFG_NUM_SCANOUTS))
            .min(super::MAX_SCANOUTS as u32);
        if num_scanouts == 0 {
            return Err(ENODEV);
        }

        // Allocate all fallible driver state BEFORE creating virtqueues so any
        // error after `setup_vq` cleanly frees rings via zero-alloc `del_vqs`.
        let dma_mask = vdev.dma_mask();
        let cmd_buf = DmaBox::alloc(dma_mask, CMD_DMA_BYTES, false).ok_or(ENOMEM)?;
        let resp_buf = DmaBox::alloc(dma_mask, RESP_DMA_BYTES, false).ok_or(ENOMEM)?;
        let ctrl_lock = SleepMutex::try_new(
            CtrlState {
                cmd_buf: Some(cmd_buf),
                resp_buf: Some(resp_buf),
                next_res_id: 1,
                resources: Vec::new(),
            },
            1,
        )?;
        let vqs_lock = IrqSpinlock::try_new(
            GpuQueues {
                ctrl_vq: None,
                cursor_vq: None,
            },
            2,
        )?;
        let done = Completion::try_new()?;
        let core = try_arc(GpuCore {
            vdev: vdev.clone(),
            ctrl: ctrl_lock,
            vqs: vqs_lock,
            done,
            unloading: AtomicBool::new(false),
            reset_failed: AtomicBool::new(false),
            primary_scanout: AtomicU32::new(0),
        })?;

        let _ = vdev.alloc_vectors(&[0, 0]);
        let ctrl_vq = match vdev.setup_vq(CONTROLQ) {
            Ok(v) => v,
            Err(e) => {
                let _ = vdev.reset();
                vdev.free_irq();
                return Err(e);
            }
        };
        core.vqs.lock().ctrl_vq = Some(ctrl_vq);
        match vdev.setup_vq(CURSORQ) {
            Ok(v) => core.vqs.lock().cursor_vq = Some(v),
            Err(e) => {
                let _ = vdev.reset();
                vdev.free_irq();
                del_vqs(&core);
                return Err(e);
            }
        }

        if let Err(e) = vdev.request_irq(GpuIrq {
            core: Arc::clone(&core),
        }) {
            let _ = vdev.reset();
            vdev.free_irq();
            del_vqs(&core);
            return Err(e);
        }
        vdev.ready();

        let (scanout_id, width, height) = match core.query_display_info(num_scanouts) {
            Ok(dims) => dims,
            Err(e) if e == ETIMEDOUT || e == ENODEV => {
                core.unloading.store(true, Ordering::Release);
                core.done.complete_all();
                let _ = vdev.reset();
                vdev.free_irq();
                del_vqs(&core);
                return Err(e);
            }
            Err(_) => (0, 1024, 768),
        };
        core.primary_scanout.store(scanout_id, Ordering::Release);

        let drm = match DrmDev::register(
            "virtio_gpu",
            "VirtIO GPU 2D",
            width,
            height,
            drm_fmt::XRGB8888,
            60,
            true,
            GpuDrmOps {
                core: Arc::clone(&core),
            },
        ) {
            Ok(d) => d,
            Err(e) => {
                core.unloading.store(true, Ordering::Release);
                core.done.complete_all();
                let _ = vdev.reset();
                vdev.free_irq();
                del_vqs(&core);
                return Err(e);
            }
        };

        printkln!(
            "virtio-gpu: 2D scanout {}x{} registered (/dev/dri/card{})",
            width,
            height,
            drm.minor()
        );
        Ok(GpuBound { core, drm })
    }

    struct VirtioGpuDriver;

    impl VirtioDriverOps for VirtioGpuDriver {
        type Bound = GpuBound;

        fn probe(&self, _dev: &DeviceRef, vdev: &VirtioDevRef) -> ModResult<GpuBound> {
            probe_inner(vdev)
        }

        fn remove(&self, b: &GpuBound) {
            // 1. Detach fbcon, /dev/dri/cardN, disable scanout, and unref resources
            //    while controlq is still live.
            b.drm.unregister();
            // 2. Stop device and free IRQ + virtqueues.
            b.core.unloading.store(true, Ordering::Release);
            b.core.done.complete_all();
            let _ = b.core.vdev.reset();
            b.core.vdev.free_irq();
            del_vqs(&b.core);
        }

        fn shutdown(&self, b: &GpuBound) {
            b.core.unloading.store(true, Ordering::Release);
            b.core.done.complete_all();
            let _ = b.core.vdev.reset();
        }
    }

    static IDS: [HkVirtioId; 1] = [HkVirtioId {
        device: id::GPU,
        vendor: VIRTIO_DEV_ANY_ID,
    }];

    fn virtio_gpu_init() -> ModResult<VirtioDriverReg> {
        let owner = hk_mod::sync::ModuleOwner::capture()?;
        VirtioDriverReg::register(
            "virtio_gpu",
            "virtio_gpu",
            &IDS,
            Some(&owner),
            VirtioGpuDriver,
        )
    }

    hk_mod::define_module! {
        name: "virtio_gpu",
        license: "MIT",
        description: "VirtIO GPU 2D DRM and fbcon driver",
        alias: "virtio:d00000010v*",
        state: VirtioDriverReg,
        init: virtio_gpu_init,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::size_of;

    #[test]
    fn virtio_gpu_wire_layouts_and_mode_selection() {
        assert_eq!(size_of::<VirtioGpuCtrlHdr>(), 24);
        assert_eq!(size_of::<VirtioGpuRect>(), 16);
        assert_eq!(size_of::<VirtioGpuDisplayOne>(), 24);
        assert_eq!(size_of::<VirtioGpuRespDisplayInfo>(), 408);
        assert_eq!(size_of::<VirtioGpuResourceCreate2d>(), 40);
        assert_eq!(size_of::<VirtioGpuResourceUnref>(), 32);
        assert_eq!(size_of::<VirtioGpuSetScanout>(), 48);
        assert_eq!(size_of::<VirtioGpuResourceFlush>(), 48);
        assert_eq!(size_of::<VirtioGpuTransferToHost2d>(), 56);
        assert_eq!(size_of::<VirtioGpuResourceAttachBacking>(), 32);
        assert_eq!(size_of::<VirtioGpuMemEntry>(), 16);

        let mut info = VirtioGpuRespDisplayInfo {
            hdr: VirtioGpuCtrlHdr::new(cmd::RESP_OK_DISPLAY_INFO),
            pmodes: [VirtioGpuDisplayOne::default(); MAX_SCANOUTS],
        };
        assert_eq!(pick_primary_mode(&info, 1), (0, 1024, 768));
        info.pmodes[1].enabled = 1u32.to_le();
        info.pmodes[1].r = VirtioGpuRect::new(0, 0, 1280, 800);
        // Clamped by `num_scanouts = 1`, scanout 1 is ignored; with `num_scanouts = 2`, selected.
        assert_eq!(pick_primary_mode(&info, 1), (0, 1024, 768));
        assert_eq!(pick_primary_mode(&info, 2), (1, 1280, 800));
        info.pmodes[0].enabled = 1u32.to_le();
        info.pmodes[0].r = VirtioGpuRect::new(0, 0, 32, 32);
        assert_eq!(pick_primary_mode(&info, 2), (0, 32, 32));
        assert_eq!(map_gpu_format(0), Some((gpu_fmt::B8G8R8X8_UNORM, 4)));
        assert_eq!(map_gpu_format(1), Some((gpu_fmt::R8G8B8X8_UNORM, 4)));
        assert_eq!(map_gpu_format(2), None);
        assert_eq!(map_gpu_format(3), None);
    }

    #[test]
    fn alloc_resource_id_wraps_skipping_zero_and_live_ids() {
        let mut next = 1u32;
        assert_eq!(alloc_resource_id(&mut next, &[]), Some(1));
        assert_eq!(alloc_resource_id(&mut next, &[]), Some(2));

        // Wrap across u32::MAX -> must skip 0 and live IDs 1 and 2.
        next = u32::MAX;
        let active = [
            GpuResource {
                id: 1,
                pitch: 4,
                bpp: 4,
            },
            GpuResource {
                id: 2,
                pitch: 4,
                bpp: 4,
            },
        ];
        assert_eq!(alloc_resource_id(&mut next, &active), Some(u32::MAX));
        assert_eq!(next, 1);
        assert_eq!(alloc_resource_id(&mut next, &active), Some(3));
        assert_eq!(next, 4);
    }
}
