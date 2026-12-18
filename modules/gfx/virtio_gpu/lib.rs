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

/// Map kernel `hk_mod::drm::format` tag to VirtIO GPU 2D format + bytes/pixel.
pub const fn map_gpu_format(abi_fmt: u32) -> (u32, u32) {
    match abi_fmt {
        1 => (gpu_fmt::R8G8B8X8_UNORM, 4),
        _ => (gpu_fmt::B8G8R8X8_UNORM, 4),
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
    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::ffi::c_void;
    use core::mem::size_of;
    use core::ptr::{copy_nonoverlapping, read_volatile, write_bytes};
    use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

    use core::sync::atomic::AtomicU32;
    use hk_mod::dma::{DmaBox, dma_rmb, dma_wmb};
    use hk_mod::drm::{DrmDev, DrmOps, format as drm_fmt};
    use hk_mod::drv_abi::{HkDevice, HkDrmSgEntry};
    use hk_mod::err::{EINVAL, EIO, ENODEV, ENOMEM, ETIMEDOUT, ModResult};
    use hk_mod::sync::{Completion, IrqSpinlock, SleepMutex};
    use hk_mod::{printkln, try_arc, try_box};
    use hk_virtio_abi::{
        HkVirtioDev, HkVirtioDriverOps, HkVirtioId, Sg, VIRTIO_DEV_ANY_ID, VirtioDevRef,
        VirtioDriverReg, VirtioIrq, Virtqueue, id,
    };

    use super::{
        MAX_SCANOUTS, VirtioGpuCtrlHdr, VirtioGpuMemEntry, VirtioGpuRect,
        VirtioGpuResourceAttachBacking, VirtioGpuResourceCreate2d, VirtioGpuResourceFlush,
        VirtioGpuResourceUnref, VirtioGpuRespDisplayInfo, VirtioGpuSetScanout,
        VirtioGpuTransferToHost2d, cmd, map_gpu_format, valid_scanout_mode,
    };

    const CONTROLQ: u16 = 0;
    const CURSORQ: u16 = 1;
    const CMD_DMA_BYTES: usize = 32 * 1024;
    const RESP_DMA_BYTES: usize = 4096;
    const CMD_TIMEOUT_MS: u64 = 5000;

    /// Byte offset of `virtio_gpu_config.num_scanouts` in VirtIO config space.
    const CFG_NUM_SCANOUTS: u32 = 8;

    /// Serialized command buffers and tracked host resource pitches (under `SleepMutex`).
    struct CtrlState {
        cmd_buf: Option<DmaBox>,
        resp_buf: Option<DmaBox>,
        /// `(resource_id, pitch_bytes, bpp)` for `TRANSFER_TO_HOST_2D` byte offsets.
        resources: Vec<(u32, u32, u32)>,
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
            cmd_dma: u64,
            cmd_len: u32,
            resp_dma: u64,
            resp_len: u32,
            resp_cpu: *mut u8,
        ) -> ModResult<u32> {
            if self.unloading.load(Ordering::Acquire) {
                return Err(ENODEV);
            }
            // SAFETY: `resp_cpu` is a live coherent DMA buffer of `resp_len` bytes.
            unsafe { write_bytes(resp_cpu, 0, resp_len as usize) };
            self.done.reinit();
            dma_wmb();

            let out_sg = [Sg {
                addr: cmd_dma,
                len: cmd_len,
            }];
            let in_sg = [Sg {
                addr: resp_dma,
                len: resp_len,
            }];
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
            // SAFETY: `resp_cpu` holds at least `size_of::<VirtioGpuCtrlHdr>()` bytes.
            let hdr = unsafe { read_volatile(resp_cpu.cast::<VirtioGpuCtrlHdr>()) };
            Ok(u32::from_le(hdr.type_))
        }

        /// Submit a POD command `req` expecting `VIRTIO_GPU_RESP_OK_NODATA`.
        fn exec_nodata<T: Copy>(&self, st: &mut CtrlState, req: &T) -> ModResult<()> {
            let cmd_len = size_of::<T>();
            let (cmd_cpu, cmd_dma, cmd_sz) = match st.cmd_buf.as_ref() {
                Some(b) => (b.cpu_addr(), b.dma_addr().as_u64(), b.size()),
                None => return Err(ENODEV),
            };
            let (resp_cpu, resp_dma) = match st.resp_buf.as_ref() {
                Some(b) => (b.cpu_addr(), b.dma_addr().as_u64()),
                None => return Err(ENODEV),
            };
            if cmd_len > cmd_sz {
                return Err(ENOMEM);
            }
            // SAFETY: `cmd_buf` is coherent DMA memory of `CMD_DMA_BYTES >= cmd_len`.
            unsafe {
                copy_nonoverlapping(core::ptr::from_ref(req).cast::<u8>(), cmd_cpu, cmd_len);
            }
            let rtype = self.exec_raw(
                st,
                cmd_dma,
                cmd_len as u32,
                resp_dma,
                size_of::<VirtioGpuCtrlHdr>() as u32,
                resp_cpu,
            )?;
            if rtype == cmd::RESP_OK_NODATA {
                Ok(())
            } else {
                Err(EIO)
            }
        }

        fn query_display_info(&self, num_scanouts: u32) -> ModResult<(u32, u32, u32)> {
            let mut st = self.ctrl.lock();
            let (cmd_cpu, cmd_dma) = match st.cmd_buf.as_ref() {
                Some(b) => (b.cpu_addr(), b.dma_addr().as_u64()),
                None => return Err(ENODEV),
            };
            let (resp_cpu, resp_dma) = match st.resp_buf.as_ref() {
                Some(b) => (b.cpu_addr(), b.dma_addr().as_u64()),
                None => return Err(ENODEV),
            };
            let req = VirtioGpuCtrlHdr::new(cmd::GET_DISPLAY_INFO);
            let cmd_len = size_of::<VirtioGpuCtrlHdr>();
            // SAFETY: `cmd_buf` is large enough for `VirtioGpuCtrlHdr`.
            unsafe {
                copy_nonoverlapping(core::ptr::from_ref(&req).cast::<u8>(), cmd_cpu, cmd_len);
            }
            let resp_len = size_of::<VirtioGpuRespDisplayInfo>();
            let rtype = self.exec_raw(
                &mut st,
                cmd_dma,
                cmd_len as u32,
                resp_dma,
                resp_len as u32,
                resp_cpu,
            )?;
            if rtype != cmd::RESP_OK_DISPLAY_INFO {
                return Err(EIO);
            }
            // Read scanout modes directly from DMA `resp_buf` without copying
            // the 408-byte `VirtioGpuRespDisplayInfo` onto the kernel stack.
            let resp_ptr = resp_cpu.cast::<VirtioGpuRespDisplayInfo>();
            let limit = (num_scanouts as usize).min(MAX_SCANOUTS);
            for idx in 0..limit {
                // SAFETY: `resp_buf` holds `VirtioGpuRespDisplayInfo` (408 <= 4096 B)
                // and `idx < MAX_SCANOUTS`.
                let pm = unsafe { read_volatile(core::ptr::addr_of!((*resp_ptr).pmodes[idx])) };
                if let Some((w, h)) = valid_scanout_mode(&pm) {
                    return Ok((idx as u32, w, h));
                }
            }
            Ok((0, 1024, 768))
        }

        fn attach_backing(
            &self,
            st: &mut CtrlState,
            resource_id: u32,
            sg: &[HkDrmSgEntry],
        ) -> ModResult<()> {
            if sg.is_empty() {
                return Err(EINVAL);
            }
            let (base_cmd_cpu, base_cmd_dma, base_cmd_sz) = match st.cmd_buf.as_ref() {
                Some(b) => (b.cpu_addr(), b.dma_addr().as_u64(), b.size()),
                None => return Err(ENODEV),
            };
            let (resp_cpu, resp_dma) = match st.resp_buf.as_ref() {
                Some(b) => (b.cpu_addr(), b.dma_addr().as_u64()),
                None => return Err(ENODEV),
            };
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
            let (cmd_cpu, cmd_dma) = if total <= base_cmd_sz {
                (base_cmd_cpu, base_cmd_dma)
            } else {
                let d = DmaBox::alloc(self.vdev.dma_mask(), total, false).ok_or(ENOMEM)?;
                let pair = (d.cpu_addr(), d.dma_addr().as_u64());
                temp_dma = Some(d);
                pair
            };

            // SAFETY: `cmd_cpu` has at least `total` bytes of coherent DMA memory.
            unsafe {
                copy_nonoverlapping(core::ptr::from_ref(&hdr).cast::<u8>(), cmd_cpu, hdr_sz);
                let entries_ptr = cmd_cpu.add(hdr_sz).cast::<VirtioGpuMemEntry>();
                for (i, e) in sg.iter().enumerate() {
                    entries_ptr.add(i).write(VirtioGpuMemEntry {
                        addr: e.addr.to_le(),
                        length: e.len.to_le(),
                        padding: 0,
                    });
                }
            }

            let res = self.exec_raw(
                st,
                cmd_dma,
                total_u32,
                resp_dma,
                size_of::<VirtioGpuCtrlHdr>() as u32,
                resp_cpu,
            );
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
        fn create_resource(
            &self,
            resource_id: u32,
            width: u32,
            height: u32,
            format: u32,
            sg: &[HkDrmSgEntry],
        ) -> i32 {
            let (gpu_format, bpp) = map_gpu_format(format);
            let mut st = self.core.ctrl.lock();
            if st.resources.try_reserve(1).is_err() {
                return ENOMEM;
            }
            let create = VirtioGpuResourceCreate2d {
                hdr: VirtioGpuCtrlHdr::new(cmd::RESOURCE_CREATE_2D),
                resource_id: resource_id.to_le(),
                format: gpu_format.to_le(),
                width: width.to_le(),
                height: height.to_le(),
            };
            if let Err(e) = self.core.exec_nodata(&mut st, &create) {
                return e;
            }
            if let Err(e) = self.core.attach_backing(&mut st, resource_id, sg) {
                let unref = VirtioGpuResourceUnref {
                    hdr: VirtioGpuCtrlHdr::new(cmd::RESOURCE_UNREF),
                    resource_id: resource_id.to_le(),
                    padding: 0,
                };
                let _ = self.core.exec_nodata(&mut st, &unref);
                return e;
            }
            let pitch = width.saturating_mul(bpp);
            st.resources.push((resource_id, pitch, bpp));
            0
        }

        fn destroy_resource(&self, resource_id: u32) {
            let mut st = self.core.ctrl.lock();
            if let Some(pos) = st
                .resources
                .iter()
                .position(|&(id, _, _)| id == resource_id)
            {
                st.resources.swap_remove(pos);
            }
            let unref = VirtioGpuResourceUnref {
                hdr: VirtioGpuCtrlHdr::new(cmd::RESOURCE_UNREF),
                resource_id: resource_id.to_le(),
                padding: 0,
            };
            let _ = self.core.exec_nodata(&mut st, &unref);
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
            let sid = if scanout_id == 0 {
                self.core.primary_scanout.load(Ordering::Acquire)
            } else {
                scanout_id
            };
            let mut st = self.core.ctrl.lock();
            let req = VirtioGpuSetScanout {
                hdr: VirtioGpuCtrlHdr::new(cmd::SET_SCANOUT),
                r: VirtioGpuRect::new(x, y, w, h),
                scanout_id: sid.to_le(),
                resource_id: resource_id.to_le(),
            };
            match self.core.exec_nodata(&mut st, &req) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        fn flush_2d(&self, resource_id: u32, x: u32, y: u32, w: u32, h: u32) -> i32 {
            let mut st = self.core.ctrl.lock();
            let (pitch, bpp) = st
                .resources
                .iter()
                .find(|&&(id, _, _)| id == resource_id)
                .map_or((w.saturating_mul(4), 4), |&(_, p, b)| (p, b));
            let offset = u64::from(y)
                .saturating_mul(u64::from(pitch))
                .saturating_add(u64::from(x).saturating_mul(u64::from(bpp)));
            let xfer = VirtioGpuTransferToHost2d {
                hdr: VirtioGpuCtrlHdr::new(cmd::TRANSFER_TO_HOST_2D),
                r: VirtioGpuRect::new(x, y, w, h),
                offset: offset.to_le(),
                resource_id: resource_id.to_le(),
                padding: 0,
            };
            if let Err(e) = self.core.exec_nodata(&mut st, &xfer) {
                return e;
            }
            let flush = VirtioGpuResourceFlush {
                hdr: VirtioGpuCtrlHdr::new(cmd::RESOURCE_FLUSH),
                r: VirtioGpuRect::new(x, y, w, h),
                resource_id: resource_id.to_le(),
                padding: 0,
            };
            match self.core.exec_nodata(&mut st, &flush) {
                Ok(()) => 0,
                Err(e) => e,
            }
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

    fn probe_inner(vdev_raw: *const HkVirtioDev) -> ModResult<Box<GpuBound>> {
        // SAFETY: `vdev_raw` is live during `probe`.
        let vdev = unsafe { VirtioDevRef::from_borrowed_raw(vdev_raw) }.ok_or(ENODEV)?;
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
        let core_cleanup = Arc::clone(&core);
        match try_box(GpuBound { core, drm }) {
            Ok(b) => Ok(b),
            Err(e) => {
                // `drm` already dropped inside `try_box` (ran `hk_drm_put` -> `unregister`).
                core_cleanup.unloading.store(true, Ordering::Release);
                core_cleanup.done.complete_all();
                let _ = vdev.reset();
                vdev.free_irq();
                del_vqs(&core_cleanup);
                Err(e)
            }
        }
    }

    /// # Safety
    /// Invoked by `virtio.ko` on matching device probe.
    unsafe extern "C" fn gpu_probe(
        _ctx: *mut c_void,
        _dev: *const HkDevice,
        vdev_raw: *const HkVirtioDev,
        bound_out: *mut *mut c_void,
    ) -> i32 {
        match probe_inner(vdev_raw) {
            Ok(b) => {
                // SAFETY: `bound_out` is writable.
                unsafe { *bound_out = Box::into_raw(b).cast::<c_void>() };
                0
            }
            Err(e) => e,
        }
    }

    /// # Safety
    /// Invoked by `virtio.ko` on unbind / unload.
    unsafe extern "C" fn gpu_remove(bound: *mut c_void) {
        if bound.is_null() {
            return;
        }
        // SAFETY: `bound` points to live `GpuBound` from `Box::into_raw`.
        let b = unsafe { &*bound.cast::<GpuBound>() };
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

    /// # Safety
    /// Invoked by `virtio.ko` on power-off / reboot.
    unsafe extern "C" fn gpu_shutdown(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: `bound` points to live `GpuBound`.
            let b = unsafe { &*bound.cast::<GpuBound>() };
            b.core.unloading.store(true, Ordering::Release);
            b.core.done.complete_all();
            let _ = b.core.vdev.reset();
        }
    }

    /// # Safety
    /// Invoked by `virtio.ko` after `gpu_remove` to drop the boxed driver state.
    unsafe extern "C" fn gpu_drop_bound(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: matches `Box::into_raw` in `gpu_probe`.
            drop(unsafe { Box::from_raw(bound.cast::<GpuBound>()) });
        }
    }

    static IDS: [HkVirtioId; 1] = [HkVirtioId {
        device: id::GPU,
        vendor: VIRTIO_DEV_ANY_ID,
    }];

    static DRIVER_REG: AtomicPtr<VirtioDriverReg> = AtomicPtr::new(core::ptr::null_mut());

    extern "C" fn virtio_gpu_init() -> i32 {
        let ops = HkVirtioDriverOps {
            ctx: core::ptr::null_mut(),
            features: 0,
            probe: gpu_probe,
            remove: Some(gpu_remove),
            shutdown: Some(gpu_shutdown),
            drop_bound: Some(gpu_drop_bound),
            drop_ctx: None,
        };
        // SAFETY: `IDS` and `ops` stay valid until `virtio_gpu_exit`.
        let reg =
            match unsafe { VirtioDriverReg::register_raw("virtio_gpu", "virtio_gpu", &IDS, ops) } {
                Ok(r) => r,
                Err(e) => return e,
            };
        match try_box(reg) {
            Ok(b) => {
                DRIVER_REG.store(Box::into_raw(b), Ordering::Release);
                0
            }
            Err(e) => e,
        }
    }

    extern "C" fn virtio_gpu_exit() {
        let p = DRIVER_REG.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !p.is_null() {
            // SAFETY: `p` came from `Box::into_raw` in `virtio_gpu_init`.
            drop(unsafe { Box::from_raw(p) });
        }
    }

    hk_mod::define_module! {
        name: "virtio_gpu",
        license: "MIT",
        description: "VirtIO GPU 2D DRM and fbcon driver",
        alias: "virtio:d00000010v*",
        init: virtio_gpu_init,
        exit: Some(virtio_gpu_exit),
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
        assert_eq!(map_gpu_format(0), (gpu_fmt::B8G8R8X8_UNORM, 4));
        assert_eq!(map_gpu_format(1), (gpu_fmt::R8G8B8X8_UNORM, 4));
    }
}
