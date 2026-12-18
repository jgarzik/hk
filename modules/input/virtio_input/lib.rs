//! Loadable VirtIO Input Device Driver (`virtio_input.ko`, Linux
//! `drivers/virtio/virtio_input.c`, VirtIO 1.2 §5.8).
//!
//! Binds VirtIO device ID 18 (`VIRTIO_ID_INPUT`), reads capabilities/identity
//! from device config space (`select`/`subsel`/`size`/`u`), registers a kernel
//! `InputDev`, receives hardware events on `eventq` (vq 0) into a coherent DMA
//! pool, and sends `EV_LED`/`EV_SND` feedback on `statusq` (vq 1) with zero
//! heap allocation in IRQ / `InputDevOps::event`.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

/// VirtIO input config selectors (`virtio_input_config_select`).
pub mod cfg_sel {
    pub const ID_NAME: u8 = 0x01;
    pub const ID_SERIAL: u8 = 0x02;
    pub const ID_DEVIDS: u8 = 0x03;
    pub const PROP_BITS: u8 = 0x10;
    pub const EV_BITS: u8 = 0x11;
    pub const ABS_INFO: u8 = 0x12;
}

/// VirtIO input config space field offsets (`struct virtio_input_config`).
pub mod cfg_off {
    pub const SELECT: u32 = 0;
    pub const SUBSEL: u32 = 1;
    pub const SIZE: u32 = 2;
    pub const DATA: u32 = 8;
}

/// Wire layout of one VirtIO input event (`struct virtio_input_event`, 8 bytes LE).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioInputEvent {
    pub type_: u16,
    pub code: u16,
    pub value: i32,
}

impl VirtioInputEvent {
    pub fn from_le_bytes(b: [u8; 8]) -> Self {
        Self {
            type_: u16::from_le_bytes([b[0], b[1]]),
            code: u16::from_le_bytes([b[2], b[3]]),
            value: i32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        }
    }

    pub fn to_le_bytes(self) -> [u8; 8] {
        let [t0, t1] = self.type_.to_le_bytes();
        let [c0, c1] = self.code.to_le_bytes();
        let [v0, v1, v2, v3] = self.value.to_le_bytes();
        [t0, t1, c0, c1, v0, v1, v2, v3]
    }
}

#[cfg(not(test))]
mod driver {
    use alloc::boxed::Box;
    use alloc::format;
    use alloc::string::String;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::ffi::c_void;
    use core::ptr::{read_volatile, write_volatile};
    use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

    use hk_mod::dma::{DmaBox, dma_rmb, dma_wmb};
    use hk_mod::drv_abi::{HkDevice, HkInputAbsInfo, HkInputId};
    use hk_mod::err::{ENODEV, ENOMEM, ModResult};
    use hk_mod::input::codes::{
        BUS_VIRTUAL, EV_ABS, EV_KEY, EV_LED, EV_MSC, EV_REL, EV_REP, EV_SND, EV_SW,
    };
    use hk_mod::input::{InputDev, InputDevBuilder, InputDevOps};
    use hk_mod::sync::IrqSpinlock;
    use hk_mod::{printkln, try_arc, try_box};
    use hk_virtio_abi::{
        HkVirtioDev, HkVirtioDriverOps, HkVirtioId, Sg, VIRTIO_DEV_ANY_ID, VirtioDevRef,
        VirtioDriverReg, VirtioIrq, Virtqueue, id,
    };

    use super::{VirtioInputEvent, cfg_off, cfg_sel};

    const EVENTQ: u16 = 0;
    const STATUSQ: u16 = 1;
    const MAX_EVT_SLOTS: usize = 64;
    const MAX_STS_SLOTS: usize = 16;

    const EV_KEY_CNT: usize = 0x300;
    const EV_REL_CNT: usize = 0x10;
    const EV_ABS_CNT: usize = 0x40;
    const EV_MSC_CNT: usize = 0x08;
    const EV_SW_CNT: usize = 0x11;
    const EV_LED_CNT: usize = 0x10;
    const EV_SND_CNT: usize = 0x08;
    const INPUT_PROP_CNT: usize = 0x20;

    static DRV_REG: AtomicPtr<VirtioDriverReg> = AtomicPtr::new(core::ptr::null_mut());

    struct EventPool {
        mem: DmaBox,
        count: usize,
    }

    impl EventPool {
        fn new(dma_mask: u64, count: usize) -> ModResult<Self> {
            let bytes = count * core::mem::size_of::<VirtioInputEvent>();
            let mem = DmaBox::alloc(dma_mask, bytes, false).ok_or(ENOMEM)?;
            Ok(Self { mem, count })
        }

        fn dma(&self, idx: usize) -> u64 {
            self.mem.dma_addr().raw() + (idx * core::mem::size_of::<VirtioInputEvent>()) as u64
        }

        fn read_event(&self, idx: usize) -> VirtioInputEvent {
            debug_assert!(idx < self.count);
            // SAFETY: `idx < self.count` within coherent `mem`.
            let ptr = unsafe { self.mem.cpu_addr().cast::<[u8; 8]>().add(idx) };
            // SAFETY: 8-byte volatile read from coherent DMA memory after `dma_rmb`.
            VirtioInputEvent::from_le_bytes(unsafe { read_volatile(ptr) })
        }

        fn write_event(&self, idx: usize, ev: VirtioInputEvent) {
            debug_assert!(idx < self.count);
            // SAFETY: `idx < self.count` within coherent `mem`.
            let ptr = unsafe { self.mem.cpu_addr().cast::<[u8; 8]>().add(idx) };
            // SAFETY: 8-byte volatile write to coherent DMA memory before `dma_wmb`.
            unsafe { write_volatile(ptr, ev.to_le_bytes()) };
        }
    }

    struct EventQueue {
        vq: Virtqueue,
        pool: EventPool,
    }

    impl EventQueue {
        fn post(&mut self, idx: usize) {
            let sg = Sg {
                addr: self.pool.dma(idx),
                len: core::mem::size_of::<VirtioInputEvent>() as u32,
            };
            let _ = self.vq.add(&[], &[sg], idx);
        }
    }

    struct StatusQueue {
        vq: Virtqueue,
        pool: EventPool,
        free: [u16; MAX_STS_SLOTS],
        free_len: usize,
    }

    impl StatusQueue {
        fn reclaim(&mut self) {
            while let Some((idx, _)) = self.vq.get() {
                if self.free_len < self.free.len() {
                    self.free[self.free_len] = idx as u16;
                    self.free_len += 1;
                }
            }
        }

        fn send(&mut self, type_: u16, code: u16, value: i32) -> i32 {
            self.reclaim();
            if self.free_len == 0 {
                return 0;
            }
            self.free_len -= 1;
            let idx = usize::from(self.free[self.free_len]);
            self.pool
                .write_event(idx, VirtioInputEvent { type_, code, value });
            dma_wmb();
            let sg = Sg {
                addr: self.pool.dma(idx),
                len: core::mem::size_of::<VirtioInputEvent>() as u32,
            };
            if self.vq.add(&[sg], &[], idx).is_ok() {
                self.vq.kick();
            } else {
                self.free[self.free_len] = idx as u16;
                self.free_len += 1;
            }
            0
        }
    }

    struct StatusOps {
        sts: Arc<IrqSpinlock<Option<StatusQueue>>>,
        ready: Arc<AtomicBool>,
    }

    impl InputDevOps for StatusOps {
        fn event(&self, type_: u16, code: u16, value: i32) -> i32 {
            if !self.ready.load(Ordering::Acquire) {
                return 0;
            }
            let mut g = self.sts.lock();
            if let Some(sq) = g.as_mut() {
                sq.send(type_, code, value)
            } else {
                0
            }
        }
    }

    struct ViShared {
        vdev: VirtioDevRef,
        evt: IrqSpinlock<Option<EventQueue>>,
        sts: Arc<IrqSpinlock<Option<StatusQueue>>>,
        ready: Arc<AtomicBool>,
        input: InputDev,
    }

    impl Drop for ViShared {
        fn drop(&mut self) {
            del_vqs(self);
        }
    }

    struct ViIrq {
        dev: Arc<ViShared>,
    }

    impl VirtioIrq for ViIrq {
        fn vq_interrupt(&self, vq: Option<u16>) {
            if !self.dev.ready.load(Ordering::Acquire) {
                return;
            }
            if vq.is_none() || vq == Some(EVENTQ) {
                loop {
                    let mut batch = [VirtioInputEvent::default(); 16];
                    let mut count = 0usize;
                    let mut reposted = 0usize;
                    {
                        let mut g = self.dev.evt.lock();
                        let Some(eq) = g.as_mut() else {
                            break;
                        };
                        dma_rmb();
                        while count < batch.len()
                            && let Some((idx, len)) = eq.vq.get()
                        {
                            if idx < eq.pool.count {
                                if len as usize >= core::mem::size_of::<VirtioInputEvent>() {
                                    batch[count] = eq.pool.read_event(idx);
                                    count += 1;
                                }
                                if self.dev.ready.load(Ordering::Acquire) {
                                    eq.post(idx);
                                    reposted += 1;
                                }
                            }
                        }
                        if reposted > 0 && self.dev.ready.load(Ordering::Acquire) {
                            eq.vq.kick();
                        }
                    }
                    if count == 0 {
                        break;
                    }
                    for ev in &batch[..count] {
                        self.dev.input.event(ev.type_, ev.code, ev.value);
                    }
                }
            }
            if (vq.is_none() || vq == Some(STATUSQ))
                && let Some(sq) = self.dev.sts.lock().as_mut()
            {
                sq.reclaim();
            }
        }

        fn config_changed(&self) {}
    }

    fn cfg_select(vdev: &VirtioDevRef, select: u8, subsel: u8) -> u8 {
        vdev.cfg_write8(cfg_off::SELECT, select);
        vdev.cfg_write8(cfg_off::SUBSEL, subsel);
        vdev.cfg8(cfg_off::SIZE)
    }

    fn cfg_string(vdev: &VirtioDevRef, select: u8) -> String {
        let size = usize::from(cfg_select(vdev, select, 0)).min(128);
        if size == 0 {
            return String::new();
        }
        let mut buf = [0u8; 128];
        vdev.cfg_read_bytes(cfg_off::DATA, &mut buf[..size]);
        let end = buf[..size].iter().position(|&b| b == 0).unwrap_or(size);
        String::from(core::str::from_utf8(&buf[..end]).unwrap_or(""))
    }

    fn cfg_bits_into(
        vdev: &VirtioDevRef,
        select: u8,
        subsel: u8,
        buf: &mut [u8; 128],
        max_bits: usize,
    ) -> usize {
        let bytes = usize::from(cfg_select(vdev, select, subsel)).min(buf.len());
        if bytes == 0 {
            return 0;
        }
        vdev.cfg_read_bytes(cfg_off::DATA, &mut buf[..bytes]);
        (bytes * 8).min(max_bits)
    }

    fn for_each_set_bit(buf: &[u8; 128], bits: usize, mut f: impl FnMut(u16)) {
        for bit in 0..bits {
            if (buf[bit / 8] & (1u8 << (bit % 8))) != 0 {
                f(bit as u16);
            }
        }
    }

    fn setup_queues(vdev: &VirtioDevRef) -> ModResult<(EventQueue, StatusQueue)> {
        let _ = vdev.alloc_vectors(&[0, 0]);
        let evt_vq = vdev.setup_vq(EVENTQ)?;
        let sts_vq = match vdev.setup_vq(STATUSQ) {
            Ok(v) => v,
            Err(e) => {
                let _ = vdev.del_vqs([evt_vq]);
                return Err(e);
            }
        };
        let dma_mask = vdev.dma_mask();
        let evt_n = usize::from(evt_vq.num()).clamp(1, MAX_EVT_SLOTS);
        let sts_n = usize::from(sts_vq.num()).clamp(1, MAX_STS_SLOTS);
        let evt_pool = match EventPool::new(dma_mask, evt_n) {
            Ok(p) => p,
            Err(e) => {
                let _ = vdev.del_vqs([evt_vq, sts_vq]);
                return Err(e);
            }
        };
        let sts_pool = match EventPool::new(dma_mask, sts_n) {
            Ok(p) => p,
            Err(e) => {
                let _ = vdev.del_vqs([evt_vq, sts_vq]);
                return Err(e);
            }
        };
        let mut eq = EventQueue {
            vq: evt_vq,
            pool: evt_pool,
        };
        for i in 0..eq.pool.count {
            eq.post(i);
        }
        let mut free = [0u16; MAX_STS_SLOTS];
        for (i, slot) in free.iter_mut().take(sts_n).enumerate() {
            *slot = i as u16;
        }
        let sq = StatusQueue {
            vq: sts_vq,
            pool: sts_pool,
            free,
            free_len: sts_n,
        };
        Ok((eq, sq))
    }

    fn del_vqs(dev: &ViShared) {
        let eq = dev.evt.lock().take();
        let sq = dev.sts.lock().take();
        let mut vqs = Vec::new();
        let mut pools = Vec::new();
        if let Some(e) = eq {
            vqs.push(e.vq);
            pools.push(e.pool);
        }
        if let Some(s) = sq {
            vqs.push(s.vq);
            pools.push(s.pool);
        }
        if dev.vdev.del_vqs(vqs).is_err() {
            core::mem::forget(pools);
        }
    }

    fn probe_inner(vdev_raw: *const HkVirtioDev) -> ModResult<Arc<ViShared>> {
        // SAFETY: `vdev_raw` is live during `probe`.
        let vdev = unsafe { VirtioDevRef::from_borrowed_raw(vdev_raw) }.ok_or(ENODEV)?;
        let evt_lock = IrqSpinlock::try_new(None, 1)?;
        let sts_lock = IrqSpinlock::try_new(None, 2).and_then(try_arc)?;
        let ready = try_arc(AtomicBool::new(false))?;
        let (eq, sq) = setup_queues(&vdev)?;
        *evt_lock.lock() = Some(eq);
        *sts_lock.lock() = Some(sq);

        let cleanup_locks = || {
            let mut vqs = Vec::new();
            let mut pools = Vec::new();
            if let Some(e) = evt_lock.lock().take() {
                vqs.push(e.vq);
                pools.push(e.pool);
            }
            if let Some(s) = sts_lock.lock().take() {
                vqs.push(s.vq);
                pools.push(s.pool);
            }
            if vdev.del_vqs(vqs).is_err() {
                core::mem::forget(pools);
            }
        };

        let mut name = cfg_string(&vdev, cfg_sel::ID_NAME);
        if name.is_empty() {
            name = String::from("VirtIO Input");
        }
        let serial = cfg_string(&vdev, cfg_sel::ID_SERIAL);
        let phys = format!("virtio-{}/input0", vdev.bus_id());
        let id_sz = cfg_select(&vdev, cfg_sel::ID_DEVIDS, 0);
        let dev_id = if id_sz >= 8 {
            HkInputId {
                bustype: vdev.cfg16(cfg_off::DATA),
                vendor: vdev.cfg16(cfg_off::DATA + 2),
                product: vdev.cfg16(cfg_off::DATA + 4),
                version: vdev.cfg16(cfg_off::DATA + 6),
            }
        } else {
            HkInputId {
                bustype: BUS_VIRTUAL,
                vendor: 0,
                product: 0,
                version: 0,
            }
        };

        let mut builder = match InputDevBuilder::try_new(&name, &phys, &serial, dev_id) {
            Ok(b) => b,
            Err(e) => {
                cleanup_locks();
                return Err(e);
            }
        };

        let mut bits_buf = [0u8; 128];
        let prop_bits = cfg_bits_into(&vdev, cfg_sel::PROP_BITS, 0, &mut bits_buf, INPUT_PROP_CNT);
        for_each_set_bit(&bits_buf, prop_bits, |b| builder.set_propbit(b));

        if cfg_select(&vdev, cfg_sel::EV_BITS, EV_REP as u8) != 0 {
            builder.set_evbit(EV_REP);
        }

        let key_bits = cfg_bits_into(
            &vdev,
            cfg_sel::EV_BITS,
            EV_KEY as u8,
            &mut bits_buf,
            EV_KEY_CNT,
        );
        if key_bits > 0 {
            builder.set_evbit(EV_KEY);
            for_each_set_bit(&bits_buf, key_bits, |b| builder.set_keybit(b));
        }

        let rel_bits = cfg_bits_into(
            &vdev,
            cfg_sel::EV_BITS,
            EV_REL as u8,
            &mut bits_buf,
            EV_REL_CNT,
        );
        if rel_bits > 0 {
            builder.set_evbit(EV_REL);
            for_each_set_bit(&bits_buf, rel_bits, |b| builder.set_relbit(b));
        }

        let abs_bits = cfg_bits_into(
            &vdev,
            cfg_sel::EV_BITS,
            EV_ABS as u8,
            &mut bits_buf,
            EV_ABS_CNT,
        );
        if abs_bits > 0 {
            builder.set_evbit(EV_ABS);
            for_each_set_bit(&bits_buf, abs_bits, |axis| {
                builder.set_absbit(axis);
                if cfg_select(&vdev, cfg_sel::ABS_INFO, axis as u8) >= 20 {
                    builder.set_abs(
                        axis,
                        HkInputAbsInfo {
                            value: 0,
                            minimum: vdev.cfg32(cfg_off::DATA) as i32,
                            maximum: vdev.cfg32(cfg_off::DATA + 4) as i32,
                            fuzz: vdev.cfg32(cfg_off::DATA + 8) as i32,
                            flat: vdev.cfg32(cfg_off::DATA + 12) as i32,
                            resolution: vdev.cfg32(cfg_off::DATA + 16) as i32,
                        },
                    );
                }
            });
        }

        let msc_bits = cfg_bits_into(
            &vdev,
            cfg_sel::EV_BITS,
            EV_MSC as u8,
            &mut bits_buf,
            EV_MSC_CNT,
        );
        if msc_bits > 0 {
            builder.set_evbit(EV_MSC);
            for_each_set_bit(&bits_buf, msc_bits, |b| builder.set_mscbit(b));
        }

        let sw_bits = cfg_bits_into(
            &vdev,
            cfg_sel::EV_BITS,
            EV_SW as u8,
            &mut bits_buf,
            EV_SW_CNT,
        );
        if sw_bits > 0 {
            builder.set_evbit(EV_SW);
            for_each_set_bit(&bits_buf, sw_bits, |b| builder.set_swbit(b));
        }

        let led_bits = cfg_bits_into(
            &vdev,
            cfg_sel::EV_BITS,
            EV_LED as u8,
            &mut bits_buf,
            EV_LED_CNT,
        );
        if led_bits > 0 {
            builder.set_evbit(EV_LED);
            for_each_set_bit(&bits_buf, led_bits, |b| builder.set_ledbit(b));
        }

        let snd_bits = cfg_bits_into(
            &vdev,
            cfg_sel::EV_BITS,
            EV_SND as u8,
            &mut bits_buf,
            EV_SND_CNT,
        );
        if snd_bits > 0 {
            builder.set_evbit(EV_SND);
            for_each_set_bit(&bits_buf, snd_bits, |b| builder.set_sndbit(b));
        }

        if let Err(e) = builder.set_ops(StatusOps {
            sts: Arc::clone(&sts_lock),
            ready: Arc::clone(&ready),
        }) {
            cleanup_locks();
            return Err(e);
        }

        let input = match builder.register() {
            Ok(i) => i,
            Err(e) => {
                cleanup_locks();
                return Err(e);
            }
        };

        let dev = match try_arc(ViShared {
            vdev: vdev.clone(),
            evt: evt_lock,
            sts: sts_lock,
            ready: Arc::clone(&ready),
            input,
        }) {
            Ok(a) => a,
            Err(e) => {
                return Err(e);
            }
        };

        if let Err(e) = vdev.request_irq(ViIrq {
            dev: Arc::clone(&dev),
        }) {
            let _ = vdev.reset();
            dev.input.unregister();
            del_vqs(&dev);
            return Err(e);
        }

        dev.ready.store(true, Ordering::Release);
        vdev.ready();
        if let Some(eq) = dev.evt.lock().as_mut() {
            eq.vq.kick();
        }

        printkln!("virtio-input: {} registered ({})", name, phys);
        Ok(dev)
    }

    /// # Safety
    /// Invoked by `virtio.ko` on matching device probe.
    unsafe extern "C" fn vi_probe(
        _ctx: *mut c_void,
        _dev: *const HkDevice,
        vdev_raw: *const HkVirtioDev,
        bound_out: *mut *mut c_void,
    ) -> i32 {
        match probe_inner(vdev_raw) {
            Ok(b) => {
                // SAFETY: `bound_out` is writable.
                unsafe { *bound_out = Arc::into_raw(b).cast_mut().cast::<c_void>() };
                0
            }
            Err(e) => e,
        }
    }

    /// # Safety
    /// Invoked by `virtio.ko` on unbind / unload.
    unsafe extern "C" fn vi_remove(bound: *mut c_void) {
        if bound.is_null() {
            return;
        }
        // SAFETY: `bound` points to live `Arc<ViShared>` (borrowed without altering refcount).
        let dev = unsafe { &*bound.cast::<ViShared>() };
        dev.ready.store(false, Ordering::Release);
        let _ = dev.vdev.reset();
        dev.vdev.free_irq();
        dev.input.unregister();
        del_vqs(dev);
    }

    /// # Safety
    /// Invoked by `virtio.ko` on power-off/reboot.
    unsafe extern "C" fn vi_shutdown(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: `bound` points to live `Arc<ViShared>`.
            let dev = unsafe { &*bound.cast::<ViShared>() };
            dev.ready.store(false, Ordering::Release);
            let _ = dev.vdev.reset();
        }
    }

    /// # Safety
    /// Invoked once when bound state drops.
    unsafe extern "C" fn vi_drop_bound(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: `bound` came from `Arc::into_raw`.
            drop(unsafe { Arc::from_raw(bound.cast::<ViShared>()) });
        }
    }

    static IDS: [HkVirtioId; 1] = [HkVirtioId {
        device: id::INPUT,
        vendor: VIRTIO_DEV_ANY_ID,
    }];

    extern "C" fn virtio_input_init() -> i32 {
        let ops = HkVirtioDriverOps {
            ctx: core::ptr::null_mut(),
            features: 0,
            probe: vi_probe,
            remove: Some(vi_remove),
            shutdown: Some(vi_shutdown),
            drop_bound: Some(vi_drop_bound),
            drop_ctx: None,
        };
        // SAFETY: `IDS` and `ops` are valid until `virtio_input_exit`.
        let reg = match unsafe {
            VirtioDriverReg::register_raw("virtio_input", "virtio_input", &IDS, ops)
        } {
            Ok(r) => r,
            Err(e) => return e,
        };
        let boxed = match try_box(reg) {
            Ok(b) => b,
            Err(e) => return e,
        };
        DRV_REG.store(Box::into_raw(boxed), Ordering::Release);
        0
    }

    extern "C" fn virtio_input_exit() {
        let p = DRV_REG.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !p.is_null() {
            // SAFETY: `p` came from `Box::into_raw`.
            drop(unsafe { Box::from_raw(p) });
        }
    }

    hk_mod::define_module! {
        name: "virtio_input",
        license: "MIT",
        description: "VirtIO input device driver",
        alias: "virtio:d00000012v*",
        init: virtio_input_init,
        exit: Some(virtio_input_exit),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtio_input_event_le_roundtrip() {
        let ev = VirtioInputEvent {
            type_: 0x0001,
            code: 0x001e,
            value: 1,
        };
        let b = ev.to_le_bytes();
        assert_eq!(b, [0x01, 0x00, 0x1e, 0x00, 0x01, 0x00, 0x00, 0x00]);
        assert_eq!(VirtioInputEvent::from_le_bytes(b), ev);
    }
}
