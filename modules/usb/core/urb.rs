//! USB Request Blocks (`Urb`) and per-HCD giveback bottom-half (`GivebackBh`)
//! inside `usbcore.ko` (Linux `drivers/usb/core/urb.c` & `hcd.c`).

#![cfg(not(test))]

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, Ordering, fence};

use hk_mod::dma::DmaCoherent;
use hk_mod::err::ModResult;
use hk_mod::sync::{IrqSpinlock, might_sleep};
use hk_mod::try_arc;
use hk_mod::work::Work;
use hk_usb_abi::{HkUsbUrb, HkUsbUrbReq, Pipe, SetupPacket, UsbError};

use crate::hcd::UsbHcd;
use crate::ko::{UsbDevice, globals};

/// Completion handler invoked from `usb_bh` (must not sleep).
pub type UrbComplete = Box<dyn Fn(&Arc<Urb>) + Send + Sync>;

struct UrbState {
    status: Result<(), UsbError>,
    actual_length: usize,
    len: usize,
    unlinked: Option<UsbError>,
    linked: bool,
}

/// Intrusive FIFO queue of `Arc<Urb>` for zero-allocation IRQ-context giveback.
pub struct UrbQueue {
    head: *const Urb,
    tail: *const Urb,
}

// SAFETY: only accessed under `GivebackBh::list` `IrqSpinlock` or exclusively on local stack.
unsafe impl Send for UrbQueue {}

impl UrbQueue {
    pub const fn new() -> Self {
        Self {
            head: core::ptr::null(),
            tail: core::ptr::null(),
        }
    }

    pub fn push_back(&mut self, urb: Arc<Urb>) {
        let ptr = Arc::into_raw(urb);
        // SAFETY: `ptr` is uniquely owned by this queue until `pop_front`, protected
        // by `GivebackBh::list` `IrqSpinlock`.
        unsafe {
            *(*ptr).bh_next.get() = core::ptr::null();
            if self.tail.is_null() {
                self.head = ptr;
            } else {
                *(*self.tail).bh_next.get() = ptr;
            }
            self.tail = ptr;
        }
    }

    pub fn pop_front(&mut self) -> Option<Arc<Urb>> {
        let ptr = self.head;
        if ptr.is_null() {
            return None;
        }
        // SAFETY: `ptr` came from `Arc::into_raw` in `push_back`.
        unsafe {
            self.head = *(*ptr).bh_next.get();
            *(*ptr).bh_next.get() = core::ptr::null();
            if self.head.is_null() {
                self.tail = core::ptr::null();
            }
            Some(Arc::from_raw(ptr))
        }
    }

    pub fn take_all(&mut self) -> Self {
        let out = Self {
            head: self.head,
            tail: self.tail,
        };
        self.head = core::ptr::null();
        self.tail = core::ptr::null();
        out
    }
}

impl Drop for UrbQueue {
    fn drop(&mut self) {
        while self.pop_front().is_some() {}
    }
}

/// Per-HCD giveback bottom half (Linux `struct giveback_urb_bh`).
pub struct GivebackBh {
    list: Arc<IrqSpinlock<UrbQueue>>,
    work: Work,
}

impl GivebackBh {
    pub fn try_new() -> ModResult<Self> {
        // Lock class 4: taken under `Xhci.lock` (class 0/1) in hardirq.
        let list = try_arc(IrqSpinlock::try_new(UrbQueue::new(), 4)?)?;
        let l = list.clone();
        let work = Work::try_new(move || {
            let mut local = l.lock().take_all();
            while let Some(urb) = local.pop_front() {
                urb.giveback();
            }
        })?;
        Ok(Self { list, work })
    }

    pub fn queue(&self, urb: Arc<Urb>) {
        self.list.lock().push_back(urb);
        if let Some(g) = globals() {
            g.bh_wq.queue(&self.work);
        }
    }
}

/// A USB Request Block (Linux `struct urb`).
pub struct Urb {
    bh_next: UnsafeCell<*const Urb>,
    hcd: Arc<UsbHcd>,
    slot_id: u8,
    pipe: Pipe,
    setup: Option<SetupPacket>,
    buf: Option<DmaCoherent>,
    complete: UrbComplete,
    /// Lock class 5: leaf taken under `Xhci.lock` / `GivebackBh::list`.
    st: IrqSpinlock<UrbState>,
    use_count: AtomicU32,
    reject: AtomicU32,
}

// SAFETY: `bh_next` is accessed solely under `GivebackBh::list` lock while queued.
unsafe impl Send for Urb {}
// SAFETY: all mutable state is synchronized by `st`, atomics, or `GivebackBh::list`.
unsafe impl Sync for Urb {}

impl Urb {
    pub fn new(
        dev: &UsbDevice,
        pipe: Pipe,
        setup: Option<SetupPacket>,
        size: usize,
        complete: UrbComplete,
    ) -> Option<Arc<Self>> {
        let hcd = dev.bus.clone()?;
        let buf = if size == 0 {
            None
        } else {
            Some(hcd.buffer_alloc(size)?)
        };
        let st = IrqSpinlock::try_new(
            UrbState {
                status: Ok(()),
                actual_length: 0,
                len: 0,
                unlinked: None,
                linked: false,
            },
            5,
        )
        .ok()?;
        let urb = Self {
            bh_next: UnsafeCell::new(core::ptr::null()),
            hcd,
            slot_id: dev.slot_id,
            pipe,
            setup,
            buf,
            complete,
            st,
            use_count: AtomicU32::new(0),
            reject: AtomicU32::new(0),
        };
        try_arc(urb).ok()
    }

    pub fn capacity(&self) -> usize {
        self.buf.as_ref().map_or(0, DmaCoherent::size)
    }

    pub fn dma_addr(&self) -> u64 {
        self.buf.as_ref().map_or(0, |b| b.dma_addr().as_u64())
    }

    pub fn fill(&self, data: Option<&[u8]>, len: usize) -> Result<usize, UsbError> {
        let mut st = self.st.lock();
        if st.linked {
            return Err(UsbError::Busy);
        }
        let n = data.map_or(len, <[u8]>::len).min(self.capacity());
        if let (Some(d), Some(b)) = (data, &self.buf) {
            // SAFETY: not linked (`linked == false` under `st`); `n` fits both buffers.
            unsafe { core::ptr::copy_nonoverlapping(d.as_ptr(), b.cpu_addr(), n) };
        }
        st.len = n;
        Ok(n)
    }

    pub fn copy_out(&self, out: &mut [u8]) -> Result<usize, UsbError> {
        let st = self.st.lock();
        if st.linked {
            return Err(UsbError::Busy);
        }
        let n = st.actual_length.min(out.len()).min(self.capacity());
        if let Some(b) = &self.buf {
            fence(Ordering::Acquire);
            // SAFETY: given back (`linked == false` under `st`); `n` fits both buffers.
            unsafe { core::ptr::copy_nonoverlapping(b.cpu_addr(), out.as_mut_ptr(), n) };
        }
        Ok(n)
    }

    pub fn status(&self) -> Result<(), UsbError> {
        self.st.lock().status
    }

    pub fn actual_length(&self) -> usize {
        self.st.lock().actual_length
    }

    pub fn in_flight(&self) -> bool {
        self.use_count.load(Ordering::Acquire) != 0
    }

    pub fn mark_unlinked(&self, status: UsbError) -> Result<(), UsbError> {
        let mut st = self.st.lock();
        if st.unlinked.is_some() {
            return Err(UsbError::Busy);
        }
        st.unlinked = Some(status);
        Ok(())
    }

    fn set_giveback(&self, status: Result<(), UsbError>, actual_length: usize) {
        let mut st = self.st.lock();
        st.actual_length = actual_length;
        if st.unlinked.is_none()
            && let Err(e) = status
        {
            st.unlinked = Some(e);
        }
    }

    fn giveback(self: &Arc<Self>) {
        {
            let mut st = self.st.lock();
            st.linked = false;
            st.status = st.unlinked.take().map_or(Ok(()), Err);
            if st.actual_length > st.len {
                st.actual_length = 0;
            }
        }
        (self.complete)(self);
        self.use_count.fetch_sub(1, Ordering::AcqRel);
        fence(Ordering::SeqCst);
        if self.reject.load(Ordering::Acquire) != 0
            && let Some(g) = globals()
        {
            g.kill_urb_wq.wake_all();
        }
    }

    fn build_req(&self, len: usize) -> HkUsbUrbReq {
        let (has_setup, setup) = match self.setup {
            Some(s) => (true, s.bytes()),
            None => (false, [0; 8]),
        };
        HkUsbUrbReq {
            slot_id: self.slot_id,
            ep_addr: self.pipe.ep,
            ep_type: self.pipe.ty,
            has_setup,
            setup,
            _pad: [0; 4],
            dma_addr: self.dma_addr(),
            len,
        }
    }
}

impl Drop for Urb {
    fn drop(&mut self) {
        if let Some(b) = self.buf.take() {
            // SAFETY: last reference; not queued on HCD.
            unsafe { b.free() };
        }
    }
}

pub fn usb_submit_urb(urb: &Arc<Urb>) -> Result<(), UsbError> {
    let len = {
        let mut st = urb.st.lock();
        if st.linked {
            return Err(UsbError::Busy);
        }
        if st.len > urb.capacity() {
            return Err(UsbError::InvalidParam);
        }
        st.linked = true;
        st.status = Err(UsbError::InProgress);
        st.actual_length = 0;
        st.unlinked = None;
        st.len
    };
    urb.use_count.fetch_add(1, Ordering::AcqRel);
    fence(Ordering::SeqCst);
    let r = if urb.reject.load(Ordering::Acquire) != 0 {
        Err(UsbError::Rejected)
    } else {
        let req = urb.build_req(len);
        urb.hcd
            .urb_enqueue(Arc::as_ptr(urb).cast::<HkUsbUrb>(), &req)
    };
    if r.is_err() {
        urb.st.lock().linked = false;
        urb.use_count.fetch_sub(1, Ordering::AcqRel);
        fence(Ordering::SeqCst);
        if urb.reject.load(Ordering::Acquire) != 0
            && let Some(g) = globals()
        {
            g.kill_urb_wq.wake_all();
        }
    }
    r
}

fn usb_hcd_unlink_urb(urb: &Arc<Urb>, status: UsbError) -> Result<(), UsbError> {
    if urb.use_count.load(Ordering::Acquire) == 0 {
        return Err(UsbError::Idle);
    }
    urb.hcd
        .urb_dequeue(Arc::as_ptr(urb).cast::<HkUsbUrb>(), status)
}

pub fn usb_unlink_urb(urb: &Arc<Urb>) -> Result<(), UsbError> {
    usb_hcd_unlink_urb(urb, UsbError::Unlinked)
}

pub fn usb_kill_urb(urb: &Arc<Urb>) {
    might_sleep();
    urb.reject.fetch_add(1, Ordering::AcqRel);
    fence(Ordering::SeqCst);
    let _ = usb_hcd_unlink_urb(urb, UsbError::Killed);
    if let Some(g) = globals() {
        g.kill_urb_wq
            .wait_event(|| urb.use_count.load(Ordering::Acquire) == 0);
    }
    urb.reject.fetch_sub(1, Ordering::AcqRel);
}

pub fn usb_poison_urb(urb: &Arc<Urb>) {
    might_sleep();
    urb.reject.fetch_add(1, Ordering::AcqRel);
    fence(Ordering::SeqCst);
    let _ = usb_hcd_unlink_urb(urb, UsbError::Killed);
    if let Some(g) = globals() {
        g.kill_urb_wq
            .wait_event(|| urb.use_count.load(Ordering::Acquire) == 0);
    }
}

pub fn usb_hcd_giveback_urb(urb: Arc<Urb>, status: Result<(), UsbError>, actual_length: usize) {
    urb.set_giveback(status, actual_length);
    let h = urb.hcd.clone();
    h.bh().queue(urb);
}
