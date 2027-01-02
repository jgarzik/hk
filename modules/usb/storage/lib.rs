//! Loadable USB Mass Storage Class Driver (`usb_storage.ko`, Linux `drivers/usb/storage/`).
//!
//! Implements the Bulk-Only Transport (BOT) protocol on top of `usbcore.ko`
//! (`hk_usb_*`) and registers each bound interface as a SCSI host with
//! `scsi.ko` (`hk_scsi_host_*`).

#![cfg_attr(not(test), no_std)]
#![cfg_attr(
    test,
    allow(dead_code, reason = "module entrypoints are cfg(not(test))")
)]

extern crate alloc;

use hk_scsi_abi::{
    Cdb, HkScsiCompletion, SCSI_DIR_FROM_DEV, SCSI_DIR_NONE, build_fixed_sense, host_status,
    opcode, sam_status,
};
use hk_usb_abi::UsbError;

const CBW_SIGNATURE: u32 = 0x43425355;
const CSW_SIGNATURE: u32 = 0x53425355;

#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
struct Cbw {
    signature: u32,
    tag: u32,
    data_transfer_length: u32,
    flags: u8,
    lun: u8,
    cb_length: u8,
    cb: [u8; 16],
}

impl Cbw {
    const SIZE: usize = 31;

    fn new(tag: u32, data_len: u32, direction: u8, lun: u8, cdb: &[u8]) -> Self {
        let flags = if direction == SCSI_DIR_FROM_DEV {
            0x80
        } else {
            0x00
        };
        let mut cb = [0u8; 16];
        let cdb_len = cdb.len().min(16);
        cb[..cdb_len].copy_from_slice(&cdb[..cdb_len]);
        Self {
            signature: CBW_SIGNATURE,
            tag,
            data_transfer_length: data_len,
            flags,
            lun,
            cb_length: cdb_len as u8,
            cb,
        }
    }

    fn as_bytes(&self) -> [u8; Self::SIZE] {
        let mut bytes = [0u8; Self::SIZE];
        let sig = { self.signature };
        let tag = { self.tag };
        let dtl = { self.data_transfer_length };
        bytes[0..4].copy_from_slice(&sig.to_le_bytes());
        bytes[4..8].copy_from_slice(&tag.to_le_bytes());
        bytes[8..12].copy_from_slice(&dtl.to_le_bytes());
        bytes[12] = self.flags;
        bytes[13] = self.lun;
        bytes[14] = self.cb_length;
        bytes[15..31].copy_from_slice(&self.cb);
        bytes
    }
}

#[repr(C, packed)]
#[derive(Debug, Clone, Copy, Default)]
struct Csw {
    signature: u32,
    tag: u32,
    data_residue: u32,
    status: u8,
}

impl Csw {
    const SIZE: usize = 13;

    fn from_bytes(bytes: &[u8; Self::SIZE]) -> Self {
        Self {
            signature: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            tag: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            data_residue: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            status: bytes[12],
        }
    }
}

struct UsbMscState {
    tag: u32,
    gone: bool,
    csw_sig: u32,
    ignore_residue: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Xfer {
    Good,
    Short,
    Stalled,
    Long,
    Error(UsbError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transport {
    Good(usize),
    Failed { invalid_cdb: bool, got: usize },
    Error(UsbError),
}

enum BotBuf<'a> {
    In(&'a mut [u8]),
    Out(&'a [u8]),
}

impl BotBuf<'_> {
    fn len(&self) -> usize {
        match self {
            Self::In(b) => b.len(),
            Self::Out(b) => b.len(),
        }
    }
}

trait BotIo {
    fn bulk_in(&self, buf: &mut [u8]) -> (Result<(), UsbError>, usize);
    fn bulk_out(&self, buf: &[u8]) -> (Result<(), UsbError>, usize);
    fn clear_halt(&self, is_in: bool) -> Result<(), UsbError>;
    fn reset_request(&self) -> Result<(), UsbError>;
    fn reset_wait(&self) -> bool;
}

fn finish_xfer(
    io: &impl BotIo,
    is_in: bool,
    expected: usize,
    r: Result<(), UsbError>,
    n: usize,
) -> (Xfer, usize) {
    let x = match r {
        Ok(()) if n == expected => Xfer::Good,
        Ok(()) => Xfer::Short,
        Err(UsbError::Stall) => match io.clear_halt(is_in) {
            Ok(()) => Xfer::Stalled,
            Err(e) => Xfer::Error(e),
        },
        Err(UsbError::Overflow) => Xfer::Long,
        Err(e) => Xfer::Error(e),
    };
    (x, n)
}

fn xfer_in(io: &impl BotIo, buf: &mut [u8]) -> (Xfer, usize) {
    let (r, n) = io.bulk_in(buf);
    finish_xfer(io, true, buf.len(), r, n)
}

fn xfer_out(io: &impl BotIo, buf: &[u8]) -> (Xfer, usize) {
    let (r, n) = io.bulk_out(buf);
    finish_xfer(io, false, buf.len(), r, n)
}

fn xfer_err(x: Xfer) -> UsbError {
    match x {
        Xfer::Error(e) => e,
        _ => UsbError::BusError,
    }
}

fn bulk_transport(
    io: &impl BotIo,
    st: &mut UsbMscState,
    tag: u32,
    lun: u8,
    cdb: &[u8],
    dir: u8,
    data: Option<BotBuf<'_>>,
) -> Transport {
    let len = data.as_ref().map_or(0, BotBuf::len);
    let cbw = Cbw::new(tag, len as u32, dir, lun, cdb).as_bytes();
    let (x, _) = xfer_out(io, &cbw);
    if x != Xfer::Good {
        return Transport::Error(xfer_err(x));
    }
    let mut csw = [0u8; Csw::SIZE];
    let mut got = 0;
    let mut fake_sense = false;
    let mut have_csw = false;
    if let Some(buf) = data.filter(|_| len > 0 && dir != SCSI_DIR_NONE) {
        match buf {
            BotBuf::In(b) => {
                let (x, n) = xfer_in(io, b);
                got = n;
                match x {
                    Xfer::Error(e) => return Transport::Error(e),
                    Xfer::Long => fake_sense = true,
                    Xfer::Short if n == Csw::SIZE && b[..4] == CSW_SIGNATURE.to_le_bytes() => {
                        csw.copy_from_slice(&b[..Csw::SIZE]);
                        b[..Csw::SIZE].fill(0);
                        (got, have_csw) = (0, true);
                    }
                    _ => {}
                }
            }
            BotBuf::Out(b) => {
                let (x, n) = xfer_out(io, b);
                got = n;
                match x {
                    Xfer::Error(e) => return Transport::Error(e),
                    Xfer::Long => fake_sense = true,
                    _ => {}
                }
            }
        }
    }
    if !have_csw {
        let (mut x, mut n) = xfer_in(io, &mut csw);
        if x == Xfer::Short && n == 0 {
            (x, n) = xfer_in(io, &mut csw);
        }
        if x == Xfer::Stalled {
            (x, n) = xfer_in(io, &mut csw);
        }
        if x != Xfer::Good || n != Csw::SIZE {
            return Transport::Error(xfer_err(x));
        }
    }
    csw_status(st, &Csw::from_bytes(&csw), tag, cdb, len, got, fake_sense)
}

fn csw_status(
    st: &mut UsbMscState,
    csw: &Csw,
    tag: u32,
    cdb: &[u8],
    len: usize,
    got: usize,
    fake_sense: bool,
) -> Transport {
    const STAT_OK: u8 = 0;
    const STAT_FAIL: u8 = 1;
    const STAT_PHASE: u8 = 2;
    let (sig, ctag, residue) = ({ csw.signature }, { csw.tag }, { csw.data_residue }
        as usize);
    if ctag != tag || csw.status > STAT_PHASE {
        return Transport::Error(UsbError::BusError);
    }
    if st.csw_sig == 0 {
        st.csw_sig = sig;
    } else if sig != st.csw_sig {
        return Transport::Error(UsbError::BusError);
    }
    let mut got = got;
    if residue != 0 && !st.ignore_residue {
        let probe = matches!((cdb.first(), len), (Some(0x12), 36) | (Some(0x25), 8));
        if csw.status == STAT_OK && got == len && probe {
            st.ignore_residue = true;
        } else {
            got = got.min(len - residue.min(len));
        }
    }
    match csw.status {
        STAT_OK if fake_sense => Transport::Failed {
            invalid_cdb: true,
            got,
        },
        STAT_OK => Transport::Good(got),
        STAT_FAIL => Transport::Failed {
            invalid_cdb: false,
            got,
        },
        _ => Transport::Error(UsbError::BusError),
    }
}

fn bulk_reset(io: &impl BotIo) -> Result<(), UsbError> {
    io.reset_request()?;
    if !io.reset_wait() {
        return Err(UsbError::NoDevice);
    }
    let r_in = io.clear_halt(true);
    let r_out = io.clear_halt(false);
    r_in.and(r_out)
}

fn invoke_transport_cmd(
    io: &impl BotIo,
    st: &mut UsbMscState,
    lun: u8,
    cdb: &[u8],
    r: Transport,
) -> Result<HkScsiCompletion, i32> {
    match r {
        Transport::Good(n) => Ok(HkScsiCompletion {
            transferred: n,
            sam_status: sam_status::GOOD,
            reset_ua: false,
            host_status: host_status::DID_OK,
            sense_len: 0,
            sense: [0; hk_scsi_abi::SCSI_SENSE_BUFFERSIZE],
        }),
        Transport::Failed {
            invalid_cdb: true,
            got,
        } => {
            let (sense, sense_len) = build_fixed_sense(0x05, 0x24, 0x00);
            Ok(HkScsiCompletion {
                transferred: got,
                sam_status: sam_status::CHECK_CONDITION,
                reset_ua: false,
                host_status: host_status::DID_OK,
                sense_len,
                sense,
            })
        }
        Transport::Failed {
            invalid_cdb: false,
            got,
        } => {
            let mut sense = [0u8; hk_scsi_abi::SCSI_SENSE_BUFFERSIZE];
            let mut sense_len = 0u32;
            if cdb.first() != Some(&opcode::REQUEST_SENSE) {
                let rs_cdb = Cdb::request_sense(18);
                let mut sbuf = [0u8; 18];
                let tag = st.tag;
                st.tag = st.tag.wrapping_add(1);
                if let Transport::Good(sn) = bulk_transport(
                    io,
                    st,
                    tag,
                    lun,
                    &rs_cdb.bytes[..usize::from(rs_cdb.len)],
                    SCSI_DIR_FROM_DEV,
                    Some(BotBuf::In(&mut sbuf)),
                ) {
                    let copy_len = sn.min(18);
                    sense[..copy_len].copy_from_slice(&sbuf[..copy_len]);
                    sense_len = copy_len as u32;
                }
            }
            Ok(HkScsiCompletion {
                transferred: got,
                sam_status: sam_status::CHECK_CONDITION,
                reset_ua: false,
                host_status: host_status::DID_OK,
                sense_len,
                sense,
            })
        }
        Transport::Error(UsbError::NoDevice) => Err(hk_mod::err::ENODEV),
        Transport::Error(e) => {
            #[cfg(not(test))]
            if let Err(re) = bulk_reset(io) {
                hk_mod::printkln!("usb-storage: reset failed: {:?}", re);
            }
            #[cfg(test)]
            let _ = bulk_reset(io);
            Err(match e {
                UsbError::Timeout => hk_mod::err::ETIMEDOUT,
                _ => hk_mod::err::EIO,
            })
        }
    }
}

#[cfg(not(test))]
mod ko {
    use alloc::sync::Arc;
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicPtr, Ordering};

    use hk_mod::dev::DeviceRef;
    use hk_mod::err::{EINVAL, ENODEV, ENOMEM, ModResult, check};
    use hk_mod::sync::{Completion, ModuleOwner, SleepMutex, with_memalloc_noio};
    use hk_mod::work::{DelayedWork, HK_WQ_UNBOUND, Workqueue};
    use hk_mod::{modparam_u32, try_arc};
    use hk_scsi_abi::{
        HkScsiCmd, HkScsiCompletion, HkScsiHost, HkScsiHostOps, ModeSense, SCSI_DIR_FROM_DEV,
        SCSI_DIR_NONE, SCSI_DIR_TO_DEV, hk_scsi_host_add, hk_scsi_host_alloc, hk_scsi_host_put,
        hk_scsi_host_remove, hk_scsi_host_scan,
    };
    use hk_usb_abi::{
        HkUsbIntf, HkUsbIntfInfo, SetupPacket, UsbDeviceId, UsbDriverOps, UsbDriverReg, UsbError,
        class, hk_usb_bulk_msg, hk_usb_clear_halt, hk_usb_control_msg, hk_usb_intf_from_device,
        hk_usb_intf_info, hk_usb_intf_put,
    };

    use super::{BotBuf, BotIo, UsbMscState, bulk_transport, invoke_transport_cmd};

    const US_BULK_TIMEOUT_MS: u64 = 5000;
    const USB_SC_SCSI: u8 = 0x06;
    const USB_PR_BULK: u8 = 0x50;

    struct UsbIntfHandle {
        raw: *mut HkUsbIntf,
    }

    // SAFETY: `HkUsbIntf` is an `Arc<UsbIntfHandle>` (`Send + Sync`) inside `usbcore.ko`.
    unsafe impl Send for UsbIntfHandle {}
    // SAFETY: same as Send.
    unsafe impl Sync for UsbIntfHandle {}

    impl Drop for UsbIntfHandle {
        fn drop(&mut self) {
            if !self.raw.is_null() {
                // SAFETY: releases one owned reference.
                unsafe { hk_usb_intf_put(self.raw) };
            }
        }
    }

    struct UsbMscDevice {
        state: SleepMutex<UsbMscState>,
        intf: UsbIntfHandle,
        ifnum: u8,
        bulk_in_ep: u8,
        bulk_out_ep: u8,
        dying: Completion,
    }

    impl BotIo for UsbMscDevice {
        fn bulk_in(&self, buf: &mut [u8]) -> (Result<(), UsbError>, usize) {
            let mut actual = 0usize;
            // SAFETY: `self.intf.raw` is live; `buf` is writable for `buf.len()` bytes.
            let rc = unsafe {
                hk_usb_bulk_msg(
                    self.intf.raw,
                    self.bulk_in_ep,
                    true,
                    buf.as_mut_ptr(),
                    buf.len(),
                    US_BULK_TIMEOUT_MS,
                    &raw mut actual,
                )
            };
            (UsbError::from_code(rc), actual)
        }

        fn bulk_out(&self, buf: &[u8]) -> (Result<(), UsbError>, usize) {
            let mut actual = 0usize;
            // SAFETY: `self.intf.raw` is live; `hk_usb_bulk_msg` with `is_in == false`
            // only reads `buf[..buf.len()]` via `slice::from_raw_parts` and never writes.
            let rc = unsafe {
                hk_usb_bulk_msg(
                    self.intf.raw,
                    self.bulk_out_ep,
                    false,
                    buf.as_ptr().cast_mut(),
                    buf.len(),
                    US_BULK_TIMEOUT_MS,
                    &raw mut actual,
                )
            };
            (UsbError::from_code(rc), actual)
        }

        fn clear_halt(&self, is_in: bool) -> Result<(), UsbError> {
            let ep = if is_in {
                self.bulk_in_ep
            } else {
                self.bulk_out_ep
            };
            // SAFETY: `self.intf.raw` is live.
            let rc = unsafe { hk_usb_clear_halt(self.intf.raw, ep, is_in, 3000) };
            UsbError::from_code(rc)
        }

        fn reset_request(&self) -> Result<(), UsbError> {
            let setup = SetupPacket::class_intf(0xff, self.ifnum);
            let mut actual = 0usize;
            // SAFETY: `self.intf.raw` and `setup` are live.
            let rc = unsafe {
                hk_usb_control_msg(
                    self.intf.raw,
                    &raw const setup,
                    core::ptr::null_mut(),
                    0,
                    5000,
                    &raw mut actual,
                )
            };
            UsbError::from_code(rc)
        }

        fn reset_wait(&self) -> bool {
            !self.dying.wait_timeout_ms(6000)
        }
    }

    impl UsbMscDevice {
        fn query_max_lun(intf: &UsbIntfHandle, ifnum: u8) -> u64 {
            let setup = SetupPacket {
                request_type: 0xA1,
                request: 0xFE,
                value: 0,
                index: u16::from(ifnum),
                length: 1,
            };
            let mut buf = [0u8; 1];
            let mut actual = 0usize;
            // SAFETY: `intf.raw`, `setup`, and `buf` are valid.
            let rc = unsafe {
                hk_usb_control_msg(
                    intf.raw,
                    &raw const setup,
                    buf.as_mut_ptr(),
                    1,
                    1000,
                    &raw mut actual,
                )
            };
            if rc == 0 && actual == 1 && buf[0] < 16 {
                u64::from(buf[0]) + 1
            } else {
                1
            }
        }

        fn disconnect(&self) {
            self.dying.complete_all();
            self.state.lock().gone = true;
        }

        fn bot_transfer_cmd(
            &self,
            lun: u8,
            cdb: &[u8],
            direction: u8,
            data: Option<BotBuf<'_>>,
        ) -> ModResult<HkScsiCompletion> {
            with_memalloc_noio(|| {
                let mut st = self.state.lock();
                if st.gone {
                    return Err(ENODEV);
                }
                let tag = st.tag;
                st.tag = st.tag.wrapping_add(1);
                let r = bulk_transport(self, &mut st, tag, lun, cdb, direction, data);
                invoke_transport_cmd(self, &mut st, lun, cdb, r)
            })
        }
    }

    /// # Safety
    /// Invoked by `scsi.ko` with live `ctx` (`Arc<UsbMscDevice>`), `cmd`, and `comp_out`.
    unsafe extern "C" fn msc_execute(
        ctx: *mut c_void,
        _target: u8,
        lun: u8,
        cmd: *const HkScsiCmd,
        comp_out: *mut HkScsiCompletion,
    ) -> i32 {
        if ctx.is_null() || cmd.is_null() || comp_out.is_null() {
            return EINVAL;
        }
        // SAFETY: `ctx` is live `Arc<UsbMscDevice>`.
        let msc = unsafe { &*ctx.cast::<UsbMscDevice>() };
        // SAFETY: `cmd` is valid.
        let c = unsafe { &*cmd };
        let cdb_len = usize::from(c.cdb_len).min(16);
        let data_buf = match c.direction {
            SCSI_DIR_NONE => None,
            SCSI_DIR_FROM_DEV if !c.data.is_null() && c.data_len > 0 => {
                // SAFETY: caller ensures `c.data` is writable for `c.data_len` bytes.
                Some(BotBuf::In(unsafe {
                    core::slice::from_raw_parts_mut(c.data, c.data_len)
                }))
            }
            SCSI_DIR_TO_DEV if !c.data.is_null() && c.data_len > 0 => {
                // SAFETY: caller ensures `c.data` is readable for `c.data_len` bytes;
                // OUT transfers never fabricate `&mut [u8]`.
                Some(BotBuf::Out(unsafe {
                    core::slice::from_raw_parts(c.data.cast_const(), c.data_len)
                }))
            }
            _ => None,
        };
        match msc.bot_transfer_cmd(lun, &c.cdb[..cdb_len], c.direction, data_buf) {
            Ok(comp) => {
                // SAFETY: `comp_out` is writable.
                unsafe { *comp_out = comp };
                0
            }
            Err(e) => e,
        }
    }

    /// # Safety
    /// Invoked once when the SCSI host drops.
    unsafe extern "C" fn msc_drop_ctx(ctx: *mut c_void) {
        if !ctx.is_null() {
            // SAFETY: `ctx` came from `Arc::into_raw(msc_dev.clone())`.
            unsafe { drop(Arc::from_raw(ctx.cast::<UsbMscDevice>())) };
        }
    }

    /// Seconds from a device's binding to its scan (Linux `delay_use`):
    /// some need a moment before their first command
    const DELAY_USE: u32 = 1;

    /// The SCSI host a scan works on
    struct ScanHost(*mut HkScsiHost);

    // SAFETY: the host's functions may be called from any thread; the
    // pointer stays valid until `usb_storage_remove` has waited for the
    // scan (`UsbStorage.scan`)
    unsafe impl Send for ScanHost {}

    impl ScanHost {
        /// Linux usb_stor_scan_dwork: finds the disks, which may spin up
        /// for minutes
        fn scan(&self) {
            // SAFETY: a live host (type invariant)
            unsafe { hk_scsi_host_scan(self.0) };
        }
    }

    struct UsbStorage {
        device: Arc<UsbMscDevice>,
        shost: AtomicPtr<HkScsiHost>,
        /// The delayed scan, cancelled by the remove, then its queue: one
        /// for each device, so a disk that spins up delays no other
        scan: DelayedWork,
        wq: Workqueue,
    }

    impl UsbStorage {
        fn disconnected(&self) -> bool {
            let mut info = HkUsbIntfInfo::default();
            // SAFETY: `intf.raw` is a live handle, `info` writable
            unsafe { hk_usb_intf_info(self.device.intf.raw, &raw mut info) && info.disconnected }
        }
    }

    #[inline(never)]
    fn alloc_msc_host(
        owner: &ModuleOwner,
        dev: &DeviceRef,
    ) -> ModResult<(Arc<UsbMscDevice>, *mut HkScsiHost)> {
        // SAFETY: `dev` is live during `probe`.
        let intf_raw = unsafe { hk_usb_intf_from_device(dev.as_ptr()) };
        if intf_raw.is_null() {
            return Err(ENODEV);
        }
        let intf = UsbIntfHandle { raw: intf_raw };
        let mut info = HkUsbIntfInfo::default();
        // SAFETY: `intf.raw` and `info` are valid.
        if !unsafe { hk_usb_intf_info(intf.raw, &raw mut info) } {
            return Err(ENODEV);
        }
        let dname = dev.name();
        if !info.has_bulk_eps {
            hk_mod::printkln!("usb-storage {}: no bulk endpoints", dname);
            return Err(ENODEV);
        }
        hk_mod::printkln!(
            "usb-storage {}: slot {}, bulk in {:#04x}, out {:#04x}",
            dname,
            info.slot_id,
            info.bulk_in_ep,
            info.bulk_out_ep
        );
        let max_lun = UsbMscDevice::query_max_lun(&intf, info.ifnum).max(1);
        let msc_dev = try_arc(UsbMscDevice {
            state: SleepMutex::try_new(
                UsbMscState {
                    tag: 1,
                    gone: false,
                    csw_sig: 0,
                    ignore_residue: false,
                },
                0,
            )?,
            intf,
            ifnum: info.ifnum,
            bulk_in_ep: info.bulk_in_ep,
            bulk_out_ep: info.bulk_out_ep,
            dying: Completion::try_new()?,
        })?;

        let ctx_raw = Arc::into_raw(msc_dev.clone()).cast_mut().cast::<c_void>();
        let hops = HkScsiHostOps {
            ctx: ctx_raw,
            owner: owner.as_ptr(),
            execute: msc_execute,
            drop_ctx: Some(msc_drop_ctx),
            num_targets: 1,
            mode_sense: ModeSense::Usb,
            _pad0: [0; 2],
            max_channel: 0,
            max_lun,
            can_queue: 1,
            cmd_per_lun: 1,
            sg_tablesize: 128,
        };
        let mut err = ENOMEM;
        let pname = b"usb-storage";
        // SAFETY: `pname` and `hops` are valid; `hk_scsi_host_alloc` owns `ctx_raw`.
        let shost = unsafe {
            hk_scsi_host_alloc(pname.as_ptr(), pname.len(), &raw const hops, &raw mut err)
        };
        if shost.is_null() {
            return Err(err);
        }
        Ok((msc_dev, shost))
    }

    #[inline(never)]
    fn usb_storage_probe_inner(owner: &ModuleOwner, dev: &DeviceRef) -> ModResult<UsbStorage> {
        let (msc_dev, shost) = alloc_msc_host(owner, dev)?;
        // SAFETY: `shost` and `dev` are live.
        let add_rc = unsafe { hk_scsi_host_add(shost, dev.as_ptr()) };
        if add_rc != 0 {
            // SAFETY: release owned `shost`.
            unsafe { hk_scsi_host_put(shost) };
            return check(add_rc).map(|()| unreachable!());
        }
        match bind_host(msc_dev, shost) {
            Ok(b) => {
                // Not from here: the hub's port scan waits for this probe
                let delay = modparam_u32("usb_storage", "delay_use").unwrap_or(DELAY_USE);
                b.wq.mod_delayed_ms(&b.scan, u64::from(delay) * 1000);
                Ok(b)
            }
            Err(e) => {
                // SAFETY: tear down `shost` on OOM.
                unsafe {
                    hk_scsi_host_remove(shost);
                    hk_scsi_host_put(shost);
                }
                Err(e)
            }
        }
    }

    /// The bound state of the added host `shost`, its scan not queued yet
    fn bind_host(device: Arc<UsbMscDevice>, shost: *mut HkScsiHost) -> ModResult<UsbStorage> {
        let host = ScanHost(shost);
        Ok(UsbStorage {
            device,
            shost: AtomicPtr::new(shost),
            scan: DelayedWork::try_new(move || host.scan())?,
            wq: Workqueue::try_new("usb_stor_scan", HK_WQ_UNBOUND)?,
        })
    }

    struct UsbStorageDriver {
        owner: Arc<ModuleOwner>,
    }

    impl UsbDriverOps for UsbStorageDriver {
        type Bound = UsbStorage;

        fn probe(&self, dev: &DeviceRef) -> ModResult<UsbStorage> {
            usb_storage_probe_inner(&self.owner, dev)
        }

        fn remove(&self, b: &UsbStorage) {
            // Linux quiesce_and_remove_host: a device that is gone gets no more
            // commands or recovery delays, then the scan is cancelled or waited
            // for. It takes no lock of this interface, whose lock we hold
            if b.disconnected() {
                b.device.disconnect();
            }
            b.wq.cancel_delayed_sync(&b.scan);
            let shost = b.shost.swap(core::ptr::null_mut(), Ordering::AcqRel);
            if !shost.is_null() {
                // SAFETY: remove SCSI host first, then disconnect transport, then release host ref.
                unsafe { hk_scsi_host_remove(shost) };
                b.device.disconnect();
                // SAFETY: releases our owned reference to `shost`.
                unsafe { hk_scsi_host_put(shost) };
            } else {
                b.device.disconnect();
            }
        }
    }

    static STORAGE_IDS: [UsbDeviceId; 1] = [UsbDeviceId::interface_info(
        class::MASS_STORAGE,
        USB_SC_SCSI,
        USB_PR_BULK,
    )];

    struct UsbStorageMod {
        drv: Option<UsbDriverReg>,
    }

    impl Drop for UsbStorageMod {
        fn drop(&mut self) {
            drop(self.drv.take());
            hk_mod::printkln!("usb_storage: unloaded");
        }
    }

    fn usb_storage_init() -> ModResult<UsbStorageMod> {
        let owner = try_arc(ModuleOwner::capture()?)?;
        let drv = UsbDriverReg::register(
            "usb-storage",
            Some("usb_storage"),
            &STORAGE_IDS,
            Some(&owner),
            UsbStorageDriver {
                owner: Arc::clone(&owner),
            },
        )?;
        Ok(UsbStorageMod { drv: Some(drv) })
    }

    hk_mod::define_module! {
        name: "usb_storage",
        license: "MIT",
        description: "USB Mass Storage (Bulk-Only Transport) driver",
        alias: "usb:v*p*d*dc*dsc*dp*ic08isc06ip50*",
        state: UsbStorageMod,
        init: usb_storage_init,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::VecDeque;
    use alloc::vec::Vec;
    use core::cell::RefCell;

    type Step = Result<Vec<u8>, (UsbError, Vec<u8>)>;

    fn err(e: UsbError) -> Step {
        Err((e, Vec::new()))
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Call {
        Bulk(bool),
        ClearHalt(bool),
        Reset,
    }

    struct Dev {
        steps: RefCell<VecDeque<Step>>,
        calls: RefCell<Vec<Call>>,
        out_payloads: RefCell<Vec<Vec<u8>>>,
    }

    impl Dev {
        fn new(steps: Vec<Step>) -> Self {
            Self {
                steps: RefCell::new(steps.into()),
                calls: RefCell::new(Vec::new()),
                out_payloads: RefCell::new(Vec::new()),
            }
        }
    }

    impl BotIo for Dev {
        fn bulk_in(&self, buf: &mut [u8]) -> (Result<(), UsbError>, usize) {
            self.calls.borrow_mut().push(Call::Bulk(true));
            let (r, d) = match self.steps.borrow_mut().pop_front().expect("unscripted") {
                Ok(d) => (Ok(()), d),
                Err((e, d)) => (Err(e), d),
            };
            let n = d.len().min(buf.len());
            buf[..n].copy_from_slice(&d[..n]);
            (r, n)
        }
        fn bulk_out(&self, buf: &[u8]) -> (Result<(), UsbError>, usize) {
            self.calls.borrow_mut().push(Call::Bulk(false));
            self.out_payloads.borrow_mut().push(buf.to_vec());
            let (r, d) = match self.steps.borrow_mut().pop_front().expect("unscripted") {
                Ok(d) => (Ok(()), d),
                Err((e, d)) => (Err(e), d),
            };
            let n = d.len().min(buf.len());
            (r, n)
        }
        fn clear_halt(&self, is_in: bool) -> Result<(), UsbError> {
            self.calls.borrow_mut().push(Call::ClearHalt(is_in));
            Ok(())
        }
        fn reset_request(&self) -> Result<(), UsbError> {
            self.calls.borrow_mut().push(Call::Reset);
            Ok(())
        }
        fn reset_wait(&self) -> bool {
            true
        }
    }

    fn csw(tag: u32, residue: u32, status: u8) -> Step {
        let mut b = Vec::new();
        b.extend_from_slice(&CSW_SIGNATURE.to_le_bytes());
        b.extend_from_slice(&tag.to_le_bytes());
        b.extend_from_slice(&residue.to_le_bytes());
        b.push(status);
        Ok(b)
    }

    fn cbw() -> Step {
        Ok(alloc::vec![0; Cbw::SIZE])
    }

    fn state() -> UsbMscState {
        UsbMscState {
            tag: 1,
            gone: false,
            csw_sig: 0,
            ignore_residue: false,
        }
    }

    fn read(dev: &Dev, st: &mut UsbMscState, cdb0: u8, len: usize) -> Transport {
        let mut buf = alloc::vec![0u8; len];
        bulk_transport(
            dev,
            st,
            7,
            0,
            &[cdb0],
            SCSI_DIR_FROM_DEV,
            Some(BotBuf::In(&mut buf)),
        )
    }

    #[test]
    fn bot_write_uses_shared_slice_without_mut_aliasing() {
        let payload: &[u8] = &[0xde, 0xad, 0xbe, 0xef, 0x42];
        let d = Dev::new(alloc::vec![
            cbw(),
            Ok(alloc::vec![0; payload.len()]),
            csw(9, 0, 0)
        ]);
        let r = bulk_transport(
            &d,
            &mut state(),
            9,
            0,
            &[0x2a],
            hk_scsi_abi::SCSI_DIR_TO_DEV,
            Some(BotBuf::Out(payload)),
        );
        assert_eq!(r, Transport::Good(payload.len()));
        assert_eq!(
            *d.calls.borrow(),
            [Call::Bulk(false), Call::Bulk(false), Call::Bulk(true)]
        );
        let outs = d.out_payloads.borrow();
        assert_eq!(outs.len(), 2);
        assert_eq!(outs[0].len(), Cbw::SIZE);
        assert_eq!(outs[1].as_slice(), payload);
    }

    #[test]
    fn bot_protocol_state_machine() {
        let d = Dev::new(alloc::vec![cbw(), Ok(alloc::vec![1; 512]), csw(7, 0, 0)]);
        assert_eq!(read(&d, &mut state(), 0x28, 512), Transport::Good(512));

        let d = Dev::new(alloc::vec![cbw(), err(UsbError::Stall), csw(7, 512, 1)]);
        assert_eq!(
            read(&d, &mut state(), 0x28, 512),
            Transport::Failed {
                invalid_cdb: false,
                got: 0
            }
        );
        assert_eq!(
            *d.calls.borrow(),
            [
                Call::Bulk(false),
                Call::Bulk(true),
                Call::ClearHalt(true),
                Call::Bulk(true)
            ]
        );

        let d = Dev::new(alloc::vec![
            cbw(),
            Err((UsbError::Stall, alloc::vec![1; 256])),
            csw(7, 256, 0)
        ]);
        assert_eq!(read(&d, &mut state(), 0x28, 512), Transport::Good(256));

        let d = Dev::new(alloc::vec![cbw(), Ok(alloc::vec![0; 8]), csw(6, 0, 0)]);
        let r = read(&d, &mut state(), 0x28, 8);
        assert_eq!(r, Transport::Error(UsbError::BusError));
        let mut st = state();
        assert!(matches!(
            invoke_transport_cmd(&d, &mut st, 0, &[opcode::REQUEST_SENSE], r),
            Err(hk_mod::err::EIO)
        ));
        let calls = d.calls.borrow();
        assert_eq!(
            calls[calls.len() - 3..],
            [Call::Reset, Call::ClearHalt(true), Call::ClearHalt(false)]
        );

        let d = Dev::new(alloc::vec![cbw(), csw(7, 512, 0)]);
        assert_eq!(read(&d, &mut state(), 0x28, 512), Transport::Good(0));

        let d = Dev::new(alloc::vec![cbw(), err(UsbError::Overflow), csw(7, 0, 0)]);
        let r = read(&d, &mut state(), 0x28, 512);
        let comp = invoke_transport_cmd(&d, &mut state(), 0, &[0x28], r).unwrap();
        assert_eq!(comp.sam_status, sam_status::CHECK_CONDITION);
        assert_eq!(
            hk_scsi_abi::parse_sense_hdr(&comp.sense, comp.sense_len as usize),
            (5, 0x24, 0)
        );
    }
}
