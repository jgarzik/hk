//! Loadable RFC 3720 iSCSI-over-TCP initiator module (`iscsi_tcp.ko`).
//!
//! Integrates with Ubuntu `open-iscsi` (`iscsid` + `iscsiadm`) via:
//! - `NETLINK_ISCSI` (`ISCSI_UEVENT_*` down-calls and `ISCSI_KEVENT_*` up-calls)
//! - Sysfs classes `/sys/class/iscsi_transport/tcp`, `/sys/class/iscsi_host`,
//!   `/sys/class/iscsi_session`, and `/sys/class/iscsi_connection`
//! - `scsi.ko` host registration (`hk_scsi_host_alloc`, `hk_scsi_host_add`,
//!   `hk_scsi_host_remove`, `hk_scsi_host_put`) exposing discovered LUNs as `/dev/sdX`.

#![cfg_attr(not(test), no_std)]
#![cfg_attr(test, allow(dead_code))]

extern crate alloc;

mod proto;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::fmt::Write as _;
#[cfg(not(test))]
use core::sync::atomic::AtomicI32;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use hk_mod::define_module;
use hk_mod::dev::{Class, DeviceBuilder, DeviceRef};
use hk_mod::drv_abi::HkNlSock;
use hk_mod::err::{EAGAIN, EINVAL, EIO, ENODEV, ENOENT, ENOMEM, ETIMEDOUT, ModResult};
use hk_mod::ksock::KSock;
use hk_mod::net_ext::{iscsi_nl_register, iscsi_nl_unregister, nl_broadcast, nl_unicast};
use hk_mod::sync::{Completion, ModuleOwner, SleepMutex};
use hk_mod::work::{HK_WQ_UNBOUND, Work, Workqueue};
use hk_mod::{ModuleSlot, try_arc, try_vec};
use hk_scsi_abi::{
    HkScsiCmd, HkScsiCompletion, HkScsiHost, SCSI_DIR_FROM_DEV, SCSI_DIR_TO_DEV,
    SCSI_SENSE_BUFFERSIZE, host_status, sam_status,
};
#[cfg(not(test))]
use hk_scsi_abi::{HkScsiHostOps, ModeSense};

use crate::proto::{
    ISCSI_ERR_TCP_CONN_CLOSE, ISCSI_HOST_PARAM_HWADDRESS, ISCSI_HOST_PARAM_INITIATOR_NAME,
    ISCSI_HOST_PARAM_IPADDRESS, ISCSI_HOST_PARAM_NETDEV_NAME, ISCSI_KEVENT_CONN_ERROR,
    ISCSI_KEVENT_DESTROY_SESSION, ISCSI_KEVENT_RECV_PDU, ISCSI_KEVENT_UNBIND_SESSION,
    ISCSI_NL_GRP_ISCSID, ISCSI_PARAM_CONN_ADDRESS, ISCSI_PARAM_CONN_PORT, ISCSI_PARAM_DATADGST_EN,
    ISCSI_PARAM_DATASEQ_INORDER_EN, ISCSI_PARAM_ERL, ISCSI_PARAM_EXP_STATSN,
    ISCSI_PARAM_FIRST_BURST, ISCSI_PARAM_HDRDGST_EN, ISCSI_PARAM_IMM_DATA_EN,
    ISCSI_PARAM_INITIAL_R2T_EN, ISCSI_PARAM_INITIATOR_NAME, ISCSI_PARAM_MAX_BURST,
    ISCSI_PARAM_MAX_R2T, ISCSI_PARAM_MAX_RECV_DLENGTH, ISCSI_PARAM_MAX_XMIT_DLENGTH,
    ISCSI_PARAM_PDU_INORDER_EN, ISCSI_PARAM_PERSISTENT_ADDRESS, ISCSI_PARAM_PERSISTENT_PORT,
    ISCSI_PARAM_PING_TMO, ISCSI_PARAM_RECV_TMO, ISCSI_PARAM_SESS_RECOVERY_TMO,
    ISCSI_PARAM_TARGET_NAME, ISCSI_PARAM_TPGT, ISCSI_TCP_CAPS, ISCSI_TCP_HANDLE,
    ISCSI_UEVENT_BIND_CONN, ISCSI_UEVENT_CREATE_CONN, ISCSI_UEVENT_CREATE_SESSION,
    ISCSI_UEVENT_DESTROY_CONN, ISCSI_UEVENT_DESTROY_SESSION, ISCSI_UEVENT_DESTROY_SESSION_ASYNC,
    ISCSI_UEVENT_GET_STATS, ISCSI_UEVENT_SEND_PDU, ISCSI_UEVENT_SET_HOST_PARAM,
    ISCSI_UEVENT_SET_PARAM, ISCSI_UEVENT_START_CONN, ISCSI_UEVENT_STOP_CONN,
    ISCSI_UEVENT_UNBIND_SESSION, IscsiUevent, NETLINK_ISCSI, OP_DATA_IN, OP_LOGIN_RSP,
    OP_LOGOUT_RSP, OP_NOP_IN, OP_R2T, OP_SCSI_RSP, OP_TEXT_RSP, build_data_out_bhs,
    build_scsi_cmd_bhs, parse_bhs,
};

const KERNEL_ITT_BIT: u32 = 0x8000_0000;
const RX_POLL_TIMEOUT_MS: u64 = 250;
const TX_TIMEOUT_MS: u64 = 10_000;
const MAX_PDU_DATA: usize = 4 * 1024 * 1024;

// ============================================================================
// Per-Connection & Per-Session State
// ============================================================================

struct InflightCmd {
    itt: u32,
    lun: u8,
    tx_data: Vec<u8>,
    rx_buf: Vec<u8>,
    transferred: usize,
    sam_status: u8,
    host_status: u16,
    sense_len: u32,
    sense: [u8; SCSI_SENSE_BUFFERSIZE],
    done: Arc<Completion>,
}

struct ConnParams {
    address: String,
    port: u32,
    persistent_address: String,
    persistent_port: u32,
    max_recv_dlength: u32,
    max_xmit_dlength: u32,
    hdrdgst_en: u32,
    datadgst_en: u32,
    ping_tmo: u32,
    recv_tmo: u32,
}

impl Default for ConnParams {
    fn default() -> Self {
        Self {
            address: String::from("<none>"),
            port: 3260,
            persistent_address: String::from("<none>"),
            persistent_port: 3260,
            max_recv_dlength: 262_144,
            max_xmit_dlength: 65_536,
            hdrdgst_en: 0,
            datadgst_en: 0,
            ping_tmo: 5,
            recv_tmo: 15,
        }
    }
}

struct IscsiConn {
    sid: u32,
    cid: u32,
    netns_id: u64,
    running: AtomicBool,
    stopped: AtomicBool,
    exp_stat_sn: AtomicU32,
    sock: SleepMutex<Option<Arc<KSock>>>,
    tx_lock: SleepMutex<()>,
    inflight: SleepMutex<Option<InflightCmd>>,
    params: SleepMutex<ConnParams>,
    rx_work: SleepMutex<Option<Work>>,
    sysfs_dev: SleepMutex<Option<DeviceRef>>,
}

impl IscsiConn {
    fn try_new(sid: u32, cid: u32, netns_id: u64) -> ModResult<Arc<Self>> {
        try_arc(Self {
            sid,
            cid,
            netns_id,
            running: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            exp_stat_sn: AtomicU32::new(0),
            sock: SleepMutex::try_new(None, 73)?,
            tx_lock: SleepMutex::try_new((), 74)?,
            inflight: SleepMutex::try_new(None, 75)?,
            params: SleepMutex::try_new(ConnParams::default(), 76)?,
            rx_work: SleepMutex::try_new(None, 77)?,
            sysfs_dev: SleepMutex::try_new(None, 78)?,
        })
    }

    fn send_raw_pdu(&self, bhs: &[u8; 48], data: &[u8]) -> ModResult<()> {
        let sock = self.sock.lock().as_ref().map(Arc::clone).ok_or(ENODEV)?;
        let pad = (4 - (data.len() & 3)) & 3;
        let zeros = [0u8; 3];
        let _tx = self.tx_lock.lock();
        sock.send_all(bhs)?;
        if !data.is_empty() {
            sock.send_all(data)?;
        }
        if pad > 0 {
            sock.send_all(&zeros[..pad])?;
        }
        Ok(())
    }

    fn stop_and_disconnect(&self) {
        self.running.store(false, Ordering::Release);
        self.stopped.store(true, Ordering::Release);

        // Shut down socket so any blocked `recv_exact` in `rx_loop` wakes promptly.
        if let Some(sock) = self.sock.lock().as_ref().map(Arc::clone) {
            let _ = sock.shutdown(2);
        }
        let work = self.rx_work.lock().take();
        if let Some(w) = work {
            w.flush();
        }
        let _ = self.sock.lock().take();

        // Fail any waiting SCSI command cleanly.
        if let Some(mut inf) = self.inflight.lock().take() {
            inf.host_status = host_status::DID_TRANSPORT_DISRUPTED;
            inf.done.complete();
        }
    }

    fn rx_loop(&self) {
        let Some(sock) = self.sock.lock().as_ref().map(Arc::clone) else {
            return;
        };
        let mut bhs = [0u8; 48];
        while !self.stopped.load(Ordering::Acquire) {
            let mut got = 0usize;
            let mut broken = false;
            while got < 48 {
                if self.stopped.load(Ordering::Acquire) {
                    return;
                }
                match sock.recv(&mut bhs[got..], 0) {
                    Ok(0) => {
                        broken = true;
                        break;
                    }
                    Ok(n) => got += n,
                    Err(e) if e == EAGAIN || e == ETIMEDOUT => continue,
                    Err(_) => {
                        broken = true;
                        break;
                    }
                }
            }
            if broken {
                if !self.stopped.load(Ordering::Acquire) && self.running.load(Ordering::Acquire) {
                    send_kevent_conn_error(
                        self.netns_id,
                        self.sid,
                        self.cid,
                        ISCSI_ERR_TCP_CONN_CLOSE,
                    );
                }
                if let Some(mut inf) = self.inflight.lock().take() {
                    inf.host_status = host_status::DID_TRANSPORT_DISRUPTED;
                    inf.done.complete();
                }
                return;
            }

            let p = parse_bhs(&bhs);
            if p.total_ahs_bytes > 0 {
                let Ok(mut skip) = try_vec(p.total_ahs_bytes, 0u8) else {
                    return;
                };
                if recv_exact_stoppable(&sock, &mut skip, &self.stopped).is_err() {
                    return;
                }
            }

            if p.data_seg_len > MAX_PDU_DATA {
                return;
            }
            let padded = (p.data_seg_len + 3) & !3;
            let mut data = if padded > 0 {
                match try_vec(padded, 0u8) {
                    Ok(v) => v,
                    Err(_) => return,
                }
            } else {
                Vec::new()
            };
            if padded > 0 && recv_exact_stoppable(&sock, &mut data, &self.stopped).is_err() {
                return;
            }
            data.truncate(p.data_seg_len);

            // Track target StatSN on response PDUs.
            let advances_statsn = matches!(
                p.opcode,
                OP_LOGIN_RSP | OP_TEXT_RSP | OP_SCSI_RSP | OP_LOGOUT_RSP | OP_NOP_IN
            ) || (p.opcode == OP_DATA_IN && (p.flags & 0x01) != 0);
            if advances_statsn && !(p.opcode == OP_NOP_IN && p.itt == 0xffff_ffff) {
                self.exp_stat_sn
                    .store(p.stat_sn.wrapping_add(1), Ordering::Release);
            }

            // Dispatch kernel SCSI command responses vs userspace `iscsid` PDUs.
            if (p.itt & KERNEL_ITT_BIT) != 0
                && matches!(p.opcode, OP_DATA_IN | OP_SCSI_RSP | OP_R2T)
            {
                self.handle_kernel_scsi_pdu(&p, &data);
            } else {
                send_kevent_recv_pdu(self.netns_id, self.sid, self.cid, &bhs, &data);
            }
        }
    }

    fn handle_kernel_scsi_pdu(&self, p: &crate::proto::ParsedBhs, data: &[u8]) {
        match p.opcode {
            OP_DATA_IN => {
                let mut g = self.inflight.lock();
                if let Some(ref mut inf) = *g
                    && inf.itt == p.itt
                {
                    let off = p.buf_offset as usize;
                    if off < inf.rx_buf.len() {
                        let copy_len = data.len().min(inf.rx_buf.len() - off);
                        inf.rx_buf[off..off + copy_len].copy_from_slice(&data[..copy_len]);
                        inf.transferred = inf.transferred.max(off + copy_len);
                    }
                    if p.flags & 0x01 != 0 {
                        inf.sam_status = p.status;
                        inf.host_status = host_status::DID_OK;
                        let done = Arc::clone(&inf.done);
                        drop(g);
                        done.complete();
                    }
                }
            }
            OP_SCSI_RSP => {
                let mut g = self.inflight.lock();
                if let Some(ref mut inf) = *g
                    && inf.itt == p.itt
                {
                    inf.sam_status = p.status;
                    inf.host_status = host_status::DID_OK;
                    if p.status == sam_status::CHECK_CONDITION && data.len() >= 2 {
                        let slen = usize::from(u16::from_be_bytes([data[0], data[1]]));
                        let copy = slen.min(data.len() - 2).min(SCSI_SENSE_BUFFERSIZE);
                        inf.sense[..copy].copy_from_slice(&data[2..2 + copy]);
                        inf.sense_len = copy as u32;
                    }
                    let done = Arc::clone(&inf.done);
                    drop(g);
                    done.complete();
                }
            }
            OP_R2T => {
                let req = {
                    let g = self.inflight.lock();
                    g.as_ref().and_then(|inf| {
                        if inf.itt != p.itt {
                            return None;
                        }
                        let off = p.buf_offset as usize;
                        let want = p.desired_len as usize;
                        let end = off.saturating_add(want).min(inf.tx_data.len());
                        if off >= end {
                            return None;
                        }
                        Some((
                            inf.lun,
                            inf.itt,
                            p.ttt,
                            off,
                            Vec::from(&inf.tx_data[off..end]),
                        ))
                    })
                };
                if let Some((lun, itt, ttt, base_off, slice)) = req {
                    let max_seg = self.params.lock().max_xmit_dlength.max(512) as usize;
                    let exp_stat_sn = self.exp_stat_sn.load(Ordering::Acquire);
                    let mut sent = 0usize;
                    let mut data_sn = 0u32;
                    while sent < slice.len() {
                        let n = (slice.len() - sent).min(max_seg);
                        let is_final = sent + n >= slice.len();
                        let bhs = build_data_out_bhs(
                            lun,
                            itt,
                            ttt,
                            exp_stat_sn,
                            data_sn,
                            (base_off + sent) as u32,
                            n,
                            is_final,
                        );
                        if self.send_raw_pdu(&bhs, &slice[sent..sent + n]).is_err() {
                            break;
                        }
                        sent += n;
                        data_sn += 1;
                    }
                }
            }
            _ => {}
        }
    }
}

fn recv_exact_stoppable(sock: &KSock, buf: &mut [u8], stopped: &AtomicBool) -> ModResult<()> {
    let mut got = 0usize;
    while got < buf.len() {
        if stopped.load(Ordering::Acquire) {
            return Err(EIO);
        }
        match sock.recv(&mut buf[got..], 0) {
            Ok(0) => return Err(EIO),
            Ok(n) => got += n,
            Err(e) if e == EAGAIN || e == ETIMEDOUT => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

struct SessionParams {
    target_name: String,
    initiator_name: String,
    tpgt: u32,
    initial_r2t: u32,
    immediate_data: u32,
    first_burst: u32,
    max_burst: u32,
    max_r2t: u32,
    pdu_inorder: u32,
    dataseq_inorder: u32,
    erl: u32,
    recovery_tmo: u32,
    hwaddress: String,
    ipaddress: String,
    netdev: String,
}

impl Default for SessionParams {
    fn default() -> Self {
        Self {
            target_name: String::new(),
            initiator_name: String::new(),
            tpgt: 1,
            initial_r2t: 1,
            immediate_data: 1,
            first_burst: 65_536,
            max_burst: 262_144,
            max_r2t: 1,
            pdu_inorder: 1,
            dataseq_inorder: 1,
            erl: 0,
            recovery_tmo: 120,
            hwaddress: String::from("<none>"),
            ipaddress: String::from("<none>"),
            netdev: String::from("<none>"),
        }
    }
}

struct IscsiSession {
    sid: u32,
    host_no: AtomicU32,
    cmd_sn: AtomicU32,
    next_itt: AtomicU32,
    unbound: AtomicBool,
    /// Serializes kernel SCSI commands on this session.
    cmd_lock: SleepMutex<()>,
    conn: SleepMutex<Option<Arc<IscsiConn>>>,
    params: SleepMutex<SessionParams>,
    shost: SleepMutex<Option<*mut HkScsiHost>>,
    sysfs_host: SleepMutex<Option<DeviceRef>>,
    sysfs_session: SleepMutex<Option<DeviceRef>>,
}

// SAFETY: `HkScsiHost` pointer is guarded by `SleepMutex` and only accessed in thread context.
unsafe impl Send for IscsiSession {}
// SAFETY: same as `Send`.
unsafe impl Sync for IscsiSession {}

impl IscsiSession {
    fn try_new(sid: u32, initial_cmdsn: u32) -> ModResult<Arc<Self>> {
        try_arc(Self {
            sid,
            host_no: AtomicU32::new(0),
            cmd_sn: AtomicU32::new(initial_cmdsn),
            next_itt: AtomicU32::new(1),
            unbound: AtomicBool::new(false),
            cmd_lock: SleepMutex::try_new((), 70)?,
            conn: SleepMutex::try_new(None, 71)?,
            params: SleepMutex::try_new(SessionParams::default(), 72)?,
            shost: SleepMutex::try_new(None, 79)?,
            sysfs_host: SleepMutex::try_new(None, 80)?,
            sysfs_session: SleepMutex::try_new(None, 81)?,
        })
    }

    fn execute_scsi(&self, lun: u8, cmd: &HkScsiCmd, comp_out: &mut HkScsiCompletion) -> i32 {
        let _cmd_guard = self.cmd_lock.lock();
        let conn = self.conn.lock().as_ref().map(Arc::clone);
        let Some(conn) = conn else {
            comp_out.host_status = host_status::DID_NO_CONNECT;
            return 0;
        };
        if !conn.running.load(Ordering::Acquire) || conn.stopped.load(Ordering::Acquire) {
            comp_out.host_status = host_status::DID_NO_CONNECT;
            return 0;
        }

        let seq = self.next_itt.fetch_add(1, Ordering::AcqRel) & 0x7fff_ffff;
        let itt = KERNEL_ITT_BIT | seq.max(1);
        let cmd_sn = self.cmd_sn.fetch_add(1, Ordering::AcqRel);
        let exp_stat_sn = conn.exp_stat_sn.load(Ordering::Acquire);

        let tx_data = if cmd.direction == SCSI_DIR_TO_DEV && cmd.data_len > 0 && !cmd.data.is_null()
        {
            let Ok(mut v) = try_vec(cmd.data_len, 0u8) else {
                return ENOMEM;
            };
            // SAFETY: SCSI midlayer provides readable `cmd.data[..cmd.data_len]`.
            unsafe { core::ptr::copy_nonoverlapping(cmd.data, v.as_mut_ptr(), cmd.data_len) };
            v
        } else {
            Vec::new()
        };

        let rx_buf = if cmd.direction == SCSI_DIR_FROM_DEV && cmd.data_len > 0 {
            match try_vec(cmd.data_len, 0u8) {
                Ok(v) => v,
                Err(_) => return ENOMEM,
            }
        } else {
            Vec::new()
        };

        let (imm_en, first_burst) = {
            let p = self.params.lock();
            (p.immediate_data != 0, p.first_burst as usize)
        };
        let max_xmit = conn.params.lock().max_xmit_dlength as usize;
        let imm_len = if cmd.direction == SCSI_DIR_TO_DEV && imm_en {
            tx_data.len().min(first_burst).min(max_xmit)
        } else {
            0
        };

        let Ok(done) = Completion::try_new().and_then(try_arc) else {
            return ENOMEM;
        };

        *conn.inflight.lock() = Some(InflightCmd {
            itt,
            lun,
            tx_data: tx_data.clone(),
            rx_buf,
            transferred: 0,
            sam_status: sam_status::GOOD,
            host_status: host_status::DID_TIME_OUT,
            sense_len: 0,
            sense: [0; SCSI_SENSE_BUFFERSIZE],
            done: Arc::clone(&done),
        });

        let bhs = build_scsi_cmd_bhs(
            lun,
            itt,
            cmd.data_len as u32,
            cmd_sn,
            exp_stat_sn,
            cmd.direction,
            &cmd.cdb,
            imm_len,
        );
        if conn.send_raw_pdu(&bhs, &tx_data[..imm_len]).is_err() {
            let _ = conn.inflight.lock().take();
            comp_out.host_status = host_status::DID_TRANSPORT_DISRUPTED;
            return 0;
        }

        let tmo = u64::from(cmd.timeout_ms).clamp(5_000, 30_000);
        let completed = done.wait_timeout_ms(tmo);
        let finished = conn.inflight.lock().take();
        if !completed {
            comp_out.host_status = host_status::DID_TIME_OUT;
            return 0;
        }
        if let Some(inf) = finished {
            comp_out.sam_status = inf.sam_status;
            comp_out.host_status = inf.host_status;
            comp_out.sense_len = inf.sense_len;
            comp_out.sense = inf.sense;
            if cmd.direction == SCSI_DIR_FROM_DEV && !cmd.data.is_null() {
                let copy = inf.transferred.min(cmd.data_len).min(inf.rx_buf.len());
                if copy > 0 {
                    // SAFETY: SCSI midlayer provides writable `cmd.data[..cmd.data_len]`.
                    unsafe {
                        core::ptr::copy_nonoverlapping(inf.rx_buf.as_ptr(), cmd.data, copy);
                    }
                }
                comp_out.transferred = copy;
            } else if cmd.direction == SCSI_DIR_TO_DEV {
                comp_out.transferred = cmd.data_len;
            }
        }
        0
    }
}

#[cfg(not(test))]
struct ScsiExecJob {
    sess_addr: usize,
    lun: u8,
    cmd: HkScsiCmd,
    comp_addr: usize,
    rc: AtomicI32,
    done: Completion,
}

#[cfg(not(test))]
// SAFETY: `iscsi_scsi_execute` waits on `done` before returning, so the raw
// pointers to `IscsiSession`, `HkScsiCmd.data`, and `HkScsiCompletion` remain
// exclusively valid across the hand-off to the `iscsi-tx` worker thread.
unsafe impl Send for ScsiExecJob {}
#[cfg(not(test))]
// SAFETY: same as `Send`.
unsafe impl Sync for ScsiExecJob {}

/// SCSI midlayer `execute` trampoline for an `IscsiSession`.
///
/// Offloads execution to `iscsi-tx` (`tx_wq`) so `cmd_lock` / `tx_lock` / TCP
/// `sk_lock` are never acquired under page-cache `Page.lock` (breaking the
/// `Page.lock -> sk_lock -> mmap_lock -> Page.lock` cycle, matching Linux
/// `iscsi_xmitworker`).
///
/// # Safety
/// `ctx` is an `Arc<IscsiSession>` pointer; `cmd` and `comp_out` are valid.
#[cfg(not(test))]
unsafe extern "C" fn iscsi_scsi_execute(
    ctx: *mut c_void,
    target: u8,
    lun: u8,
    cmd: *const HkScsiCmd,
    comp_out: *mut HkScsiCompletion,
) -> i32 {
    if ctx.is_null() || cmd.is_null() || comp_out.is_null() {
        return EINVAL;
    }
    // SAFETY: `comp_out` is writable.
    let comp = unsafe { &mut *comp_out };
    if target != 0 {
        comp.host_status = host_status::DID_BAD_TARGET;
        return 0;
    }
    // SAFETY: `cmd` is readable.
    let c = unsafe { *cmd };
    let Ok(done) = Completion::try_new() else {
        comp.host_status = host_status::DID_ERROR;
        return ENOMEM;
    };
    let Ok(job) = try_arc(ScsiExecJob {
        sess_addr: ctx as usize,
        lun,
        cmd: c,
        comp_addr: comp_out as usize,
        rc: AtomicI32::new(0),
        done,
    }) else {
        comp.host_status = host_status::DID_ERROR;
        return ENOMEM;
    };
    let jw = Arc::clone(&job);
    let Ok(work) = Work::try_new(move || {
        // SAFETY: caller blocks on `jw.done.wait()` until after `complete()`.
        let sess = unsafe { &*(jw.sess_addr as *const IscsiSession) };
        // SAFETY: `comp_addr` is exclusively borrowed until `complete()`.
        let comp = unsafe { &mut *(jw.comp_addr as *mut HkScsiCompletion) };
        let rc = sess.execute_scsi(jw.lun, &jw.cmd, comp);
        jw.rc.store(rc, Ordering::Release);
        jw.done.complete();
    }) else {
        comp.host_status = host_status::DID_ERROR;
        return ENOMEM;
    };
    let queued = STATE
        .with(|g| {
            g.tx_wq.queue(&work);
            true
        })
        .unwrap_or(false);
    if !queued {
        comp.host_status = host_status::DID_NO_CONNECT;
        return 0;
    }
    job.done.wait();
    drop(work);
    job.rc.load(Ordering::Acquire)
}

/// # Safety
/// `ctx` was produced by `Arc::into_raw(Arc<IscsiSession>)`.
#[cfg(not(test))]
unsafe extern "C" fn iscsi_scsi_drop_ctx(ctx: *mut c_void) {
    if !ctx.is_null() {
        // SAFETY: balances `Arc::into_raw` when host was allocated.
        unsafe { drop(Arc::from_raw(ctx.cast::<IscsiSession>())) };
    }
}

// ============================================================================
// Global State & Sysfs Classes
// ============================================================================

struct IscsiGlobal {
    owner: ModuleOwner,
    wq: Workqueue,
    tx_wq: Workqueue,
    _cls_transport: Class,
    _dev_tcp: DeviceRef,
    cls_host: Class,
    cls_session: Class,
    cls_conn: Class,
    sessions: SleepMutex<Vec<Arc<IscsiSession>>>,
    next_sid: AtomicU32,
}

static STATE: ModuleSlot<IscsiGlobal> = ModuleSlot::new();

fn build_nl_frame(
    nlmsg_type: u16,
    seq: u32,
    portid: u32,
    ev: &IscsiUevent,
    extra: &[u8],
) -> Vec<u8> {
    let payload_len = IscsiUevent::SIZE + extra.len();
    let total = 16 + payload_len;
    let aligned = (total + 3) & !3;
    let mut buf = Vec::new();
    if buf.try_reserve_exact(aligned).is_err() {
        return buf;
    }
    buf.extend_from_slice(&(total as u32).to_ne_bytes());
    buf.extend_from_slice(&nlmsg_type.to_ne_bytes());
    buf.extend_from_slice(&0u16.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&portid.to_ne_bytes());
    buf.extend_from_slice(&ev.to_bytes());
    buf.extend_from_slice(extra);
    buf.resize(aligned, 0);
    buf
}

fn send_reply(nl_sock: *const HkNlSock, seq: u32, portid: u32, ev: &IscsiUevent, extra: &[u8]) {
    let frame = build_nl_frame(ev.ev_type as u16, seq, portid, ev, extra);
    if !frame.is_empty() {
        // SAFETY: `nl_sock` is live during `iscsi_nl_handler`.
        let _ = unsafe { nl_unicast(nl_sock, &frame) };
    }
}

fn send_kevent_recv_pdu(netns_id: u64, sid: u32, cid: u32, bhs: &[u8; 48], data: &[u8]) {
    let mut ev = IscsiUevent {
        ev_type: ISCSI_KEVENT_RECV_PDU,
        iferror: 0,
        transport_handle: ISCSI_TCP_HANDLE,
        ..IscsiUevent::default()
    };
    ev.set_r_u32(0, sid);
    ev.set_r_u32(4, cid);
    ev.set_r_u64(8, 0);

    let mut extra = Vec::new();
    if extra.try_reserve_exact(48 + data.len()).is_err() {
        return;
    }
    extra.extend_from_slice(bhs);
    extra.extend_from_slice(data);
    let frame = build_nl_frame(ISCSI_KEVENT_RECV_PDU as u16, 0, 0, &ev, &extra);
    if !frame.is_empty() {
        let _ = nl_broadcast(netns_id, NETLINK_ISCSI, ISCSI_NL_GRP_ISCSID, &frame);
    }
}

fn send_kevent_conn_error(netns_id: u64, sid: u32, cid: u32, error: u32) {
    let mut ev = IscsiUevent {
        ev_type: ISCSI_KEVENT_CONN_ERROR,
        iferror: 0,
        transport_handle: ISCSI_TCP_HANDLE,
        ..IscsiUevent::default()
    };
    ev.set_r_u32(0, sid);
    ev.set_r_u32(4, cid);
    ev.set_r_u32(8, error);
    let frame = build_nl_frame(ISCSI_KEVENT_CONN_ERROR as u16, 0, 0, &ev, &[]);
    if !frame.is_empty() {
        let _ = nl_broadcast(netns_id, NETLINK_ISCSI, ISCSI_NL_GRP_ISCSID, &frame);
    }
}

fn send_kevent_unbind(netns_id: u64, sid: u32, host_no: u32) {
    let mut ev = IscsiUevent {
        ev_type: ISCSI_KEVENT_UNBIND_SESSION,
        iferror: 0,
        transport_handle: ISCSI_TCP_HANDLE,
        ..IscsiUevent::default()
    };
    ev.set_r_u32(0, sid);
    ev.set_r_u32(4, host_no);
    let frame = build_nl_frame(ISCSI_KEVENT_UNBIND_SESSION as u16, 0, 0, &ev, &[]);
    if !frame.is_empty() {
        let _ = nl_broadcast(netns_id, NETLINK_ISCSI, ISCSI_NL_GRP_ISCSID, &frame);
    }
}

fn send_kevent_destroy_session(netns_id: u64, host_no: u32, sid: u32) {
    let mut ev = IscsiUevent {
        ev_type: ISCSI_KEVENT_DESTROY_SESSION,
        iferror: 0,
        transport_handle: ISCSI_TCP_HANDLE,
        ..IscsiUevent::default()
    };
    ev.set_r_u32(0, host_no);
    ev.set_r_u32(4, sid);
    let frame = build_nl_frame(ISCSI_KEVENT_DESTROY_SESSION as u16, 0, 0, &ev, &[]);
    if !frame.is_empty() {
        let _ = nl_broadcast(netns_id, NETLINK_ISCSI, ISCSI_NL_GRP_ISCSID, &frame);
    }
}

// ============================================================================
// Sysfs Helpers for Host, Session, and Connection
// ============================================================================

fn create_iscsi_host_sysfs(
    g: &IscsiGlobal,
    sess: &Arc<IscsiSession>,
    host_no: u32,
) -> ModResult<DeviceRef> {
    let name = format!("host{host_no}");
    DeviceBuilder::new(&name)
        .class(&g.cls_host)
        .create_with_attrs(|dev| {
            let s = Arc::clone(sess);
            dev.create_file_show("hwaddress", 0o444, move |o| {
                let _ = writeln!(o, "{}", s.params.lock().hwaddress);
            })?;
            let s = Arc::clone(sess);
            dev.create_file_show("ipaddress", 0o444, move |o| {
                let _ = writeln!(o, "{}", s.params.lock().ipaddress);
            })?;
            let s = Arc::clone(sess);
            dev.create_file_show("initiatorname", 0o444, move |o| {
                let _ = writeln!(o, "{}", s.params.lock().initiator_name);
            })?;
            let s = Arc::clone(sess);
            dev.create_file_show("netdev", 0o444, move |o| {
                let _ = writeln!(o, "{}", s.params.lock().netdev);
            })?;
            dev.create_file_show("port_state", 0o444, |o| {
                let _ = writeln!(o, "Unknown");
            })?;
            dev.create_file_show("port_speed", 0o444, |o| {
                let _ = writeln!(o, "Unknown");
            })?;
            Ok(())
        })
}

fn create_iscsi_session_sysfs(
    g: &IscsiGlobal,
    sess: &Arc<IscsiSession>,
    parent: Option<&DeviceRef>,
) -> ModResult<DeviceRef> {
    let name = format!("session{}", sess.sid);
    let mut b = DeviceBuilder::new(&name).class(&g.cls_session);
    if let Some(p) = parent {
        b = b.parent(p);
    }
    b.create_with_attrs(|dev| {
        let s = Arc::clone(sess);
        dev.create_file_show("targetname", 0o444, move |o| {
            let _ = writeln!(o, "{}", s.params.lock().target_name);
        })?;
        let s = Arc::clone(sess);
        dev.create_file_show("tpgt", 0o444, move |o| {
            let _ = writeln!(o, "{}", s.params.lock().tpgt);
        })?;
        let s = Arc::clone(sess);
        dev.create_file_show("initiatorname", 0o444, move |o| {
            let _ = writeln!(o, "{}", s.params.lock().initiator_name);
        })?;
        let s = Arc::clone(sess);
        dev.create_file_show("state", 0o444, move |o| {
            let up = s
                .conn
                .lock()
                .as_ref()
                .is_some_and(|c| c.running.load(Ordering::Acquire));
            let _ = writeln!(o, "{}", if up { "LOGGED_IN" } else { "FREE" });
        })?;
        let s = Arc::clone(sess);
        dev.create_file_show("recovery_tmo", 0o444, move |o| {
            let _ = writeln!(o, "{}", s.params.lock().recovery_tmo);
        })?;
        let s = Arc::clone(sess);
        dev.create_file_show("initial_r2t", 0o444, move |o| {
            let _ = writeln!(o, "{}", s.params.lock().initial_r2t);
        })?;
        let s = Arc::clone(sess);
        dev.create_file_show("immediate_data", 0o444, move |o| {
            let _ = writeln!(o, "{}", s.params.lock().immediate_data);
        })?;
        let s = Arc::clone(sess);
        dev.create_file_show("first_burst_len", 0o444, move |o| {
            let _ = writeln!(o, "{}", s.params.lock().first_burst);
        })?;
        let s = Arc::clone(sess);
        dev.create_file_show("max_burst_len", 0o444, move |o| {
            let _ = writeln!(o, "{}", s.params.lock().max_burst);
        })?;
        let s = Arc::clone(sess);
        dev.create_file_show("max_outstanding_r2t", 0o444, move |o| {
            let _ = writeln!(o, "{}", s.params.lock().max_r2t);
        })?;
        let s = Arc::clone(sess);
        dev.create_file_show("data_pdu_in_order", 0o444, move |o| {
            let _ = writeln!(o, "{}", s.params.lock().pdu_inorder);
        })?;
        let s = Arc::clone(sess);
        dev.create_file_show("data_seq_in_order", 0o444, move |o| {
            let _ = writeln!(o, "{}", s.params.lock().dataseq_inorder);
        })?;
        dev.create_file_show("username", 0o444, |o| {
            let _ = writeln!(o, "<NULL>");
        })?;
        dev.create_file_show("password", 0o444, |o| {
            let _ = writeln!(o, "<NULL>");
        })?;
        dev.create_file_show("username_in", 0o444, |o| {
            let _ = writeln!(o, "<NULL>");
        })?;
        dev.create_file_show("password_in", 0o444, |o| {
            let _ = writeln!(o, "<NULL>");
        })?;
        dev.create_file_show("lu_reset_tmo", 0o444, |o| {
            let _ = writeln!(o, "20");
        })?;
        dev.create_file_show("tgt_reset_tmo", 0o444, |o| {
            let _ = writeln!(o, "30");
        })?;
        dev.create_file_show("abort_tmo", 0o444, |o| {
            let _ = writeln!(o, "15");
        })?;
        dev.create_file_show("fast_abort", 0o444, |o| {
            let _ = writeln!(o, "1");
        })?;
        Ok(())
    })
}

fn create_iscsi_conn_sysfs(
    g: &IscsiGlobal,
    conn: &Arc<IscsiConn>,
    parent: Option<&DeviceRef>,
) -> ModResult<DeviceRef> {
    let name = format!("connection{}:{}", conn.sid, conn.cid);
    let mut b = DeviceBuilder::new(&name).class(&g.cls_conn);
    if let Some(p) = parent {
        b = b.parent(p);
    }
    b.create_with_attrs(|dev| {
        let c = Arc::clone(conn);
        dev.create_file_show("address", 0o444, move |o| {
            let _ = writeln!(o, "{}", c.params.lock().address);
        })?;
        let c = Arc::clone(conn);
        dev.create_file_show("port", 0o444, move |o| {
            let _ = writeln!(o, "{}", c.params.lock().port);
        })?;
        let c = Arc::clone(conn);
        dev.create_file_show("persistent_address", 0o444, move |o| {
            let _ = writeln!(o, "{}", c.params.lock().persistent_address);
        })?;
        let c = Arc::clone(conn);
        dev.create_file_show("persistent_port", 0o444, move |o| {
            let _ = writeln!(o, "{}", c.params.lock().persistent_port);
        })?;
        let c = Arc::clone(conn);
        dev.create_file_show("max_recv_dlength", 0o444, move |o| {
            let _ = writeln!(o, "{}", c.params.lock().max_recv_dlength);
        })?;
        let c = Arc::clone(conn);
        dev.create_file_show("max_xmit_dlength", 0o444, move |o| {
            let _ = writeln!(o, "{}", c.params.lock().max_xmit_dlength);
        })?;
        let c = Arc::clone(conn);
        dev.create_file_show("header_digest", 0o444, move |o| {
            let _ = writeln!(o, "{}", c.params.lock().hdrdgst_en);
        })?;
        let c = Arc::clone(conn);
        dev.create_file_show("data_digest", 0o444, move |o| {
            let _ = writeln!(o, "{}", c.params.lock().datadgst_en);
        })?;
        let c = Arc::clone(conn);
        dev.create_file_show("exp_statsn", 0o444, move |o| {
            let _ = writeln!(o, "{}", c.exp_stat_sn.load(Ordering::Acquire));
        })?;
        Ok(())
    })
}

// ============================================================================
// `NETLINK_ISCSI` Command Dispatch
// ============================================================================

fn parse_param_str(tail: &[u8], len: usize) -> String {
    let slice = &tail[..len.min(tail.len())];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from(core::str::from_utf8(&slice[..end]).unwrap_or(""))
}

fn parse_param_u32(s: &str) -> u32 {
    s.trim().parse::<u32>().unwrap_or(0)
}

#[cfg(not(test))]
fn alloc_and_add_scsi_host(
    g: &IscsiGlobal,
    sess: &Arc<IscsiSession>,
) -> ModResult<(u32, Option<DeviceRef>)> {
    let ops = HkScsiHostOps {
        ctx: Arc::into_raw(Arc::clone(sess)).cast_mut().cast::<c_void>(),
        owner: g.owner.as_ptr(),
        execute: iscsi_scsi_execute,
        drop_ctx: Some(iscsi_scsi_drop_ctx),
        num_targets: 1,
        mode_sense: ModeSense::Ten,
        _pad0: [0; 2],
        max_channel: 0,
        max_lun: 16,
        can_queue: 32,
        cmd_per_lun: 8,
        sg_tablesize: 64,
    };
    let name = b"iscsi_tcp";
    let mut err = 0i32;
    // SAFETY: `ops` and `name` are valid for `hk_scsi_host_alloc`.
    let raw = unsafe {
        hk_scsi_abi::hk_scsi_host_alloc(name.as_ptr(), name.len(), &raw const ops, &raw mut err)
    };
    if raw.is_null() {
        // SAFETY: balance `Arc::into_raw` on failure.
        unsafe { drop(Arc::from_raw(ops.ctx.cast::<IscsiSession>())) };
        return Err(if err != 0 { err } else { ENOMEM });
    }
    // SAFETY: `raw` came from `hk_scsi_host_alloc`.
    let rc = unsafe { hk_scsi_abi::hk_scsi_host_add(raw, core::ptr::null()) };
    if rc < 0 {
        // SAFETY: release host on add failure.
        unsafe { hk_scsi_abi::hk_scsi_host_put(raw) };
        return Err(rc);
    }
    // SAFETY: `raw` is live.
    let host_no = unsafe { hk_scsi_abi::hk_scsi_host_no(raw) };
    // SAFETY: `raw` is live and added.
    let dev_ptr = unsafe { hk_scsi_abi::hk_scsi_host_dev(raw) };
    // SAFETY: `dev_ptr` is null or borrowed `Arc<Device>`.
    let parent_ref = unsafe { DeviceRef::from_borrowed_raw(dev_ptr) };
    sess.host_no.store(host_no, Ordering::Release);
    *sess.shost.lock() = Some(raw);
    Ok((host_no, parent_ref))
}

#[cfg(test)]
fn alloc_and_add_scsi_host(
    _g: &IscsiGlobal,
    _sess: &Arc<IscsiSession>,
) -> ModResult<(u32, Option<DeviceRef>)> {
    Ok((0, None))
}

#[cfg(not(test))]
fn remove_scsi_host(sess: &IscsiSession) {
    let raw = sess.shost.lock().take();
    if let Some(h) = raw {
        // SAFETY: `h` came from `hk_scsi_host_alloc` and `hk_scsi_host_add`.
        unsafe {
            hk_scsi_abi::hk_scsi_host_remove(h);
            hk_scsi_abi::hk_scsi_host_put(h);
        }
    }
}

#[cfg(test)]
fn remove_scsi_host(_sess: &IscsiSession) {}

fn find_session(g: &IscsiGlobal, sid: u32) -> Option<Arc<IscsiSession>> {
    g.sessions
        .lock()
        .iter()
        .find(|s| s.sid == sid)
        .map(Arc::clone)
}

fn find_session_by_host(g: &IscsiGlobal, host_no: u32) -> Option<Arc<IscsiSession>> {
    g.sessions
        .lock()
        .iter()
        .find(|s| s.host_no.load(Ordering::Acquire) == host_no)
        .map(Arc::clone)
}

fn handle_iscsi_msg(
    g: &IscsiGlobal,
    nl_sock: *const HkNlSock,
    netns_id: u64,
    portid: u32,
    seq: u32,
    ev: &IscsiUevent,
    tail: &[u8],
) -> i32 {
    let mut rep = IscsiUevent {
        ev_type: ev.ev_type,
        iferror: 0,
        transport_handle: ev.transport_handle,
        ..IscsiUevent::default()
    };

    match ev.ev_type {
        ISCSI_UEVENT_CREATE_SESSION => {
            let initial_cmdsn = ev.u_u32(0);
            let sid = g.next_sid.fetch_add(1, Ordering::AcqRel);
            let sess = match IscsiSession::try_new(sid, initial_cmdsn) {
                Ok(s) => s,
                Err(e) => {
                    rep.set_retcode(e);
                    send_reply(nl_sock, seq, portid, &rep, &[]);
                    return 0;
                }
            };
            let (host_no, parent_dev) = match alloc_and_add_scsi_host(g, &sess) {
                Ok(v) => v,
                Err(e) => {
                    rep.set_retcode(e);
                    send_reply(nl_sock, seq, portid, &rep, &[]);
                    return 0;
                }
            };
            if let Ok(hdev) = create_iscsi_host_sysfs(g, &sess, host_no) {
                *sess.sysfs_host.lock() = Some(hdev);
            }
            if let Ok(sdev) = create_iscsi_session_sysfs(g, &sess, parent_dev.as_ref()) {
                *sess.sysfs_session.lock() = Some(sdev);
            }
            g.sessions.lock().push(sess);
            rep.set_r_u32(0, sid);
            rep.set_r_u32(4, host_no);
            send_reply(nl_sock, seq, portid, &rep, &[]);
        }
        ISCSI_UEVENT_CREATE_CONN => {
            let sid = ev.u_u32(0);
            let cid = ev.u_u32(4);
            let Some(sess) = find_session(g, sid) else {
                rep.set_retcode(EINVAL);
                send_reply(nl_sock, seq, portid, &rep, &[]);
                return 0;
            };
            let conn = match IscsiConn::try_new(sid, cid, netns_id) {
                Ok(c) => c,
                Err(e) => {
                    rep.set_retcode(e);
                    send_reply(nl_sock, seq, portid, &rep, &[]);
                    return 0;
                }
            };
            let parent = sess.sysfs_session.lock().clone();
            if let Ok(cdev) = create_iscsi_conn_sysfs(g, &conn, parent.as_ref()) {
                *conn.sysfs_dev.lock() = Some(cdev);
            }
            *sess.conn.lock() = Some(conn);
            rep.set_r_u32(0, sid);
            rep.set_r_u32(4, cid);
            send_reply(nl_sock, seq, portid, &rep, &[]);
        }
        ISCSI_UEVENT_BIND_CONN => {
            let sid = ev.u_u32(0);
            let _cid = ev.u_u32(4);
            let fd = ev.u_u64(8) as i32;
            let Some(sess) = find_session(g, sid) else {
                rep.set_retcode(EINVAL);
                send_reply(nl_sock, seq, portid, &rep, &[]);
                return 0;
            };
            let Some(conn) = sess.conn.lock().as_ref().map(Arc::clone) else {
                rep.set_retcode(EINVAL);
                send_reply(nl_sock, seq, portid, &rep, &[]);
                return 0;
            };
            conn.stop_and_disconnect();
            let sock = match KSock::from_fd(fd) {
                Ok(s) => s,
                Err(e) => {
                    rep.set_retcode(e);
                    send_reply(nl_sock, seq, portid, &rep, &[]);
                    return 0;
                }
            };
            sock.set_timeout_ms(RX_POLL_TIMEOUT_MS, TX_TIMEOUT_MS);
            let Ok(sock_arc) = try_arc(sock) else {
                rep.set_retcode(ENOMEM);
                send_reply(nl_sock, seq, portid, &rep, &[]);
                return 0;
            };
            conn.stopped.store(false, Ordering::Release);
            *conn.sock.lock() = Some(sock_arc);

            let conn_for_rx = Arc::clone(&conn);
            let Ok(rx_work) = Work::try_new(move || {
                conn_for_rx.rx_loop();
            }) else {
                rep.set_retcode(ENOMEM);
                send_reply(nl_sock, seq, portid, &rep, &[]);
                return 0;
            };
            g.wq.queue(&rx_work);
            *conn.rx_work.lock() = Some(rx_work);
            rep.set_retcode(0);
            send_reply(nl_sock, seq, portid, &rep, &[]);
        }
        ISCSI_UEVENT_SET_PARAM => {
            let sid = ev.u_u32(0);
            let _cid = ev.u_u32(4);
            let param = ev.u_u32(8);
            let len = ev.u_u32(12) as usize;
            let val = parse_param_str(tail, len);
            if let Some(sess) = find_session(g, sid) {
                match param {
                    ISCSI_PARAM_TARGET_NAME => sess.params.lock().target_name = val,
                    ISCSI_PARAM_INITIATOR_NAME => sess.params.lock().initiator_name = val,
                    ISCSI_PARAM_TPGT => sess.params.lock().tpgt = parse_param_u32(&val),
                    ISCSI_PARAM_INITIAL_R2T_EN => {
                        sess.params.lock().initial_r2t = parse_param_u32(&val)
                    }
                    ISCSI_PARAM_IMM_DATA_EN => {
                        sess.params.lock().immediate_data = parse_param_u32(&val)
                    }
                    ISCSI_PARAM_FIRST_BURST => {
                        sess.params.lock().first_burst = parse_param_u32(&val).max(512)
                    }
                    ISCSI_PARAM_MAX_BURST => {
                        sess.params.lock().max_burst = parse_param_u32(&val).max(512)
                    }
                    ISCSI_PARAM_MAX_R2T => {
                        sess.params.lock().max_r2t = parse_param_u32(&val).max(1)
                    }
                    ISCSI_PARAM_PDU_INORDER_EN => {
                        sess.params.lock().pdu_inorder = parse_param_u32(&val)
                    }
                    ISCSI_PARAM_DATASEQ_INORDER_EN => {
                        sess.params.lock().dataseq_inorder = parse_param_u32(&val)
                    }
                    ISCSI_PARAM_ERL => sess.params.lock().erl = parse_param_u32(&val),
                    ISCSI_PARAM_SESS_RECOVERY_TMO => {
                        sess.params.lock().recovery_tmo = parse_param_u32(&val)
                    }
                    _ => {
                        if let Some(conn) = sess.conn.lock().as_ref().map(Arc::clone) {
                            match param {
                                ISCSI_PARAM_EXP_STATSN => {
                                    conn.exp_stat_sn
                                        .store(parse_param_u32(&val), Ordering::Release);
                                }
                                ISCSI_PARAM_CONN_ADDRESS => conn.params.lock().address = val,
                                ISCSI_PARAM_CONN_PORT => {
                                    conn.params.lock().port = parse_param_u32(&val)
                                }
                                ISCSI_PARAM_PERSISTENT_ADDRESS => {
                                    conn.params.lock().persistent_address = val
                                }
                                ISCSI_PARAM_PERSISTENT_PORT => {
                                    conn.params.lock().persistent_port = parse_param_u32(&val)
                                }
                                ISCSI_PARAM_MAX_RECV_DLENGTH => {
                                    conn.params.lock().max_recv_dlength =
                                        parse_param_u32(&val).max(512)
                                }
                                ISCSI_PARAM_MAX_XMIT_DLENGTH => {
                                    conn.params.lock().max_xmit_dlength =
                                        parse_param_u32(&val).max(512)
                                }
                                ISCSI_PARAM_HDRDGST_EN => {
                                    conn.params.lock().hdrdgst_en = parse_param_u32(&val)
                                }
                                ISCSI_PARAM_DATADGST_EN => {
                                    conn.params.lock().datadgst_en = parse_param_u32(&val)
                                }
                                ISCSI_PARAM_PING_TMO => {
                                    conn.params.lock().ping_tmo = parse_param_u32(&val)
                                }
                                ISCSI_PARAM_RECV_TMO => {
                                    conn.params.lock().recv_tmo = parse_param_u32(&val)
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            rep.set_retcode(0);
            send_reply(nl_sock, seq, portid, &rep, &[]);
        }
        ISCSI_UEVENT_SET_HOST_PARAM => {
            let host_no = ev.u_u32(0);
            let param = ev.u_u32(4);
            let len = ev.u_u32(8) as usize;
            let val = parse_param_str(tail, len);
            if let Some(sess) = find_session_by_host(g, host_no) {
                let mut p = sess.params.lock();
                match param {
                    ISCSI_HOST_PARAM_HWADDRESS => p.hwaddress = val,
                    ISCSI_HOST_PARAM_INITIATOR_NAME => p.initiator_name = val,
                    ISCSI_HOST_PARAM_NETDEV_NAME => p.netdev = val,
                    ISCSI_HOST_PARAM_IPADDRESS => p.ipaddress = val,
                    _ => {}
                }
            }
            rep.set_retcode(0);
            send_reply(nl_sock, seq, portid, &rep, &[]);
        }
        ISCSI_UEVENT_SEND_PDU => {
            let sid = ev.u_u32(0);
            let _cid = ev.u_u32(4);
            let hdr_size = ev.u_u32(8) as usize;
            let data_size = ev.u_u32(12) as usize;
            if hdr_size != 48 || tail.len() < 48 + data_size {
                rep.set_retcode(EINVAL);
                send_reply(nl_sock, seq, portid, &rep, &[]);
                return 0;
            }
            let Some(sess) = find_session(g, sid) else {
                rep.set_retcode(EINVAL);
                send_reply(nl_sock, seq, portid, &rep, &[]);
                return 0;
            };
            let Some(conn) = sess.conn.lock().as_ref().map(Arc::clone) else {
                rep.set_retcode(EINVAL);
                send_reply(nl_sock, seq, portid, &rep, &[]);
                return 0;
            };
            let mut bhs = [0u8; 48];
            bhs.copy_from_slice(&tail[..48]);
            // Patch DataSegmentLength and ExpStatSN if needed, keeping userspace CmdSN/ITT.
            bhs[5] = ((data_size >> 16) & 0xff) as u8;
            bhs[6] = ((data_size >> 8) & 0xff) as u8;
            bhs[7] = (data_size & 0xff) as u8;
            let rc = match conn.send_raw_pdu(&bhs, &tail[48..48 + data_size]) {
                Ok(()) => 0,
                Err(e) => e,
            };
            rep.set_retcode(rc);
            send_reply(nl_sock, seq, portid, &rep, &[]);
        }
        ISCSI_UEVENT_START_CONN => {
            let sid = ev.u_u32(0);
            let Some(sess) = find_session(g, sid) else {
                rep.set_retcode(EINVAL);
                send_reply(nl_sock, seq, portid, &rep, &[]);
                return 0;
            };
            if let Some(conn) = sess.conn.lock().as_ref().map(Arc::clone) {
                conn.running.store(true, Ordering::Release);
            }
            rep.set_retcode(0);
            send_reply(nl_sock, seq, portid, &rep, &[]);
        }
        ISCSI_UEVENT_STOP_CONN => {
            let sid = ev.u_u32(0);
            if let Some(sess) = find_session(g, sid)
                && let Some(conn) = sess.conn.lock().as_ref().map(Arc::clone)
            {
                conn.stop_and_disconnect();
            }
            rep.set_retcode(0);
            send_reply(nl_sock, seq, portid, &rep, &[]);
        }
        ISCSI_UEVENT_DESTROY_CONN => {
            let sid = ev.u_u32(0);
            if let Some(sess) = find_session(g, sid)
                && let Some(conn) = sess.conn.lock().take()
            {
                conn.stop_and_disconnect();
                if let Some(dev) = conn.sysfs_dev.lock().take() {
                    dev.del();
                }
            }
            rep.set_retcode(0);
            send_reply(nl_sock, seq, portid, &rep, &[]);
        }
        ISCSI_UEVENT_UNBIND_SESSION => {
            let sid = ev.u_u32(0);
            let mut notify_host = None;
            if let Some(sess) = find_session(g, sid)
                && !sess.unbound.swap(true, Ordering::AcqRel)
            {
                remove_scsi_host(&sess);
                notify_host = Some(sess.host_no.load(Ordering::Acquire));
            }
            rep.set_retcode(0);
            send_reply(nl_sock, seq, portid, &rep, &[]);
            if let Some(host_no) = notify_host {
                send_kevent_unbind(netns_id, sid, host_no);
            }
        }
        ISCSI_UEVENT_DESTROY_SESSION | ISCSI_UEVENT_DESTROY_SESSION_ASYNC => {
            let sid = ev.u_u32(0);
            let removed = {
                let mut list = g.sessions.lock();
                list.iter()
                    .position(|s| s.sid == sid)
                    .map(|i| list.remove(i))
            };
            let mut destroyed_host = None;
            if let Some(sess) = removed {
                if let Some(conn) = sess.conn.lock().take() {
                    conn.stop_and_disconnect();
                    if let Some(dev) = conn.sysfs_dev.lock().take() {
                        dev.del();
                    }
                }
                remove_scsi_host(&sess);
                if let Some(sdev) = sess.sysfs_session.lock().take() {
                    sdev.del();
                }
                if let Some(hdev) = sess.sysfs_host.lock().take() {
                    hdev.del();
                }
                destroyed_host = Some(sess.host_no.load(Ordering::Acquire));
            }
            rep.set_retcode(0);
            send_reply(nl_sock, seq, portid, &rep, &[]);
            if let Some(host_no) = destroyed_host {
                send_kevent_destroy_session(netns_id, host_no, sid);
            }
        }
        ISCSI_UEVENT_GET_STATS => {
            rep.set_retcode(0);
            // `struct iscsi_stats` fixed header = 16 + 76 = 92 bytes (0 custom entries).
            let stats = [0u8; 92];
            send_reply(nl_sock, seq, portid, &rep, &stats);
        }
        _ => {
            rep.set_retcode(0);
            send_reply(nl_sock, seq, portid, &rep, &[]);
        }
    }
    0
}

extern "C" fn iscsi_nl_handler(
    _ctx: *mut c_void,
    nl_sock: *const HkNlSock,
    netns_id: u64,
    portid: u32,
    data: *const u8,
    len: usize,
) -> i32 {
    if data.is_null() || len < 16 + IscsiUevent::SIZE {
        return EINVAL;
    }
    // SAFETY: kernel passes valid readable netlink frame `data[..len]`.
    let buf = unsafe { core::slice::from_raw_parts(data, len) };
    let seq = u32::from_ne_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let Some(ev) = IscsiUevent::from_bytes(&buf[16..]) else {
        return EINVAL;
    };
    let tail = &buf[16 + IscsiUevent::SIZE..];
    STATE
        .with(|g| handle_iscsi_msg(g, nl_sock, netns_id, portid, seq, &ev, tail))
        .unwrap_or(ENOENT)
}

// ============================================================================
// Module Init / Exit
// ============================================================================

struct IscsiReg;

impl Drop for IscsiReg {
    fn drop(&mut self) {
        iscsi_nl_unregister();
        STATE.with(|g| {
            let list = core::mem::take(&mut *g.sessions.lock());
            for sess in list {
                if let Some(conn) = sess.conn.lock().take() {
                    conn.stop_and_disconnect();
                    if let Some(dev) = conn.sysfs_dev.lock().take() {
                        dev.del();
                    }
                }
                remove_scsi_host(&sess);
                if let Some(sdev) = sess.sysfs_session.lock().take() {
                    sdev.del();
                }
                if let Some(hdev) = sess.sysfs_host.lock().take() {
                    hdev.del();
                }
            }
        });
        STATE.clear();
    }
}

fn iscsi_init() -> ModResult<IscsiReg> {
    let owner = ModuleOwner::capture()?;
    let wq = Workqueue::try_new("iscsi-rx", HK_WQ_UNBOUND)?;
    let tx_wq = Workqueue::try_new("iscsi-tx", HK_WQ_UNBOUND)?;
    let cls_transport = Class::register_simple("iscsi_transport", Some(&owner))?;
    let cls_host = Class::register_simple("iscsi_host", Some(&owner))?;
    let cls_session = Class::register_simple("iscsi_session", Some(&owner))?;
    let cls_conn = Class::register_simple("iscsi_connection", Some(&owner))?;

    let dev_tcp = DeviceBuilder::new("tcp")
        .class(&cls_transport)
        .create_with_attrs(|dev| {
            dev.create_file_show("handle", 0o444, |o| {
                let _ = writeln!(o, "{ISCSI_TCP_HANDLE}");
            })?;
            dev.create_file_show("caps", 0o444, |o| {
                let _ = writeln!(o, "{ISCSI_TCP_CAPS:#x}");
            })?;
            dev.create_file_show("max_lun", 0o444, |o| {
                let _ = writeln!(o, "16384");
            })?;
            dev.create_file_show("max_conn", 0o444, |o| {
                let _ = writeln!(o, "1");
            })?;
            dev.create_file_show("max_cmd_len", 0o444, |o| {
                let _ = writeln!(o, "16");
            })?;
            Ok(())
        })?;

    STATE.store(IscsiGlobal {
        owner,
        wq,
        tx_wq,
        _cls_transport: cls_transport,
        _dev_tcp: dev_tcp,
        cls_host,
        cls_session,
        cls_conn,
        sessions: SleepMutex::try_new(Vec::new(), 69)?,
        next_sid: AtomicU32::new(1),
    });

    // SAFETY: `iscsi_nl_handler` remains valid until `IscsiReg::drop` unregisters it.
    let reg = unsafe { iscsi_nl_register(iscsi_nl_handler, core::ptr::null_mut()) };
    if let Err(e) = reg {
        STATE.clear();
        return Err(e);
    }
    Ok(IscsiReg)
}

define_module! {
    name: "iscsi_tcp",
    license: "MIT",
    description: "Loadable RFC 3720 iSCSI-over-TCP initiator module",
    state: IscsiReg,
    init: iscsi_init,
}
