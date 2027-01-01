//! Linux `NETLINK_ISCSI` (`include/scsi/iscsi_if.h`) wire structures and
//! RFC 3720 iSCSI PDU framing helpers.

use hk_scsi_abi::{SCSI_DIR_FROM_DEV, SCSI_DIR_TO_DEV};

pub const NETLINK_ISCSI: i32 = 8;
pub const ISCSI_NL_GRP_ISCSID: u32 = 1;

/// Transport capabilities advertised in `/sys/class/iscsi_transport/tcp/caps`:
/// `CAP_RECOVERY_L0 | CAP_MULTI_R2T | CAP_HDRDGST | CAP_DATADGST`.
pub const ISCSI_TCP_CAPS: u32 = 0x01 | 0x08 | 0x10 | 0x20;
pub const ISCSI_TCP_HANDLE: u64 = 1;

// Down events (userspace `iscsid` -> kernel)
pub const ISCSI_UEVENT_CREATE_SESSION: u32 = 11;
pub const ISCSI_UEVENT_DESTROY_SESSION: u32 = 12;
pub const ISCSI_UEVENT_CREATE_CONN: u32 = 13;
pub const ISCSI_UEVENT_DESTROY_CONN: u32 = 14;
pub const ISCSI_UEVENT_BIND_CONN: u32 = 15;
pub const ISCSI_UEVENT_SET_PARAM: u32 = 16;
pub const ISCSI_UEVENT_START_CONN: u32 = 17;
pub const ISCSI_UEVENT_STOP_CONN: u32 = 18;
pub const ISCSI_UEVENT_SEND_PDU: u32 = 19;
pub const ISCSI_UEVENT_GET_STATS: u32 = 20;
pub const ISCSI_UEVENT_SET_HOST_PARAM: u32 = 26;
pub const ISCSI_UEVENT_UNBIND_SESSION: u32 = 27;
pub const ISCSI_UEVENT_DESTROY_SESSION_ASYNC: u32 = 43;

// Up events (kernel -> userspace `iscsid`)
pub const ISCSI_KEVENT_RECV_PDU: u32 = 101;
pub const ISCSI_KEVENT_CONN_ERROR: u32 = 102;
pub const ISCSI_KEVENT_DESTROY_SESSION: u32 = 104;
pub const ISCSI_KEVENT_UNBIND_SESSION: u32 = 105;

pub const ISCSI_ERR_TCP_CONN_CLOSE: u32 = 1020;

// `enum iscsi_param` values (`include/scsi/iscsi_if.h`)
pub const ISCSI_PARAM_MAX_RECV_DLENGTH: u32 = 0;
pub const ISCSI_PARAM_MAX_XMIT_DLENGTH: u32 = 1;
pub const ISCSI_PARAM_HDRDGST_EN: u32 = 2;
pub const ISCSI_PARAM_DATADGST_EN: u32 = 3;
pub const ISCSI_PARAM_INITIAL_R2T_EN: u32 = 4;
pub const ISCSI_PARAM_MAX_R2T: u32 = 5;
pub const ISCSI_PARAM_IMM_DATA_EN: u32 = 6;
pub const ISCSI_PARAM_FIRST_BURST: u32 = 7;
pub const ISCSI_PARAM_MAX_BURST: u32 = 8;
pub const ISCSI_PARAM_PDU_INORDER_EN: u32 = 9;
pub const ISCSI_PARAM_DATASEQ_INORDER_EN: u32 = 10;
pub const ISCSI_PARAM_ERL: u32 = 11;
pub const ISCSI_PARAM_EXP_STATSN: u32 = 14;
pub const ISCSI_PARAM_TARGET_NAME: u32 = 15;
pub const ISCSI_PARAM_TPGT: u32 = 16;
pub const ISCSI_PARAM_PERSISTENT_ADDRESS: u32 = 17;
pub const ISCSI_PARAM_PERSISTENT_PORT: u32 = 18;
pub const ISCSI_PARAM_SESS_RECOVERY_TMO: u32 = 19;
pub const ISCSI_PARAM_CONN_PORT: u32 = 20;
pub const ISCSI_PARAM_CONN_ADDRESS: u32 = 21;
pub const ISCSI_PARAM_PING_TMO: u32 = 30;
pub const ISCSI_PARAM_RECV_TMO: u32 = 31;
pub const ISCSI_PARAM_INITIATOR_NAME: u32 = 34;

// `enum iscsi_host_param`
pub const ISCSI_HOST_PARAM_HWADDRESS: u32 = 0;
pub const ISCSI_HOST_PARAM_INITIATOR_NAME: u32 = 1;
pub const ISCSI_HOST_PARAM_NETDEV_NAME: u32 = 2;
pub const ISCSI_HOST_PARAM_IPADDRESS: u32 = 3;

// RFC 3720 opcodes
pub const OP_SCSI_CMD: u8 = 0x01;
pub const OP_DATA_OUT: u8 = 0x05;
pub const OP_NOP_IN: u8 = 0x20;
pub const OP_SCSI_RSP: u8 = 0x21;
pub const OP_LOGIN_RSP: u8 = 0x23;
pub const OP_TEXT_RSP: u8 = 0x24;
pub const OP_DATA_IN: u8 = 0x25;
pub const OP_LOGOUT_RSP: u8 = 0x26;
pub const OP_R2T: u8 = 0x31;

/// Exact 56-byte C ABI layout of Linux `struct iscsi_uevent`.
#[repr(C, align(8))]
#[derive(Clone, Copy, Default)]
pub struct IscsiUevent {
    pub ev_type: u32,
    pub iferror: u32,
    pub transport_handle: u64,
    pub u: [u8; 24],
    pub r: [u8; 16],
}

impl IscsiUevent {
    pub const SIZE: usize = 56;

    pub fn from_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < Self::SIZE {
            return None;
        }
        let mut ev = Self {
            ev_type: u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]),
            iferror: u32::from_ne_bytes([buf[4], buf[5], buf[6], buf[7]]),
            transport_handle: u64::from_ne_bytes([
                buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
            ]),
            u: [0; 24],
            r: [0; 16],
        };
        ev.u.copy_from_slice(&buf[16..40]);
        ev.r.copy_from_slice(&buf[40..56]);
        Some(ev)
    }

    pub fn to_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.ev_type.to_ne_bytes());
        out[4..8].copy_from_slice(&self.iferror.to_ne_bytes());
        out[8..16].copy_from_slice(&self.transport_handle.to_ne_bytes());
        out[16..40].copy_from_slice(&self.u);
        out[40..56].copy_from_slice(&self.r);
        out
    }

    pub fn u_u32(&self, off: usize) -> u32 {
        u32::from_ne_bytes([
            self.u[off],
            self.u[off + 1],
            self.u[off + 2],
            self.u[off + 3],
        ])
    }

    pub fn u_u64(&self, off: usize) -> u64 {
        u64::from_ne_bytes([
            self.u[off],
            self.u[off + 1],
            self.u[off + 2],
            self.u[off + 3],
            self.u[off + 4],
            self.u[off + 5],
            self.u[off + 6],
            self.u[off + 7],
        ])
    }

    pub fn set_retcode(&mut self, rc: i32) {
        self.r[0..4].copy_from_slice(&rc.to_ne_bytes());
    }

    pub fn set_r_u32(&mut self, off: usize, v: u32) {
        self.r[off..off + 4].copy_from_slice(&v.to_ne_bytes());
    }

    pub fn set_r_u64(&mut self, off: usize, v: u64) {
        self.r[off..off + 8].copy_from_slice(&v.to_ne_bytes());
    }
}

/// Encode a single-level SAM-2 peripheral LUN (`0..=255`) into the 8-byte BHS LUN field.
pub fn encode_iscsi_lun(lun: u8) -> [u8; 8] {
    [0, lun, 0, 0, 0, 0, 0, 0]
}

/// Build a 48-byte RFC 3720 SCSI Command PDU BHS.
#[allow(clippy::too_many_arguments)]
pub fn build_scsi_cmd_bhs(
    lun: u8,
    itt: u32,
    exp_data_len: u32,
    cmd_sn: u32,
    exp_stat_sn: u32,
    direction: u8,
    cdb: &[u8; 16],
    imm_data_len: usize,
) -> [u8; 48] {
    let mut bhs = [0u8; 48];
    bhs[0] = OP_SCSI_CMD;
    let mut flags = 0x80u8 | 0x01; // Final | SIMPLE task attr
    if direction == SCSI_DIR_FROM_DEV && exp_data_len > 0 {
        flags |= 0x40; // Read
    } else if direction == SCSI_DIR_TO_DEV && exp_data_len > 0 {
        flags |= 0x20; // Write
    }
    bhs[1] = flags;
    bhs[5] = ((imm_data_len >> 16) & 0xff) as u8;
    bhs[6] = ((imm_data_len >> 8) & 0xff) as u8;
    bhs[7] = (imm_data_len & 0xff) as u8;
    bhs[8..16].copy_from_slice(&encode_iscsi_lun(lun));
    bhs[16..20].copy_from_slice(&itt.to_be_bytes());
    bhs[20..24].copy_from_slice(&exp_data_len.to_be_bytes());
    bhs[24..28].copy_from_slice(&cmd_sn.to_be_bytes());
    bhs[28..32].copy_from_slice(&exp_stat_sn.to_be_bytes());
    bhs[32..48].copy_from_slice(cdb);
    bhs
}

/// Build a 48-byte RFC 3720 SCSI Data-Out PDU BHS in response to an R2T.
#[allow(clippy::too_many_arguments)]
pub fn build_data_out_bhs(
    lun: u8,
    itt: u32,
    ttt: u32,
    exp_stat_sn: u32,
    data_sn: u32,
    offset: u32,
    data_len: usize,
    is_final: bool,
) -> [u8; 48] {
    let mut bhs = [0u8; 48];
    bhs[0] = OP_DATA_OUT;
    bhs[1] = if is_final { 0x80 } else { 0 };
    bhs[5] = ((data_len >> 16) & 0xff) as u8;
    bhs[6] = ((data_len >> 8) & 0xff) as u8;
    bhs[7] = (data_len & 0xff) as u8;
    bhs[8..16].copy_from_slice(&encode_iscsi_lun(lun));
    bhs[16..20].copy_from_slice(&itt.to_be_bytes());
    bhs[20..24].copy_from_slice(&ttt.to_be_bytes());
    bhs[28..32].copy_from_slice(&exp_stat_sn.to_be_bytes());
    bhs[36..40].copy_from_slice(&data_sn.to_be_bytes());
    bhs[40..44].copy_from_slice(&offset.to_be_bytes());
    bhs
}

/// Parsed fields from an incoming 48-byte RFC 3720 PDU BHS.
#[derive(Clone, Copy, Debug)]
pub struct ParsedBhs {
    pub opcode: u8,
    pub flags: u8,
    pub status: u8,
    pub total_ahs_bytes: usize,
    pub data_seg_len: usize,
    pub itt: u32,
    pub ttt: u32,
    pub stat_sn: u32,
    pub buf_offset: u32,
    pub desired_len: u32,
}

pub fn parse_bhs(bhs: &[u8; 48]) -> ParsedBhs {
    ParsedBhs {
        opcode: bhs[0] & 0x3f,
        flags: bhs[1],
        status: bhs[3],
        total_ahs_bytes: usize::from(bhs[4]) * 4,
        data_seg_len: (usize::from(bhs[5]) << 16)
            | (usize::from(bhs[6]) << 8)
            | usize::from(bhs[7]),
        itt: u32::from_be_bytes([bhs[16], bhs[17], bhs[18], bhs[19]]),
        ttt: u32::from_be_bytes([bhs[20], bhs[21], bhs[22], bhs[23]]),
        stat_sn: u32::from_be_bytes([bhs[24], bhs[25], bhs[26], bhs[27]]),
        buf_offset: u32::from_be_bytes([bhs[40], bhs[41], bhs[42], bhs[43]]),
        desired_len: u32::from_be_bytes([bhs[44], bhs[45], bhs[46], bhs[47]]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, offset_of, size_of};

    #[test]
    fn iscsi_uevent_layout_matches_linux_uapi() {
        assert_eq!(size_of::<IscsiUevent>(), 56);
        assert_eq!(align_of::<IscsiUevent>(), 8);
        assert_eq!(offset_of!(IscsiUevent, ev_type), 0);
        assert_eq!(offset_of!(IscsiUevent, iferror), 4);
        assert_eq!(offset_of!(IscsiUevent, transport_handle), 8);
        assert_eq!(offset_of!(IscsiUevent, u), 16);
        assert_eq!(offset_of!(IscsiUevent, r), 40);

        let mut ev = IscsiUevent {
            ev_type: ISCSI_UEVENT_CREATE_SESSION,
            transport_handle: ISCSI_TCP_HANDLE,
            ..IscsiUevent::default()
        };
        ev.set_r_u32(0, 7);
        ev.set_r_u32(4, 3);
        let raw = ev.to_bytes();
        let back = IscsiUevent::from_bytes(&raw).unwrap();
        assert_eq!(back.ev_type, ISCSI_UEVENT_CREATE_SESSION);
        assert_eq!(back.transport_handle, ISCSI_TCP_HANDLE);
        assert_eq!(u32::from_ne_bytes(back.r[0..4].try_into().unwrap()), 7);
        assert_eq!(u32::from_ne_bytes(back.r[4..8].try_into().unwrap()), 3);
    }

    #[test]
    fn scsi_cmd_and_data_out_bhs_encoding() {
        let mut cdb = [0u8; 16];
        cdb[0] = 0x28;
        let bhs = build_scsi_cmd_bhs(0, 0x8000_0001, 512, 5, 2, SCSI_DIR_FROM_DEV, &cdb, 0);
        let p = parse_bhs(&bhs);
        assert_eq!(p.opcode, OP_SCSI_CMD);
        assert_eq!(p.flags, 0xc1);
        assert_eq!(p.itt, 0x8000_0001);
        assert_eq!(p.data_seg_len, 0);

        let dbhs = build_data_out_bhs(0, 0x8000_0002, 0x1001, 3, 0, 0, 512, true);
        let dp = parse_bhs(&dbhs);
        assert_eq!(dp.opcode, OP_DATA_OUT);
        assert_eq!(dp.flags, 0x80);
        assert_eq!(dp.data_seg_len, 512);
        assert_eq!(dp.ttt, 0x1001);
    }
}
