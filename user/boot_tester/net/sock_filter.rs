//! Socket filter tests across all socket families:
//! - SO_GET_FILTER (no filter, len query, short EINVAL, instruction dump, EACCES on eBPF)
//! - Classic BPF (SO_ATTACH_FILTER / SO_DETACH_FILTER / SO_LOCK_FILTER) on
//!   UDP, TCP (including listener -> accepted child inheritance), AF_UNIX
//!   SOCK_DGRAM, and AF_INET SOCK_RAW
//! - Native eBPF (BPF_PROG_TYPE_SOCKET_FILTER) via SO_ATTACH_BPF / SO_DETACH_BPF
//!   and PACKET_FANOUT_EBPF

use crate::net::sk::raw_setsockopt;
use hk_syscall::{IoOut, MsgIn, Opt, sys_attach_filter, sys_fanout_prog, sys_get_filter};
use hk_syscall::{SockFilter, bpf_jump, bpf_stmt};

use hk_syscall::{
    AF_INET, AF_UNIX, BPF_PROG_LOAD, BPF_PROG_TYPE_SOCKET_FILTER, PACKET_FANOUT, SO_ATTACH_BPF,
    SO_ATTACH_FILTER, SO_DETACH_FILTER, SO_LOCK_FILTER, SO_RXQ_OVFL, SOCK_DGRAM, SOCK_NONBLOCK,
    SOCK_RAW, SOCK_STREAM, SOL_SOCKET, Timespec, sys_accept, sys_accept4, sys_bind, sys_bpf,
    sys_close, sys_connect, sys_exit, sys_fork, sys_getsockname, sys_listen, sys_nanosleep,
    sys_recv, sys_recvmsg, sys_rename, sys_send, sys_sendto, sys_setresuid, sys_setsockopt,
    sys_socket, sys_socketpair, sys_unlink, sys_wait4,
};

use crate::harness::T;
use crate::helpers::host_mode;

const AF_PACKET: i32 = 17;
const IPPROTO_ICMP: i32 = 1;

const PACKET_FANOUT_EBPF: u32 = 7;

const MSG_DONTWAIT: i32 = 0x40;

const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const EBADF: i64 = -9;
const EAGAIN: i64 = -11;
const EACCES: i64 = -13;
const EINVAL: i64 = -22;

// Classic BPF opcodes
const LD_W_LEN: u16 = 0x80;
const LD_W_ABS: u16 = 0x20;
const LD_B_ABS: u16 = 0x30;
const SKF_AD_IFINDEX: u32 = 0xffff_f000 + 8;
const SKF_AD_HATYPE: u32 = 0xffff_f000 + 28;
const ARPHRD_LOOPBACK: u32 = 772;
const LD_B_IND: u16 = 0x50;
const LDX_B_MSH: u16 = 0xb1;
const ALU_SUB_X: u16 = 0x1c;
const ALU_LSH_K: u16 = 0x64;
const ALU_RSH_K: u16 = 0x74;
const JMP_JEQ_K: u16 = 0x15;
const MISC_TAX: u16 = 0x07;
const RET_K: u16 = 0x06;
const RET_A: u16 = 0x16;

// eBPF opcodes
const BPF_LDX: u8 = 0x01;
const BPF_MEM: u8 = 0x60;
const BPF_W: u8 = 0x00;
const BPF_ALU64: u8 = 0x07;
const BPF_MOV: u8 = 0xb0;
const BPF_JMP: u8 = 0x05;
const BPF_JEQ: u8 = 0x10;
const BPF_EXIT: u8 = 0x90;
const BPF_K: u8 = 0x00;

#[repr(C)]
#[derive(Default)]
struct ProgLoadAttr {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; 16],
    prog_ifindex: u32,
    expected_attach_type: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct BpfInsn {
    code: u8,
    regs: u8,
    off: i16,
    imm: i32,
}

impl BpfInsn {
    const fn new(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        Self {
            code,
            regs: (src << 4) | (dst & 0x0f),
            off,
            imm,
        }
    }
}

fn attach_cbpf(fd: i32, insns: &[SockFilter]) -> i64 {
    sys_attach_filter(fd, insns)
}

fn set_int(fd: i32, opt: Opt, v: i32) -> i64 {
    sys_setsockopt(fd, opt, &v)
}

fn load_ebpf(insns: &[BpfInsn]) -> i64 {
    let lic = b"GPL\0";
    let mut attr = ProgLoadAttr {
        prog_type: BPF_PROG_TYPE_SOCKET_FILTER,
        insn_cnt: insns.len() as u32,
        insns: insns.as_ptr() as u64,
        license: lic.as_ptr() as u64,
        ..Default::default()
    };
    // SAFETY: the instructions and the license are live and as long as
    // `attr` says
    unsafe { sys_bpf(BPF_PROG_LOAD, &mut attr) }
}

fn lo_addr(port: u16) -> [u8; 16] {
    let mut sa = [0u8; 16];
    sa[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
    sa[2..4].copy_from_slice(&port.to_be_bytes());
    sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
    sa
}

fn bound_port(fd: i32) -> u16 {
    let mut sa = [0u8; 16];
    let mut len = 16u32;
    let _ = sys_getsockname(fd, &mut sa, &mut len);
    u16::from_be_bytes([sa[2], sa[3]])
}

fn sleep_ms(ms: u64) {
    let ts = Timespec {
        tv_sec: (ms / 1000) as i64,
        tv_nsec: ((ms % 1000) * 1_000_000) as i64,
    };
    let _ = sys_nanosleep(&ts, None);
}

fn close_fd(fd: i32) {
    if fd >= 0 {
        let _ = sys_close(fd as u64);
    }
}

/// SO_GET_FILTER query, error, dump, and detach semantics.
fn test_get_filter() {
    let mut t = T::new(b"SOCK_FILTER_GET");
    let fd = sys_socket(AF_INET, SOCK_DGRAM, 0) as i32;
    t.ok(b"socket", fd >= 0, i64::from(fd));

    // No filter attached: optlen returned is 0.
    let mut buf = [bpf_stmt(0, 0); 8];
    let mut len = 8u32;
    t.eq(b"none", sys_get_filter(fd, &mut buf, &mut len), 0);
    t.eq(b"none len", i64::from(len), 0);

    let prog = [
        bpf_stmt(LD_W_LEN, 0),
        bpf_jump(JMP_JEQ_K, 12, 0, 1),
        bpf_stmt(RET_K, 0xffff),
        bpf_stmt(RET_K, 0),
    ];
    t.eq(b"attach", attach_cbpf(fd, &prog), 0);

    // optlen=0 queries block count without writing optval.
    let mut qlen = 0u32;
    t.eq(b"query", sys_get_filter(fd, &mut [], &mut qlen), 0);
    t.eq(b"query len", i64::from(qlen), prog.len() as i64);

    // 0 < optlen < N returns EINVAL.
    let mut short = 2u32;
    t.eq(b"short", sys_get_filter(fd, &mut buf, &mut short), EINVAL);

    // optlen >= N copies original classic instructions and sets optlen = N.
    let mut out_len = 8u32;
    t.eq(b"dump", sys_get_filter(fd, &mut buf, &mut out_len), 0);
    t.eq(b"dump len", i64::from(out_len), prog.len() as i64);
    t.ok(b"dump match", buf[..prog.len()] == prog, 0);

    // Detach, then verify none and second detach -> ENOENT.
    t.eq(b"detach", set_int(fd, SO_DETACH_FILTER, 0), 0);
    let mut after = 8u32;
    t.eq(b"after detach", sys_get_filter(fd, &mut buf, &mut after), 0);
    t.eq(b"after len", i64::from(after), 0);
    t.eq(b"detach again", set_int(fd, SO_DETACH_FILTER, 0), ENOENT);

    close_fd(fd);
    t.done();
}

/// Classic BPF on UDP: offset 0 is the 8-byte UDP header; drop, trim, cap at
/// UDP_HLEN (8), and SO_LOCK_FILTER enforcement.
fn test_udp_filter() {
    let mut t = T::new(b"SOCK_FILTER_UDP");
    let rx = sys_socket(AF_INET, SOCK_DGRAM, 0) as i32;
    let tx = sys_socket(AF_INET, SOCK_DGRAM, 0) as i32;
    let sa = lo_addr(0);
    t.eq(b"bind", sys_bind(rx, &sa), 0);
    let dst = lo_addr(bound_port(rx));

    // Payload starts at offset 8 (past udphdr):
    //   byte[8] == 'A' -> keep all (0xffff)
    //   byte[8] == 'T' -> trim to 12 bytes (8 hdr + 4 payload)
    //   byte[8] == 'Z' -> return 1 (clamped to cap=8 -> 0-byte payload)
    //   else -> return 0 (drop)
    let prog = [
        bpf_stmt(LD_B_ABS, 8),
        bpf_jump(JMP_JEQ_K, u32::from(b'A'), 0, 1),
        bpf_stmt(RET_K, 0xffff),
        bpf_jump(JMP_JEQ_K, u32::from(b'T'), 0, 1),
        bpf_stmt(RET_K, 12),
        bpf_jump(JMP_JEQ_K, u32::from(b'Z'), 0, 1),
        bpf_stmt(RET_K, 1),
        bpf_stmt(RET_K, 0),
    ];
    t.eq(b"attach", attach_cbpf(rx, &prog), 0);
    // Enable SO_RXQ_OVFL so the next received datagram reports filter drops
    // (Linux udp_queue_rcv_one_skb -> drop: increments sk_drops & UDP_MIB_INERRORS).
    t.eq(b"rxq_ovfl", set_int(rx, SO_RXQ_OVFL, 1), 0);

    // Send dropped datagram first, then accepted ones.
    t.eq(b"send drop", sys_sendto(tx, b"DropMe", 0, &dst), 6);
    t.eq(b"send trim", sys_sendto(tx, b"TrimPayload", 0, &dst), 11);
    t.eq(b"send zero", sys_sendto(tx, b"ZeroCap", 0, &dst), 7);
    t.eq(b"send keep", sys_sendto(tx, b"AllGood", 0, &dst), 7);

    let mut rbuf = [0u8; 32];
    let mut cbuf = [0u8; 64];
    let iov = [IoOut::new(&mut rbuf)];
    let mut msg = MsgIn::new(&iov).control(&mut cbuf);
    let n1 = sys_recvmsg(rx, &mut msg, MSG_DONTWAIT);
    let ctl_len = msg.control_len();
    t.eq(b"trim len", n1, 4);
    t.ok(b"trim data", &rbuf[..4] == b"Trim", n1);
    let mut ovfl_drops: i64 = -1;
    let mut off = 0usize;
    while off + 16 <= ctl_len {
        let clen = usize::from_ne_bytes(cbuf[off..off + 8].try_into().unwrap());
        let clevel = i32::from_ne_bytes(cbuf[off + 8..off + 12].try_into().unwrap());
        let ctype = i32::from_ne_bytes(cbuf[off + 12..off + 16].try_into().unwrap());
        if clen < 16 || off + clen > ctl_len {
            break;
        }
        if clevel == SOL_SOCKET && ctype == SO_RXQ_OVFL.name() && clen >= 20 {
            ovfl_drops = i64::from(u32::from_ne_bytes(
                cbuf[off + 16..off + 20].try_into().unwrap(),
            ));
        }
        off += (clen + 7) & !7;
    }
    t.eq(b"udp filter drop counted", ovfl_drops, 1);

    let n2 = sys_recv(rx, &mut rbuf, MSG_DONTWAIT);
    t.eq(b"cap len", n2, 0);

    let n3 = sys_recv(rx, &mut rbuf, MSG_DONTWAIT);
    t.eq(b"keep len", n3, 7);
    t.ok(b"keep data", &rbuf[..7] == b"AllGood", n3);

    let n4 = sys_recv(rx, &mut rbuf, MSG_DONTWAIT);
    t.eq(b"empty", n4, EAGAIN);

    // Lock filter: replace/detach/unlock all return EPERM.
    t.eq(b"lock", set_int(rx, SO_LOCK_FILTER, 1), 0);
    t.eq(b"locked attach", attach_cbpf(rx, &prog), EPERM);
    t.eq(b"locked detach", set_int(rx, SO_DETACH_FILTER, 0), EPERM);
    t.eq(b"unlock", set_int(rx, SO_LOCK_FILTER, 0), EPERM);

    close_fd(tx);
    close_fd(rx);
    t.done();
}

/// Classic BPF on TCP: accepted child inherits listener's filter, and an
/// established TCP socket runs `tcp_filter` on incoming segments.
fn test_tcp_filter() {
    let mut t = T::new(b"SOCK_FILTER_TCP");
    let srv = sys_socket(AF_INET, SOCK_STREAM, 0) as i32;
    let sa = lo_addr(0);
    t.eq(b"bind", sys_bind(srv, &sa), 0);
    t.eq(b"listen", sys_listen(srv, 4), 0);
    let port = bound_port(srv);
    let dst = lo_addr(port);
    let lo_idx = crate::net::packet::ifindex(b"lo\0") as u32;

    // 1) Listener drop-all filter must drop incoming SYNs (Linux tcp_v4_rcv -> tcp_filter).
    // Use a non-blocking listener so accept() returns EAGAIN immediately when no SYN passed.
    let srv_nb = sys_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0) as i32;
    t.eq(b"nb bind", sys_bind(srv_nb, &sa), 0);
    t.eq(b"nb listen", sys_listen(srv_nb, 4), 0);
    let dst_nb = lo_addr(bound_port(srv_nb));

    let drop_all = [bpf_stmt(RET_K, 0)];
    t.eq(b"srv drop attach", attach_cbpf(srv_nb, &drop_all), 0);
    let cli_drop = sys_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0) as i32;
    let _ = sys_connect(cli_drop, &dst_nb);
    sleep_ms(30);
    t.eq(b"srv drop no accept", sys_accept4(srv_nb, 0), EAGAIN);
    close_fd(cli_drop);

    // 2) Listener filter checking SKF_AD_IFINDEX and SKF_AD_HATYPE (must see lo, not 0).
    let wrong_if = [
        bpf_stmt(LD_W_ABS, SKF_AD_IFINDEX),
        bpf_jump(JMP_JEQ_K, 9999, 0, 1),
        bpf_stmt(RET_K, 0xffff),
        bpf_stmt(RET_K, 0),
    ];
    t.eq(b"srv wrong_if attach", attach_cbpf(srv_nb, &wrong_if), 0);
    let cli_wif = sys_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0) as i32;
    let _ = sys_connect(cli_wif, &dst_nb);
    sleep_ms(30);
    t.eq(b"srv wrong_if no accept", sys_accept4(srv_nb, 0), EAGAIN);
    close_fd(cli_wif);
    close_fd(srv_nb);

    let lo_check = [
        bpf_stmt(LD_W_ABS, SKF_AD_IFINDEX),
        bpf_jump(JMP_JEQ_K, lo_idx, 0, 3),
        bpf_stmt(LD_W_ABS, SKF_AD_HATYPE),
        bpf_jump(JMP_JEQ_K, ARPHRD_LOOPBACK, 0, 1),
        bpf_stmt(RET_K, 0xffff),
        bpf_stmt(RET_K, 0),
    ];
    t.eq(b"srv lo_check attach", attach_cbpf(srv, &lo_check), 0);
    let cli_ok = sys_socket(AF_INET, SOCK_STREAM, 0) as i32;
    t.eq(b"srv lo_check connect", sys_connect(cli_ok, &dst), 0);
    let acc_ok = sys_accept(srv) as i32;
    t.ok(b"srv lo_check accept", acc_ok >= 0, i64::from(acc_ok));
    // Established child also sees real ifindex/hatype (inherited lo_check filter).
    t.eq(b"est lo_check send", sys_send(cli_ok, b"LoOk", 0), 4);
    let mut lbuf = [0u8; 8];
    t.eq(b"est lo_check recv", sys_recv(acc_ok, &mut lbuf[..4], 0), 4);
    close_fd(cli_ok);
    close_fd(acc_ok);

    // Listener filter: pass all segments (verified via SO_GET_FILTER on child).
    let pass_all = [bpf_stmt(LD_W_LEN, 0), bpf_stmt(RET_A, 0)];
    t.eq(b"srv attach", attach_cbpf(srv, &pass_all), 0);

    let cli = sys_socket(AF_INET, SOCK_STREAM, 0) as i32;
    t.eq(b"connect", sys_connect(cli, &dst), 0);
    let acc = sys_accept(srv) as i32;
    t.ok(b"accept", acc >= 0, i64::from(acc));

    // Accepted child inherits listener's filter.
    let mut got = [bpf_stmt(0, 0); 4];
    let mut glen = 4u32;
    t.eq(b"child get", sys_get_filter(acc, &mut got, &mut glen), 0);
    t.eq(b"child len", i64::from(glen), pass_all.len() as i64);
    t.ok(b"child match", got[..pass_all.len()] == pass_all, 0);

    // Attach doff-independent payload filter on accepted child:
    //   doff = (tcp[12] >> 4) << 2;
    //   pay_len = len - doff;
    //   if pay_len == 0 -> keep (ACK/FIN/etc.)
    //   if tcp[doff] == 'K' -> keep
    //   else -> drop
    let tcp_prog = [
        bpf_stmt(LD_B_ABS, 12),
        bpf_stmt(ALU_RSH_K, 4),
        bpf_stmt(ALU_LSH_K, 2),
        bpf_stmt(MISC_TAX, 0),
        bpf_stmt(LD_W_LEN, 0),
        bpf_stmt(ALU_SUB_X, 0),
        bpf_jump(JMP_JEQ_K, 0, 2, 0), // pay_len == 0 -> RET 0xffff
        bpf_stmt(LD_B_IND, 0),
        bpf_jump(JMP_JEQ_K, u32::from(b'K'), 0, 1),
        bpf_stmt(RET_K, 0xffff),
        bpf_stmt(RET_K, 0),
    ];
    t.eq(b"child attach", attach_cbpf(acc, &tcp_prog), 0);

    // Send an allowed segment first.
    t.eq(b"send keep", sys_send(cli, b"KeepMe", 0), 6);
    let mut rbuf = [0u8; 16];
    let n = sys_recv(acc, &mut rbuf[..6], 0);
    t.eq(b"recv keep", n, 6);
    t.ok(b"recv keep data", &rbuf[..6] == b"KeepMe", n);

    // Now send a dropped segment: filter drops it so nonblocking recv sees EAGAIN.
    t.eq(b"send drop", sys_send(cli, b"DropMe", 0), 6);
    sleep_ms(30);
    let nd = sys_recv(acc, &mut rbuf[..6], MSG_DONTWAIT);
    t.eq(b"drop eagain", nd, EAGAIN);

    close_fd(cli);
    close_fd(acc);
    close_fd(srv);
    t.done();
}

/// Classic BPF on AF_UNIX SOCK_DGRAM: silent drop, trim, and full delivery.
fn test_unix_filter() {
    let mut t = T::new(b"SOCK_FILTER_UNIX");
    let mut sv = [-1i32; 2];
    t.eq(b"pair", sys_socketpair(AF_UNIX, SOCK_DGRAM, 0, &mut sv), 0);
    let (tx, rx) = (sv[0], sv[1]);

    // byte[0] == 'Y' -> keep, byte[0] == 'T' -> trim to 3, else drop.
    let prog = [
        bpf_stmt(LD_B_ABS, 0),
        bpf_jump(JMP_JEQ_K, u32::from(b'Y'), 0, 1),
        bpf_stmt(RET_K, 0xffff),
        bpf_jump(JMP_JEQ_K, u32::from(b'T'), 0, 1),
        bpf_stmt(RET_K, 3),
        bpf_stmt(RET_K, 0),
    ];
    t.eq(b"attach", attach_cbpf(rx, &prog), 0);

    // Dropped datagram still succeeds on send (Linux af_unix.c silent drop).
    t.eq(b"send drop", sys_send(tx, b"NoPass", 0), 6);
    t.eq(b"send trim", sys_send(tx, b"TrimThis", 0), 8);
    t.eq(b"send yes", sys_send(tx, b"YesPass", 0), 7);

    let mut rbuf = [0u8; 16];
    let n1 = sys_recv(rx, &mut rbuf, MSG_DONTWAIT);
    t.eq(b"trim len", n1, 3);
    t.ok(b"trim data", &rbuf[..3] == b"Tri", n1);

    let n2 = sys_recv(rx, &mut rbuf, MSG_DONTWAIT);
    t.eq(b"yes len", n2, 7);
    t.ok(b"yes data", &rbuf[..7] == b"YesPass", n2);

    let n3 = sys_recv(rx, &mut rbuf, MSG_DONTWAIT);
    t.eq(b"empty", n3, EAGAIN);

    close_fd(tx);
    close_fd(rx);

    // Re-filter on Tx::Dead peer replacement: fill rx1's recvq, block a sender
    // targeting path1, atomically rename rx2 (with drop-all filter) over path1,
    // then close rx1 so the sender retries against rx2.
    let p1 = c"/tmp/hk_uf_rebind1";
    let p2 = c"/tmp/hk_uf_rebind2";
    let _ = sys_unlink(p1);
    let _ = sys_unlink(p2);
    let mk_un = |p: &[u8]| -> ([u8; 110], u32) {
        let mut sa = [0u8; 110];
        sa[0..2].copy_from_slice(&(AF_UNIX as u16).to_ne_bytes());
        let n = p.len().min(108);
        sa[2..2 + n].copy_from_slice(&p[..n]);
        (sa, (2 + n) as u32)
    };
    let (sa1, sl1) = mk_un(p1.to_bytes_with_nul());
    let (sa2, sl2) = mk_un(p2.to_bytes_with_nul());
    let rx1 = sys_socket(AF_UNIX, SOCK_DGRAM, 0) as i32;
    let rx2 = sys_socket(AF_UNIX, SOCK_DGRAM, 0) as i32;
    let fill = sys_socket(AF_UNIX, SOCK_DGRAM, 0) as i32;
    t.eq(b"rebind rx1", sys_bind(rx1, &sa1[..sl1 as usize]), 0);
    t.eq(b"rebind rx2", sys_bind(rx2, &sa2[..sl2 as usize]), 0);
    let drop_all = [bpf_stmt(RET_K, 0)];
    t.eq(b"rebind rx2 drop", attach_cbpf(rx2, &drop_all), 0);

    // Fill rx1's receive queue until EAGAIN.
    let mut filled = 0usize;
    for _ in 0..2048 {
        let r = sys_sendto(fill, b"x", MSG_DONTWAIT, &sa1[..sl1 as usize]);
        if r == EAGAIN {
            break;
        }
        filled += 1;
    }
    t.ok(b"rebind filled", filled > 0 && filled < 2048, filled as i64);

    let pid = sys_fork();
    if pid == 0 {
        // Close inherited copies of rx1/rx2/fill so parent's close(rx1) truly kills rx1.
        close_fd(rx1);
        close_fd(rx2);
        close_fd(fill);
        let snd = sys_socket(AF_UNIX, SOCK_DGRAM, 0) as i32;
        let r = sys_sendto(snd, b"Bypass?", 0, &sa1[..sl1 as usize]);
        close_fd(snd);
        sys_exit(if r == 7 { 0 } else { 1 });
    }
    sleep_ms(30);
    t.eq(b"rebind rename", sys_rename(p2, p1), 0);
    close_fd(rx1);
    let mut st = 0i32;
    let _ = sys_wait4(pid, Some(&mut st), 0, None);
    t.eq(b"rebind child", i64::from(st), 0);

    let nr = sys_recv(rx2, &mut rbuf, MSG_DONTWAIT);
    t.eq(b"rebind filtered", nr, EAGAIN);

    close_fd(fill);
    close_fd(rx2);
    let _ = sys_unlink(p1);
    let _ = sys_unlink(p2);
    t.done();
}

/// Classic BPF on AF_INET SOCK_RAW (IPPROTO_ICMP): sees IPv4 header at offset 0.
fn test_raw_filter() {
    let mut t = T::new(b"SOCK_FILTER_RAW");
    let rx = sys_socket(AF_INET, SOCK_RAW, IPPROTO_ICMP) as i32;
    let tx = sys_socket(AF_INET, SOCK_RAW, IPPROTO_ICMP) as i32;
    t.ok(b"sockets", rx >= 0 && tx >= 0, i64::from(rx.min(tx)));

    // Accept only ICMP echo request (type 8) whose id high byte (icmp[4]) == 0x5a.
    let prog = [
        bpf_stmt(LDX_B_MSH, 0),
        bpf_stmt(LD_B_IND, 0),
        bpf_jump(JMP_JEQ_K, 8, 0, 3),
        bpf_stmt(LD_B_IND, 4),
        bpf_jump(JMP_JEQ_K, 0x5a, 0, 1),
        bpf_stmt(RET_K, 0xffff),
        bpf_stmt(RET_K, 0),
    ];
    t.eq(b"attach", attach_cbpf(rx, &prog), 0);

    let dst = lo_addr(0);
    // Send echo request with id=0x1122 (dropped) and id=0x5a33 (accepted).
    let pkt_drop: [u8; 8] = [8, 0, 0xe6, 0xdd, 0x11, 0x22, 0x00, 0x01];
    let pkt_keep: [u8; 8] = [8, 0, 0x9d, 0xcc, 0x5a, 0x33, 0x00, 0x01];
    t.eq(b"send drop", sys_sendto(tx, &pkt_drop[..8], 0, &dst), 8);
    t.eq(b"send keep", sys_sendto(tx, &pkt_keep[..8], 0, &dst), 8);

    let mut rbuf = [0u8; 64];
    let n = sys_recv(rx, &mut rbuf, MSG_DONTWAIT);
    t.ok(b"recv len", n >= 28, n);
    if n >= 28 {
        let ihl = ((rbuf[0] & 0x0f) as usize) * 4;
        t.eq(b"icmp type", i64::from(rbuf[ihl]), 8);
        t.eq(b"icmp id hi", i64::from(rbuf[ihl + 4]), 0x5a);
    }
    let n2 = sys_recv(rx, &mut rbuf, MSG_DONTWAIT);
    t.eq(b"no drop pkt", n2, EAGAIN);

    close_fd(tx);
    close_fd(rx);
    t.done();
}

/// Native eBPF socket filter via SO_ATTACH_BPF / SO_DETACH_BPF and
/// PACKET_FANOUT_EBPF.
fn test_ebpf_filter() {
    let mut t = T::new(b"SOCK_FILTER_EBPF");
    let rx = sys_socket(AF_INET, SOCK_DGRAM, 0) as i32;
    let tx = sys_socket(AF_INET, SOCK_DGRAM, 0) as i32;
    let sa = lo_addr(0);
    t.eq(b"bind", sys_bind(rx, &sa), 0);
    let dst = lo_addr(bound_port(rx));

    // Error handling: bad optlen, bad fd, non-BPF fd.
    let bad_fd: i32 = 9999;
    t.eq(
        b"short optlen",
        sys_setsockopt(rx, SO_ATTACH_BPF, &(bad_fd as u16)),
        EINVAL,
    );
    let wide = [0u32; 2];
    t.eq(
        b"long optlen",
        sys_setsockopt(rx, SO_ATTACH_BPF, &wide),
        EINVAL,
    );
    t.eq(b"bad fd", set_int(rx, SO_ATTACH_BPF, bad_fd), EBADF);
    t.eq(b"non-bpf fd", set_int(rx, SO_ATTACH_BPF, tx), EINVAL);

    // Native eBPF BPF_PROG_TYPE_SOCKET_FILTER reading __sk_buff->len at offset 0:
    //   r0 = *(u32 *)(r1 + 0)       // skb->len (UDP hdr 8 + payload)
    //   if r0 == 12 goto drop       // 4-byte payload -> drop
    //   if r0 == 14 goto trim       // 6-byte payload -> keep 11 (8 + 3)
    //   r0 = 0xffff; exit
    // trim:
    //   r0 = 11; exit
    // drop:
    //   r0 = 0; exit
    let prog = [
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, 0, 1, 0, 0),
        BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 5, 12),
        BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 2, 14),
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0xffff),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 11),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ];
    let pfd = load_ebpf(&prog);
    t.ok(b"load ebpf", pfd >= 0, pfd);
    t.eq(b"attach ebpf", set_int(rx, SO_ATTACH_BPF, pfd as i32), 0);
    // Close prog fd: attached filter keeps its reference alive.
    close_fd(pfd as i32);

    // SO_GET_FILTER on an eBPF filter returns EACCES (Linux sk_get_filter).
    let mut qlen = 0u32;
    t.eq(
        b"get ebpf eacces",
        sys_get_filter(rx, &mut [], &mut qlen),
        EACCES,
    );

    // Verify drop (4B -> len 12), trim (6B -> len 14 -> 3B), keep (5B -> len 13).
    t.eq(b"send 4", sys_sendto(tx, b"drop", 0, &dst), 4);
    t.eq(b"send 6", sys_sendto(tx, b"trimme", 0, &dst), 6);
    t.eq(b"send 5", sys_sendto(tx, b"keep!", 0, &dst), 5);

    let mut rbuf = [0u8; 16];
    let n1 = sys_recv(rx, &mut rbuf, MSG_DONTWAIT);
    t.eq(b"ebpf trim len", n1, 3);
    t.ok(b"ebpf trim data", &rbuf[..3] == b"tri", n1);

    let n2 = sys_recv(rx, &mut rbuf, MSG_DONTWAIT);
    t.eq(b"ebpf keep len", n2, 5);
    t.ok(b"ebpf keep data", &rbuf[..5] == b"keep!", n2);

    let n3 = sys_recv(rx, &mut rbuf, MSG_DONTWAIT);
    t.eq(b"ebpf empty", n3, EAGAIN);

    // Detach eBPF filter and verify previously-dropped 4B datagram now arrives.
    t.eq(b"detach ebpf", set_int(rx, SO_DETACH_FILTER, 0), 0);
    let mut after = 0u32;
    t.eq(
        b"get after detach",
        sys_get_filter(rx, &mut [], &mut after),
        0,
    );
    t.eq(b"after detach len", i64::from(after), 0);
    t.eq(b"send 4 after", sys_sendto(tx, b"pass", 0, &dst), 4);
    let n4 = sys_recv(rx, &mut rbuf, MSG_DONTWAIT);
    t.eq(b"after recv", n4, 4);

    // PACKET_FANOUT_EBPF: steer frames to member 1 via native eBPF program.
    let lo_idx = crate::net::packet::ifindex(b"lo\0");
    if lo_idx > 0 {
        const ETH_P_TEST: u16 = 0x88b6;
        let mk_pkt = || {
            let s = sys_socket(AF_PACKET, SOCK_RAW, i32::from(ETH_P_TEST.to_be())) as i32;
            let mut sll = [0u8; 20];
            sll[0..2].copy_from_slice(&(AF_PACKET as u16).to_ne_bytes());
            sll[2..4].copy_from_slice(&ETH_P_TEST.to_be_bytes());
            sll[4..8].copy_from_slice(&lo_idx.to_ne_bytes());
            let _ = sys_bind(s, &sll);
            s
        };
        let p0 = mk_pkt();
        let p1 = mk_pkt();
        let arg = (0x4b19u32 | (PACKET_FANOUT_EBPF << 16)) as i32;
        t.eq(b"fanout join 0", set_int(p0, PACKET_FANOUT, arg), 0);
        t.eq(b"fanout join 1", set_int(p1, PACKET_FANOUT, arg), 0);

        let ret1 = [
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 1),
            BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
        ];
        let fprog = load_ebpf(&ret1);
        t.ok(b"fanout load", fprog >= 0, fprog);
        t.eq(b"fanout data", sys_fanout_prog(p0, fprog as i32), 0);
        close_fd(fprog as i32);

        // Send a raw Ethernet frame with ETH_P_TEST over lo from an outside socket.
        let snd = sys_socket(AF_PACKET, SOCK_RAW, i32::from(ETH_P_TEST.to_be())) as i32;
        let mut sll = [0u8; 20];
        sll[0..2].copy_from_slice(&(AF_PACKET as u16).to_ne_bytes());
        sll[2..4].copy_from_slice(&ETH_P_TEST.to_be_bytes());
        sll[4..8].copy_from_slice(&lo_idx.to_ne_bytes());
        sll[11] = 6;
        let mut frame = [0u8; 60];
        frame[12..14].copy_from_slice(&ETH_P_TEST.to_be_bytes());
        frame[14..18].copy_from_slice(b"EBPF");
        t.eq(b"fanout send", sys_sendto(snd, &frame, 0, &sll), 60);
        let mut fbuf = [0u8; 64];
        let r0 = sys_recv(p0, &mut fbuf, MSG_DONTWAIT);
        let r1 = sys_recv(p1, &mut fbuf, MSG_DONTWAIT);
        t.eq(b"fanout p0 none", r0, EAGAIN);
        t.eq(b"fanout p1 got", r1, 60);
        close_fd(snd);
        close_fd(p0);
        close_fd(p1);
    }

    close_fd(tx);
    close_fd(rx);
    t.done();
}

/// In a root child, uid 65534 from here on: a bit per wrong answer
fn unpriv_child() -> u64 {
    if sys_setresuid(65534, 65534, 65534) != 0 {
        return 1;
    }
    let pass = [bpf_stmt(RET_K, 0xffff)];
    let mut bad = 0;
    let tcp = sys_socket(AF_INET, SOCK_STREAM, 0) as i32;
    let r = attach_cbpf(tcp, &pass);
    if r != EPERM && !(r == 0 && host_mode()) {
        bad |= 2;
    }
    // Refused before the program is looked at
    // SAFETY: NULL and no length
    let r = unsafe { raw_setsockopt(tcp, SOL_SOCKET, SO_ATTACH_FILTER, 0, 0) };
    if r != EPERM && !(r == EINVAL && host_mode()) {
        bad |= 4;
    }
    let udp = sys_socket(AF_INET, SOCK_DGRAM, 0) as i32;
    if attach_cbpf(udp, &pass) != 0 {
        bad |= 8;
    }
    let unix = sys_socket(AF_UNIX, SOCK_STREAM, 0) as i32;
    if attach_cbpf(unix, &pass) != 0 {
        bad |= 16;
    }
    bad
}

/// SO_ATTACH_FILTER on TCP needs CAP_NET_ADMIN, other sockets do not
/// (Linux sk_setsockopt; CVE-2026-53236: a filter leaks the sequence
/// numbers; 6.8 lets anyone)
fn test_unpriv_filter() {
    let mut t = T::new(b"SOCK_FILTER_UNPRIV");
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(unpriv_child());
    }
    if t.ok(b"fork", pid > 0, pid) {
        let mut st = 0;
        sys_wait4(pid, Some(&mut st), 0, None);
        t.eq(b"wrong answers", i64::from(st), 0);
    }
    t.done();
}

pub fn run_tests() {
    test_get_filter();
    test_unpriv_filter();
    test_udp_filter();
    test_tcp_filter();
    test_unix_filter();
    test_raw_filter();
    test_ebpf_filter();
}
