//! Socket system calls (Linux net/socket.c)
//!
//! Thin entry points: resolve the descriptor (EBADF / ENOTSOCK), copy
//! arguments in with uaccess, call the protocol, copy results out. The
//! file's O_NONBLOCK is read at every call.

use crate::fs::FileRef;
use crate::util::scope::ScopeGuard;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::fs::file::File;
use crate::fs::syscall::UIO_MAXIOV;
use crate::net::core::sock::{
    SO_GET_FILTER, SOL_SOCKET, sock_get_filter, sock_getsockopt, sock_setsockopt,
};
use crate::net::msg::{
    self, Dst, Iov, MMsgHdr, MSG_CMSG_CLOEXEC, MSG_CTRUNC, MSG_DONTWAIT, MSG_ERRQUEUE, MSG_OOB,
    MSG_WAITFORONE, MsgHdr, RecvMsg, SendMsg, Src, UserMsgHdr, addr_in, addr_out,
};
use crate::net::socket::{
    NewSock, OptIn, ProtoOps, SOCK_CLOEXEC, SOCK_NONBLOCK, SOCK_TYPE_MASK, file_nb, put_opt,
    sock_alloc_file, sock_create, sock_of, sock_sendmsg,
};
use crate::task::fdtable::fget;
use crate::time::ClockId;
use crate::time::uapi::LinuxTimespec;
use crate::uaccess::{UserPtr, copy_to_user};
use crate::util::error::{KernelError, KernelResult};

/// The socket behind an already-resolved `file`: ENOTSOCK for other files
fn sock_from_file(file: &File) -> KernelResult<Arc<dyn ProtoOps>> {
    sock_of(file).ok_or(KernelError::NotSocket)
}

/// The socket behind `fd`: EBADF, or ENOTSOCK for other files
fn sockfd(fd: i32) -> KernelResult<(FileRef, Arc<dyn ProtoOps>)> {
    let file = fget(crate::task::Fd::from_raw(fd))?;
    let s = sock_from_file(&file)?;
    Ok((file, s))
}

fn fd_flags(cloexec: bool) -> u32 {
    if cloexec { crate::task::FD_CLOEXEC } else { 0 }
}

/// Install `file` in a new descriptor, close-on-exec if `cloexec`
pub fn fd_install(file: FileRef, cloexec: bool) -> KernelResult<crate::task::Fd> {
    crate::task::fdtable::fd_install(file, fd_flags(cloexec))
}

/// SOCK_NONBLOCK / SOCK_CLOEXEC of a type or accept4 flags argument
fn type_flags(f: i32) -> KernelResult<(bool, bool)> {
    if f & !(SOCK_NONBLOCK | SOCK_CLOEXEC) != 0 {
        return Err(KernelError::InvalidArgument);
    }
    Ok((f & SOCK_NONBLOCK != 0, f & SOCK_CLOEXEC != 0))
}

pub fn sys_socket(domain: i32, stype: i32, protocol: i32) -> KernelResult<crate::task::Fd> {
    let (nb, cloexec) = type_flags(stype & !SOCK_TYPE_MASK)?;
    let s = create_logged(domain, stype & SOCK_TYPE_MASK, protocol)?;
    fd_install(sock_alloc_file(s, nb)?, cloexec)
}

fn create_logged(
    domain: i32,
    stype: i32,
    protocol: i32,
) -> KernelResult<Arc<dyn crate::net::socket::ProtoOps>> {
    let r = sock_create(domain, stype, protocol);
    if matches!(
        r,
        Err(KernelError::AddressFamilyNotSupported
            | KernelError::ProtocolNotSupported
            | KernelError::SocketTypeNotSupported)
    ) {
        crate::trace::compat::sockfam(domain, stype, protocol);
    }
    r
}

/// socketpair(domain, type, protocol, sv) (Linux __sys_socketpair):
/// `sv` is checked first (EFAULT), families without pairs (AF_INET,
/// AF_NETLINK) are EOPNOTSUPP (sock_no_socketpair); both descriptors
/// are installed or neither (EMFILE)
pub fn sys_socketpair(
    domain: i32,
    stype: i32,
    protocol: i32,
    sv: UserPtr<[i32; 2]>,
) -> KernelResult<()> {
    let (nb, cloexec) = type_flags(stype & !SOCK_TYPE_MASK)?;
    sv.write(&sv.read()?)?;
    let create = || create_logged(domain, stype & SOCK_TYPE_MASK, protocol);
    let a = ScopeGuard::new_with_data(create()?, |s| s.release());
    let b = ScopeGuard::new_with_data(create()?, |s| s.release());
    a.socketpair(&**b)?;
    // Each socket stays guarded until its file owns it: a failed
    // file for `a` must still release `b`
    let fa = sock_alloc_file(a.dismiss(), nb)?;
    let fb = sock_alloc_file(b.dismiss(), nb)?;
    // Both descriptors reserved and stored before either file is
    // installed; a failure releases the reservations (Linux
    // __sys_socketpair: get_unused_fd_flags, put_user, fd_install)
    let fl = fd_flags(cloexec);
    let fd1 = crate::task::fdtable::get_unused_fd_flags(fl)?;
    let fd2 = crate::task::fdtable::get_unused_fd_flags(fl)?;
    sv.write(&[fd1.fd().raw(), fd2.fd().raw()])?;
    fd1.install(fa);
    fd2.install(fb);
    Ok(())
}

/// The address argument as bytes (empty when none), copied in (Linux
/// move_addr_to_kernel)
pub fn addr_arg(addr: UserPtr<u8>, len: u64) -> KernelResult<Vec<u8>> {
    if len > i32::MAX as u64 {
        return Err(KernelError::InvalidArgument);
    }
    Ok(addr_in(addr, len)?.unwrap_or_default())
}

pub fn sys_bind(fd: i32, addr: UserPtr<u8>, len: u64) -> KernelResult<()> {
    let (_, s) = sockfd(fd)?;
    s.bind(&addr_arg(addr, len)?)
}

/// `connect` of an already-resolved socket file to the address `a`,
/// copied in by `addr_arg` (Linux __sys_connect_file; io_uring copies
/// the address when it takes the request)
pub fn connect_file(file: &File, a: &[u8]) -> KernelResult<()> {
    let s = sock_from_file(file)?;
    let nb = file_nb(file, 0) & MSG_DONTWAIT != 0;
    let r = s.connect(a, nb);
    crate::net::core::dev::netif_rx_flush_local();
    r
}

pub fn sys_connect(fd: i32, addr: UserPtr<u8>, len: u64) -> KernelResult<()> {
    let file = fget(crate::task::Fd::from_raw(fd))?;
    connect_file(&file, &addr_arg(addr, len)?)
}

pub fn sys_listen(fd: i32, backlog: i32) -> KernelResult<()> {
    let (_, s) = sockfd(fd)?;
    s.listen(backlog)
}

pub fn sys_accept(fd: i32, addr: UserPtr<u8>, lenp: UserPtr<u32>) -> KernelResult<i32> {
    sys_accept4(fd, addr, lenp, 0)
}

/// `accept4` on an already-resolved listening socket file (supports `io_uring`
/// fixed files; Linux `__sys_accept4_file`)
pub fn accept4_file(
    file: &File,
    addr: UserPtr<u8>,
    lenp: UserPtr<u32>,
    flags: i32,
) -> KernelResult<i32> {
    let (nb_new, cloexec) = type_flags(flags)?;
    let s = sock_from_file(file)?;
    let nb = file_nb(file, 0) & MSG_DONTWAIT != 0;
    let newfd = crate::task::fdtable::get_unused_fd_flags(fd_flags(cloexec))?;
    let newsock = NewSock::alloc(nb_new)?;
    let child = s.accept(nb)?;
    let newfile = newsock.graft(child.clone());
    if !addr.is_null() {
        let a = child
            .getname(true)
            .map_err(|_| KernelError::ConnectionAborted)?;
        addr_out(addr, lenp, &a)?;
    }
    Ok(newfd.install(newfile).raw())
}

/// accept4(fd, addr, addrlen, flags) (Linux __sys_accept4_file: the
/// descriptor first, so the limit costs no connection; do_accept: the
/// file next, so neither does a lack of memory for it; a
/// fault copying the peer address drops the new connection and returns
/// EFAULT)
pub fn sys_accept4(
    fd: i32,
    addr: UserPtr<u8>,
    lenp: UserPtr<u32>,
    flags: i32,
) -> KernelResult<i32> {
    let file = fget(crate::task::Fd::from_raw(fd))?;
    accept4_file(&file, addr, lenp, flags)
}

pub fn sys_getsockname(fd: i32, addr: UserPtr<u8>, lenp: UserPtr<u32>) -> KernelResult<()> {
    getname(fd, addr, lenp, false)
}

pub fn sys_getpeername(fd: i32, addr: UserPtr<u8>, lenp: UserPtr<u32>) -> KernelResult<()> {
    getname(fd, addr, lenp, true)
}

fn getname(fd: i32, addr: UserPtr<u8>, lenp: UserPtr<u32>, peer: bool) -> KernelResult<()> {
    let (_, s) = sockfd(fd)?;
    addr_out(addr, lenp, &s.getname(peer)?)
}

/// `shutdown` on an already-resolved socket file (supports `io_uring` fixed files)
pub fn shutdown_file(file: &File, how: i32) -> KernelResult<()> {
    let s = sock_from_file(file)?;
    let r = s.shutdown(how);
    crate::net::core::dev::netif_rx_flush_local();
    r
}

pub fn sys_shutdown(fd: i32, how: i32) -> KernelResult<()> {
    let file = fget(crate::task::Fd::from_raw(fd))?;
    shutdown_file(&file, how)
}

pub fn sys_setsockopt(
    fd: i32,
    level: i32,
    opt: i32,
    val: UserPtr<u8>,
    len: i32,
) -> KernelResult<()> {
    if len < 0 {
        return Err(KernelError::InvalidArgument);
    }
    let (_, s) = sockfd(fd)?;
    let v = OptIn {
        ptr: val.addr(),
        len: len as usize,
    };
    let r = match s.setsockopt(level, opt, v) {
        Some(r) => r,
        None if level == SOL_SOCKET => sock_setsockopt(&*s, opt, v),
        None => Err(KernelError::NoProtocolOption),
    };
    if matches!(
        r,
        Err(KernelError::NoProtocolOption | KernelError::OperationNotSupported)
    ) {
        crate::trace::compat::sockopt(true, level, opt);
    }
    // An option may send what was held back (UDP_CORK, TCP_CORK,
    // TCP_NODELAY): Linux delivers it over lo as release_sock ends
    crate::net::core::dev::netif_rx_flush_local();
    r
}

pub fn sys_getsockopt(
    fd: i32,
    level: i32,
    opt: i32,
    val: UserPtr<u8>,
    lenp: UserPtr<u32>,
) -> KernelResult<()> {
    let (_, s) = sockfd(fd)?;
    let len = lenp.read()? as i32;
    if len < 0 {
        return Err(KernelError::InvalidArgument);
    }
    if level == SOL_SOCKET && opt == SO_GET_FILTER {
        let n = sock_get_filter(&*s, val, len as usize)?;
        lenp.write(&(n as u32))?;
        return Ok(());
    }
    let v = OptIn {
        ptr: val.addr(),
        len: len as usize,
    };
    let res = match s.getsockopt(level, opt, v) {
        Some(r) => r,
        None if level == SOL_SOCKET => sock_getsockopt(&*s, opt),
        None => Err(KernelError::NoProtocolOption),
    };
    let out = match res {
        Ok(out) => out,
        Err(e) => {
            if matches!(
                e,
                KernelError::NoProtocolOption | KernelError::OperationNotSupported
            ) {
                crate::trace::compat::sockopt(false, level, opt);
            }
            return Err(e);
        }
    };
    put_opt(out, val, lenp, len)
}

/// `sendto` on an already-resolved socket file (supports `io_uring` fixed files)
pub fn sendto_file(
    file: &File,
    buf: UserPtr<u8>,
    len: u64,
    flags: i32,
    addr: UserPtr<u8>,
    alen: u64,
) -> KernelResult<usize> {
    let s = sock_from_file(file)?;
    let iov = Iov::single(buf.addr(), len)?;
    let addr = addr_in(addr, alen)?;
    let mut m = SendMsg {
        addr: addr.as_deref(),
        data: Src::User(&iov),
        control: Vec::new(),
    };
    let r = sock_sendmsg(&*s, &mut m, file_nb(file, flags));
    crate::net::core::dev::netif_rx_flush_local();
    r
}

pub fn sys_sendto(
    fd: i32,
    buf: UserPtr<u8>,
    len: u64,
    flags: i32,
    addr: UserPtr<u8>,
    alen: u64,
) -> KernelResult<usize> {
    let file = fget(crate::task::Fd::from_raw(fd))?;
    sendto_file(&file, buf, len, flags, addr, alen)
}

/// `recvfrom` on an already-resolved socket file (supports `io_uring` fixed files)
pub fn recvfrom_file(
    file: &File,
    buf: UserPtr<u8>,
    len: u64,
    flags: i32,
    addr: UserPtr<u8>,
    lenp: UserPtr<u32>,
) -> KernelResult<usize> {
    let s = sock_from_file(file)?;
    let iov = Iov::single(buf.addr(), len)?;
    let mut m = RecvMsg::new(Dst::User(&iov), !addr.is_null(), 0);
    let n = s.recvmsg(&mut m, file_nb(file, flags))?;
    if !addr.is_null() {
        addr_out(addr, lenp, m.name.as_deref().unwrap_or(&[]))?;
    }
    Ok(n)
}

pub fn sys_recvfrom(
    fd: i32,
    buf: UserPtr<u8>,
    len: u64,
    flags: i32,
    addr: UserPtr<u8>,
    lenp: UserPtr<u32>,
) -> KernelResult<usize> {
    let file = fget(crate::task::Fd::from_raw(fd))?;
    recvfrom_file(&file, buf, len, flags, addr, lenp)
}

/// A user msghdr copied in with its iovec array and, for a send, its
/// destination address (Linux sendmsg_copy_msghdr,
/// recvmsg_copy_msghdr): what no longer depends on the caller's
/// memory. The data, a send's control data and a receive's name and
/// control buffers stay in user memory until the message moves.
pub struct KMsg {
    h: MsgHdr,
    iov: Iov,
    addr: Option<Vec<u8>>,
}

impl KMsg {
    /// The header of a message to send
    pub fn send(msg: UserPtr<UserMsgHdr>) -> KernelResult<Self> {
        let h = MsgHdr::read(msg)?;
        let iov = h.iov()?;
        let addr = h.addr()?;
        Ok(Self { h, iov, addr })
    }

    /// The header of a message to receive
    pub fn recv(msg: UserPtr<UserMsgHdr>) -> KernelResult<Self> {
        let h = MsgHdr::read(msg)?;
        let iov = h.iov()?;
        Ok(Self { h, iov, addr: None })
    }

    /// The header of a buffer-select receive (Linux `io_recvmsg_copy_hdr`
    /// with `IOSQE_BUFFER_SELECT`: reads msghdr only, skips iov import)
    pub fn recv_buf_select(msg: UserPtr<UserMsgHdr>) -> KernelResult<Self> {
        let h = MsgHdr::read(msg)?;
        Ok(Self {
            h,
            iov: Iov::default(),
            addr: None,
        })
    }
}

/// One sendmsg on an already resolved socket
fn sendmsg_one(file: &File, s: &dyn ProtoOps, k: &KMsg, flags: i32) -> KernelResult<usize> {
    let mut m = SendMsg {
        addr: k.addr.as_deref(),
        data: Src::User(&k.iov),
        control: k.h.control_in()?,
    };
    let r = sock_sendmsg(s, &mut m, file_nb(file, flags));
    crate::net::core::dev::netif_rx_flush_local();
    r
}

/// `sendmsg` of a header already copied in, on an already-resolved
/// socket file (io_uring: Linux __sys_sendmsg_sock)
pub fn sendmsg_file(file: &File, k: &KMsg, flags: i32) -> KernelResult<usize> {
    let s = sock_from_file(file)?;
    sendmsg_one(file, &*s, k, flags)
}

pub fn sys_sendmsg(fd: i32, msg: UserPtr<UserMsgHdr>, flags: i32) -> KernelResult<usize> {
    let file = fget(crate::task::Fd::from_raw(fd))?;
    let s = sock_from_file(&file)?;
    let k = KMsg::send(msg)?;
    sendmsg_one(&file, &*s, &k, flags)
}

/// One recvmsg; writes msg_namelen (with a name buffer, as Linux
/// move_addr_to_user), msg_controllen and msg_flags back. The bytes
/// received and those flags
fn recvmsg_one(
    file: &File,
    s: &dyn ProtoOps,
    k: &KMsg,
    msg: UserPtr<UserMsgHdr>,
    flags: i32,
) -> KernelResult<(usize, i32)> {
    let h = k.h;
    let mut m = RecvMsg::new(Dst::User(&k.iov), !h.name.is_null(), h.controllen);
    m.flags = flags & MSG_CMSG_CLOEXEC;
    let n = s.recvmsg(&mut m, file_nb(file, flags))?;
    // The control data first, its files installed once it is out
    // (Linux put_cmsg and fd_install during sock_recvmsg), then the
    // address (move_addr_to_user)
    if !m.cmsg.buf.is_empty() {
        copy_to_user(h.control.addr(), &m.cmsg.buf)?;
    }
    m.cmsg.install_fds();
    let namelen = if h.name.is_null() {
        None
    } else {
        let a = m.name.as_deref().unwrap_or(&[]);
        let k = (h.namelen as usize).min(a.len());
        copy_to_user(h.name.addr(), &a[..k])?;
        Some(a.len() as u32)
    };
    let mut fl = m.flags;
    if m.cmsg.trunc {
        fl |= MSG_CTRUNC;
    }
    msg::msghdr_out(msg, namelen, m.cmsg.buf.len(), fl)?;
    Ok((n, fl))
}

/// `recvmsg` with a header already copied in, on an already-resolved
/// socket file; the lengths and flags go back to `msg` (io_uring: Linux
/// __sys_recvmsg_sock)
pub fn recvmsg_file(
    file: &File,
    k: &KMsg,
    msg: UserPtr<UserMsgHdr>,
    flags: i32,
) -> KernelResult<usize> {
    let s = sock_from_file(file)?;
    recvmsg_one(file, &*s, k, msg, flags).map(|(n, _)| n)
}

pub fn sys_recvmsg(fd: i32, msg: UserPtr<UserMsgHdr>, flags: i32) -> KernelResult<usize> {
    let file = fget(crate::task::Fd::from_raw(fd))?;
    let s = sock_from_file(&file)?;
    let k = KMsg::recv(msg)?;
    recvmsg_one(&file, &*s, &k, msg, flags).map(|(n, _)| n)
}

/// sendmmsg(fd, msgvec, vlen, flags): the count sent, or the first
/// error if none was (vlen clamped to UIO_MAXIOV like Linux)
pub fn sys_sendmmsg(fd: i32, vec: UserPtr<MMsgHdr>, vlen: u32, flags: i32) -> KernelResult<usize> {
    let (file, s) = sockfd(fd)?;
    let mut n = 0;
    for i in 0..(vlen as usize).min(UIO_MAXIOV) {
        let at = MMsgHdr::at(vec, i);
        let r = KMsg::send(MMsgHdr::hdr(at))
            .and_then(|k| sendmsg_one(&file, &*s, &k, flags))
            .and_then(|k| MMsgHdr::set_len(at, k as u32));
        match r {
            Ok(()) => n += 1,
            Err(e) if n == 0 => return Err(e),
            Err(_) => break,
        }
    }
    Ok(n)
}

/// recvmmsg(fd, msgvec, vlen, flags, timeout): the time left is written
/// back after a message came (Linux __sys_recvmmsg)
pub fn sys_recvmmsg(
    fd: i32,
    vec: UserPtr<MMsgHdr>,
    vlen: u32,
    flags: i32,
    timeout: UserPtr<LinuxTimespec>,
) -> KernelResult<usize> {
    let deadline = mmsg_deadline(timeout)?;
    let (n, left) = do_recvmmsg(fd, vec, vlen, flags, deadline)?;
    if n > 0
        && let Some(left) = left
    {
        timeout.write(&LinuxTimespec::from_ns(left))?;
    }
    Ok(n)
}

/// Linux do_recvmmsg: MSG_WAITFORONE makes all but the first
/// non-blocking; the timeout is checked after each datagram, and
/// out-of-band data ends it. The datagrams and the time left
fn do_recvmmsg(
    fd: i32,
    vec: UserPtr<MMsgHdr>,
    vlen: u32,
    mut flags: i32,
    deadline: Option<u64>,
) -> KernelResult<(usize, Option<u64>)> {
    let (file, s) = sockfd(fd)?;
    if flags & MSG_ERRQUEUE == 0
        && let Some(e) = s.sk().take_err()
    {
        return Err(e);
    }
    let mut left = None;
    let mut n = 0;
    while n < vlen as usize {
        let at = MMsgHdr::at(vec, n);
        let hdr = MMsgHdr::hdr(at);
        let one = |k: KMsg| recvmsg_one(&file, &*s, &k, hdr, flags & !MSG_WAITFORONE);
        let r = KMsg::recv(hdr).and_then(one).and_then(|(k, fl)| {
            MMsgHdr::set_len(at, k as u32)?;
            Ok(fl)
        });
        let fl = match r {
            Ok(fl) => fl,
            Err(e) if n == 0 => return Err(e),
            Err(e) => {
                mmsg_err(s.sk(), e);
                break;
            }
        };
        n += 1;
        if flags & MSG_WAITFORONE != 0 {
            flags |= MSG_DONTWAIT;
        }
        if let Some(d) = deadline {
            let l = d.saturating_sub(crate::time::monotonic_ns());
            left = Some(l);
            if l == 0 {
                break;
            }
        }
        if fl & MSG_OOB != 0 {
            break;
        }
        crate::task::sched::cond_resched();
    }
    Ok((n, left))
}

/// An error after a message came: the next call or SO_ERROR reports it
/// (Linux do_recvmmsg), but for a signal's, which is delivered now
fn mmsg_err(sk: &crate::net::core::sock::Sock, e: KernelError) {
    if !matches!(
        e,
        KernelError::WouldBlock | KernelError::RestartSys | KernelError::Interrupted
    ) {
        sk.store_err(e as u32);
    }
}

/// CLOCK_MONOTONIC deadline of a recvmmsg timeout
fn mmsg_deadline(ts: UserPtr<LinuxTimespec>) -> KernelResult<Option<u64>> {
    LinuxTimespec::read_user_opt(ts)?
        .map(|t| t.to_rel_deadline(ClockId::Monotonic))
        .transpose()
}
