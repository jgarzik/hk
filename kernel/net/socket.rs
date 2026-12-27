//! BSD socket layer (Linux net/socket.c)
//!
//! A socket is a sockfs inode (S_IFSOCK, `socket:[ino]`) whose private
//! data is the protocol socket, an `Arc<dyn ProtoOps>` (Linux struct
//! socket + proto_ops). All socket files share `SOCK_FOPS`; nothing is
//! leaked: the protocol socket lives as long as its inode, and
//! `ProtoOps::release` (last close) unregisters it from every table.
//!
//! Families register a create function (`FAMILIES`, Linux
//! net_families[]); AF_INET and AF_INET6 each dispatch on (type,
//! protocol) themselves (Linux inetsw, inetsw6) to the TCP, UDP, raw and
//! ping sockets the two families share.
//!
//! Blocking follows the file's O_NONBLOCK at every call (fcntl/FIONBIO
//! take effect immediately) plus MSG_DONTWAIT; timeouts and signal
//! rules are in `Sock::wait`.

use crate::fs::FileRef;
use crate::util::kalloc::try_arc;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::Ordering;

use crate::fs::dentry::LookupBits;
use crate::fs::file::{File, FileOps, RwFlags, flags as fflags, nowait_rw};
use crate::fs::inode::{
    Found, Iattr, Inode, InodeMode, InodeOps, InodeRef, setattr_copy, setattr_prepare,
};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::io::poll::PollTable;
use crate::net::msg::{Dst, MSG_DONTWAIT, MSG_NOSIGNAL, RecvMsg, SendMsg, Src};
use crate::net::sock::Sock;
use crate::uaccess::{UserPtr, copy_from_user, copy_to_user, get_user};
use crate::util::error::KernelError;

/// Address families (re-exported from `net::uapi`).
pub use crate::net::uapi::{AF_INET, AF_INET6, AF_MAX, AF_NETLINK, AF_PACKET, AF_UNIX, AF_UNSPEC};

/// Socket types
pub const SOCK_STREAM: i32 = 1;
pub const SOCK_DGRAM: i32 = 2;
pub const SOCK_RAW: i32 = 3;
pub const SOCK_SEQPACKET: i32 = 5;
/// Linux SOCK_MAX (SOCK_PACKET + 1)
pub const SOCK_MAX: i32 = 11;
pub const SOCK_TYPE_MASK: i32 = 0xf;
pub const SOCK_NONBLOCK: i32 = 0o4000;
pub const SOCK_CLOEXEC: i32 = 0o2000000;

/// shutdown(2) how
pub const SHUT_RD: i32 = 0;
pub const SHUT_WR: i32 = 1;
pub const SHUT_RDWR: i32 = 2;

/// A user option buffer (setsockopt)
#[derive(Clone, Copy, Debug)]
pub struct OptIn {
    pub ptr: u64,
    pub len: usize,
}

impl OptIn {
    /// int option (Linux: EINVAL if shorter than an int)
    pub fn int(&self) -> Result<i32, KernelError> {
        if self.len < 4 {
            return Err(KernelError::InvalidArgument);
        }
        get_user::<i32>(self.ptr).map_err(|_| KernelError::BadAddress)
    }

    /// The int a value of an int's size or more starts with; nothing
    /// is read of a shorter one or of none, which are zero (Linux
    /// do_ipv6_setsockopt's `val`)
    pub fn int_or_zero(&self) -> Result<i32, KernelError> {
        if self.ptr == 0 || self.len < size_of::<i32>() {
            return Ok(0);
        }
        get_user::<i32>(self.ptr).map_err(|_| KernelError::BadAddress)
    }

    /// int or (shorter) single byte option (Linux do_ip_setsockopt)
    pub fn int_or_byte(&self) -> Result<i32, KernelError> {
        match self.len {
            0 => Err(KernelError::InvalidArgument),
            1..=3 => get_user::<u8>(self.ptr)
                .map(i32::from)
                .map_err(|_| KernelError::BadAddress),
            _ => self.int(),
        }
    }

    /// The first `max` bytes
    pub fn bytes(&self, max: usize) -> Result<Vec<u8>, KernelError> {
        let n = self.len.min(max);
        let mut v = crate::util::kmem::try_vec(n, 0u8)?;
        if n > 0 {
            copy_from_user(&mut v, self.ptr, n).map_err(|_| KernelError::BadAddress)?;
        }
        Ok(v)
    }
}

/// A getsockopt result: copied out truncated to the user's length,
/// which is then set to the bytes written (Linux sk_getsockopt)
pub enum OptOut {
    Int(i32),
    Bytes(Vec<u8>),
    /// Copied only whole: a shorter buffer is ERANGE with the length
    /// needed written back (Linux SO_PEERGROUPS)
    Whole(Vec<u8>),
    /// A reserved descriptor's number, the file installed there only
    /// once the number is copied out; on a fault the descriptor is
    /// released and the file dropped (Linux SO_PEERPIDFD: fd_install,
    /// or put_unused_fd + fput)
    Fd(crate::task::fdtable::UnusedFd, crate::fs::FileRef),
}

/// Protocol operations of a socket (Linux proto_ops + the parts of
/// struct proto it calls). Defaults are the Linux sock_no_* errors.
pub trait ProtoOps: Send + Sync {
    fn as_any(&self) -> &dyn Any;
    /// Common state
    fn sk(&self) -> &Sock;
    /// Last close: unregister from all tables, wake waiters
    fn release(&self);

    fn bind(&self, _addr: &[u8]) -> Result<(), KernelError> {
        Err(KernelError::OperationNotSupported)
    }
    fn connect(&self, _addr: &[u8], _nonblock: bool) -> Result<(), KernelError> {
        Err(KernelError::OperationNotSupported)
    }
    fn listen(&self, _backlog: i32) -> Result<(), KernelError> {
        Err(KernelError::OperationNotSupported)
    }
    fn accept(&self, _nonblock: bool) -> Result<Arc<dyn ProtoOps>, KernelError> {
        Err(KernelError::OperationNotSupported)
    }
    /// Local (`peer` false) or remote address
    fn getname(&self, peer: bool) -> Result<Vec<u8>, KernelError>;
    /// Ready mask (the socket layer registers on `sk().wq`)
    fn poll(&self) -> u16;
    /// Protocol ioctl; `NotTty` falls back to the interface ioctls
    fn ioctl(&self, _cmd: u32, _arg: u64) -> Result<i64, KernelError> {
        Err(KernelError::NotTty)
    }
    fn shutdown(&self, _how: i32) -> Result<(), KernelError> {
        Err(KernelError::OperationNotSupported)
    }
    /// Options of levels other than SOL_SOCKET (and SOL_SOCKET options
    /// the protocol overrides: return `None` to use the generic code)
    fn setsockopt(&self, _level: i32, _opt: i32, _v: OptIn) -> Option<Result<(), KernelError>> {
        None
    }
    fn getsockopt(&self, _level: i32, _opt: i32) -> Option<Result<OptOut, KernelError>> {
        None
    }
    /// getsockopt with the caller's buffer `v` (its length, read as
    /// input by options such as PACKET_HDRLEN; Linux passes optval to
    /// getsockopt). Default: `getsockopt`.
    fn getsockopt_in(
        &self,
        level: i32,
        opt: i32,
        _v: OptIn,
    ) -> Option<Result<OptOut, KernelError>> {
        self.getsockopt(level, opt)
    }
    /// mmap of the socket file (Linux proto_ops->mmap; sock_no_mmap's
    /// ENODEV by default).
    fn mmap(&self, _req: &crate::fs::MmapReq) -> Result<crate::fs::MmapSpec, KernelError> {
        Err(KernelError::NoDevice)
    }
    /// `flags` includes MSG_DONTWAIT for non-blocking files
    fn sendmsg(&self, m: &mut SendMsg<'_>, flags: i32) -> Result<usize, KernelError>;
    fn recvmsg(&self, m: &mut RecvMsg<'_>, flags: i32) -> Result<usize, KernelError>;
    /// Bytes queued for reading / not yet sent (FIONREAD, SIOCOUTQ)
    fn inq(&self) -> usize {
        0
    }
    /// Join this new socket and `other` (same family and type) back to
    /// back (Linux proto_ops.socketpair; sock_no_socketpair default)
    fn socketpair(&self, _other: &dyn ProtoOps) -> Result<(), KernelError> {
        Err(KernelError::OperationNotSupported)
    }
    /// Whether EPIPE from sendmsg raises SIGPIPE (Linux: stream
    /// protocols send it; AF_UNIX datagram/seqpacket sockets do not)
    fn sigpipe(&self) -> bool {
        true
    }
    /// SO_PEEK_OFF write (Linux proto_ops.set_peek_off); None: the
    /// protocol has none, and SO_PEEK_OFF is EOPNOTSUPP both ways
    fn set_peek_off(&self, _val: i32) -> Option<Result<(), KernelError>> {
        None
    }
    /// SO_INCOMING_CPU write (Linux reuseport_update_incoming_cpu)
    fn set_incoming_cpu(&self, val: i32) {
        self.sk().set_incoming_cpu(val);
    }
    /// The protocol has a `set_peek_off` (Linux: proto_ops.set_peek_off
    /// is not NULL), so getsockopt(SO_PEEK_OFF) reads `Sock.peek_off`
    fn has_set_peek_off(&self) -> bool {
        false
    }
}

/// Inode private data: the protocol socket (Linux SOCKET_I), once it
/// has one (Linux sock->sk is NULL until sock_graft); cleared on eviction
/// so protocol sockets drop synchronously in `evict_inode`, never in an
/// RCU callback.
struct SockInode(crate::sync::Spinlock<Option<Arc<dyn ProtoOps>>>);

/// A new socket inode's permissions (Linux sock_alloc: S_IRWXUGO)
pub const SOCK_MODE: u16 = 0o777;

/// Linux sockfs_inode_ops
struct SockInodeOps;

impl InodeOps for SockInodeOps {
    fn lookup(&self, _dir: &Inode, _name: &[u8], _flags: LookupBits) -> Result<Found, KernelError> {
        Err(KernelError::OperationNotSupported)
    }

    /// Linux sockfs_setattr; the socket learns the mode, as it has no
    /// way back to its inode
    fn setattr(&self, inode: &InodeRef, attr: &Iattr) -> Result<(), KernelError> {
        setattr_prepare(inode, attr)?;
        if attr.size.is_some() {
            return Err(KernelError::OperationNotSupported);
        }
        setattr_copy(inode, attr);
        if attr.mode.is_some()
            && let Some(s) = inode_sock(inode)
        {
            let perm = inode.mode().perm();
            s.sk().mode.store(perm, Ordering::Relaxed);
        }
        Ok(())
    }

    fn evict_inode(&self, inode: &Inode) {
        let sock = inode.data::<SockInode>().and_then(|s| s.0.lock().take());
        drop(sock);
    }
}

/// The protocol socket behind a file, if it is a socket
pub fn sock_of(file: &File) -> Option<Arc<dyn ProtoOps>> {
    let inode = file.get_inode()?;
    if !inode.mode().is_socket() {
        return None;
    }
    inode_sock(&inode)
}

fn inode_sock(inode: &Inode) -> Option<Arc<dyn ProtoOps>> {
    inode.data::<SockInode>()?.0.lock().clone()
}

/// A new sockfs file without a protocol socket yet (Linux sock_alloc,
/// sock_alloc_file); dropped so, it releases nothing
pub struct NewSock {
    file: FileRef,
    inode: InodeRef,
    /// The file's owner, shared with the socket for SIGURG (Linux
    /// sk_send_sigurg reaches it through sk->sk_socket->file)
    fown: Arc<crate::io::fasync::FOwner>,
}

impl NewSock {
    pub fn alloc(nonblock: bool) -> Result<Self, KernelError> {
        let (fsuid, fsgid) = crate::task::with_current_cred(|c| (c.fsuid.raw(), c.fsgid.raw()));
        let inode = Inode::alloc(Inode::new(
            crate::fs::filesystems::anon_inodes::get_next_ino(),
            InodeMode::socket(SOCK_MODE),
            fsuid,
            fsgid,
            0,
            crate::fs::inode::current_time(),
            Some(&crate::fs::filesystems::pseudo::SOCKFS.sb()?),
            &SockInodeOps,
        ))?;
        let fown = try_arc(crate::io::fasync::FOwner::default())?;
        inode.set_data(SockInode(crate::sync::Spinlock::new(None)))?;
        // On sockfs (Linux sock_alloc_file: alloc_file_pseudo, dname
        // "socket:[ino]")
        let path = crate::fs::filesystems::pseudo::SOCKFS.path("", inode.clone())?;
        let (mnt, dentry) = path.into_parts();
        let mut flags = fflags::O_RDWR;
        if nonblock {
            flags |= fflags::O_NONBLOCK;
        }
        let file = File::try_alloc(dentry, Some(mnt), flags, &SOCK_FOPS)?;
        file.f_owner.call_once(|| fown.clone());
        Ok(Self { file, inode, fown })
    }

    /// Tie `sock` to the file, whose last close releases it (Linux
    /// sock_graft)
    pub fn graft(self, sock: Arc<dyn ProtoOps>) -> FileRef {
        sock.sk().ino.store(self.inode.ino, Ordering::Release);
        sock.sk().fown.call_once(|| self.fown);
        if let Some(i) = self.inode.data::<SockInode>() {
            *i.0.lock() = Some(sock);
        }
        self.file
    }
}

/// Wrap a protocol socket in a new sockfs file (Linux sock_alloc_file:
/// on failure the socket is released)
pub fn sock_alloc_file(sock: Arc<dyn ProtoOps>, nonblock: bool) -> Result<FileRef, KernelError> {
    match NewSock::alloc(nonblock) {
        Ok(n) => Ok(n.graft(sock)),
        Err(e) => {
            sock.release();
            Err(e)
        }
    }
}

/// Create a protocol socket (Linux __sock_create)
pub fn sock_create(
    family: i32,
    stype: i32,
    protocol: i32,
) -> Result<Arc<dyn ProtoOps>, KernelError> {
    if !(0..i32::from(AF_MAX)).contains(&family) {
        return Err(KernelError::AddressFamilyNotSupported);
    }
    if !(0..SOCK_MAX).contains(&stype) {
        return Err(KernelError::InvalidArgument);
    }
    let create = FAMILIES
        .iter()
        .find(|(f, _)| i32::from(*f) == family)
        .map(|(_, c)| c)
        .ok_or(KernelError::AddressFamilyNotSupported)?;
    create(stype, protocol)
}

type CreateFn = fn(i32, i32) -> Result<Arc<dyn ProtoOps>, KernelError>;

/// Registered address families
static FAMILIES: &[(u16, CreateFn)] = &[
    (AF_UNIX, crate::net::unix::create),
    (AF_INET, crate::net::inet::af_inet::create),
    (AF_INET6, crate::net::inet6::af_inet6::create),
    (AF_NETLINK, crate::net::netlink::create),
    (AF_PACKET, crate::net::packet::create),
];

/// File operations shared by all sockets (Linux socket_file_ops)
pub struct SockFile;
pub static SOCK_FOPS: SockFile = SockFile;

/// MSG_DONTWAIT when the file is non-blocking (checked per call)
pub fn file_nb(file: &File, flags: i32) -> i32 {
    if file.get_flags() & fflags::O_NONBLOCK != 0 {
        flags | MSG_DONTWAIT
    } else {
        flags
    }
}

/// Send with the socket-layer EPIPE rule: SIGPIPE unless MSG_NOSIGNAL
/// (Linux sock_sendmsg callers / sk_stream_error)
pub fn sock_sendmsg(
    s: &dyn ProtoOps,
    m: &mut SendMsg<'_>,
    flags: i32,
) -> Result<usize, KernelError> {
    let r = s.sendmsg(m, flags);
    if r == Err(KernelError::BrokenPipe) && flags & MSG_NOSIGNAL == 0 && s.sigpipe() {
        let _ =
            crate::signal::send_signal(&crate::task::current::current(), crate::signal::SIGPIPE);
    }
    r
}

impl FileOps for SockFile {
    fn as_any(&self) -> &dyn Any {
        self
    }

    /// recv(fd, buf, len, 0), the protocol copying straight into `to`
    /// (Linux sock_read_iter)
    fn read_iter(
        &self,
        file: &File,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        flags: RwFlags,
    ) -> Result<usize, KernelError> {
        let nb = nowait_rw(file, at, flags)?;
        let s = sock_of(file).ok_or(KernelError::NotSocket)?;
        let mut m = RecvMsg::new(Dst::iter(to), false, 0);
        let r = s.recvmsg(&mut m, if nb { MSG_DONTWAIT } else { 0 });
        m.data.restore(to);
        r
    }

    /// send(fd, buf, len, 0), SIGPIPE included, the protocol copying
    /// straight from `from` (Linux sock_write_iter)
    fn write_iter(
        &self,
        file: &File,
        from: &mut IovSource<'_>,
        at: Option<u64>,
        flags: RwFlags,
    ) -> Result<usize, KernelError> {
        let nb = nowait_rw(file, at, flags)?;
        let s = sock_of(file).ok_or(KernelError::NotSocket)?;
        let mut m = SendMsg {
            addr: None,
            data: Src::iter(from),
            control: Vec::new(),
        };
        let r = sock_sendmsg(&*s, &mut m, if nb { MSG_DONTWAIT } else { 0 });
        m.data.restore(from);
        crate::net::core::dev::netif_rx_flush_local();
        r
    }

    fn llseek(&self, _file: &File, _offset: i64, _whence: i32) -> Result<u64, KernelError> {
        Err(KernelError::IllegalSeek)
    }

    fn seekable(&self, _file: &File) -> bool {
        false
    }

    fn positional(&self, _file: &File) -> bool {
        false
    }

    fn f_mode(&self, _file: &File) -> crate::fs::FMode {
        crate::fs::FMode::CAN_POLL | crate::fs::FMode::NOWAIT
    }

    fn poll(&self, file: &File, pt: Option<&mut PollTable<'_>>) -> u16 {
        let Some(s) = sock_of(file) else {
            return crate::io::poll::POLLNVAL;
        };
        if let Some(pt) = pt {
            // SAFETY: the socket leaves its inode only when the inode
            // is evicted (`evict_inode`), which is after the file that
            // holds the inode is gone: its queue lives while the file
            // does
            unsafe { pt.poll_wait_raw(&s.sk().wq) };
        }
        s.poll()
    }

    fn ioctl(&self, file: &File, cmd: crate::fs::IoctlCmd, arg: u64) -> Result<i64, KernelError> {
        let s = sock_of(file).ok_or(KernelError::NotSocket)?;
        sock_ioctl(&*s, file, cmd.raw(), arg)
    }

    fn release(&self, file: &File) -> Result<(), KernelError> {
        if let Some(s) = sock_of(file) {
            s.release();
        }
        Ok(())
    }

    /// Linux sock_mmap: the protocol's mmap
    fn mmap(
        &self,
        file: &File,
        req: &crate::fs::MmapReq,
    ) -> Result<crate::fs::MmapSpec, KernelError> {
        sock_of(file).ok_or(KernelError::NotSocket)?.mmap(req)
    }

    /// Linux sock_fasync: the socket's list; an allocation failure is
    /// not reported (Linux ignores fasync_helper's result)
    fn fasync(&self, file: &File, fd: i32, on: bool) -> Option<Result<(), KernelError>> {
        let Some(s) = sock_of(file) else {
            return Some(Err(KernelError::InvalidArgument));
        };
        let _ = crate::io::fasync::fasync_helper(&s.sk().fasync, file, fd, on);
        Some(Ok(()))
    }
}

/// ioctl constants
pub const FIONREAD: u32 = crate::fs::ioctl::FIONREAD.raw();
pub const SIOCINQ: u32 = FIONREAD;
pub const SIOCOUTQ: u32 = 0x5411;
const FIOSETOWN: u32 = 0x8901;
const SIOCSPGRP: u32 = 0x8902;
const FIOGETOWN: u32 = 0x8903;
const SIOCGPGRP: u32 = 0x8904;
/// Linux SIOCATMARK: at the out-of-band mark
pub const SIOCATMARK: u32 = 0x8905;

/// Linux sock_ioctl: owner commands, then the protocol, then the
/// interface ioctls of the socket's namespace
fn sock_ioctl(s: &dyn ProtoOps, file: &File, cmd: u32, arg: u64) -> Result<i64, KernelError> {
    match cmd {
        FIOSETOWN | SIOCSPGRP => {
            return crate::uaccess::ioctl_write::<i32>(arg, |who| {
                crate::io::fasync::f_setown(file, who, true)
            });
        }
        FIOGETOWN | SIOCGPGRP => {
            return crate::uaccess::ioctl_read::<i32>(arg, || {
                Ok(crate::io::fasync::f_getown(file))
            });
        }
        _ => {}
    }
    match s.ioctl(cmd, arg) {
        Err(KernelError::NotTty) => {
            // Linux packet_ioctl hands the address ioctls to inet too
            let inet = s.sk().family == AF_INET || s.sk().family == AF_PACKET;
            crate::net::devioctl::ioctl(&s.sk().net, inet, cmd, arg)
        }
        r => r,
    }
}

/// Copy a getsockopt result out: `len` is the user's (validated >= 0)
/// buffer size; ints shorter than 4 bytes are truncated like Linux
pub fn put_opt(
    out: OptOut,
    val: UserPtr<u8>,
    lenp: UserPtr<u32>,
    len: i32,
) -> Result<(), KernelError> {
    let b = match out {
        OptOut::Fd(fd, file) => {
            put_opt(OptOut::Int(fd.fd().raw()), val, lenp, len)?;
            fd.install(file);
            return Ok(());
        }
        OptOut::Int(v) => v.to_ne_bytes().to_vec(),
        OptOut::Bytes(b) => b,
        OptOut::Whole(b) if b.len() > len as usize => {
            lenp.write(&(b.len() as u32))?;
            return Err(KernelError::Range);
        }
        OptOut::Whole(b) => b,
    };
    let n = (len as usize).min(b.len());
    if n > 0 {
        copy_to_user(val.addr(), &b[..n])?;
    }
    lenp.write(&(n as u32))?;
    Ok(())
}

/// Read a shutdown(2) `how` into shutdown bits (EINVAL otherwise)
pub fn shut_bits(how: i32) -> Result<u8, KernelError> {
    use crate::net::sock::{RCV_SHUTDOWN, SEND_SHUTDOWN};
    match how {
        SHUT_RD => Ok(RCV_SHUTDOWN),
        SHUT_WR => Ok(SEND_SHUTDOWN),
        SHUT_RDWR => Ok(RCV_SHUTDOWN | SEND_SHUTDOWN),
        _ => Err(KernelError::InvalidArgument),
    }
}
