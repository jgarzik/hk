//! BSD socket layer (Linux net/socket.c, net/core/sock.c sk_setsockopt)
//!
//! A socket is a sockfs inode (S_IFSOCK, `socket:[ino]`) whose private
//! data is the protocol socket, an `Arc<dyn ProtoOps>` (Linux struct
//! socket + proto_ops). All socket files share `SOCK_FOPS`; nothing is
//! leaked: the protocol socket lives as long as its inode, and
//! `ProtoOps::release` (last close) unregisters it from every table.
//!
//! Families register a create function (`FAMILIES`, Linux
//! net_families[]); AF_INET dispatches on (type, protocol) itself (Linux
//! inetsw), so AF_INET6 can reuse the TCP/UDP cores later.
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

use crate::fs::file::{File, FileOps, RwFlags, flags as fflags, nowait_rw};
use crate::fs::inode::{
    AsAny, Inode, InodeData, InodeMode, InodeOps, InodeRef, setattr_copy_times,
};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::io::poll::PollTable;
use crate::net::msg::{Dst, MSG_DONTWAIT, MSG_NOSIGNAL, RecvMsg, SendMsg, Src};
use crate::net::sock::{Sock, TIMEO_FOREVER, sf};
use crate::time::Timespec;
use crate::uaccess::{UserPtr, copy_from_user, copy_to_user, get_user};
use crate::util::error::KernelError;

/// Address families
pub const AF_UNSPEC: u16 = 0;
pub const AF_UNIX: u16 = 1;
pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;
pub const AF_NETLINK: u16 = 16;
pub const AF_PACKET: u16 = 17;
/// Linux AF_MAX / NPROTO
pub const AF_MAX: i32 = 46;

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
        let mut v = alloc::vec![0u8; n];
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
    /// ENODEV by default); its pages are inserted by `map_page`
    fn mmap(&self) -> Result<(), KernelError> {
        Err(KernelError::NoDevice)
    }
    /// May a mapping start at byte `off` (Linux: vm_pgoff checked by
    /// proto_ops->mmap)? Default: any offset.
    fn mmap_offset(&self, _off: u64) -> Result<(), KernelError> {
        Ok(())
    }
    /// A mapping of `len` bytes is about to be linked (`FileOps::mmap_hold`)
    fn mmap_hold(&self, _len: u64) -> Result<Option<crate::mm::vma::VmHold>, KernelError> {
        Ok(None)
    }
    /// Page `idx` of a mapping (`FileOps::map_page`)
    ///
    /// # Safety
    /// As `FileOps::map_page`: the caller maps the page with the
    /// reference taken here and drops it with the mapping; the
    /// implementor returns a RAM frame that stays allocated while the
    /// reference is held and holds only what user space may access.
    unsafe fn map_page(&self, _idx: u64) -> Option<u64> {
        None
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
/// has one (Linux sock->sk is NULL until sock_graft)
struct SockInode(spin::Once<Arc<dyn ProtoOps>>);

impl AsAny for SockInode {
    fn as_any(&self) -> &dyn Any {
        self
    }
}
impl InodeData for SockInode {}

/// A new socket inode's permissions (Linux sock_alloc: S_IRWXUGO)
pub const SOCK_MODE: u16 = 0o777;

/// Linux sockfs_inode_ops
struct SockInodeOps;

impl InodeOps for SockInodeOps {
    fn lookup(&self, _dir: &Inode, _name: &[u8]) -> Result<InodeRef, KernelError> {
        Err(KernelError::OperationNotSupported)
    }

    /// Linux sockfs_setattr; the socket learns the mode, as it has no
    /// way back to its inode
    fn setattr(
        &self,
        inode: &Inode,
        atime: Option<Timespec>,
        mtime: Option<Timespec>,
        ctime: Option<Timespec>,
    ) {
        setattr_copy_times(inode, atime, mtime, ctime);
        if let Some(s) = inode_sock(inode) {
            let perm = inode.mode().perm();
            s.sk().mode.store(perm, Ordering::Relaxed);
        }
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
    let p = inode.get_private()?;
    p.as_any().downcast_ref::<SockInode>()?.0.get().cloned()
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
        let cred = crate::task::current_cred();
        let inode = Inode::alloc(Inode::new(
            crate::fs::anon_inodes::get_next_ino(),
            InodeMode::socket(SOCK_MODE),
            cred.fsuid,
            cred.fsgid,
            0,
            crate::time::TIMEKEEPER.current_time(),
            Some(&crate::fs::pseudo::SOCKFS.sb()?),
            &SockInodeOps,
        ))?;
        let fown = try_arc(crate::io::fasync::FOwner::default())?;
        inode.set_private(try_arc(SockInode(spin::Once::new()))?);
        // On sockfs (Linux sock_alloc_file: alloc_file_pseudo, dname
        // "socket:[ino]")
        let path = crate::fs::pseudo::SOCKFS.path("", inode.clone())?;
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
        if let Some(p) = self.inode.get_private()
            && let Some(i) = p.as_any().downcast_ref::<SockInode>()
        {
            i.0.call_once(|| sock);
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
    if !(0..AF_MAX).contains(&family) {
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

/// Registered families (AF_INET6 joins with IPv6; until then socket()
/// is EAFNOSUPPORT for it)
static FAMILIES: &[(u16, CreateFn)] = &[
    (AF_UNIX, crate::net::unix::create),
    (AF_INET, crate::net::af_inet::create),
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
        let _ = crate::signal::send_signal(&crate::task::percpu::current(), crate::signal::SIGPIPE);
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
        crate::net::dev::netif_rx_flush_local();
        r
    }

    fn llseek(&self, _file: &File, _offset: i64, _whence: i32) -> Result<u64, KernelError> {
        Err(KernelError::IllegalSeek)
    }

    fn poll(&self, file: &File, pt: Option<&mut PollTable<'_>>) -> u16 {
        let Some(s) = sock_of(file) else {
            return crate::io::poll::POLLNVAL;
        };
        if let Some(pt) = pt {
            pt.poll_wait(&s.sk().wq);
        }
        s.poll()
    }

    fn ioctl(&self, file: &File, cmd: u32, arg: u64) -> Result<i64, KernelError> {
        let s = sock_of(file).ok_or(KernelError::NotSocket)?;
        sock_ioctl(&*s, file, cmd, arg)
    }

    fn release(&self, file: &File) -> Result<(), KernelError> {
        if let Some(s) = sock_of(file) {
            s.release();
        }
        Ok(())
    }

    /// Linux sock_mmap: the protocol's mmap
    fn mmap(&self, file: &File, _shared: bool) -> Result<(), KernelError> {
        sock_of(file).ok_or(KernelError::NotSocket)?.mmap()
    }

    fn mmap_offset(&self, file: &File, off: u64) -> Result<(), KernelError> {
        sock_of(file)
            .ok_or(KernelError::NotSocket)?
            .mmap_offset(off)
    }

    fn mmap_hold(
        &self,
        file: &File,
        len: u64,
    ) -> Result<Option<crate::mm::vma::VmHold>, KernelError> {
        match sock_of(file) {
            Some(s) => s.mmap_hold(len),
            None => Ok(None),
        }
    }

    fn maps_driver_pages(&self, file: &File) -> bool {
        sock_of(file).is_some_and(|s| s.mmap().is_ok())
    }

    // SAFETY: the protocol's `map_page` has the same contract
    unsafe fn map_page(
        &self,
        file: &File,
        _off: u64,
        idx: u64,
    ) -> Option<Result<u64, KernelError>> {
        let s = sock_of(file)?;
        // SAFETY: the caller's obligations are passed on unchanged
        unsafe { s.map_page(idx) }.map(Ok)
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
pub const FIONREAD: u32 = 0x541B;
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

// ============================================================================
// SOL_SOCKET options (Linux sk_setsockopt / sk_getsockopt)
// ============================================================================

pub const SOL_SOCKET: i32 = 1;
pub const SO_DEBUG: i32 = 1;
pub const SO_REUSEADDR: i32 = 2;
pub const SO_TYPE: i32 = 3;
pub const SO_ERROR: i32 = 4;
pub const SO_DONTROUTE: i32 = 5;
pub const SO_BROADCAST: i32 = 6;
pub const SO_SNDBUF: i32 = 7;
pub const SO_RCVBUF: i32 = 8;
pub const SO_KEEPALIVE: i32 = 9;
pub const SO_OOBINLINE: i32 = 10;
pub const SO_NO_CHECK: i32 = 11;
pub const SO_PRIORITY: i32 = 12;
pub const SO_LINGER: i32 = 13;
pub const SO_REUSEPORT: i32 = 15;
pub const SO_PASSCRED: i32 = 16;
pub const SO_PEERCRED: i32 = 17;
pub const SO_RCVLOWAT: i32 = 18;
pub const SO_SNDLOWAT: i32 = 19;
pub const SO_RCVTIMEO_OLD: i32 = 20;
pub const SO_SNDTIMEO_OLD: i32 = 21;
pub const SO_BINDTODEVICE: i32 = 25;
pub const SO_ATTACH_FILTER: i32 = 26;
pub const SO_GET_FILTER: i32 = SO_ATTACH_FILTER;
pub const SO_DETACH_FILTER: i32 = 27;
pub const SO_DETACH_BPF: i32 = SO_DETACH_FILTER;
pub const SO_INCOMING_CPU: i32 = 49;
pub const SO_ATTACH_BPF: i32 = 50;
pub const SO_TIMESTAMP_OLD: i32 = 29;
pub const SO_ACCEPTCONN: i32 = 30;
pub const SO_SNDBUFFORCE: i32 = 32;
pub const SO_RCVBUFFORCE: i32 = 33;
pub const SO_PASSSEC: i32 = 34;
pub const SO_TIMESTAMPNS_OLD: i32 = 35;
pub const SO_MARK: i32 = 36;
pub const SO_PROTOCOL: i32 = 38;
pub const SO_DOMAIN: i32 = 39;
pub const SO_RXQ_OVFL: i32 = 40;
pub const SO_PEEK_OFF: i32 = 42;
pub const SO_LOCK_FILTER: i32 = 44;
pub const SO_COOKIE: i32 = 57;
pub const SO_PEERGROUPS: i32 = 59;
pub const SO_PASSPIDFD: i32 = 76;
const SO_PASSRIGHTS: i32 = 83;
pub const SO_INQ: i32 = 84;
pub const SO_RIGHTS_NOTRUNC: i32 = 85;
pub const SO_PEERPIDFD: i32 = 77;
pub const SO_BINDTOIFINDEX: i32 = 62;
pub const SO_RCVTIMEO_NEW: i32 = 66;
pub const SO_SNDTIMEO_NEW: i32 = 67;

/// Boolean SOL_SOCKET options and their flag
fn bool_opt(opt: i32) -> Option<u32> {
    Some(match opt {
        SO_REUSEADDR => sf::REUSEADDR,
        SO_KEEPALIVE => sf::KEEPALIVE,
        SO_BROADCAST => sf::BROADCAST,
        SO_DONTROUTE => sf::DONTROUTE,
        SO_OOBINLINE => sf::OOBINLINE,
        SO_TIMESTAMP_OLD => sf::TIMESTAMP,
        SO_TIMESTAMPNS_OLD => sf::TIMESTAMPNS,
        SO_PASSCRED => sf::PASSCRED,
        SO_RXQ_OVFL => sf::RXQ_OVFL,
        SO_NO_CHECK => sf::NO_CHECK,
        SO_PASSSEC => sf::PASSSEC,
        _ => return None,
    })
}

/// An option only AF_UNIX takes (Linux sk_is_unix): EOPNOTSUPP on
/// others
fn unix_only(family: u16) -> Result<(), KernelError> {
    if family == AF_UNIX {
        Ok(())
    } else {
        Err(KernelError::OperationNotSupported)
    }
}

fn cap(c: u32) -> bool {
    crate::task::capable(c)
}

/// Linux sk_is_tcp
fn sk_is_tcp(sk: &Sock) -> bool {
    matches!(sk.family, AF_INET | AF_INET6)
        && sk.stype == SOCK_STREAM
        && sk.protocol == crate::net::af_inet::IPPROTO_TCP
}

/// SO_PRIORITY `val`: TC_PRIO_BESTEFFORT..=TC_PRIO_INTERACTIVE for
/// anyone, others with CAP_NET_RAW or CAP_NET_ADMIN (Linux
/// sk_set_prio_allowed)
pub fn prio_allowed(val: i32) -> bool {
    (0..=6).contains(&val) || mark_allowed()
}

/// SO_MARK needs CAP_NET_RAW or CAP_NET_ADMIN
pub fn mark_allowed() -> bool {
    cap(crate::task::CAP_NET_RAW) || cap(crate::task::CAP_NET_ADMIN)
}

/// setsockopt(SOL_SOCKET)
pub fn sock_setsockopt(s: &dyn ProtoOps, opt: i32, v: OptIn) -> Result<(), KernelError> {
    let sk = s.sk();
    if opt == SO_BINDTODEVICE {
        return bindtodevice(sk, v);
    }
    if opt == SO_ATTACH_FILTER {
        // A filter would tell a TCP socket's owner the sequence numbers
        if sk_is_tcp(sk) && !cap(crate::task::CAP_NET_ADMIN) {
            return Err(KernelError::NotPermitted);
        }
        let locked = sk.flag(sf::FILTER_LOCKED);
        let f = try_arc(crate::net::filter::read_fprog(v, locked)?)?;
        let old = {
            let mut slot = sk.filter.write();
            if sk.flag(sf::FILTER_LOCKED) {
                drop(slot);
                drop(f);
                return Err(KernelError::NotPermitted);
            }
            slot.replace(f)
        };
        drop(old);
        return Ok(());
    }
    if opt == SO_DETACH_FILTER {
        let _ = v.int()?;
        let old = {
            let mut slot = sk.filter.write();
            if sk.flag(sf::FILTER_LOCKED) {
                return Err(KernelError::NotPermitted);
            }
            slot.take()
        };
        if old.is_none() {
            return Err(KernelError::NotFound);
        }
        drop(old);
        return Ok(());
    }
    let val = v.int()?;
    match opt {
        SO_ATTACH_BPF => {
            if v.len != 4 {
                return Err(KernelError::InvalidArgument);
            }
            if sk.flag(sf::FILTER_LOCKED) {
                return Err(KernelError::NotPermitted);
            }
            let (prog, prog_type) = crate::bpf::fd::get_bpf_prog_info_from_fd(val)?;
            if prog_type != crate::bpf::syscall::BPF_PROG_TYPE_SOCKET_FILTER {
                return Err(KernelError::InvalidArgument);
            }
            let f = try_arc(crate::net::filter::Filter::from_ebpf(prog))?;
            let old = {
                let mut slot = sk.filter.write();
                if sk.flag(sf::FILTER_LOCKED) {
                    drop(slot);
                    drop(f);
                    return Err(KernelError::NotPermitted);
                }
                slot.replace(f)
            };
            drop(old);
        }
        SO_LOCK_FILTER => {
            if val == 0 && sk.flag(sf::FILTER_LOCKED) {
                return Err(KernelError::NotPermitted);
            }
            sk.set_flag(sf::FILTER_LOCKED, val != 0);
        }
        SO_DEBUG => {
            if val != 0 && !cap(crate::task::CAP_NET_ADMIN) {
                return Err(KernelError::PermissionDenied);
            }
            sk.set_flag(sf::DEBUG, val != 0);
        }
        SO_REUSEPORT => {
            if val != 0 && sk.family != AF_INET && sk.family != AF_INET6 {
                return Err(KernelError::OperationNotSupported);
            }
            sk.set_flag(sf::REUSEPORT, val != 0);
        }
        SO_SNDBUF | SO_SNDBUFFORCE | SO_RCVBUF | SO_RCVBUFFORCE => {
            let force = opt == SO_SNDBUFFORCE || opt == SO_RCVBUFFORCE;
            if force && !cap(crate::task::CAP_NET_ADMIN) {
                return Err(KernelError::NotPermitted);
            }
            if opt == SO_SNDBUF || opt == SO_SNDBUFFORCE {
                sk.set_sndbuf(val, force);
            } else {
                sk.set_rcvbuf(val, force);
            }
        }
        SO_PRIORITY => {
            if !prio_allowed(val) {
                return Err(KernelError::NotPermitted);
            }
            sk.priority.store(val as u32, Ordering::Release);
        }
        SO_LINGER => {
            if v.len < 8 {
                return Err(KernelError::InvalidArgument);
            }
            let secs = get_user::<i32>(v.ptr + 4).map_err(|_| KernelError::BadAddress)?;
            sk.set_linger(val != 0, secs);
        }
        SO_RCVLOWAT => sk.set_rcvlowat(val),
        SO_RCVTIMEO_OLD | SO_RCVTIMEO_NEW | SO_SNDTIMEO_OLD | SO_SNDTIMEO_NEW => {
            let rcv = opt == SO_RCVTIMEO_OLD || opt == SO_RCVTIMEO_NEW;
            sk.set_timeo(rcv, read_timeval(v)?);
        }
        SO_MARK => {
            if !mark_allowed() {
                return Err(KernelError::NotPermitted);
            }
            sk.mark.store(val as u32, Ordering::Release);
        }
        SO_INCOMING_CPU => s.set_incoming_cpu(val),
        SO_BINDTOIFINDEX => bind_ifindex(sk, val)?,
        SO_PASSPIDFD => {
            unix_only(sk.family)?;
            sk.set_flag(sf::PASSPIDFD, val != 0);
        }
        SO_PASSRIGHTS => {
            unix_only(sk.family)?;
            sk.set_flag(sf::NO_RIGHTS, val == 0);
        }
        // Linux sock_setsockopt: the protocol's set_peek_off
        SO_PEEK_OFF => {
            return s
                .set_peek_off(val)
                .unwrap_or(Err(KernelError::OperationNotSupported));
        }
        // One state in two units (Linux sock_set_timestamp); switching
        // either off ends both
        SO_TIMESTAMP_OLD | SO_TIMESTAMPNS_OLD => {
            let ns = opt == SO_TIMESTAMPNS_OLD;
            sk.set_flag(sf::TIMESTAMPNS, val != 0 && ns);
            sk.set_flag(sf::TIMESTAMP, val != 0 && !ns);
        }
        o => {
            let f = bool_opt(o).ok_or(KernelError::NoProtocolOption)?;
            sk.set_flag(f, val != 0);
        }
    }
    Ok(())
}

/// struct timeval of SO_RCVTIMEO/SO_SNDTIMEO -> ns (Linux
/// sock_set_timeout: EDOM for bad usec, negative = 0, zero = forever)
fn read_timeval(v: OptIn) -> Result<u64, KernelError> {
    if v.len < 16 {
        return Err(KernelError::InvalidArgument);
    }
    let sec = get_user::<i64>(v.ptr).map_err(|_| KernelError::BadAddress)?;
    let usec = get_user::<i64>(v.ptr + 8).map_err(|_| KernelError::BadAddress)?;
    if !(0..1_000_000).contains(&usec) {
        return Err(KernelError::MathDomain);
    }
    if sec < 0 {
        return Ok(0);
    }
    if sec == 0 && usec == 0 {
        return Ok(TIMEO_FOREVER);
    }
    Ok((sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(usec as u64 * 1000)
        .min(TIMEO_FOREVER - 1))
}

fn timeval_bytes(ns: u64) -> Vec<u8> {
    let (sec, usec) = if ns == TIMEO_FOREVER {
        (0, 0)
    } else {
        (
            (ns / 1_000_000_000) as i64,
            ((ns % 1_000_000_000) / 1000) as i64,
        )
    };
    let mut b = Vec::with_capacity(16);
    b.extend_from_slice(&sec.to_ne_bytes());
    b.extend_from_slice(&usec.to_ne_bytes());
    b
}

/// SO_BINDTODEVICE: interface name; empty unbinds; changing an existing
/// binding needs CAP_NET_RAW (Linux sock_bindtoindex_locked)
fn bindtodevice(sk: &Sock, v: OptIn) -> Result<(), KernelError> {
    let b = v.bytes(crate::net::inet::ifaddr::IFNAMSIZ - 1)?;
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    let name = core::str::from_utf8(&b[..n]).map_err(|_| KernelError::NoDevice)?;
    let idx = if name.is_empty() {
        0
    } else {
        sk.net
            .get_device(name)
            .ok_or(KernelError::NoDevice)?
            .ifindex()
    };
    bind_ifindex(sk, idx as i32)
}

fn bind_ifindex(sk: &Sock, idx: i32) -> Result<(), KernelError> {
    if sk.bound_dev_if() != 0 && !cap(crate::task::CAP_NET_RAW) {
        return Err(KernelError::NotPermitted);
    }
    if idx < 0 {
        return Err(KernelError::InvalidArgument);
    }
    if idx != 0 && sk.net.dev_get_by_index(idx as u32).is_none() {
        return Err(KernelError::NoDevice);
    }
    sk.set_bound_dev_if(idx as u32);
    Ok(())
}

/// getsockopt(SOL_SOCKET, SO_GET_FILTER) (Linux `sk_get_filter`):
/// `in_len` and the returned count are in `struct sock_filter` blocks (8 bytes
/// each), not bytes. Returns 0 when no filter is attached, `EACCES` for an
/// eBPF filter (`SO_ATTACH_BPF`), `orig.len()` without copying when `in_len == 0`,
/// `EINVAL` when `0 < in_len < orig.len()`, or copies the classic instructions
/// and returns `orig.len()`.
pub fn sock_get_filter(
    s: &dyn ProtoOps,
    val: crate::uaccess::UserPtr<u8>,
    in_len: usize,
) -> Result<usize, KernelError> {
    let filter = s.sk().filter.read().clone();
    let Some(f) = filter else {
        return Ok(0);
    };
    let Some(orig) = f.orig_insns() else {
        return Err(KernelError::PermissionDenied);
    };
    let n = orig.len();
    if in_len == 0 {
        return Ok(n);
    }
    if in_len < n {
        return Err(KernelError::InvalidArgument);
    }
    let byte_len = n * 8;
    let mut raw = Vec::new();
    raw.try_reserve_exact(byte_len)
        .map_err(|_| KernelError::OutOfMemory)?;
    for insn in orig {
        raw.extend_from_slice(&insn.to_bytes());
    }
    crate::uaccess::copy_to_user(val.addr(), &raw).map_err(|_| KernelError::BadAddress)?;
    Ok(n)
}

/// getsockopt(SOL_SOCKET)
pub fn sock_getsockopt(s: &dyn ProtoOps, opt: i32) -> Result<OptOut, KernelError> {
    let sk = s.sk();
    let int = |v: i32| Ok(OptOut::Int(v));
    match opt {
        SO_TYPE => int(sk.stype),
        SO_PROTOCOL => int(sk.protocol),
        SO_DOMAIN => int(i32::from(sk.family)),
        SO_ERROR => int(sk.take_errno()),
        SO_ACCEPTCONN => int(i32::from(sk.flag(sf::ACCEPTCONN))),
        SO_REUSEPORT => int(i32::from(sk.flag(sf::REUSEPORT))),
        SO_DEBUG => int(i32::from(sk.flag(sf::DEBUG))),
        SO_SNDBUF => int(sk.sndbuf() as i32),
        SO_RCVBUF => int(sk.rcvbuf() as i32),
        SO_PRIORITY => int(sk.priority.load(Ordering::Acquire) as i32),
        SO_MARK => int(sk.mark.load(Ordering::Acquire) as i32),
        SO_INCOMING_CPU => int(sk.incoming_cpu()),
        SO_RCVLOWAT => int(sk.rcvlowat()),
        SO_SNDLOWAT => int(1),
        SO_BINDTOIFINDEX => int(sk.bound_dev_if() as i32),
        SO_PASSPIDFD => {
            unix_only(sk.family)?;
            int(i32::from(sk.flag(sf::PASSPIDFD)))
        }
        SO_PASSRIGHTS => {
            unix_only(sk.family)?;
            int(i32::from(!sk.flag(sf::NO_RIGHTS)))
        }
        // Linux sock_getsockopt: only with a set_peek_off
        SO_PEEK_OFF if s.has_set_peek_off() => int(sk.peek_off.load(Ordering::Relaxed)),
        SO_PEEK_OFF => Err(KernelError::OperationNotSupported),
        SO_LOCK_FILTER => int(i32::from(sk.flag(sf::FILTER_LOCKED))),
        SO_COOKIE => Ok(OptOut::Bytes(
            sk.ino.load(Ordering::Acquire).to_ne_bytes().to_vec(),
        )),
        SO_LINGER => {
            let mut b = Vec::with_capacity(8);
            let (on, secs) = sk.linger_opt();
            b.extend_from_slice(&i32::from(on).to_ne_bytes());
            b.extend_from_slice(&secs.to_ne_bytes());
            Ok(OptOut::Bytes(b))
        }
        SO_RCVTIMEO_OLD | SO_RCVTIMEO_NEW => Ok(OptOut::Bytes(timeval_bytes(sk.rcvtimeo()))),
        SO_SNDTIMEO_OLD | SO_SNDTIMEO_NEW => Ok(OptOut::Bytes(timeval_bytes(sk.sndtimeo()))),
        SO_PEERCRED => Ok(OptOut::Bytes(peercred_bytes(None))),
        // Only AF_UNIX (and Linux's Bluetooth) has peer credentials
        SO_PEERGROUPS | SO_PEERPIDFD => Err(KernelError::NoData),
        SO_BINDTODEVICE => {
            let i = sk.bound_dev_if();
            let mut b = Vec::new();
            if let Some(d) = sk.net.dev_get_by_index(i) {
                b.extend_from_slice(d.name().as_bytes());
                b.push(0);
            }
            Ok(OptOut::Bytes(b))
        }
        o => {
            let f = bool_opt(o).ok_or(KernelError::NoProtocolOption)?;
            int(i32::from(sk.flag(f)))
        }
    }
}

/// struct ucred of SO_PEERCRED (Linux cred_to_ucred): without peer
/// credentials pid 0 and uid/gid -1
pub fn peercred_bytes(c: Option<(i32, u32, u32)>) -> Vec<u8> {
    let (pid, uid, gid) = c.unwrap_or((0, u32::MAX, u32::MAX));
    let mut b = Vec::with_capacity(12);
    b.extend_from_slice(&pid.to_ne_bytes());
    b.extend_from_slice(&uid.to_ne_bytes());
    b.extend_from_slice(&gid.to_ne_bytes());
    b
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
            put_opt(OptOut::Int(fd.fd()), val, lenp, len)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Linux sk_setsockopt / sk_getsockopt SO_PASSPIDFD: AF_UNIX only
    #[test]
    fn passpidfd_unix_only() {
        assert_eq!(unix_only(AF_UNIX), Ok(()));
        assert_eq!(unix_only(AF_INET), Err(KernelError::OperationNotSupported));
        assert_eq!(
            unix_only(AF_NETLINK),
            Err(KernelError::OperationNotSupported)
        );
    }
}
