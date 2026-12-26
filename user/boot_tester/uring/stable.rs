//! IORING_FEAT_SUBMIT_STABLE: what a request needs from user memory
//! besides its data is taken in before io_uring_enter returns (Linux
//! getname in io_statx_prep, move_addr_to_kernel for connect,
//! io_sendmsg_copy_hdr / io_recvmsg_copy_hdr, io_import_iovec), so the
//! caller may reuse it at once. Each request here waits in a link chain
//! behind a read of an empty pipe; its user structures are overwritten
//! after the submit, then the pipe is written:
//! - IO_URING_STABLE_STATX: the path
//! - IO_URING_STABLE_CONNECT: the socket address
//! - IO_URING_STABLE_SENDMSG: the msghdr and its iovec array
//! - IO_URING_STABLE_RECVMSG: the msghdr and its iovec array
//! - IO_URING_STABLE_READV: the iovec array

use super::Ring;
use crate::harness::{R, check, report_r};
use hk_syscall::{
    AF_UNIX, AT_FDCWD, IORING_ENTER_GETEVENTS, IORING_OP_CONNECT, IORING_OP_READ, IORING_OP_READV,
    IORING_OP_RECVMSG, IORING_OP_SENDMSG, IORING_OP_STATX, IOSQE_IO_LINK, IoUringSqe, SOCK_STREAM,
    Statx, sys_accept, sys_bind, sys_close, sys_listen, sys_pipe2, sys_read, sys_socket,
    sys_socketpair, sys_write,
};

const SOCK_DGRAM: i32 = 2;

/// A value, or the step that failed and what it got (as `R`)
type Res<T> = Result<T, (&'static [u8], i64)>;

/// `struct msghdr`
#[repr(C)]
#[derive(Default)]
struct Msg {
    name: u64,
    namelen: u32,
    iov: u64,
    iovlen: u64,
    control: u64,
    controllen: u64,
    flags: i32,
}

/// `struct iovec`
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Iov {
    base: u64,
    len: u64,
}

pub fn run_tests() {
    report_r(b"IO_URING_STABLE_STATX", statx());
    report_r(b"IO_URING_STABLE_CONNECT", connect());
    report_r(b"IO_URING_STABLE_SENDMSG", sendmsg());
    report_r(b"IO_URING_STABLE_RECVMSG", recvmsg());
    report_r(b"IO_URING_STABLE_READV", readv());
}

/// A ring and a pipe whose read end gates each request
struct Gate {
    r: Ring,
    p: [i32; 2],
    byte: [u8; 1],
}

impl Gate {
    fn new() -> Res<Self> {
        let mut p = [0i32; 2];
        let n = sys_pipe2(&mut p, 0);
        check(b"pipe", n == 0, n)?;
        let r = Ring::simple(4).map_err(|e| (&b"ring"[..], e))?;
        Ok(Self { r, p, byte: [0] })
    }

    /// Submit `sqe` linked behind a read of the empty pipe: both are
    /// taken, neither has run
    fn hold(&mut self, mut sqe: IoUringSqe) -> R {
        let at = self.byte.as_mut_ptr() as u64;
        // SAFETY: `byte` lives as long as the ring
        let mut rd = unsafe { IoUringSqe::mem(IORING_OP_READ, self.p[0], at, 1, u64::MAX, 1) };
        rd.flags = IOSQE_IO_LINK;
        sqe.user_data = 2;
        self.r.push(rd);
        self.r.push(sqe);
        let n = self.r.enter(2, 0, 0);
        check(b"submit", n == 2, n)?;
        check(b"nothing ran", self.r.pop().is_none(), 0)
    }

    /// Let the held request run: its result
    fn go(&mut self) -> Res<i64> {
        let n = sys_write(self.p[1] as u64, b"g");
        check(b"gate write", n == 1, n)?;
        let n = self.r.enter(0, 2, IORING_ENTER_GETEVENTS);
        check(b"wait", n == 0, n)?;
        let mut res = None;
        while let Some(c) = self.r.pop() {
            if c.user_data == 2 {
                res = Some(i64::from(c.res));
            }
        }
        res.ok_or((&b"no cqe"[..], 0))
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        sys_close(self.p[0] as u64);
        sys_close(self.p[1] as u64);
    }
}

fn statx() -> R {
    let mut g = Gate::new()?;
    let mut path = *b"/proc/uptime\0";
    let mut st = Statx::default();
    let (pa, sa) = (path.as_mut_ptr() as u64, (&raw mut st) as u64);
    // SAFETY: `path` and `st` outlive the request, awaited below
    let sqe = unsafe { IoUringSqe::mem(IORING_OP_STATX, AT_FDCWD, pa, 0x7ff, sa, 2) };
    g.hold(sqe)?;
    // The caller reuses the path's memory
    path.copy_from_slice(b"/no/such/fil\0");
    let res = g.go()?;
    check(b"statx of the first path", res == 0, res)?;
    check(
        b"mode",
        st.stx_mode & 0o170_000 == 0o100_000,
        i64::from(st.stx_mode),
    )
}

/// A unix stream listener on the abstract name `name`, and that address
fn listener(name: &[u8; 8]) -> Res<(i32, [u8; 11])> {
    let mut a = [0u8; 11];
    a[0] = AF_UNIX as u8;
    a[3..].copy_from_slice(name);
    let l = sys_socket(AF_UNIX, SOCK_STREAM, 0) as i32;
    check(b"socket", l >= 0, i64::from(l))?;
    let n = sys_bind(l, &a);
    let m = sys_listen(l, 1);
    if n != 0 || m != 0 {
        sys_close(l as u64);
        return check(b"bind and listen", false, n | m).map(|()| (0, a));
    }
    Ok((l, a))
}

fn connect() -> R {
    let (l, mut addr) = listener(b"hkstable")?;
    let c = sys_socket(AF_UNIX, SOCK_STREAM, 0) as i32;
    let r = connect_in(l, c, &mut addr);
    sys_close(c as u64);
    sys_close(l as u64);
    r
}

fn connect_in(l: i32, c: i32, addr: &mut [u8; 11]) -> R {
    check(b"socket", c >= 0, i64::from(c))?;
    let mut g = Gate::new()?;
    // SAFETY: `addr` outlives the request, awaited below; the offset
    // field holds the address length
    let sqe = unsafe { IoUringSqe::mem(IORING_OP_CONNECT, c, addr.as_mut_ptr() as u64, 0, 11, 2) };
    g.hold(sqe)?;
    // No family, no name: not an address any more
    addr.fill(0);
    let res = g.go()?;
    check(b"connect to the first address", res == 0, res)?;
    let a = sys_accept(l);
    check(b"accepted", a >= 0, a)?;
    sys_close(a as u64);
    Ok(())
}

/// A datagram pair, a gate, and a message of one iovec over `first`
/// submitted as `op` on the pair's first socket; then the iovec is
/// pointed at `second` and the msghdr emptied. The request's result
fn msg_swap(op: u8, sv: [i32; 2], first: u64, second: u64) -> Res<i64> {
    let mut g = Gate::new()?;
    let mut iov = [Iov {
        base: first,
        len: 1,
    }];
    let mut msg = Msg {
        iov: iov.as_mut_ptr() as u64,
        iovlen: 1,
        ..Msg::default()
    };
    // SAFETY: `msg`, `iov` and the buffers outlive the request, awaited
    // below
    let sqe = unsafe { IoUringSqe::mem(op, sv[0], (&raw mut msg) as u64, 1, 0, 2) };
    g.hold(sqe)?;
    // SAFETY: both are live locals; volatile, as only the kernel reads
    // them from here on
    unsafe {
        iov.as_mut_ptr().write_volatile(Iov {
            base: second,
            len: 1,
        });
        (&raw mut msg.iov).write_volatile(0);
        (&raw mut msg.iovlen).write_volatile(0);
    }
    g.go()
}

fn pair() -> Res<[i32; 2]> {
    let mut sv = [0i32; 2];
    let n = sys_socketpair(AF_UNIX, SOCK_DGRAM, 0, &mut sv);
    check(b"socketpair", n == 0, n)?;
    Ok(sv)
}

fn sendmsg() -> R {
    let sv = pair()?;
    let (a, b) = (*b"A", *b"B");
    let res = msg_swap(IORING_OP_SENDMSG, sv, a.as_ptr() as u64, b.as_ptr() as u64);
    let mut got = [0u8; 4];
    let n = if res == Ok(1) {
        sys_read(sv[1] as u64, &mut got)
    } else {
        0
    };
    sys_close(sv[0] as u64);
    sys_close(sv[1] as u64);
    let res = res?;
    check(b"sendmsg", res == 1, res)?;
    check(
        b"the first buffer was sent",
        n == 1 && got[0] == b'A',
        i64::from(got[0]),
    )
}

fn recvmsg() -> R {
    let sv = pair()?;
    let (mut a, mut b) = ([0u8; 1], [0u8; 1]);
    let n = sys_write(sv[1] as u64, b"x");
    let res = msg_swap(
        IORING_OP_RECVMSG,
        sv,
        a.as_mut_ptr() as u64,
        b.as_mut_ptr() as u64,
    );
    sys_close(sv[0] as u64);
    sys_close(sv[1] as u64);
    check(b"queued", n == 1, n)?;
    let res = res?;
    check(b"recvmsg", res == 1, res)?;
    check(
        b"into the first buffer",
        a[0] == b'x' && b[0] == 0,
        i64::from(b[0]),
    )
}

fn readv() -> R {
    let mut p = [0i32; 2];
    let n = sys_pipe2(&mut p, 0);
    check(b"pipe", n == 0, n)?;
    let r = readv_in(p);
    sys_close(p[0] as u64);
    sys_close(p[1] as u64);
    r
}

fn readv_in(p: [i32; 2]) -> R {
    let n = sys_write(p[1] as u64, b"x");
    check(b"queued", n == 1, n)?;
    let mut g = Gate::new()?;
    let (mut a, mut b) = ([0u8; 1], [0u8; 1]);
    let mut iov = [Iov {
        base: a.as_mut_ptr() as u64,
        len: 1,
    }];
    // SAFETY: `iov` and the buffers outlive the request, awaited below
    let sqe = unsafe {
        IoUringSqe::mem(
            IORING_OP_READV,
            p[0],
            iov.as_mut_ptr() as u64,
            1,
            u64::MAX,
            2,
        )
    };
    g.hold(sqe)?;
    let other = Iov {
        base: b.as_mut_ptr() as u64,
        len: 1,
    };
    // SAFETY: a live local; volatile, as only the kernel reads it from
    // here on
    unsafe { iov.as_mut_ptr().write_volatile(other) };
    let res = g.go()?;
    check(b"readv", res == 1, res)?;
    check(
        b"into the first buffer",
        a[0] == b'x' && b[0] == 0,
        i64::from(b[0]),
    )
}
