//! Bad user pointers in vectored I/O and mm syscalls
//!
//! A valid-range but unmapped user address passed as an iovec base, iovec
//! array, or output vector must fail the syscall with EFAULT (Linux
//! semantics) instead of faulting in the kernel. The address comes from an
//! mmap'd-then-munmap'd page so it is unmapped on both hk and Linux.
//!
//! READV_EMPTY_KERNEL_SEG_EFAULT: an empty segment based in the kernel
//! half fails the vector too (every segment is checked).
//!
//! UACCESS_UNALIGNED: an int read and written through a misaligned user
//! pointer (getsockopt's optlen, FIONREAD's result) works, as Linux's
//! get_user/put_user on x86-64 and arm64.

use crate::harness::fail_num;
use crate::helpers::{print, print_num, println};
use hk_syscall::SYS_GETSOCKOPT;
use hk_syscall::Space;
use hk_syscall::{
    FIONREAD, IoIn, IoOut, MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE, SO_TYPE, SYS_IOCTL,
    SYS_MINCORE, SYS_READV, Span, sys_close, sys_pipe, sys_readv, sys_socketpair, sys_vmsplice,
    sys_write, sys_writev, syscall6,
};

const EFAULT: i64 = -14;
use crate::helpers::PAGE;

pub fn run_tests() {
    let Some(bad) = Hole::new() else {
        println(b"UACCESS_SETUP:FAIL mmap/munmap");
        return;
    };
    test_readv_bad_base(&bad);
    test_writev_bad_base(&bad);
    test_readv_bad_iov_array(&bad);
    test_readv_empty_kernel_seg();
    test_vmsplice_bad_base(&bad);
    test_mincore_bad_vec();
    test_unaligned();
    test_iov_negative_len(&bad);
    test_straddle_unmapped(&bad);
}

/// Unaligned buffer straddling a mapped page into an unmapped hole:
/// writing from `page_end - 4` for 16 bytes into a pipe exercises
/// `copy_from_user_atomic_some` and verifies `hk_copy_user`'s byte-by-byte
/// fault fallback returns the 4 mapped bytes instead of livelocking.
fn test_straddle_unmapped(bad: &Hole) {
    let mut p = [0i32; 2];
    let step = if sys_pipe(&mut p) != 0 {
        1
    } else {
        // Hole::new maps [base, base+PAGE) followed by unmapped [base+PAGE, base+2*PAGE).
        // Wait: check Hole's layout via a fresh 2-page mmap with second page unmapped.
        let mut vm = hk_syscall::Space::new();
        let map = vm.mmap(
            0,
            2 * PAGE,
            hk_syscall::PROT_READ | hk_syscall::PROT_WRITE,
            hk_syscall::MAP_PRIVATE | hk_syscall::MAP_ANONYMOUS,
            -1,
            0,
        );
        let _ = bad;
        if map < 0 {
            sys_close(p[0] as u64);
            sys_close(p[1] as u64);
            2
        } else {
            let base = map as u64;
            // SAFETY: `[base + PAGE, base + 2*PAGE)` was just mapped by this
            // test via `vm.mmap` and is not referenced anywhere.
            unsafe {
                let _ = hk_syscall::sys_munmap(base + PAGE, PAGE);
                let tail = (base + PAGE - 4) as *mut u8;
                core::ptr::write_bytes(tail, 0xAB, 4);
                let s = Span::new(tail, 16);
                let iov = [IoIn::new(s)];
                let w = sys_writev(p[1] as u64, &iov);
                sys_close(p[0] as u64);
                sys_close(p[1] as u64);
                // Linux anon_pipe_write returns EFAULT on a short copy of the
                // first pipe page (while exercising copy_from_user_atomic_some
                // across the unaligned mapped->unmapped page boundary).
                if w != EFAULT { 100 + w } else { 0 }
            }
        }
    };
    print(b"UACCESS_STRADDLE_UNMAPPED");
    if step == 0 {
        println(b":OK");
    } else {
        fail_num(b":FAIL step ", step);
    }
}

/// An iovec length negative as ssize_t is EINVAL, also when an earlier
/// segment's address is bad (Linux checks lengths while copying the
/// array in, addresses after)
fn test_iov_negative_len(bad: &Hole) {
    const EINVAL: i64 = -22;
    let mut p = [0i32; 2];
    let buf = [0u8; 4];
    let neg = 1usize << 63;
    let step = if sys_pipe(&mut p) != 0 {
        1
    } else {
        // SAFETY: the kernel refuses the length before it reads anything
        let neg = unsafe { Span::new(buf.as_ptr().cast_mut(), neg) };
        let gone = bad.span(4);
        let one = [IoIn::new(neg)];
        let two = [IoIn::new(gone), IoIn::new(neg)];
        let r1 = sys_writev(p[1] as u64, &one);
        let r2 = sys_writev(p[1] as u64, &two);
        sys_close(p[0] as u64);
        sys_close(p[1] as u64);
        if r1 != EINVAL {
            2
        } else if r2 != EINVAL {
            3
        } else {
            0
        }
    };
    print(b"IOV_NEGATIVE_LEN");
    if step == 0 {
        println(b":OK");
    } else {
        fail_num(b":FAIL step ", step);
    }
}

fn test_unaligned() {
    const AF_UNIX: i32 = 1;
    const SOCK_STREAM: i32 = 1;
    let mut buf = [0u8; 16];
    // 1 past a 4-byte boundary inside `buf`
    let p = ((buf.as_mut_ptr() as u64 + 3) & !3) + 1;
    let mut sv = [0i32; 2];
    if sys_socketpair(AF_UNIX, SOCK_STREAM, 0, &mut sv) != 0 {
        println(b"UACCESS_UNALIGNED:FAIL socketpair");
        return;
    }
    // SAFETY: `p` and the 3 bytes after it lie inside `buf`
    unsafe { core::ptr::write_unaligned(p as *mut u32, 4) };
    let mut ty = 0i32;
    let (level, name) = (SO_TYPE.level() as u64, SO_TYPE.name() as u64);
    let val = &raw mut ty as u64;
    // SAFETY: as above, and `ty` has the 4 bytes that the length there says
    let r = unsafe { syscall6(SYS_GETSOCKOPT, sv[0] as u64, level, name, val, p, 0) };
    // SAFETY: as above
    let len = unsafe { core::ptr::read_unaligned(p as *const u32) };
    let step = if r != 0 {
        r
    } else if ty != SOCK_STREAM || len != 4 {
        1
    } else {
        sys_write(sv[1] as u64, b"abc");
        // SAFETY: as above
        let r = unsafe { syscall6(SYS_IOCTL, sv[0] as u64, FIONREAD.nr(), p, 0, 0, 0) };
        // SAFETY: as above
        let n = unsafe { core::ptr::read_unaligned(p as *const i32) };
        if r != 0 {
            r
        } else if n != 3 {
            2
        } else {
            0
        }
    };
    sys_close(sv[0] as u64);
    sys_close(sv[1] as u64);
    print(b"UACCESS_UNALIGNED");
    if step == 0 {
        println(b":OK");
    } else {
        fail_num(b":FAIL step ", step);
    }
}

/// Address of a page that was mapped and then unmapped
///
/// # Invariants
/// Nothing is mapped there: what these tests map while they have one goes
/// where the kernel likes and is not given to a call through it.
struct Hole(u64);

impl Hole {
    fn new() -> Option<Self> {
        let mut vm = Space::new();
        let a = vm.mmap(
            0,
            PAGE,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        );
        if a < 0 || vm.munmap(a as u64, PAGE) != 0 {
            return None;
        }
        Some(Self(a as u64))
    }

    /// `n` bytes the kernel refuses
    fn span(&self, n: usize) -> Span<'_> {
        // SAFETY: not mapped
        unsafe { Span::new(core::ptr::without_provenance_mut(self.0 as usize), n) }
    }
}

fn report(name: &[u8], r: i64) {
    print(name);
    if r == EFAULT {
        println(b":OK");
    } else {
        print(b":FAIL returned ");
        print_num(r);
        println(b" (want -14 EFAULT)");
    }
}

fn pipe() -> Option<[i32; 2]> {
    let mut fds = [0i32; 2];
    if sys_pipe(&mut fds) != 0 {
        return None;
    }
    Some(fds)
}

fn close_pipe(fds: [i32; 2]) {
    sys_close(fds[0] as u64);
    sys_close(fds[1] as u64);
}

/// readv into an unmapped iov_base
fn test_readv_bad_base(bad: &Hole) {
    let Some(fds) = pipe() else {
        println(b"READV_BAD_IOV_BASE_EFAULT:FAIL pipe");
        return;
    };
    sys_write(fds[1] as u64, b"data");
    let mut iov = [IoOut::new(bad.span(4))];
    let r = sys_readv(fds[0] as u64, &mut iov);
    close_pipe(fds);
    report(b"READV_BAD_IOV_BASE_EFAULT", r);
}

/// writev from an unmapped iov_base
fn test_writev_bad_base(bad: &Hole) {
    let Some(fds) = pipe() else {
        println(b"WRITEV_BAD_IOV_BASE_EFAULT:FAIL pipe");
        return;
    };
    let iov = [IoIn::new(bad.span(4))];
    let r = sys_writev(fds[1] as u64, &iov);
    close_pipe(fds);
    report(b"WRITEV_BAD_IOV_BASE_EFAULT", r);
}

/// readv with the iovec array itself unmapped
fn test_readv_bad_iov_array(bad: &Hole) {
    let Some(fds) = pipe() else {
        println(b"READV_BAD_IOV_ARRAY_EFAULT:FAIL pipe");
        return;
    };
    sys_write(fds[1] as u64, b"data");
    // SAFETY: the vector is not mapped: the kernel refuses it
    let r = unsafe { syscall6(SYS_READV, fds[0] as u64, bad.0, 1, 0, 0, 0) };
    close_pipe(fds);
    report(b"READV_BAD_IOV_ARRAY_EFAULT", r);
}

/// readv whose second segment is empty but based in the kernel half:
/// every segment of a vector is checked, empty ones too (Linux
/// __import_iovec: access_ok(iov_base, len) per segment)
fn test_readv_empty_kernel_seg() {
    let Some(fds) = pipe() else {
        println(b"READV_EMPTY_KERNEL_SEG_EFAULT:FAIL pipe");
        return;
    };
    sys_write(fds[1] as u64, b"data");
    let mut buf = [0u8; 4];
    let mut iov = [
        IoOut::new(&mut buf),
        IoOut::new(
            // SAFETY: empty, and a kernel address, which the kernel refuses
            unsafe { Span::new(0xffff_8000_0000_0000u64 as *mut u8, 0) },
        ),
    ];
    let r = sys_readv(fds[0] as u64, &mut iov);
    close_pipe(fds);
    report(b"READV_EMPTY_KERNEL_SEG_EFAULT", r);
}

/// vmsplice from an unmapped iov_base into a pipe
fn test_vmsplice_bad_base(bad: &Hole) {
    let Some(fds) = pipe() else {
        println(b"VMSPLICE_BAD_IOV_BASE_EFAULT:FAIL pipe");
        return;
    };
    let iov = [IoIn::new(bad.span(4))];
    let r = sys_vmsplice(fds[1], &iov, 0);
    close_pipe(fds);
    report(b"VMSPLICE_BAD_IOV_BASE_EFAULT", r);
}

/// mincore with an unmapped output vector (the queried range is valid)
fn test_mincore_bad_vec() {
    let mut vm = Space::new();
    let a = vm.mmap(
        0,
        PAGE,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    );
    if a < 0 {
        println(b"MINCORE_BAD_VEC_EFAULT:FAIL mmap");
        return;
    }
    // Fresh unmapped page, taken after `a` so it cannot alias it
    let Some(bad) = Hole::new() else {
        println(b"MINCORE_BAD_VEC_EFAULT:FAIL mmap/munmap");
        return;
    };
    // SAFETY: not mapped: the kernel refuses it
    let r = unsafe { syscall6(SYS_MINCORE, a as u64, PAGE, bad.0, 0, 0, 0) };
    vm.munmap(a as u64, PAGE);
    report(b"MINCORE_BAD_VEC_EFAULT", r);
}
