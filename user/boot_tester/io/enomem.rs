//! Requests sized by user space (run on hk and real Linux)
//!
//! - ENOMEM_USER_SIZED: 1 GiB requests get a result or an error, never
//!   a kernel buffer that size: process_vm_readv of a 1 GiB iovec over
//!   a small source (a short count), listxattr with a 1 GiB buffer (the
//!   list's size or an error)

use crate::harness::T;
use hk_syscall::Space;
use hk_syscall::{
    IoOut, MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE, Remote, Span, sys_getpid,
    sys_listxattr, sys_process_vm_readv,
};

const GIB: u64 = 1 << 30;
const MAP_NORESERVE: u32 = 0x4000;

/// A source of known size followed by unmapped space or other data
static SRC: [u8; 65536] = [0x5a; 65536];

pub fn run_tests() {
    let mut vm = Space::new();
    let mut t = T::new(b"ENOMEM_USER_SIZED");
    let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE;
    let buf = vm.mmap(0, GIB, PROT_READ | PROT_WRITE, flags, -1, 0);
    if !t.ok(b"mmap 1GiB", buf > 0, buf) {
        return t.done();
    }
    // A 1 GiB copy from a 64 KiB source: whatever follows it is copied
    // until a fault, so at least 64 KiB, at most 1 GiB
    let mut local = [IoOut::new(
        // SAFETY: the 1 GiB mapping, with no reference to it
        unsafe { Span::new(buf as *mut u8, GIB as usize) },
    )];
    let remote = [Remote {
        addr: SRC.as_ptr() as u64,
        len: GIB as usize,
    }];
    let r = sys_process_vm_readv(sys_getpid() as i32, &mut local, &remote, 0);
    t.ok(b"process_vm_readv", (65536..=GIB as i64).contains(&r), r);
    // SAFETY: the copy landed in our mapping
    let first = unsafe { *(buf as *const u8) };
    t.eq(b"copied byte", i64::from(first), 0x5a);
    // listxattr with a 1 GiB buffer: a size (maybe 0) or an error
    // SAFETY: the test's own mapping, with no reference to it
    let r = sys_listxattr(c"/", unsafe { Span::new(buf as *mut u8, GIB as usize) });
    t.ok(b"listxattr", (-95..65536).contains(&r), r);
    vm.munmap(buf as u64, GIB);
    t.done();
}
