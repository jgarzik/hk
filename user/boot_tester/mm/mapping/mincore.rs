//! mincore residency of file mappings (Linux mm/mincore.c
//! mincore_page, __mincore_unmapped_range, can_do_mincore)
//!
//! Tests:
//! - MINCORE_CACHE: a page of a file mapping nobody touched is resident
//!   if the file's page is in the page cache, shared or private; a hole
//!   of the file is not; a mapping that starts past the file's first
//!   page reports the file's pages it maps, not the first ones
//! - MINCORE_NOT_OWNER: a caller who neither owns the file nor may
//!   write it is told every page is resident, the hole included

use crate::harness::verdict_detail;
use hk_syscall::Space;
use hk_syscall::{
    MAP_PRIVATE, MAP_SHARED, O_CREAT, O_RDWR, O_TRUNC, PROT_READ, sys_close, sys_exit, sys_fork,
    sys_ftruncate, sys_mincore, sys_open, sys_pwrite64, sys_setresuid, sys_unlink, sys_wait4,
};

const P: u64 = 4096;

/// The low bits of mincore's vector for the four pages of `fd` mapped
/// with `flags`, as a number of four decimal digits; -1 on error
fn residency(fd: i32, flags: u32) -> i64 {
    residency_at(fd, flags, 0, 4)
}

/// The same for `pages` pages (four at most) from page `first` of the
/// file, a digit each
fn residency_at(fd: i32, flags: u32, first: u64, pages: usize) -> i64 {
    let mut vm = Space::new();
    let len = pages as u64 * P;
    let p = vm.mmap(0, len, PROT_READ, flags, fd, first * P);
    if p < 0 {
        return -1;
    }
    let mut v = [0u8; 4];
    let r = sys_mincore(p as u64, len, &mut v[..pages]);
    vm.munmap(p as u64, len);
    if r != 0 {
        return -1;
    }
    v[..pages].iter().fold(0, |n, &b| n * 10 + i64::from(b & 1))
}

pub fn run_tests() {
    let path = c"/tmp/mincore_file";
    let fd = sys_open(path, O_CREAT | O_RDWR | O_TRUNC, 0o444) as i32;
    let page = [7u8; 4096];
    // Three pages written, a fourth that is a hole
    let made = fd >= 0
        && (0..3).all(|i| sys_pwrite64(fd, &page, i * 4096) == 4096)
        && sys_ftruncate(fd, 4 * 4096) == 0;
    if !made {
        verdict_detail(b"MINCORE_CACHE", false, -1);
        return;
    }
    let (shared, private) = (residency(fd, MAP_SHARED), residency(fd, MAP_PRIVATE));
    // From the file's third page: the last one written, then the hole
    let tail = (
        residency_at(fd, MAP_SHARED, 2, 2),
        residency_at(fd, MAP_PRIVATE, 2, 2),
    );
    verdict_detail(
        b"MINCORE_CACHE",
        shared == 1110 && private == 1110 && tail == (10, 10),
        (shared * 10000 + private) * 10000 + tail.0 * 100 + tail.1,
    );
    let pid = sys_fork();
    if pid == 0 {
        if sys_setresuid(65534, 65534, 65534) != 0 {
            sys_exit(1);
        }
        sys_exit(if residency(fd, MAP_SHARED) == 1111 {
            0
        } else {
            2
        });
    }
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    verdict_detail(b"MINCORE_NOT_OWNER", st == 0, i64::from(st >> 8));
    sys_close(fd as u64);
    sys_unlink(path);
}
