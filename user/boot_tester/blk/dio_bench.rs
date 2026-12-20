//! Direct vs buffered read throughput on vda3, printed only (never a
//! verdict): 1 MiB sequential and 4 KiB random reads, the cache dropped
//! (BLKFLSBUF) before each buffered run. At queue depth 1: buffered,
//! direct, and direct with RWF_HIPRI (polled completion where the
//! queue polls). At depth > 1 (no async I/O: several processes, each
//! with its own buffer, read in parallel): direct only. O_DSYNC
//! direct 1 MiB writes put back what they overwrite (each chunk is read
//! first, untimed). Then io_uring's rows (`uring::bench`). vfat rows:
//! a 16 MiB file on vda1, 1 MiB sequential and 4 KiB random reads,
//! buffered (page cache dropped first) and direct. `DIO_BENCH:` lines,
//! to compare hk with Linux on the same QEMU. Only when the kernel
//! command line has `hk.bench` (`make check BENCH=1`).

use crate::helpers::{find_blkdev, print, print_num, println, read_file};
use core::ffi::CStr;
use hk_syscall::Space;
use hk_syscall::{
    BLKFLSBUF, IoIn, IoOut, MAP_ANONYMOUS, MAP_PRIVATE, MAP_SHARED, O_CREAT, O_RDONLY, O_RDWR,
    O_TRUNC, O_WRONLY, PROT_READ, PROT_WRITE, Span, Timespec, sys_clock_gettime, sys_close,
    sys_exit, sys_fork, sys_fsync, sys_ioctl, sys_mkdir, sys_mount, sys_open, sys_pipe2,
    sys_pread64, sys_preadv2, sys_pwrite64, sys_pwritev2, sys_read, sys_rmdir, sys_umount2,
    sys_unlink, sys_wait4, sys_write,
};

const O_DIRECT: u32 = hk_syscall::O_DIRECT;
const RWF_HIPRI: i32 = 0x01;
const RWF_DSYNC: i32 = 0x02;
const CLOCK_MONOTONIC: i32 = 1;
const MIB: u64 = 1 << 20;
/// Bytes read sequentially per run (vda3 is 16 MiB)
const SEQ: u64 = 8 * MIB;
/// Random 4 KiB reads per run at depth 1
const RAND: u64 = 512;
/// Random 4 KiB reads per run at depth > 1
const RAND_QD: u64 = 2048;
/// Depths of the parallel runs
const SEQ_QD: u64 = 4;
const RAND_QDN: u64 = 8;

/// One process's reads: `n` of `len` bytes, sequential (1 MiB chunks
/// interleaved by process) or random, with RWF_* `flags`
#[derive(Clone, Copy)]
struct Run {
    len: u64,
    n: u64,
    random: bool,
    flags: i32,
}

/// The kernel command line asks for benchmarks
pub fn wanted() -> bool {
    let mut b = [0u8; 2048];
    let n = read_file(c"/proc/cmdline", &mut b);
    let line = &b[..n.max(0) as usize];
    line.split(|c| c.is_ascii_whitespace())
        .any(|w| w == b"hk.bench")
}

pub fn run_tests() {
    let mut vm = Space::new();
    if !wanted() {
        return;
    }
    let Some(p3) = find_blkdev(b"vd", 16384) else {
        println(b"DIO_BENCH: no vda3");
        return;
    };
    let path = p3.path();
    let d = sys_open(&path, O_RDONLY | O_DIRECT, 0) as i32;
    let b = sys_open(&path, O_RDONLY, 0) as i32;
    let buf = vm.mmap(
        0,
        MIB,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    );
    if d < 0 || b < 0 || buf <= 0 {
        println(b"DIO_BENCH: setup error");
    } else {
        bench(&mut vm, b, d, buf as u64);
        vfat(buf as u64);
    }
    if buf > 0 {
        vm.munmap(buf as u64, MIB);
    }
    sys_close(d as u64);
    sys_close(b as u64);
}

fn bench(vm: &mut Space, b: i32, d: i32, buf: u64) {
    let seq = Run {
        len: MIB,
        n: SEQ / MIB,
        random: false,
        flags: 0,
    };
    let rnd = Run {
        len: 4096,
        n: RAND,
        random: true,
        flags: 0,
    };
    let hipri = |r: Run| Run {
        flags: RWF_HIPRI,
        ..r
    };
    let row = [
        (&b" buffered "[..], timed(b, buf, seq, true)),
        (b" direct ", timed(d, buf, seq, false)),
        (b" hipri ", timed(d, buf, hipri(seq), false)),
    ];
    line(b"seq 1M QD1", &row, SEQ, 0);
    let row = [
        (&b" buffered "[..], timed(b, buf, rnd, true)),
        (b" direct ", timed(d, buf, rnd, false)),
        (b" hipri ", timed(d, buf, hipri(rnd), false)),
    ];
    line(b"rand 4K QD1", &row, RAND * 4096, RAND);
    let s = Run {
        n: SEQ / MIB / SEQ_QD,
        ..seq
    };
    let row = [(&b" direct "[..], parallel(vm, d, s, SEQ_QD))];
    line(b"seq 1M QD4", &row, SEQ, 0);
    let r = Run {
        n: RAND_QD / RAND_QDN,
        ..rnd
    };
    let row = [(&b" direct "[..], parallel(vm, d, r, RAND_QDN))];
    line(b"rand 4K QD8", &row, RAND_QD * 4096, RAND_QD);
    line(b"dsync 1M write", &[(b" direct ", dsync(d, buf))], DSYNC, 0);
    crate::uring::bench::bench(d);
    crate::aio::bench::bench(d);
}

/// Bytes written by the O_DSYNC run (vda3 from 8 MiB)
const DSYNC: u64 = 4 * MIB;

/// Nanoseconds for O_DSYNC direct 1 MiB writes of `DSYNC` bytes, each
/// writing back the chunk just read (only the writes are timed); or
/// the first error. `ro` is the read-only direct fd: a writable one is
/// opened here
fn dsync(ro: i32, buf: u64) -> i64 {
    let Some(p3) = find_blkdev(b"vd", 16384) else {
        return -1;
    };
    let fd = sys_open(&p3.path(), O_RDWR | O_DIRECT, 0) as i32;
    if fd < 0 {
        return fd as i64;
    }
    let mut ns = 0;
    let mut off = 8 * MIB;
    while off < 8 * MIB + DSYNC {
        // SAFETY: the 1 MiB benchmark buffer
        if sys_pread64(
            ro,
            unsafe { Span::new(buf as *mut u8, MIB as usize) },
            off as i64,
        ) != MIB as i64
        {
            ns = -1;
            break;
        }
        let iov = [IoIn::new(
            // SAFETY: the 1 MiB benchmark buffer
            unsafe { Span::new(buf as *mut u8, MIB as usize) },
        )];
        let t = now_ns();
        let n = sys_pwritev2(fd, &iov, off as i64, RWF_DSYNC);
        if n != MIB as i64 {
            ns = n.min(-1);
            break;
        }
        ns += now_ns() - t;
        off += MIB;
    }
    sys_close(fd as u64);
    ns
}

pub fn now_ns() -> i64 {
    let mut t = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    sys_clock_gettime(CLOCK_MONOTONIC, &mut t);
    t.tv_sec * 1_000_000_000 + t.tv_nsec
}

/// Nanoseconds for one process's run, or the first error
fn timed(fd: i32, buf: u64, r: Run, cold: bool) -> i64 {
    if cold {
        sys_ioctl(fd, BLKFLSBUF, 0);
    }
    let t = now_ns();
    match reads(fd, buf, r, 0, 1) {
        0 => now_ns() - t,
        e => e,
    }
}

/// Process `k` of `procs`: its reads of `r`, 0 or the first error.
/// Sequential: 1 MiB chunks k, k + procs, ...; random: 4 KiB-aligned
/// offsets in vda3's 16 MiB from a seed of its own
fn reads(fd: i32, buf: u64, r: Run, k: u64, procs: u64) -> i64 {
    let mut x: u32 = 12345u32.wrapping_add(k as u32 * 7919);
    for i in 0..r.n {
        let off = if r.random {
            x = x.wrapping_mul(1103515245).wrapping_add(12345);
            u64::from(x >> 8) % 4096 * 4096
        } else {
            (i * procs + k) * r.len
        };
        let mut iov = [IoOut::new(
            // SAFETY: the benchmark buffer, 1 MiB; `len` is no more
            unsafe { Span::new(buf as *mut u8, r.len as usize) },
        )];
        let n = sys_preadv2(fd, &mut iov, off as i64, r.flags);
        if n != r.len as i64 {
            return n.min(-1);
        }
    }
    0
}

/// Nanoseconds for `procs` processes (at most 8) running `r` at once,
/// each with its own buffer faulted in beforehand, started together
/// through a pipe: from the start to the last one's last read (each
/// stores its end time in a shared page; exits are not timed); or an
/// error
fn parallel(vm: &mut Space, fd: i32, r: Run, procs: u64) -> i64 {
    let ends = vm.mmap(
        0,
        4096,
        PROT_READ | PROT_WRITE,
        MAP_SHARED | MAP_ANONYMOUS,
        -1,
        0,
    );
    let mut pfd = [0i32; 2];
    if ends <= 0 || sys_pipe2(&mut pfd, 0) < 0 {
        return -1;
    }
    let ends = ends as u64;
    let mut pids = [0i64; 8];
    for (k, pid) in pids.iter_mut().enumerate().take(procs as usize) {
        *pid = sys_fork();
        if *pid == 0 {
            sys_close(pfd[1] as u64);
            sys_exit(child(vm, fd, r, k as u64, procs, pfd[0], ends));
        }
    }
    sys_close(pfd[0] as u64);
    let t = now_ns();
    let go = [0u8; 8];
    sys_write(pfd[1] as u64, &go[..procs as usize]);
    let mut ok = true;
    for &pid in pids.iter().take(procs as usize) {
        let mut st = 0i32;
        ok &= pid > 0 && sys_wait4(pid, Some(&mut st), 0, None) == pid && st == 0;
    }
    sys_close(pfd[1] as u64);
    let mut last = 0;
    for k in 0..procs {
        // SAFETY: the shared page, one slot per process, all exited
        last = last.max(unsafe { core::ptr::read_volatile((ends as *const i64).add(k as usize)) });
    }
    vm.munmap(ends, 4096);
    if ok { last - t } else { -1 }
}

/// A parallel run's process `k`: buffer faulted in, then the start
/// (a byte on `go`), the reads, its end time in slot `k` of `ends`;
/// exit status 0 if every read was whole
fn child(vm: &mut Space, fd: i32, r: Run, k: u64, procs: u64, go: i32, ends: u64) -> u64 {
    let buf = vm.mmap(
        0,
        r.len,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    );
    if buf <= 0 {
        return 1;
    }
    // SAFETY: the mapping just made, `r.len` bytes
    unsafe { core::ptr::write_bytes(buf as *mut u8, 0, r.len as usize) };
    let mut b = 0u8;
    sys_read(go as u64, &mut b);
    let e = reads(fd, buf as u64, r, k, procs);
    // SAFETY: slot `k` of the shared page (k < 8)
    unsafe { core::ptr::write_volatile((ends as *mut i64).add(k as usize), now_ns()) };
    u64::from(e != 0)
}

/// DIO_BENCH: <what> <name> <MB/s> MB/s [<IOPS> IOPS] ...
pub fn line(what: &[u8], row: &[(&[u8], i64)], bytes: u64, ios: u64) {
    print(b"DIO_BENCH: ");
    print(what);
    for &(name, ns) in row {
        print(name);
        if ns <= 0 {
            print(b"error ");
            print_num(ns);
            continue;
        }
        print_num(bytes as i64 * 1000 / ns);
        print(b" MB/s");
        if ios > 0 {
            print(b" ");
            print_num(ios as i64 * 1_000_000_000 / ns);
            print(b" IOPS");
        }
    }
    println(b"");
}

/// The vfat file the vfat rows read (16 MiB on vda1, 512-byte clusters)
const VFAT_FILE: &CStr = c"/tmp/vfat_bench/BENCH.BIN";
const VFAT_MNT: &CStr = c"/tmp/vfat_bench";
const VFAT_SIZE: u64 = 16 * MIB;

/// Drop the clean page cache (vm.drop_caches 1): a cold buffered run
fn drop_caches() {
    let fd = sys_open(c"/proc/sys/vm/drop_caches", O_WRONLY, 0);
    if fd >= 0 {
        sys_write(fd as u64, b"1\n");
        sys_close(fd as u64);
    }
}

/// vfat rows: a 16 MiB file on vda1, buffered (cold) and direct, 1 MiB
/// sequential and 4 KiB random reads at depth 1
fn vfat(buf: u64) {
    let Some(p1) = find_blkdev(b"vd", 32768) else {
        println(b"DIO_BENCH: no vda1");
        return;
    };
    sys_mkdir(VFAT_MNT, 0o755);
    let m = sys_mount(
        Some(&p1.path()),
        VFAT_MNT,
        Some(c"vfat"),
        0,
        Some(c"iocharset=cp437"),
    );
    if m != 0 {
        println(b"DIO_BENCH: vfat mount error");
        return;
    }
    if vfat_fill(buf) {
        let b = sys_open(VFAT_FILE, O_RDONLY, 0) as i32;
        let d = sys_open(VFAT_FILE, O_RDONLY | O_DIRECT, 0) as i32;
        let seq = Run {
            len: MIB,
            n: SEQ / MIB,
            random: false,
            flags: 0,
        };
        let rnd = Run {
            len: 4096,
            n: RAND,
            random: true,
            flags: 0,
        };
        let cold = |fd, r| {
            drop_caches();
            timed(fd, buf, r, false)
        };
        let row = [
            (&b" buffered "[..], cold(b, seq)),
            (b" direct ", timed(d, buf, seq, false)),
        ];
        line(b"vfat seq 1M QD1", &row, SEQ, 0);
        let row = [
            (&b" buffered "[..], cold(b, rnd)),
            (b" direct ", timed(d, buf, rnd, false)),
        ];
        line(b"vfat rand 4K QD1", &row, RAND * 4096, RAND);
        sys_close(b as u64);
        sys_close(d as u64);
    } else {
        println(b"DIO_BENCH: vfat file error");
    }
    sys_unlink(VFAT_FILE);
    sys_umount2(VFAT_MNT, 0);
    sys_rmdir(VFAT_MNT);
}

/// Write the vfat file, 1 MiB at a time through `buf`, and fsync it
fn vfat_fill(buf: u64) -> bool {
    let fd = sys_open(VFAT_FILE, O_RDWR | O_CREAT | O_TRUNC, 0o644) as i32;
    if fd < 0 {
        return false;
    }
    // SAFETY: the 1 MiB benchmark buffer
    unsafe { core::ptr::write_bytes(buf as *mut u8, 0x5a, MIB as usize) };
    let mut ok = true;
    let mut off = 0;
    while ok && off < VFAT_SIZE {
        // SAFETY: the 1 MiB benchmark buffer
        ok = sys_pwrite64(
            fd,
            unsafe { Span::new(buf as *mut u8, MIB as usize) },
            off as i64,
        ) == MIB as i64;
        off += MIB;
    }
    ok &= sys_fsync(fd) == 0;
    sys_close(fd as u64);
    ok
}
