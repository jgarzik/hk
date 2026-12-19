//! /proc/cpuinfo (Linux arch/*/kernel c_show)
//!
//! - PROC_CPUINFO: a "processor" line for each online CPU, counting up
//!   (how programs count CPUs), each with the architecture's
//!   identification and a feature line naming what every CPU has

use crate::harness::verdict_detail;
use crate::helpers::read_file;
use hk_syscall::sys_sched_getaffinity;

/// The value after "key<tabs>: ", if `line` is `key`'s
fn value<'a>(line: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let rest = line.strip_prefix(key)?;
    let rest = &rest[rest.iter().take_while(|&&c| c == b'\t').count()..];
    Some(rest.strip_prefix(b":")?.trim_ascii())
}

/// 0, else the failing step
fn check(text: &[u8]) -> i64 {
    let (id, features, always): (&[u8], &[u8], &[&[u8]]) = if cfg!(target_arch = "x86_64") {
        (
            b"vendor_id",
            b"flags",
            &[b"fpu", b"sse2", b"lm", b"syscall"],
        )
    } else {
        (b"CPU implementer", b"Features", &[b"fp", b"asimd"])
    };
    let lines = || text.split(|&c| c == b'\n');
    let mut cpus = 0u32;
    for v in lines().filter_map(|l| value(l, b"processor")) {
        let n: Option<u32> = core::str::from_utf8(v).ok().and_then(|s| s.parse().ok());
        if n != Some(cpus) {
            return 1;
        }
        cpus += 1;
    }
    let mut mask = [0u64; 16];
    if sys_sched_getaffinity(0, 128, mask.as_mut_ptr().cast()) <= 0 {
        return 2;
    }
    if cpus != mask.iter().map(|m| m.count_ones()).sum::<u32>() {
        return 3;
    }
    if lines()
        .filter_map(|l| value(l, id))
        .filter(|v| !v.is_empty())
        .count()
        != cpus as usize
    {
        return 4;
    }
    let complete = |v: &&[u8]| {
        always
            .iter()
            .all(|f| v.split(|&c| c == b' ').any(|w| w == *f))
    };
    if lines()
        .filter_map(|l| value(l, features))
        .filter(complete)
        .count()
        != cpus as usize
    {
        return 5;
    }
    0
}

pub fn run_tests() {
    let mut buf = [0u8; 16384];
    let n = read_file(b"/proc/cpuinfo\0", &mut buf).max(0) as usize;
    let bad = check(&buf[..n]);
    verdict_detail(b"PROC_CPUINFO", bad == 0, bad);
}
