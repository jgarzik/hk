//! /proc/interrupts (Linux kernel/irq/proc.c show_interrupts)
//!
//! - PROC_INTERRUPTS: a header naming each CPU, then a row per device line
//!   with a handler: its number, one count per CPU, the controller and the
//!   handlers; by now some line has taken an interrupt

use crate::harness::verdict_detail;
use crate::helpers::read_file;

fn words(line: &[u8]) -> impl Iterator<Item = &[u8]> {
    line.split(|&c| c == b' ').filter(|w| !w.is_empty())
}

fn number(w: &[u8]) -> Option<u64> {
    core::str::from_utf8(w).ok()?.parse().ok()
}

/// 0, else the failing step
fn check(text: &[u8]) -> i64 {
    // Whole lines only
    let end = text.iter().rposition(|&c| c == b'\n').unwrap_or(0);
    let mut lines = text[..end].split(|&c| c == b'\n');
    let header = lines.next().unwrap_or(b"");
    let cpus = words(header).count();
    if words(header).next() != Some(b"CPU0") || !words(header).all(|w| w.starts_with(b"CPU")) {
        return 1;
    }
    let (mut rows, mut total) = (0, 0);
    for line in lines {
        let mut w = words(line);
        let irq = w.next().and_then(|l| l.strip_suffix(b":")).and_then(number);
        if irq.is_none() {
            continue; // the architecture's own rows (LOC, IPI0)
        }
        for _ in 0..cpus {
            match w.next().and_then(number) {
                Some(n) => total += n,
                None => return 2,
            }
        }
        // Controller, its line and trigger, handler
        if w.count() < 3 {
            return 3;
        }
        rows += 1;
    }
    match (rows, total) {
        (0, _) => 4,
        (_, 0) => 5,
        _ => 0,
    }
}

pub fn run_tests() {
    let mut buf = [0u8; 8192];
    let n = read_file(b"/proc/interrupts\0", &mut buf).max(0) as usize;
    let bad = check(&buf[..n]);
    verdict_detail(b"PROC_INTERRUPTS", bad == 0, bad);
}
