//! `/proc/cpuinfo` (Linux arch/arm64/kernel/cpuinfo.c c_show)
//!
//! MIDR_EL1 is the reading CPU's, shown for all.

use alloc::string::String;
use core::fmt::Write;

use super::cpu::{elf_hwcap, elf_hwcap2, read_midr};

/// Names of the AT_HWCAP bits `elf_hwcap` reports (Linux hwcap_str)
const HWCAP: [(u32, &str); 8] = [
    (0, "fp"),
    (1, "asimd"),
    (3, "aes"),
    (4, "pmull"),
    (5, "sha1"),
    (6, "sha2"),
    (7, "crc32"),
    (8, "atomics"),
];

/// Names of the AT_HWCAP2 bits `elf_hwcap2` reports
const HWCAP2: [(u32, &str); 7] = [
    (0, "dcpodp"),
    (7, "flagm2"),
    (8, "frint"),
    (13, "i8mm"),
    (14, "bf16"),
    (15, "dgh"),
    (16, "rng"),
];

/// The entries of the CPUs `cpus`
pub fn show(cpus: &[u32], out: &mut String) {
    let midr = read_midr();
    let hz = crate::time::TIMEKEEPER.tsc_hz();
    for cpu in cpus {
        // Linux's loops_per_jiffy is the timer's ticks per jiffy
        let _ = write!(
            out,
            "processor\t: {cpu}\nBogoMIPS\t: {}.{:02}\nFeatures\t:",
            hz / 500_000,
            hz / 5000 % 100
        );
        for (caps, names) in [(elf_hwcap(), &HWCAP[..]), (elf_hwcap2(), &HWCAP2[..])] {
            for (bit, name) in names {
                if caps & (1 << bit) != 0 {
                    let _ = write!(out, " {name}");
                }
            }
        }
        let _ = write!(
            out,
            "\nCPU implementer\t: 0x{:02x}\nCPU architecture: 8\nCPU variant\t: 0x{:x}\n\
             CPU part\t: 0x{:03x}\nCPU revision\t: {}\n\n",
            (midr >> 24) & 0xff,
            (midr >> 20) & 0xf,
            (midr >> 4) & 0xfff,
            midr & 0xf
        );
    }
}
