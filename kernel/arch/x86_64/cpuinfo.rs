//! `/proc/cpuinfo` (Linux arch/x86/kernel/cpu/proc.c show_cpuinfo)
//!
//! Identification and flags come from CPUID on the reading CPU: the same
//! on every CPU of the machines hk runs on. A flag shows only if programs
//! can use it: not the AVX family without the AVX state in XCR0, and not
//! features this kernel leaves off (AVX-512, FSGSBASE, PKU, UMIP,
//! VMX).

use crate::util::kmem::TryReserveExt;
use crate::util::string::until_nul;
use alloc::string::String;
use core::fmt::Write;
use core::sync::atomic::Ordering;

use super::cpu::cpuid;
use super::fpu;

/// CPUID register in [`FLAGS`]
#[derive(Clone, Copy)]
enum Reg {
    Ebx,
    Ecx,
    Edx,
    Eax,
}

/// (leaf, subleaf, register, names by bit), in the order of Linux's
/// capability words; names separated by spaces, `-` for a bit not shown
const FLAGS: [(u32, u32, Reg, &str); 8] = [
    (
        1,
        0,
        Reg::Edx,
        "fpu vme de pse tsc msr pae mce cx8 apic - sep mtrr pge mca cmov pat pse36 pn clflush - \
         dts acpi mmx fxsr sse sse2 ss ht tm - pbe",
    ),
    (
        0x8000_0001,
        0,
        Reg::Edx,
        "- - - - - - - - - - - syscall - - - - - - - - nx - mmxext - - fxsr_opt pdpe1gb rdtscp \
         - lm 3dnowext 3dnow",
    ),
    (
        1,
        0,
        Reg::Ecx,
        "pni pclmulqdq dtes64 monitor ds_cpl - - est tm2 ssse3 cid sdbg fma cx16 xtpr pdcm - pcid \
         dca sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave - avx f16c rdrand \
         hypervisor",
    ),
    (
        0x8000_0001,
        0,
        Reg::Ecx,
        "lahf_lm cmp_legacy - extapic cr8_legacy abm sse4a misalignsse 3dnowprefetch osvw - xop \
         - - - - fma4 tce - - - tbm topoext",
    ),
    (
        7,
        0,
        Reg::Ebx,
        "- tsc_adjust - bmi1 hle avx2 - smep bmi2 erms invpcid rtm - - - - - - rdseed adx smap - - \
         clflushopt clwb - - - - sha_ni",
    ),
    (0xd, 1, Reg::Eax, "xsaveopt xsavec xgetbv1"),
    (7, 1, Reg::Eax, "- - - - avx_vnni"),
    (
        7,
        0,
        Reg::Ecx,
        "- - - - - - - - gfni vaes vpclmulqdq - - - - - - - - - - - rdpid - - cldemote - movdiri \
         movdir64b",
    ),
];

/// Shown only with the AVX state enabled
const NEEDS_AVX: [&str; 9] = [
    "avx",
    "f16c",
    "fma",
    "fma4",
    "xop",
    "avx2",
    "avx_vnni",
    "vaes",
    "vpclmulqdq",
];

/// Append the names of `bits` that programs can use
fn push_flags(out: &mut String, names: &str, bits: u32, xfeatures: u64) {
    for (i, name) in names.split_ascii_whitespace().enumerate() {
        let on = bits & (1 << i) != 0
            && name != "-"
            && (name != "pcid" || super::tlb::pcid_on())
            && (fpu::has_avx(xfeatures) || !NEEDS_AVX.contains(&name))
            && (xfeatures != 0 || !name.starts_with("xsave") && name != "xgetbv1");
        if on {
            let _ = write!(out, " {name}");
        }
    }
}

/// Family, model and stepping of CPUID.1:EAX (Linux x86_family,
/// x86_model, x86_stepping)
pub(super) fn signature(eax: u32) -> (u32, u32, u32) {
    let mut family = (eax >> 8) & 0xf;
    if family == 0xf {
        family += (eax >> 20) & 0xff;
    }
    let mut model = (eax >> 4) & 0xf;
    if family >= 6 {
        model += ((eax >> 16) & 0xf) << 4;
    }
    (family, model, eax & 0xf)
}

/// Where an APIC id splits into package, core and thread
#[derive(Clone, Copy)]
struct Topology {
    smt_shift: u32,
    pkg_shift: u32,
}

impl Topology {
    /// CPUID leaf 0xb; without it, the id space of a package from leaf 1
    /// with one thread per core
    fn read(max_leaf: u32) -> Self {
        if max_leaf >= 0xb {
            let (smt, n, ..) = cpuid(0xb, 0);
            if n != 0 {
                let smt_shift = smt & 0x1f;
                let pkg_shift = (cpuid(0xb, 1).0 & 0x1f).max(smt_shift);
                return Self {
                    smt_shift,
                    pkg_shift,
                };
            }
        }
        let (_, ebx, _, edx) = cpuid(1, 0);
        let ids = if edx & (1 << 28) != 0 {
            ((ebx >> 16) & 0xff).max(1)
        } else {
            1
        };
        Self {
            smt_shift: 0,
            pkg_shift: ids.next_power_of_two().trailing_zeros(),
        }
    }

    fn package(self, apic: u32) -> u32 {
        apic >> self.pkg_shift
    }

    fn core(self, apic: u32) -> u32 {
        (apic >> self.smt_shift) & ((1 << (self.pkg_shift - self.smt_shift)) - 1)
    }

    /// Of `apic`'s package, among the CPUs `ids`: (CPUs, cores)
    fn count(self, apic: u32, ids: &[u32]) -> (usize, usize) {
        let mates = || {
            ids.iter()
                .filter(|&&i| self.package(i) == self.package(apic))
        };
        // A core counts at its first CPU
        let cores = mates()
            .enumerate()
            .filter(|&(n, &i)| !mates().take(n).any(|&j| self.core(j) == self.core(i)))
            .count();
        (mates().count(), cores)
    }
}

/// The last-level cache in KB, 0 if unknown (Linux x86_cache_size)
fn cache_kb(max_leaf: u32, max_ext: u32) -> u32 {
    let mut kb = 0;
    if max_leaf >= 4 {
        for i in 0..8 {
            let (eax, ebx, ecx, _) = cpuid(4, i);
            match eax & 0x1f {
                0 => break,
                2 => continue, // instructions
                _ => {}
            }
            let ways = (ebx >> 22) + 1;
            let parts = ((ebx >> 12) & 0x3ff) + 1;
            let line = (ebx & 0xfff) + 1;
            let size = u64::from(ways) * u64::from(parts) * u64::from(line) * (u64::from(ecx) + 1);
            kb = kb.max((size >> 10) as u32);
        }
    }
    if kb == 0 && max_ext >= 0x8000_0006 {
        kb = cpuid(0x8000_0006, 0).2 >> 16; // AMD: the L2
    }
    kb
}

/// The ASCII text in CPUID registers, up to a NUL, trimmed
fn text<const N: usize>(regs: [u32; N], buf: &mut [u8; 48]) -> &str {
    for (b, r) in buf.as_chunks_mut::<4>().0.iter_mut().zip(regs) {
        *b = r.to_le_bytes();
    }
    core::str::from_utf8(until_nul(buf)).unwrap_or("").trim()
}

fn or_unknown(s: &str) -> &str {
    if s.is_empty() { "unknown" } else { s }
}

/// Linux x86_power_flags (CPUID 0x80000007 EDX); bit 8, the invariant
/// TSC, has an empty name
const POWER: [&str; 13] = [
    " ts",
    " fid",
    " vid",
    " ttp",
    " tm",
    " stc",
    " 100mhzsteps",
    " hwpstate",
    "",
    " cpb",
    " eff_freq_ro",
    " proc_feedback",
    " acc_power",
];

/// The entries of the CPUs `cpus`
pub fn show(cpus: &[u32], out: &mut String) {
    let apic_id = |cpu: u32| {
        super::percpu::get_percpu(cpu)
            .apic_id
            .load(Ordering::Relaxed)
    };
    let mut ids = alloc::vec::Vec::new();
    if ids.ktry_reserve_exact(cpus.len()).is_err() {
        return;
    }
    ids.extend(cpus.iter().map(|&c| apic_id(c)));

    let (max_leaf, b, c, d) = cpuid(0, 0);
    let max_ext = cpuid(0x8000_0000, 0).0;
    let (mut vbuf, mut mbuf) = ([0; 48], [0; 48]);
    let vendor = text([b, d, c], &mut vbuf);
    let mut brand = [0; 12];
    if max_ext >= 0x8000_0004 {
        for (i, regs) in brand.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let (a, b, c, d) = cpuid(0x8000_0002 + i as u32, 0);
            *regs = [a, b, c, d];
        }
    }
    let model_name = text(brand, &mut mbuf);
    let (sig, misc, ..) = cpuid(1, 0);
    let (family, model, stepping) = signature(sig);
    let hz = crate::time::TIMEKEEPER.tsc_hz();
    let cache = cache_kb(max_leaf, max_ext);
    let clflush = ((misc >> 8) & 0xff) * 8;
    let (phys, virt) = match max_ext {
        0x8000_0008.. => {
            let a = cpuid(0x8000_0008, 0).0;
            (a & 0xff, (a >> 8) & 0xff)
        }
        _ => (36, 48),
    };
    let power = if max_ext >= 0x8000_0007 {
        cpuid(0x8000_0007, 0).3
    } else {
        0
    };
    let topo = Topology::read(max_leaf);

    for (&cpu, &apic) in cpus.iter().zip(&ids) {
        let _ = write!(
            out,
            "processor\t: {cpu}\nvendor_id\t: {}\ncpu family\t: {family}\nmodel\t\t: {model}\n\
             model name\t: {}\nstepping\t: {stepping}\ncpu MHz\t\t: {}.{:03}\n",
            or_unknown(vendor),
            or_unknown(model_name),
            hz / 1_000_000,
            hz / 1000 % 1000,
        );
        if cache != 0 {
            let _ = writeln!(out, "cache size\t: {cache} KB");
        }
        let (siblings, cores) = topo.count(apic, &ids);
        let _ = write!(
            out,
            "physical id\t: {}\nsiblings\t: {siblings}\ncore id\t\t: {}\ncpu cores\t: {cores}\n\
             apicid\t\t: {apic}\ninitial apicid\t: {apic}\nfpu\t\t: yes\nfpu_exception\t: yes\n\
             cpuid level\t: {max_leaf}\nwp\t\t: yes\nflags\t\t:",
            topo.package(apic),
            topo.core(apic),
        );
        for (leaf, sub, reg, names) in FLAGS {
            let max = if leaf >= 0x8000_0000 {
                max_ext
            } else {
                max_leaf
            };
            if leaf > max || (leaf == 7 && sub > cpuid(7, 0).0) {
                continue;
            }
            let (a, b, c, d) = cpuid(leaf, sub);
            let bits = match reg {
                Reg::Eax => a,
                Reg::Ebx => b,
                Reg::Ecx => c,
                Reg::Edx => d,
            };
            push_flags(out, names, bits, fpu::xfeatures());
        }
        // Linux's bogomips is two per TSC cycle
        let _ = write!(
            out,
            "\nbogomips\t: {}.{:02}\nclflush size\t: {clflush}\ncache_alignment\t: {clflush}\n\
             address sizes\t: {phys} bits physical, {virt} bits virtual\npower management:",
            hz / 500_000,
            hz / 5000 % 100,
        );
        for (i, name) in POWER.iter().enumerate() {
            if power & (1 << i) != 0 {
                out.push_str(name);
            }
        }
        out.push_str("\n\n");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures() {
        // Haswell i5-4590 (the OptiPlex 3020), Zen 3, a pre-family-6 CPU
        assert_eq!(signature(0x0003_06c3), (6, 60, 3));
        assert_eq!(signature(0x00a2_0f10), (25, 33, 0));
        assert_eq!(signature(0x0000_0543), (5, 4, 3));
    }

    /// Two packages of two cores with two threads, one CPU offline
    #[test]
    fn topology() {
        let t = Topology {
            smt_shift: 1,
            pkg_shift: 4,
        };
        let ids = [0, 1, 2, 3, 16, 17, 18];
        assert_eq!((t.package(17), t.core(17)), (1, 0));
        assert_eq!((t.package(3), t.core(3)), (0, 1));
        assert_eq!(t.count(0, &ids), (4, 2));
        assert_eq!(t.count(18, &ids), (3, 2));
        // One thread, no shared id space
        let t = Topology {
            smt_shift: 0,
            pkg_shift: 0,
        };
        assert_eq!(t.count(1, &[0, 1]), (1, 1));
        assert_eq!((t.package(1), t.core(1)), (1, 0));
    }

    /// Every name has a bit, and what the kernel left off is not shown
    #[test]
    fn flags() {
        for (.., names) in FLAGS {
            assert!(names.split_ascii_whitespace().count() <= 32);
        }
        let ecx1 = FLAGS[2].3;
        let show = |xf| {
            let mut s = String::new();
            push_flags(&mut s, ecx1, 1 | 1 << 12 | 1 << 26 | 1 << 28 | 1 << 31, xf);
            s
        };
        assert_eq!(show(7), " pni fma xsave avx hypervisor");
        assert_eq!(show(3), " pni xsave hypervisor");
        assert_eq!(show(0), " pni hypervisor");
    }
}
