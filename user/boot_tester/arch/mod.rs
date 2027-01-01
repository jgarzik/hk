//! Architecture-specific tests (some x86-64 only)

#[cfg(target_arch = "x86_64")]
mod arch_gs;
pub(crate) mod fpu;
#[cfg(target_arch = "x86_64")]
mod fs_base;
#[cfg(target_arch = "x86_64")]
mod gs_sel;
#[cfg(target_arch = "x86_64")]
mod ioport;
mod tls;

pub fn cpu() {
    fpu::run_tests();
    #[cfg(target_arch = "x86_64")]
    fs_base::run_tests();
}

/// Fast Ring 0 subset for `hk.r0_test` (FP/SIMD context-switch & migration).
pub fn r0_tests() {
    fpu::run_tests();
}

pub fn thread_state() {
    tls::run_tests();
}

pub fn privileged() {
    #[cfg(target_arch = "x86_64")]
    {
        ioport::run_tests();
        gs_sel::run_tests();
        arch_gs::run_tests();
    }
}
