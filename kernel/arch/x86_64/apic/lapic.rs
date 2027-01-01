//! Local APIC (Advanced Programmable Interrupt Controller) driver
//!
//! Each CPU has its own Local APIC for handling interrupts and IPIs.
//! This module provides functions to:
//! - Enable/configure the Local APIC
//! - Send Inter-Processor Interrupts (IPIs)
//! - Handle the APIC timer
//!
//! ## Mode
//!
//! The registers are reached through the register page (xAPIC) or
//! through MSRs (x2APIC), and every access goes through one accessor
//! (`LocalApic::read`, `write` and `icr`) that knows which. The mode is
//! chosen once, on the boot CPU ([`LocalApic::init`], Linux check_x2apic
//! and try_to_enable_x2apic), and every other CPU enters it before it
//! touches its APIC ([`LocalApic::setup_mode`], Linux x2apic_setup).
//!
//! hk has no interrupt remapping, so the rule is Linux's without it.
//! An I/O APIC entry and an MSI address carry an 8-bit destination,
//! which reaches an x2APIC id only where a hypervisor says so: x2APIC
//! is entered under KVM, with APIC ids up to 255. Anywhere else x2APIC
//! that firmware enabled is switched back to xAPIC, unless the boot
//! CPU's id does not fit xAPIC (a panic, as in Linux) or firmware
//! locked the mode (it then stays).

use crate::mm::PAGE_SIZE;
use crate::sync::BootOnce;

// LAPIC register offsets (from base address)
const LAPIC_ID: u32 = 0x020; // Local APIC ID
const LAPIC_VERSION: u32 = 0x030; // Local APIC Version
const LAPIC_TPR: u32 = 0x080; // Task Priority Register
const LAPIC_EOI: u32 = 0x0B0; // End of Interrupt
const LAPIC_SVR: u32 = 0x0F0; // Spurious Interrupt Vector Register
const LAPIC_ESR: u32 = 0x280; // Error Status Register
const LAPIC_CMCI_LVT: u32 = 0x2F0; // Corrected machine-check interrupt
const LAPIC_ICR_LOW: u32 = 0x300; // Interrupt Command Register (bits 0-31)
const LAPIC_ICR_HIGH: u32 = 0x310; // Interrupt Command Register (bits 32-63)
const LAPIC_TIMER_LVT: u32 = 0x320; // Timer Local Vector Table entry
const LAPIC_THERMAL_LVT: u32 = 0x330;
const LAPIC_PERF_LVT: u32 = 0x340;
const LAPIC_LINT0_LVT: u32 = 0x350;
const LAPIC_LINT1_LVT: u32 = 0x360;
const LAPIC_ERROR_LVT: u32 = 0x370;
const LAPIC_ISR: u32 = 0x100; // In-Service Register (8 x 32 bits, 0x10 apart)
const LAPIC_TIMER_INIT: u32 = 0x380; // Timer Initial Count
const LAPIC_TIMER_CURRENT: u32 = 0x390; // Timer Current Count
const LAPIC_TIMER_DIV: u32 = 0x3E0; // Timer Divide Configuration

// SVR bits
const SVR_ENABLE: u32 = 0x100; // APIC Software Enable
const SVR_SPURIOUS_VECTOR: u32 = 0xFF; // Spurious interrupt vector

// ICR delivery modes
const ICR_INIT: u32 = 0x00500;
const ICR_STARTUP: u32 = 0x00600;

// ICR level/trigger
const ICR_LEVEL_ASSERT: u32 = 0x04000;
const ICR_LEVEL_DEASSERT: u32 = 0x00000;
const ICR_TRIGGER_LEVEL: u32 = 0x08000;

// ICR delivery status
const ICR_DELIVERY_PENDING: u32 = 0x1000;

// ICR destination shorthand: all CPUs excluding self (bits 19:18 = 0b11)
const ICR_DEST_ALL_EXCL_SELF: u32 = 0x000C_0000;

// Timer LVT bits
const TIMER_MASKED: u32 = 0x10000;

// Timer divide values
const TIMER_DIV_16: u32 = 0x3;

/// How the local APICs' registers are reached
#[derive(Clone, Copy)]
enum Regs {
    /// xAPIC: the register page (the same address on every CPU)
    Mmio(IoMem),
    /// x2APIC: MSR `x2apic_msr(register)`
    Msr,
}

/// The mode every CPU's LAPIC runs in: set once by the boot CPU
/// ([`LocalApic::init`]) before any other CPU starts
static LAPIC: spin::Once<Regs> = spin::Once::new();

/// Calibrated LAPIC timer rate (set once by BSP, read by APs).
#[derive(Clone, Copy)]
struct LapicTimerRate {
    ticks_per_ms: u32,
    /// Fixed-point multiplier for `ticks = (delta_ns * mult) >> 32`
    /// (eliminates 128-bit division in `set_next_event`).
    ns_to_ticks_mult: u64,
}

static LAPIC_TIMER_RATE: BootOnce<LapicTimerRate> = BootOnce::new();

/// The MSR that is xAPIC register `reg` in x2APIC mode
const fn x2apic_msr(reg: u32) -> u32 {
    0x800 + (reg >> 4)
}

/// Local APIC interface
pub struct LocalApic {
    regs: Regs,
}

impl LocalApic {
    /// Choose the APIC mode on the boot CPU and enter it; `base` is the
    /// register page, used in xAPIC mode
    ///
    /// # Safety
    /// The base address must be a valid, mapped LAPIC MMIO region; on
    /// the boot CPU, before any other CPU is started.
    pub unsafe fn init(base: u64) -> Self {
        let p = core::ptr::NonNull::new(crate::util::addr::fixed::<u8>(base as usize))
            .expect("LAPIC base");
        let regs = *LAPIC.call_once(|| {
            if choose_x2apic() {
                Regs::Msr
            } else {
                // SAFETY: the caller's mapped LAPIC page (4KB of registers)
                Regs::Mmio(unsafe { IoMem::new(p, PAGE_SIZE as usize) })
            }
        });
        Self { regs }
    }

    /// Get a LocalApic instance in the mode the boot CPU chose
    ///
    /// # Panics
    /// Panics if the LAPIC has not been initialized.
    pub fn get() -> Self {
        Self {
            regs: *LAPIC.get().expect("LAPIC not initialized"),
        }
    }

    /// Put this CPU's APIC in the machine's mode, before its first
    /// register access (Linux x2apic_setup on a secondary CPU): it
    /// comes out of INIT in xAPIC mode, or as firmware left it
    pub fn setup_mode(&self) {
        match self.regs {
            Regs::Msr => x2apic_enable(),
            Regs::Mmio(_) => x2apic_disable(),
        }
    }

    /// The largest APIC id a CPU may have (Linux apic->max_apic_id):
    /// 0xFF is xAPIC's broadcast; x2APIC without interrupt remapping is
    /// limited by the 8-bit I/O APIC and MSI destinations
    /// (x2apic_set_max_apicid(255))
    pub fn max_apic_id(&self) -> u32 {
        match self.regs {
            Regs::Mmio(_) => 0xFE,
            Regs::Msr => 0xFF,
        }
    }

    /// Read a 32-bit LAPIC register
    #[inline]
    fn read(&self, reg: u32) -> u32 {
        match self.regs {
            Regs::Mmio(m) => m.read32(reg as usize),
            // The registers are the MSRs' low halves
            Regs::Msr => rdmsr(x2apic_msr(reg)) as u32,
        }
    }

    /// Write a 32-bit LAPIC register
    #[inline]
    fn write(&self, reg: u32, value: u32) {
        match self.regs {
            Regs::Mmio(m) => m.write32(reg as usize, value),
            // SAFETY: an x2APIC register of this CPU, which is in
            // x2APIC mode (`init`, `setup_mode`); none of them changes
            // how memory is reached
            Regs::Msr => unsafe { wrmsr(x2apic_msr(reg), u64::from(value)) },
        }
    }

    /// Send the interrupt command `cmd` (ICR bits 0-31) to the CPU with
    /// APIC id `dest`; the caller has interrupts off, so an interrupt
    /// handler's command cannot interleave with this one.
    ///
    /// xAPIC: once the previous command has left (Linux
    /// __xapic_wait_icr_idle), the destination and then the command;
    /// MMIO stores keep program order with earlier stores. x2APIC: both
    /// in one MSR write (Linux native_x2apic_icr_write), which is not
    /// serializing, so earlier stores (a queued call) are fenced first
    /// (Linux weak_wrmsr_fence).
    fn icr(&self, dest: u32, cmd: u32) {
        match self.regs {
            Regs::Mmio(m) => {
                self.wait_icr_idle();
                m.write32(LAPIC_ICR_HIGH as usize, dest << 24);
                m.write32(LAPIC_ICR_LOW as usize, cmd);
            }
            Regs::Msr => {
                // SAFETY: fences, then a write of this CPU's x2APIC ICR
                unsafe {
                    core::arch::asm!(
                        "mfence",
                        "lfence",
                        "wrmsr",
                        in("ecx") x2apic_msr(LAPIC_ICR_LOW),
                        in("eax") cmd,
                        in("edx") dest,
                        options(nostack)
                    )
                };
            }
        }
    }

    /// Wait until the last command has left this CPU's APIC (xAPIC's
    /// delivery status; x2APIC has none, a command is sent when its
    /// write returns)
    fn wait_icr_idle(&self) {
        if let Regs::Mmio(m) = self.regs {
            while m.read32(LAPIC_ICR_LOW as usize) & ICR_DELIVERY_PENDING != 0 {
                core::hint::spin_loop();
            }
        }
    }

    /// Get this CPU's APIC ID: xAPIC's 8 bits, x2APIC's 32
    pub fn id(&self) -> u32 {
        match self.regs {
            Regs::Mmio(_) => self.read(LAPIC_ID) >> 24,
            Regs::Msr => self.read(LAPIC_ID),
        }
    }

    /// Get the LAPIC version
    pub fn version(&self) -> u32 {
        self.read(LAPIC_VERSION)
    }

    /// BSP only: let the 8259 PIC reach this CPU through LINT0 (ExtINT)
    /// and NMIs through LINT1 (Intel MP spec "virtual wire" mode, Linux
    /// setup_local_APIC). Without it, every PIC-routed device IRQ (PCI
    /// INTx on QEMU `pc`) is silently lost once the LAPIC is enabled.
    pub fn enable_pic_virtual_wire(&self) {
        const APIC_DM_EXTINT: u32 = 0x700;
        const APIC_DM_NMI: u32 = 0x400;
        self.write(LAPIC_LINT0_LVT, APIC_DM_EXTINT);
        self.write(LAPIC_LINT1_LVT, APIC_DM_NMI);
    }

    /// Enable the Local APIC
    pub fn enable(&self) {
        // Set spurious vector and enable APIC
        let svr = SVR_ENABLE | SVR_SPURIOUS_VECTOR;
        self.write(LAPIC_SVR, svr);

        // Clear error status (write twice as per Intel manual)
        self.write(LAPIC_ESR, 0);
        self.write(LAPIC_ESR, 0);

        // Set task priority to 0 (accept all interrupts)
        self.write(LAPIC_TPR, 0);

        // Mask LINT0 and LINT1
        self.write(LAPIC_LINT0_LVT, TIMER_MASKED);
        self.write(LAPIC_LINT1_LVT, TIMER_MASKED);

        // Disable performance counter, thermal and corrected
        // machine-check interrupts: firmware may leave them unmasked on
        // the BSP, on vectors nothing handles (Linux clear_local_APIC)
        let maxlvt = self.maxlvt();
        if maxlvt >= 4 {
            self.write(LAPIC_PERF_LVT, TIMER_MASKED);
        }
        if maxlvt >= 5 {
            self.write(LAPIC_THERMAL_LVT, TIMER_MASKED);
        }
        if maxlvt >= 6 {
            self.write(LAPIC_CMCI_LVT, TIMER_MASKED);
        }

        // APIC errors raise ERROR_APIC_VECTOR (Linux setup_local_APIC
        // and lapic_setup_esr): clear the ESR, then unmask
        self.write(LAPIC_ESR, 0);
        self.write(LAPIC_ERROR_LVT, u32::from(ERROR_APIC_VECTOR));
        self.write(LAPIC_ESR, 0);
    }

    /// Index of the highest LVT entry (Linux lapic_get_maxlvt)
    fn maxlvt(&self) -> u32 {
        (self.version() >> 16) & 0xFF
    }

    /// Send an INIT IPI to another processor: asserted, then deasserted
    /// in xAPIC mode (Intel SDM Vol. 3A 10.12.9 forbids INIT level
    /// de-assert in x2APIC mode, where it raises #GP).
    pub fn send_init(&self, apic_id: u32) {
        self.icr(apic_id, ICR_INIT | ICR_LEVEL_ASSERT | ICR_TRIGGER_LEVEL);
        self.wait_icr_idle();
        if matches!(self.regs, Regs::Mmio(_)) {
            self.icr(apic_id, ICR_INIT | ICR_LEVEL_DEASSERT | ICR_TRIGGER_LEVEL);
            self.wait_icr_idle();
        }
    }

    /// Send a Startup IPI (SIPI) to another processor
    ///
    /// The vector specifies the page number (vector * 0x1000 = startup address).
    /// For example, vector 0x08 means the AP starts at physical address 0x8000.
    pub fn send_sipi(&self, apic_id: u32, vector: u8) {
        self.icr(apic_id, ICR_STARTUP | u32::from(vector));
        self.wait_icr_idle();
    }

    /// Configure and start the APIC timer in one-shot mode (the clock
    /// event device: `set_next_event` re-arms it): `initial_count` counts
    /// down at the bus clock over `divider` (a TIMER_DIV_* constant), then
    /// interrupt `vector` fires
    fn start_timer_oneshot(&self, vector: u8, initial_count: u32, divider: u32) {
        // Set divider
        self.write(LAPIC_TIMER_DIV, divider);

        // Set timer LVT entry (one-shot mode: mode bits 0, not masked)
        self.write(LAPIC_TIMER_LVT, u32::from(vector));

        // Set initial count (starts the timer)
        self.write(LAPIC_TIMER_INIT, initial_count);
    }

    /// Get the current timer count
    fn timer_current(&self) -> u32 {
        self.read(LAPIC_TIMER_CURRENT)
    }

    /// The timer's count gone by since it was started from the top,
    /// with the TSC at that read. The count is read between two TSC
    /// reads and the closest pair of a few tries is kept (Linux
    /// tsc_read_refs), so a stall at the read costs a retry, not an
    /// error.
    fn sample(&self) -> (u64, u32) {
        let mut best = (u64::MAX, 0, 0);
        for _ in 0..5 {
            let t1 = super::super::tsc::read_tsc();
            let gone = u32::MAX - self.timer_current();
            let t2 = super::super::tsc::read_tsc();
            let width = t2.wrapping_sub(t1);
            if width < best.0 {
                best = (width, t2, gone);
            }
        }
        (best.1, best.2)
    }

    /// The LAPIC timer's ticks per millisecond at divider 16, counted
    /// against the TSC (Linux calibrate_APIC_clock polls the TSC for
    /// its interval the same way). Both counters are read together at
    /// each end and the rate is their ratio, so a stall in between
    /// stretches both alike. Panics if the timer does not count: the
    /// tick has no other source.
    fn calibrate_timer(&self) -> u32 {
        const CALIBRATION_MS: u32 = 10;
        self.write(LAPIC_TIMER_DIV, TIMER_DIV_16);
        // Masked: it only counts
        self.write(LAPIC_TIMER_LVT, TIMER_MASKED);
        // Down from the top
        self.write(LAPIC_TIMER_INIT, u32::MAX);
        let (t1, c1) = self.sample();
        super::super::tsc::delay_ms(CALIBRATION_MS);
        let (t2, c2) = self.sample();
        // Stop the timer
        self.write(LAPIC_TIMER_INIT, 0);
        let gone = c2.saturating_sub(c1);
        let per_ms = ticks_per_ms(gone, t2.wrapping_sub(t1), super::super::tsc::hz());
        assert!(per_ms > 0, "LAPIC timer does not count");
        per_ms
    }
}

/// A timer that counted `ticks` while a clock of `hz` ticks a second
/// counted `clock`: its ticks per millisecond (0 if neither moved)
fn ticks_per_ms(ticks: u32, clock: u64, hz: u64) -> u32 {
    let per_ms = u128::from(ticks) * u128::from(hz) / (u128::from(clock.max(1)) * 1000);
    u32::try_from(per_ms).unwrap_or(u32::MAX)
}

/// IA32_APIC_BASE MSR: the APIC is enabled (EN), in x2APIC mode (EXTD)
const IA32_APIC_BASE: u32 = 0x1b;
const APIC_BASE_EXTD: u64 = 1 << 10;
const APIC_BASE_EN: u64 = 1 << 11;
/// CPUID.1:ECX: x2APIC, and running under a hypervisor
const CPUID_1_ECX_X2APIC: u32 = 1 << 21;
const CPUID_1_ECX_HYPERVISOR: u32 = 1 << 31;
/// CPUID.7.0:EDX: IA32_ARCH_CAPABILITIES exists
const CPUID_7_EDX_ARCH_CAPABILITIES: u32 = 1 << 29;
/// IA32_ARCH_CAPABILITIES and its bit for IA32_XAPIC_DISABLE_STATUS,
/// whose bit 0 says xAPIC mode is locked out
const IA32_ARCH_CAPABILITIES: u32 = 0x10a;
const ARCH_CAP_XAPIC_DISABLE: u64 = 1 << 21;
const IA32_XAPIC_DISABLE_STATUS: u32 = 0xbd;
const LEGACY_XAPIC_DISABLED: u64 = 1;

use super::super::msr::{cpuid, rdmsr, wrmsr};
use crate::mm::pgtable::mmio::IoMem;

/// Running under KVM (Linux kvm_para_available): the hypervisor bit,
/// and KVM's signature at one of the CPUID bases a hypervisor may use
fn kvm() -> bool {
    const SIGNATURE: [u8; 12] = *b"KVMKVMKVM\0\0\0";
    if cpuid(1, 0).2 & CPUID_1_ECX_HYPERVISOR == 0 {
        return false;
    }
    (0x4000_0000u32..0x4001_0000).step_by(0x100).any(|base| {
        let (_, b, c, d) = cpuid(base, 0);
        [b, c, d]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .eq(SIGNATURE)
    })
}

/// Firmware locked the APIC in x2APIC mode (Linux x2apic_hw_locked)
fn x2apic_locked() -> bool {
    cpuid(0, 0).0 >= 7
        && cpuid(7, 0).3 & CPUID_7_EDX_ARCH_CAPABILITIES != 0
        && rdmsr(IA32_ARCH_CAPABILITIES) & ARCH_CAP_XAPIC_DISABLE != 0
        && rdmsr(IA32_XAPIC_DISABLE_STATUS) & LEGACY_XAPIC_DISABLED != 0
}

/// Put this CPU's APIC in x2APIC mode if it is not (Linux
/// __x2apic_enable)
fn x2apic_enable() {
    let base = rdmsr(IA32_APIC_BASE);
    if base & APIC_BASE_EXTD == 0 {
        // SAFETY: the CPU has x2APIC (`choose_x2apic` checked CPUID on
        // the boot CPU; the others are the same model); the mode
        // changes how the APIC is reached, not memory
        unsafe { wrmsr(IA32_APIC_BASE, base | APIC_BASE_EXTD) };
    }
}

/// Put this CPU's APIC back in xAPIC mode if firmware left it in
/// x2APIC mode (Linux __x2apic_disable): the only way back is through
/// disabled
fn x2apic_disable() {
    let base = rdmsr(IA32_APIC_BASE);
    if base & APIC_BASE_EXTD != 0 {
        // SAFETY: IA32_APIC_BASE exists; the two writes are the
        // transition the SDM allows (x2APIC to disabled to xAPIC), and
        // change how the APIC is reached, not memory
        unsafe {
            wrmsr(IA32_APIC_BASE, base & !(APIC_BASE_EXTD | APIC_BASE_EN));
            wrmsr(IA32_APIC_BASE, base & !APIC_BASE_EXTD);
        }
    }
}

/// Choose the APIC mode on the boot CPU and enter it (Linux
/// check_x2apic, then try_to_enable_x2apic with no interrupt
/// remapping): true for x2APIC
fn choose_x2apic() -> bool {
    let on = rdmsr(IA32_APIC_BASE) & APIC_BASE_EXTD != 0;
    if !on && cpuid(1, 0).2 & CPUID_1_ECX_X2APIC == 0 {
        return false;
    }
    // 8-bit I/O APIC and MSI destinations reach x2APIC ids only where
    // the hypervisor says so (Linux x86_init.hyper.x2apic_available)
    if kvm() {
        x2apic_enable();
        crate::printkln!("x2apic enabled");
        return true;
    }
    if !on {
        return false;
    }
    // Enabled by firmware, where it cannot be used: back to xAPIC
    // (Linux x2apic_disable)
    let id = rdmsr(x2apic_msr(LAPIC_ID)) as u32;
    assert!(id < 255, "Cannot disable x2apic, id: {id:08x}");
    if x2apic_locked() {
        crate::printkln!("x2apic: locked by firmware, id: {:08x}", id);
        return true;
    }
    x2apic_disable();
    crate::printkln!("x2apic disabled");
    false
}

/// Send the fixed IPI `vector` to the CPU with APIC id `apic_id`
/// (physical destination; Linux __default_send_IPI_dest_field,
/// x2apic_send_IPI). Any context: the ICR is written with interrupts
/// off, so an interrupt handler's IPI cannot interleave with ours.
pub fn send_ipi(apic_id: u32, vector: u8) {
    let _irq = crate::sync::local_irq_guard();
    LocalApic::get().icr(apic_id, u32::from(vector));
}

/// Broadcast the fixed IPI `vector` to every other online CPU in a single
/// ICR write using the `ALL_EXCL_SELF` destination shorthand.
pub fn send_ipi_all_excl_self(vector: u8) {
    let _irq = crate::sync::local_irq_guard();
    LocalApic::get().icr(0, ICR_DEST_ALL_EXCL_SELF | u32::from(vector));
}

/// Send `vector` to `apic_id` if the LAPIC has been initialized; no-op during
/// early boot (the first timer tick drains early-boot `irq_work`).
pub fn send_ipi_if_ready(apic_id: u32, vector: u8) {
    if LAPIC.get().is_some() {
        send_ipi(apic_id, vector);
    }
}

/// Global function to send EOI (for use from interrupt handlers)
#[inline]
pub fn eoi() {
    if let Some(&regs) = LAPIC.get() {
        LocalApic { regs }.write(LAPIC_EOI, 0);
    }
}

/// Vector of the LVT Error entry (Linux ERROR_APIC_VECTOR)
pub const ERROR_APIC_VECTOR: u8 = 0xfe;

/// Vector the LAPIC delivers for a spurious interrupt (SVR; Linux
/// SPURIOUS_APIC_VECTOR)
pub const SPURIOUS_APIC_VECTOR: u8 = SVR_SPURIOUS_VECTOR as u8;

/// Latch and read this CPU's Error Status Register (the write latches
/// the errors seen since the last one); 0 before the LAPIC is mapped
pub fn read_esr() -> u32 {
    if LAPIC.get().is_none() {
        return 0;
    }
    let lapic = LocalApic::get();
    lapic.write(LAPIC_ESR, 0);
    lapic.read(LAPIC_ESR)
}

/// `vector` is in service on this CPU (its ISR bit is set); false
/// before the LAPIC is mapped (a stray vector then is only reported)
pub fn in_service(vector: u8) -> bool {
    if LAPIC.get().is_none() {
        return false;
    }
    let reg = LAPIC_ISR + (u32::from(vector) >> 5) * 0x10;
    LocalApic::get().read(reg) & (1 << (vector & 0x1f)) != 0
}

/// Get the current CPU's APIC ID
pub fn current_apic_id() -> u32 {
    match LAPIC.get() {
        Some(&regs) => LocalApic { regs }.id(),
        // Before the mode is chosen: as firmware left the APIC. In
        // x2APIC mode its id register; else the initial APIC id
        // (CPUID.1 EBX[31:24], Linux's early boot_cpu_physical_apicid
        // source)
        None if rdmsr(IA32_APIC_BASE) & APIC_BASE_EXTD != 0 => rdmsr(x2apic_msr(LAPIC_ID)) as u32,
        None => cpuid(1, 0).1 >> 24,
    }
}

/// Calibrate the LAPIC timer and arm it (one shot) on the BSP
///
/// This must be called on the BSP during boot. APs will use the
/// stored calibration value.
///
/// Returns the ticks per millisecond.
pub fn calibrate_and_start_timer(vector: u8, interval_ms: u32) -> u32 {
    let lapic = LocalApic::get();

    // Calibrate the timer against the TSC
    let ticks_per_ms = lapic.calibrate_timer();

    // Store calibration and precomputed ns->ticks multiplier for APs & clockevent
    let ns_to_ticks_mult = (((u128::from(ticks_per_ms)) << 32) / 1_000_000) as u64;
    LAPIC_TIMER_RATE.set(LapicTimerRate {
        ticks_per_ms,
        ns_to_ticks_mult,
    });

    // Calculate initial count for desired interval
    let initial_count = ticks_per_ms.saturating_mul(interval_ms);

    // Start the one-shot timer with divider 16 (same as calibration)
    lapic.start_timer_oneshot(vector, initial_count, TIMER_DIV_16);

    ticks_per_ms
}

/// Start LAPIC timer on an AP using BSP's calibration
///
/// Must be called after BSP has calibrated the timer.
pub fn start_timer_on_ap(vector: u8, interval_ms: u32) {
    let ticks_per_ms = LAPIC_TIMER_RATE
        .expect("LAPIC timer not calibrated")
        .ticks_per_ms;
    assert!(ticks_per_ms > 0, "LAPIC timer not calibrated");

    let lapic = LocalApic::get();
    let initial_count = ticks_per_ms.saturating_mul(interval_ms);
    lapic.start_timer_oneshot(vector, initial_count, TIMER_DIV_16);
}

/// Program this CPU's timer interrupt `delta_ns` from now (the clock
/// event device, Linux lapic_next_event; interrupts off)
pub fn set_next_event(delta_ns: u64) {
    let mult = LAPIC_TIMER_RATE.get().map_or(0, |r| r.ns_to_ticks_mult);
    let count = ((u128::from(delta_ns) * u128::from(mult)) >> 32).clamp(1, u128::from(u32::MAX));
    LocalApic::get().write(LAPIC_TIMER_INIT, count as u32);
}

#[cfg(test)]
mod tests {
    use super::ticks_per_ms;

    #[test]
    fn timer_rate_is_the_ratio_of_the_counts() {
        // 10 ms of a 3 GHz clock, a timer at 62.5 MHz
        assert_eq!(ticks_per_ms(625_000, 30_000_000, 3_000_000_000), 62_500);
        // The interval ran long (a stall): both counted on, same rate
        assert_eq!(ticks_per_ms(1_250_000, 60_000_000, 3_000_000_000), 62_500);
        // A timer that does not count, a clock that did not move
        assert_eq!(ticks_per_ms(0, 30_000_000, 3_000_000_000), 0);
        assert_eq!(ticks_per_ms(u32::MAX, 0, u64::MAX), u32::MAX);
    }
}
