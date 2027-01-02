//! PL011 UART driver for AArch64
//!
//! A polled driver for the ARM PL011 UART found in QEMU's virt machine
//! and many real ARM platforms: the early console, and the tty ttyAMA0
//! (Linux amba-pl011).

use alloc::sync::Arc;

use crate::fs::chardev::{DevId, major};
use crate::irq::{IrqFn, IrqRegistration, IrqReturn};
use crate::mm::pgtable::mmio::IoMem;
use crate::printk::console::ConsoleDriver;
use crate::sync::{BootOnce, Spinlock};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::time::timer::{TIMER_HARD, TimerList};
use crate::tty::serial_core::{
    PORT_AMBA, PORT_UNKNOWN, UPF_BOOT_AUTOCONF, UPIO_MEM, UartCfg, UartDesc, UartDevice, UartOps,
    UartPort, UartTty,
};
use crate::tty::termios::{
    CLOCAL, CMSPAR, CRTSCTS, CS5, CS6, CS7, CSIZE, CSTOPB, KTermios, PARENB, PARODD, TIOCM_CAR,
    TIOCM_CTS, TIOCM_DSR, TIOCM_DTR, TIOCM_LOOP, TIOCM_OUT1, TIOCM_OUT2, TIOCM_RNG, TIOCM_RTS,
};
use crate::tty::{Tty, TtyDriver};
use crate::util::error::KernelError;
use crate::util::kalloc::{arc_nofail, try_arc, try_box};
use core::ptr::NonNull;

/// Fallback PL011 physical base on QEMU virt when booting without a DTB.
pub const QEMU_VIRT_PL011_PHYS: u64 = 0x0900_0000;
/// Standard AMBA PrimeCell register block size
const PL011_LEN: usize = 0x1000;

/// PL011 register offsets
mod regs {
    /// Data Register (read/write)
    pub const DR: usize = 0x000;
    /// Flag Register (read only)
    pub const FR: usize = 0x018;
    /// Integer Baud Rate Register
    pub const IBRD: usize = 0x024;
    /// Fractional Baud Rate Register
    pub const FBRD: usize = 0x028;
    /// Line Control Register
    pub const LCR_H: usize = 0x02C;
    /// Control Register
    pub const CR: usize = 0x030;
    /// Interrupt Mask Set/Clear Register
    pub const IMSC: usize = 0x038;
    /// Masked Interrupt Status Register
    pub const MIS: usize = 0x040;
    /// Interrupt Clear Register
    pub const ICR: usize = 0x044;
}

/// Flag Register bits
mod fr {
    /// Clear To Send
    pub const CTS: u32 = 1 << 0;
    /// Data Set Ready
    pub const DSR: u32 = 1 << 1;
    /// Data Carrier Detect
    pub const DCD: u32 = 1 << 2;
    /// UART busy
    pub const BUSY: u32 = 1 << 3;
    /// Receive FIFO empty
    pub const RXFE: u32 = 1 << 4;
    /// Transmit FIFO full
    pub const TXFF: u32 = 1 << 5;
    /// Ring Indicator
    pub const RI: u32 = 1 << 8;
}

/// Interrupt bits (IMSC, MIS, ICR)
mod int {
    /// DCD modem interrupt (Linux UART011_DCDMIM / DCDMIS / DCDMIC)
    pub const DCD: u32 = 1 << 2;
    /// Receive (FIFO level reached)
    pub const RX: u32 = 1 << 4;
    /// Transmit (FIFO at or below its level; Linux UART011_TXIS)
    pub const TX: u32 = 1 << 5;
    /// Receive timeout (FIFO not empty, idle line)
    pub const RT: u32 = 1 << 6;
}

/// Bytes sent per TX interrupt: half the FIFO (Linux pl011_tx_chars'
/// fifosize >> 1)
const TX_BURST: usize = 8;

/// Bounded iteration cap for polled FR.BUSY / FR.TXFF waits so a wedged or
/// absent UART cannot hang a CPU indefinitely under lock with IRQs off.
const POLL_LIMIT: u32 = 1_000_000;

/// Line Control Register bits
mod lcr {
    /// Parity enable
    pub const PEN: u32 = 1 << 1;
    /// Even parity select
    pub const EPS: u32 = 1 << 2;
    /// Two stop bits select
    pub const STP2: u32 = 1 << 3;
    /// Enable FIFOs
    pub const FEN: u32 = 1 << 4;
    /// Word length 5/6/7/8 bits
    pub const WLEN_5: u32 = 0b00 << 5;
    pub const WLEN_6: u32 = 0b01 << 5;
    pub const WLEN_7: u32 = 0b10 << 5;
    pub const WLEN_8: u32 = 0b11 << 5;
    /// Stick parity select
    pub const SPS: u32 = 1 << 7;
}

/// Control Register bits
mod cr {
    /// UART enable
    pub const UARTEN: u32 = 1 << 0;
    /// Loopback enable
    pub const LBE: u32 = 1 << 7;
    /// Transmit enable
    pub const TXE: u32 = 1 << 8;
    /// Receive enable
    pub const RXE: u32 = 1 << 9;
    /// Data Terminal Ready
    pub const DTR: u32 = 1 << 10;
    /// Request To Send
    pub const RTS: u32 = 1 << 11;
    /// Auxiliary Output 1
    pub const OUT1: u32 = 1 << 12;
    /// Auxiliary Output 2
    pub const OUT2: u32 = 1 << 13;
    /// RTS hardware flow control enable
    pub const RTSEN: u32 = 1 << 14;
    /// CTS hardware flow control enable
    pub const CTSEN: u32 = 1 << 15;
}

/// PL011 UART driver
struct Pl011 {
    /// MMIO register window, bound once from DT `/chosen/stdout-path` (or
    /// AMBA probe) before any register access.
    regs: BootOnce<IoMem>,
    /// Its port lock and transmit buffer (Linux uart_port)
    uart: UartPort,
    /// IMSC as last written (Linux uap->im), under the port lock
    im: AtomicU32,
    /// Last observed FR.DCD state (Linux `uap->old_status & UART01x_FR_DCD`),
    /// under the port lock
    old_dcd: AtomicBool,
}

impl Pl011 {
    /// Construct an unbound PL011 driver; [`Self::bind_and_init`] supplies the
    /// DT-discovered physical address and MMIO mapping.
    const fn new() -> Self {
        Self {
            regs: BootOnce::new(),
            uart: UartPort::new(
                UartDesc {
                    line: 0,
                    mapbase: 0,
                    iotype: UPIO_MEM,
                    regshift: 0,
                },
                // Linux pl011_probe: the APB clock (24 MHz on QEMU
                // virt), an r1 PL011's 16-byte FIFO (get_fifosize_arm);
                // the interrupt is known at probe
                UartCfg {
                    type_: PORT_AMBA,
                    iobase: 0,
                    irq: 0,
                    flags: UPF_BOOT_AUTOCONF,
                    uartclk: 24_000_000,
                    custom_divisor: 0,
                    fifosize: 16,
                },
            ),
            im: AtomicU32::new(0),
            old_dcd: AtomicBool::new(false),
        }
    }

    /// Bind the PL011 MMIO window and physical base address once, then
    /// initialize the hardware.
    fn bind_and_init(&self, phys: u64, regs: IoMem) {
        self.uart.set_mapbase(phys);
        self.regs.set(regs);
        self.init();
    }

    /// Write IMSC (under the port lock)
    fn set_im(&self, v: u32) {
        self.im.store(v, Ordering::Relaxed);
        self.write_reg(regs::IMSC, v);
    }

    /// Read a register (0 if the UART has not been bound yet)
    #[inline]
    fn read_reg(&self, offset: usize) -> u32 {
        self.regs.get().map_or(0, |r| r.read32(offset))
    }

    /// Write a register (no-op if the UART has not been bound yet)
    #[inline]
    fn write_reg(&self, offset: usize, value: u32) {
        if let Some(r) = self.regs.get() {
            r.write32(offset, value);
        }
    }

    /// Spin until `bit` clears in `UARTFR`, bounded by [`POLL_LIMIT`].
    fn wait_fr_clear(&self, bit: u32) {
        for _ in 0..POLL_LIMIT {
            if self.read_reg(regs::FR) & bit == 0 {
                return;
            }
            core::hint::spin_loop();
        }
    }

    /// Initialize the UART
    ///
    /// Note: QEMU's PL011 comes pre-initialized, but we configure it anyway
    /// for completeness and to ensure consistent behavior.
    fn init(&self) {
        if self.regs.get().is_none() {
            return;
        }
        // Disable UART while configuring
        self.write_reg(regs::CR, 0);

        // Wait for any current transmission to complete
        self.wait_fr_clear(fr::BUSY);

        // Disable all interrupts
        self.write_reg(regs::IMSC, 0);

        // Set baud rate to 115200 (assuming 24MHz clock, QEMU default)
        // Divisor = 24000000 / (16 * 115200) = 13.0208
        // IBRD = 13, FBRD = round(0.0208 * 64) = 1
        self.write_reg(regs::IBRD, 13);
        self.write_reg(regs::FBRD, 1);

        // Set 8N1, enable FIFOs
        self.write_reg(regs::LCR_H, lcr::WLEN_8 | lcr::FEN);

        // Enable UART, TX, and RX
        self.write_reg(regs::CR, cr::UARTEN | cr::TXE | cr::RXE);
    }

    /// Write a single byte, waiting if necessary
    fn write_byte(&self, byte: u8) {
        if self.regs.get().is_none() {
            return;
        }
        // Wait until TX FIFO has space (bounded)
        self.wait_fr_clear(fr::TXFF);
        self.write_reg(regs::DR, u32::from(byte));
    }

    /// Drain the receive FIFO into `tty`'s flip buffer (IRQ context;
    /// Linux pl011_rx_chars). True if a receive interrupt was pending
    fn rx_chars(&self, tty: &Tty) -> bool {
        if self.read_reg(regs::MIS) & (int::RX | int::RT) == 0 {
            return false;
        }
        let mut buf = [0u8; 64];
        loop {
            let mut n = 0;
            while n < buf.len() && self.read_reg(regs::FR) & fr::RXFE == 0 {
                // The low byte is the character, the bits above its errors
                buf[n] = (self.read_reg(regs::DR) & 0xff) as u8;
                n += 1;
            }
            crate::tty::flip::receive(tty, &buf[..n]);
            if n < buf.len() {
                break;
            }
        }
        // RX/RT are not written to ICR (Linux pl011_int): draining the
        // FIFO clears them, and a byte arriving after the last RXFE check
        // keeps its interrupt
        true
    }

    /// Wait until the transmitter is idle
    fn flush(&self) {
        if self.regs.get().is_none() {
            return;
        }
        self.wait_fr_clear(fr::BUSY);
    }

    /// Write a string
    fn write_str(&self, s: &str) {
        for byte in s.bytes() {
            if byte == b'\n' {
                self.write_byte(b'\r');
            }
            self.write_byte(byte);
        }
    }
}

/// Global UART instance (bound once from DT `/chosen/stdout-path` or AMBA probe)
static UART: Pl011 = Pl011::new();

/// The PL011's transmitter (Linux amba_pl011_pops), under the port lock
impl UartOps for Pl011 {
    /// Half the FIFO from the interrupt; else until the FIFO is full
    fn tx_burst(&self, from_irq: bool) -> usize {
        if from_irq { TX_BURST } else { usize::MAX }
    }

    fn tx_full(&self) -> bool {
        self.read_reg(regs::FR) & fr::TXFF != 0
    }

    fn tx_put(&self, b: u8) {
        self.write_reg(regs::DR, u32::from(b));
    }

    /// Linux pl011_start_tx_pio / pl011_stop_tx: IMSC.TXIM
    fn tx_irq(&self, on: bool) {
        let v = self.im.load(Ordering::Relaxed);
        self.set_im(if on { v | int::TX } else { v & !int::TX });
    }

    fn console_putc(&self, b: u8) {
        self.write_byte(b);
    }

    fn tx_drain(&self) {
        self.flush();
    }

    fn arm_poll(&self) {
        core::pin::Pin::static_ref(&POLL).mod_timer(crate::task::sched::get_ticks() + 1);
    }

    /// Linux pl011_verify_port: an AMBA port at its own address
    fn verify_port(&self, ss: &crate::tty::SerialStruct) -> Result<(), KernelError> {
        if (ss.type_ != PORT_UNKNOWN && ss.type_ != PORT_AMBA)
            || ss.irq < 0
            || ss.baud_base < 9600
            || ss.iomem_base != self.uart.mapbase()
        {
            return Err(KernelError::InvalidArgument);
        }
        Ok(())
    }

    /// Linux `pl011_get_mctrl`: read UARTFR modem status bits
    fn get_mctrl(&self) -> u32 {
        let status = self.read_reg(regs::FR);
        let mut val = 0u32;
        if status & fr::DCD != 0 {
            val |= TIOCM_CAR;
        }
        if status & fr::DSR != 0 {
            val |= TIOCM_DSR;
        }
        if status & fr::CTS != 0 {
            val |= TIOCM_CTS;
        }
        if status & fr::RI != 0 {
            val |= TIOCM_RNG;
        }
        val
    }

    /// Linux `pl011_set_mctrl`: update UARTCR modem control bits
    fn set_mctrl(&self, mctrl: u32) {
        let mut cr_val = self.read_reg(regs::CR);
        let assign = |cond: bool, ptr: &mut u32, mask: u32| {
            if cond {
                *ptr |= mask;
            } else {
                *ptr &= !mask;
            }
        };
        assign(mctrl & TIOCM_RTS != 0, &mut cr_val, cr::RTS);
        assign(mctrl & TIOCM_DTR != 0, &mut cr_val, cr::DTR);
        assign(mctrl & TIOCM_OUT1 != 0, &mut cr_val, cr::OUT1);
        assign(mctrl & TIOCM_OUT2 != 0, &mut cr_val, cr::OUT2);
        assign(mctrl & TIOCM_LOOP != 0, &mut cr_val, cr::LBE);
        self.write_reg(regs::CR, cr_val);
    }

    /// Linux `pl011_set_termios`: program IBRD/FBRD, LCR_H, and CR under the
    /// port lock.
    fn set_termios(&self, termios: &mut KTermios, old: Option<&KTermios>) {
        let uartclk = self.uart.uartclk();
        let max_baud = uartclk / 16;
        let baud = self.uart.get_baud_rate(termios, old, 0, max_baud);

        let mut lcr_h = match termios.c_cflag & CSIZE {
            CS5 => lcr::WLEN_5,
            CS6 => lcr::WLEN_6,
            CS7 => lcr::WLEN_7,
            _ => lcr::WLEN_8,
        };
        if termios.c_cflag & CSTOPB != 0 {
            lcr_h |= lcr::STP2;
        }
        if termios.c_cflag & PARENB != 0 {
            lcr_h |= lcr::PEN;
            if termios.c_cflag & PARODD == 0 {
                lcr_h |= lcr::EPS;
            }
            if termios.c_cflag & CMSPAR != 0 {
                lcr_h |= lcr::SPS;
            }
        }
        lcr_h |= lcr::FEN;

        let quot = (u64::from(uartclk) * 4 + u64::from(baud) / 2) / u64::from(baud);
        let fbrd = (quot & 0x3f) as u32;
        let ibrd = ((quot >> 6) as u32).clamp(1, 0xffff);
        let crtscts = termios.c_cflag & CRTSCTS != 0;
        let enable_ms = termios.c_cflag & CLOCAL == 0;

        self.uart.locked(|| {
            // Linux pl011_set_termios -> pl011_enable_ms: enable DCD IRQ when !CLOCAL
            let mut im = self.im.load(Ordering::Relaxed);
            if enable_ms {
                im |= int::DCD;
            } else {
                im &= !int::DCD;
            }
            self.set_im(im);
            self.old_dcd
                .store(self.read_reg(regs::FR) & fr::DCD != 0, Ordering::Relaxed);
            let mut old_cr = self.read_reg(regs::CR);
            if crtscts {
                if old_cr & cr::RTS != 0 {
                    old_cr |= cr::RTSEN;
                }
                old_cr |= cr::CTSEN;
            } else {
                old_cr &= !(cr::CTSEN | cr::RTSEN);
            }
            self.write_reg(regs::FBRD, fbrd);
            self.write_reg(regs::IBRD, ibrd);
            // LCR_H must be written after FBRD/IBRD to latch the divisor
            self.write_reg(regs::LCR_H, lcr_h);
            old_cr |= cr::UARTEN | cr::TXE | cr::RXE;
            self.write_reg(regs::CR, old_cr);
        });
    }
}

impl UartDevice for Pl011 {
    fn uart_port(&self) -> &UartPort {
        &self.uart
    }
}

/// Early-boot and runtime kernel console backed by the PL011 UART.
struct Pl011Console {
    tty: spin::Once<Arc<Tty>>,
}

impl ConsoleDriver for Pl011Console {
    fn name(&self) -> &str {
        "ttyAMA0"
    }

    fn write(&self, data: &[u8]) {
        UART.uart.console_write(&UART, data);
    }

    fn flush(&self) {
        UART.flush();
    }

    fn has_tty(&self) -> bool {
        true
    }

    fn tty(&self) -> Option<Arc<Tty>> {
        self.tty.get().cloned()
    }
}

static PL011_CONSOLE: Pl011Console = Pl011Console {
    tty: spin::Once::new(),
};

/// Polls the transmitter while the PL011 has no interrupt
static POLL: TimerList = TimerList::new(poll, TIMER_HARD);

fn poll(_t: *const TimerList) {
    if UART.uart.poll_tx(&UART)
        && let Some(tty) = PL011_CONSOLE.tty.get()
    {
        tty.write_wakeup();
    }
}

/// Post-heap `Arc<Tty>` instance for `ttyAMA0` (204, 64).
static SERIAL_TTYS: spin::Once<[Arc<Tty>; 1]> = spin::Once::new();

/// The serial ports' ttys
pub fn serial_ttys() -> &'static [Arc<Tty>] {
    SERIAL_TTYS.call_once(|| {
        let drv: Arc<dyn TtyDriver> = arc_nofail(UartTty(&UART));
        let tty = Tty::new_arc("ttyAMA0", DevId::new(major::AMBA, 64), drv);
        PL011_CONSOLE.tty.call_once(|| tty.clone());
        [tty]
    })
}

/// The PL011's interrupt handler (IRQ context; Linux pl011_int): input
/// to ttyAMA0, modem status (DCD drop -> carrier_lost), then the
/// transmitter refilled under the port lock, its writers woken after
fn pl011_irq(_irq: u32) -> IrqReturn {
    let Some(tty) = PL011_CONSOLE.tty.get() else {
        return IrqReturn::None;
    };
    let rx = UART.rx_chars(tty);
    let mis = UART.read_reg(regs::MIS);
    let dcd_mis = mis & int::DCD != 0;
    if dcd_mis {
        let dcd_lost = UART.uart.locked_dcd(|dcd_en| {
            UART.write_reg(regs::ICR, int::DCD);
            let now = UART.read_reg(regs::FR) & fr::DCD != 0;
            let prev = UART.old_dcd.load(Ordering::Relaxed);
            UART.old_dcd.store(now, Ordering::Relaxed);
            dcd_en && prev && !now
        });
        if dcd_lost {
            tty.carrier_lost();
        }
    }
    let tx = mis & int::TX != 0;
    if tx && UART.uart.interrupt_tx(&UART) {
        tty.write_wakeup();
    }
    (rx || dcd_mis || tx).into()
}

/// Take input by interrupt (Linux pl011_startup); `irq` is the GIC
/// INTID. None without it
fn rx_irq_init(irq: u32) -> Option<IrqRegistration<IrqFn>> {
    UART.uart.set_irq_nr(irq as i32);
    let h = try_arc(IrqFn(pl011_irq)).ok()?;
    let reg = crate::irq::request_irq(irq, "uart-pl011", h)
        .inspect_err(|e| crate::printkln!("ttyAMA0: no IRQ {}: {:?}", irq, e))
        .ok()?;
    UART.uart
        .locked(|| UART.set_im(UART.im.load(Ordering::Relaxed) | int::RX | int::RT));
    // The transmitter drains by interrupt from here
    UART.uart.set_irq(&UART, true);
    Some(reg)
}

/// Stop taking input by interrupt (Linux pl011_shutdown: IMSC cleared,
/// then free_irq, which waits out a running handler)
fn rx_irq_exit(irq: IrqRegistration<IrqFn>) {
    UART.uart.set_irq(&UART, false);
    UART.uart.locked(|| UART.set_im(0));
    drop(irq);
}

/// The PL011 early write path (for `earlycon` and panics)
impl crate::arch::EarlyConOps for super::Aarch64Arch {
    fn early_write(bytes: &[u8]) {
        if let Ok(s) = core::str::from_utf8(bytes) {
            write_str(s);
        } else {
            bytes.iter().for_each(|&b| write_byte(b));
        }
    }
}

/// Make ttyAMA0 a console (Linux pl011 console; `/dev/console`'s tty)
pub fn register_console() {
    use crate::printk::console::ConsoleFlags;
    crate::printk::console::register_console(&PL011_CONSOLE, ConsoleFlags::PRINTBUFFER);
}

/// Initialize the early serial console at physical address `phys` (from DT
/// `/chosen/stdout-path`, or QEMU virt fallback when no DTB is present).
///
/// Addresses outside the early 1 GiB device window (`IO_SIZE`) are skipped
/// here and mapped via `ioremap` when the AMBA `uart-pl011` driver probes.
pub fn init(phys: u64) {
    let Some(end) = phys.checked_add(PL011_LEN as u64) else {
        return;
    };
    if end > super::paging::IO_SIZE {
        return;
    }
    let va = super::paging::io_va(phys) as usize;
    // SAFETY: `phys + PL011_LEN <= IO_SIZE` (checked above), so `io_va(phys)`
    // is a non-zero permanent device-MMIO mapping in both the boot and swapper
    // page tables for the kernel's lifetime.
    let regs = unsafe {
        IoMem::new(
            NonNull::new_unchecked(crate::util::addr::fixed(va)),
            PL011_LEN,
        )
    };
    UART.bind_and_init(phys, regs);
}

/// Write a string to the serial console
pub fn write_str(s: &str) {
    UART.write_str(s);
}

/// Write a single byte to the serial console
pub fn write_byte(byte: u8) {
    UART.write_byte(byte);
}

static PL011_AMBA_IDS: [crate::base::amba::AmbaId; 1] = [crate::base::amba::AmbaId {
    id: 0x0004_1011,
    mask: 0x000f_ffff,
}];

/// The PL011 driver (Linux amba-pl011 "uart-pl011"): the UART is set up
/// at boot; probing makes its tty a console and takes input by IRQ
static PL011_DRIVER: spin::Once<crate::base::DriverReg> = spin::Once::new();

/// Register the built-in `uart-pl011` AMBA driver.
pub fn register_pl011_driver() {
    PL011_DRIVER.call_once(|| {
        crate::base::Driver::register(
            "uart-pl011",
            crate::base::amba::amba_bus().clone(),
            None,
            crate::util::kalloc::arc_nofail(crate::base::amba::AmbaIds(&PL011_AMBA_IDS)),
            crate::util::kalloc::box_nofail(crate::base::FnDriverOps(pl011_probe)),
            None,
        )
        .expect("uart-pl011 driver")
    });
}

/// A bound PL011: its IRQ and tty device
struct Pl011Port {
    /// Set by probe, taken by remove (spin leaf: dropped unlocked)
    irq: Spinlock<Option<IrqRegistration<IrqFn>>>,
    tty: Option<alloc::sync::Arc<crate::base::Device>>,
}

impl crate::base::Bound for Pl011Port {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    /// Linux pl011_remove, uart_remove_one_port: the tty device goes,
    /// the tty is hung up (tty_port_tty_vhangup), the console goes, the
    /// interrupt is off. Printk then has no console, as on Linux
    fn remove(&self) {
        if let Some(t) = &self.tty {
            t.del();
        }
        let tty = &serial_ttys()[0];
        tty.hangup(false);
        crate::printk::console::unregister_console(tty.name());
        let irq = self.irq.lock().take();
        if let Some(irq) = irq {
            rx_irq_exit(irq);
        }
        crate::tty::flip::flush_works(tty);
    }
}

fn pl011_probe(
    dev: &alloc::sync::Arc<crate::base::Device>,
) -> Result<alloc::boxed::Box<dyn crate::base::Bound>, crate::util::error::KernelError> {
    // Allocated first, so ENOMEM leaves nothing registered
    let mut port = try_box(Pl011Port {
        irq: Spinlock::new(None),
        tty: None,
    })?;
    if UART.regs.get().is_none()
        && let Some(a) = crate::base::amba::adev(dev)
    {
        let size = (a.size as usize).max(PL011_LEN);
        // SAFETY: MMIO range reported by the AMBA bus device for this PL011.
        let virt = unsafe { crate::mm::pgtable::ioremap::ioremap(a.base, size as u64) }?;
        let base = NonNull::new(virt).ok_or(crate::util::error::KernelError::OutOfMemory)?;
        // SAFETY: `ioremap` returned a permanent MMIO mapping of `size` bytes.
        let regs = unsafe { IoMem::new(base, size) };
        UART.bind_and_init(a.base, regs);
    }
    register_console();
    let irq = crate::base::amba::adev(dev).and_then(|a| a.irq);
    *port.irq.get_mut() = irq.and_then(rx_irq_init);
    port.tty = crate::tty::tty_register_device(&serial_ttys()[0], dev);
    Ok(port)
}
