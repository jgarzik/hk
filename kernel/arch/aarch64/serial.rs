//! PL011 UART driver for AArch64
//!
//! A polled driver for the ARM PL011 UART found in QEMU's virt machine
//! and many real ARM platforms: the early console, and the tty ttyAMA0
//! (Linux amba-pl011).

use core::fmt;

use crate::fs::chardev::{DevId, major};
use crate::hw::mmio::IoMem;
use crate::irq::{IrqFn, IrqRegistration, IrqReturn};
use crate::sync::Spinlock;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::time::timer::{TIMER_HARD, TimerList};
use crate::tty::serial_core::{
    PORT_AMBA, PORT_UNKNOWN, UPF_BOOT_AUTOCONF, UPIO_MEM, UartCfg, UartDesc, UartOps, UartPort,
};
use crate::tty::termios::{
    CLOCAL, CMSPAR, CRTSCTS, CS5, CS6, CS7, CSIZE, CSTOPB, KTermios, PARENB, PARODD, TIOCM_CAR,
    TIOCM_CTS, TIOCM_DSR, TIOCM_DTR, TIOCM_LOOP, TIOCM_OUT1, TIOCM_OUT2, TIOCM_RNG, TIOCM_RTS,
    Termios,
};
use crate::tty::{Tty, TtyDriver};
use crate::util::error::KernelError;
use crate::util::kalloc::{try_arc, try_box};
use core::ptr::NonNull;

/// PL011 UART physical address on QEMU virt machine (Linux mapbase)
const PL011_PHYS: u64 = 0x0900_0000;
/// ... and where the kernel maps it
const PL011_BASE: usize = super::paging::io_va(PL011_PHYS) as usize;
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
    regs: IoMem,
    /// Its port lock and transmit buffer (Linux uart_port)
    uart: UartPort,
    /// IMSC as last written (Linux uap->im), under the port lock
    im: AtomicU32,
    /// Last observed FR.DCD state (Linux `uap->old_status & UART01x_FR_DCD`),
    /// under the port lock
    old_dcd: AtomicBool,
}

impl Pl011 {
    /// The driver for the UART at `regs` (only `UART`, at `PL011_BASE`)
    const fn new(regs: IoMem) -> Self {
        Self {
            regs,
            uart: UartPort::new(
                UartDesc {
                    line: 0,
                    mapbase: PL011_PHYS,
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

    /// Write IMSC (under the port lock)
    fn set_im(&self, v: u32) {
        self.im.store(v, Ordering::Relaxed);
        self.write_reg(regs::IMSC, v);
    }

    /// Read a register
    #[inline]
    fn read_reg(&self, offset: usize) -> u32 {
        self.regs.read32(offset)
    }

    /// Write a register
    #[inline]
    fn write_reg(&self, offset: usize, value: u32) {
        self.regs.write32(offset, value);
    }

    /// Initialize the UART
    ///
    /// Note: QEMU's PL011 comes pre-initialized, but we configure it anyway
    /// for completeness and to ensure consistent behavior.
    pub fn init(&self) {
        // Disable UART while configuring
        self.write_reg(regs::CR, 0);

        // Wait for any current transmission to complete
        while self.read_reg(regs::FR) & fr::BUSY != 0 {
            core::hint::spin_loop();
        }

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
    pub fn write_byte(&self, byte: u8) {
        // Wait until TX FIFO has space
        while self.read_reg(regs::FR) & fr::TXFF != 0 {
            core::hint::spin_loop();
        }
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

    /// Write a string
    pub fn write_str(&self, s: &str) {
        for byte in s.bytes() {
            if byte == b'\n' {
                self.write_byte(b'\r');
            }
            self.write_byte(byte);
        }
    }
}

/// Global UART instance (its methods take `&self`: MMIO only)
static UART: Pl011 = Pl011::new({
    const { assert!(PL011_BASE != 0) };
    // SAFETY: `PL011_BASE` is non-zero (asserted above) and maps the PL011
    // 4 KiB MMIO block in the early page tables for the kernel's lifetime.
    unsafe { IoMem::new(NonNull::new_unchecked(PL011_BASE as *mut u8), PL011_LEN) }
});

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
        TtyDriver::flush(self);
    }

    fn arm_poll(&self) {
        core::pin::Pin::static_ref(&POLL).mod_timer(crate::task::sched::get_ticks() + 1);
    }

    /// Linux pl011_verify_port: an AMBA port at its own address
    fn verify_port(&self, ss: &crate::tty::SerialStruct) -> Result<(), KernelError> {
        if (ss.type_ != PORT_UNKNOWN && ss.type_ != PORT_AMBA)
            || ss.irq < 0
            || ss.baud_base < 9600
            || ss.iomem_base != PL011_PHYS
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

impl TtyDriver for Pl011 {
    /// Linux uart_write: into the transmit buffer, the transmitter
    /// started
    fn write(&self, tty: &Tty, data: &[u8]) -> Result<usize, KernelError> {
        let (n, wake) = self.uart.write(self, data);
        if wake {
            tty.write_wakeup();
        }
        Ok(n)
    }

    /// Linux uart_stop
    fn stop(&self) {
        self.uart.stop(self);
    }

    /// Linux uart_start (the tty layer wakes writers after)
    fn start(&self) {
        self.uart.start(self);
    }

    /// Linux uart_send_xchar
    fn send_xchar(&self, tty: &Tty, ch: u8) {
        if self.uart.send_xchar(self, ch) {
            tty.write_wakeup();
        }
    }

    /// Linux uart_throttle
    fn throttle(&self, tty: &Tty) {
        if let Some(ch) = crate::tty::serial_core::ixoff_char(tty, true) {
            self.send_xchar(tty, ch);
        }
    }

    /// Linux uart_unthrottle
    fn unthrottle(&self, tty: &Tty) {
        if let Some(ch) = crate::tty::serial_core::ixoff_char(tty, false) {
            self.send_xchar(tty, ch);
        }
    }

    fn flush(&self) {
        while self.read_reg(regs::FR) & fr::BUSY != 0 {
            core::hint::spin_loop();
        }
    }

    fn write_room(&self) -> usize {
        self.uart.write_room()
    }

    fn chars_in_buffer(&self) -> usize {
        self.uart.chars_in_buffer()
    }

    fn flush_buffer(&self) {
        self.uart.flush_buffer();
    }

    /// Linux uart_port_activate
    fn activate(&self, tty: &Tty, admin: bool) -> Result<bool, KernelError> {
        self.uart.activate(self, tty, admin)
    }

    fn init_termios(&self) -> Termios {
        Termios::serial()
    }

    /// Linux uart_set_termios
    fn set_termios(&self, tty: &Tty, new: &mut KTermios, old: &KTermios) {
        self.uart.set_termios(self, tty, new, old);
    }

    fn has_modem(&self) -> bool {
        true
    }

    /// Linux uart_tiocmget
    fn tiocmget(&self, tty: &Tty) -> Result<i32, KernelError> {
        self.uart.tiocmget(self, tty)
    }

    /// Linux uart_tiocmset
    fn tiocmset(&self, tty: &Tty, set: u32, clear: u32) -> Result<(), KernelError> {
        self.uart.tiocmset(self, tty, set, clear)
    }

    /// Linux uart_carrier_raised
    fn carrier_raised(&self) -> bool {
        self.uart.carrier_raised(self)
    }

    /// Linux uart_state.uart_port, set and cleared
    fn detach(&self, gone: bool) {
        self.uart.detach(gone);
    }

    /// Linux uart_hangup
    fn hangup(&self, up: bool, drop_dtr: bool) {
        self.uart.down(self, up, drop_dtr);
    }

    /// Linux uart_tty_port_shutdown
    fn shutdown(&self, down: bool, drop_dtr: bool) {
        self.uart.shutdown(self, down, drop_dtr);
    }

    /// Linux pl011_console_write: under the port lock
    fn console_write(&self, data: &[u8]) {
        self.uart.console_write(self, data);
    }

    /// Linux uart_get_info
    fn get_serial(
        &self,
        port: &crate::tty::TtyPort,
    ) -> Result<crate::tty::SerialStruct, KernelError> {
        self.uart.get_info(port)
    }

    /// Linux uart_set_info
    fn set_serial(
        &self,
        tty: &crate::tty::Tty,
        port: &mut crate::tty::TtyPort,
        ss: &crate::tty::SerialStruct,
        users: usize,
    ) -> Result<(), KernelError> {
        let admin = crate::task::capable(crate::task::CAP_SYS_ADMIN);
        self.uart.set_info(self, tty, port, ss, users, admin)
    }
}

/// Polls the transmitter while the PL011 has no interrupt
static POLL: TimerList = TimerList::new(poll, TIMER_HARD);

fn poll(_t: &TimerList) {
    if UART.uart.poll_tx(&UART) {
        TTY_AMA0.write_wakeup();
    }
}

/// The PL011's tty, ttyAMA0 = (204, 64) (Linux devices.txt)
pub static TTY_AMA0: Tty = Tty::new("ttyAMA0", DevId::new(major::AMBA, 64), &UART);

/// The serial ports' ttys
pub fn serial_ttys() -> &'static [&'static Tty] {
    static TTYS: [&Tty; 1] = [&TTY_AMA0];
    &TTYS
}

/// The PL011's interrupt handler (IRQ context; Linux pl011_int): input
/// to ttyAMA0, modem status (DCD drop -> carrier_lost), then the
/// transmitter refilled under the port lock, its writers woken after
fn pl011_irq(_irq: u32) -> IrqReturn {
    let rx = UART.rx_chars(&TTY_AMA0);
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
            TTY_AMA0.carrier_lost();
        }
    }
    let tx = mis & int::TX != 0;
    if tx && UART.uart.interrupt_tx(&UART) {
        TTY_AMA0.write_wakeup();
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
    use crate::console::ConsoleFlags;
    crate::console::register_console(&TTY_AMA0, ConsoleFlags::PRINTBUFFER);
}

/// Initialize the serial console
pub fn init() {
    UART.init();
}

/// Write a string to the serial console
pub fn write_str(s: &str) {
    UART.write_str(s);
}

/// Write a single byte to the serial console
pub fn write_byte(byte: u8) {
    UART.write_byte(byte);
}

/// Boot-time writer for direct serial output
///
/// This implements fmt::Write to allow formatted output during early boot
/// when the printk buffer may not be flushed to console yet.
pub struct BootWriter;

impl fmt::Write for BootWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        write_str(s);
        Ok(())
    }
}

/// Macro for early boot printing before the kernel heap is available
#[macro_export]
macro_rules! early_print {
    ($($arg:tt)*) => {{
        use core::fmt::Write;
        let _ = write!($crate::arch::aarch64::serial::BootWriter, $($arg)*);
    }};
}

/// Macro for early boot printing with newline
#[macro_export]
macro_rules! early_println {
    () => {
        $crate::early_print!("\n")
    };
    ($($arg:tt)*) => {{
        $crate::early_print!($($arg)*);
        $crate::early_print!("\n");
    }};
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
        TTY_AMA0.hangup(false);
        crate::console::unregister_console(TTY_AMA0.name());
        let irq = self.irq.lock().take();
        if let Some(irq) = irq {
            rx_irq_exit(irq);
        }
        crate::tty::flip::flush_work(&TTY_AMA0);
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
    register_console();
    let irq = crate::base::amba::adev(dev).and_then(|a| a.irq);
    *port.irq.get_mut() = irq.and_then(rx_irq_init);
    port.tty = crate::tty::tty_register_device(&TTY_AMA0, dev);
    Ok(port)
}
