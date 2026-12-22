//! Serial TTY Driver
//!
//! NS16550A-compatible UART driver implementing TtyDriver.
//!
//! This provides the hardware interface for serial ports like /dev/ttyS0.

use crate::console::register_console;
use crate::irq::{IrqRegistration, IrqReturn};
use crate::sync::Spinlock;
use crate::util::error::KernelError;
use crate::util::kalloc::{try_arc, try_box};

use crate::fs::chardev::{DevId, major};
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use crate::time::timer::{TIMER_HARD, TimerList};
use crate::tty::serial_core::{
    PORT_16550A, PORT_CIRRUS, PORT_STARTECH, PORT_UNKNOWN, UPF_BOOT_AUTOCONF, UPF_SKIP_TEST,
    UPIO_PORT, UartCfg, UartDesc, UartOps, UartPort,
};
use crate::tty::termios::{
    CLOCAL, CMSPAR, CS5, CS6, CS7, CSIZE, CSTOPB, KTermios, PARENB, PARODD, TIOCM_CAR, TIOCM_CTS,
    TIOCM_DSR, TIOCM_DTR, TIOCM_LOOP, TIOCM_OUT1, TIOCM_OUT2, TIOCM_RNG, TIOCM_RTS, Termios,
};
use crate::tty::{Tty, TtyDriver};

/// NS16550A register offsets
mod regs {
    /// Transmit Holding Register (write) / Receive Buffer Register (read)
    pub const THR: u16 = 0;
    pub const RBR: u16 = 0;
    /// Interrupt Enable Register
    pub const IER: u16 = 1;
    /// Divisor Latch Low (when DLAB=1)
    pub const DLL: u16 = 0;
    /// Divisor Latch High (when DLAB=1)
    pub const DLH: u16 = 1;
    /// FIFO Control Register
    pub const FCR: u16 = 2;
    /// Interrupt Identification Register (read)
    pub const IIR: u16 = 2;
    /// Line Control Register
    pub const LCR: u16 = 3;
    /// Modem Control Register
    pub const MCR: u16 = 4;
    /// Line Status Register
    pub const LSR: u16 = 5;
    /// Modem Status Register
    pub const MSR: u16 = 6;
}

/// Line Status Register bits
mod lsr {
    /// Data Ready
    pub const DR: u8 = 0x01;
    /// Transmitter Holding Register Empty
    pub const THRE: u8 = 0x20;
    /// Transmitter Empty (both THR and shift register empty)
    pub const TEMT: u8 = 0x40;
}

/// Interrupt Enable Register bits
mod ier {
    /// Received Data available Interrupt
    pub const RDI: u8 = 0x01;
    /// Transmitter Holding Register Empty Interrupt (Linux UART_IER_THRI)
    pub const THRI: u8 = 0x02;
    /// Modem Status Interrupt (Linux UART_IER_MSI)
    pub const MSI: u8 = 0x08;
}

/// Bytes the transmitter takes once THR is empty: the 16550A's FIFO
/// (Linux tx_loadsz)
const TX_LOADSZ: usize = 16;

/// Interrupt Identification Register bits
mod iir {
    /// No interrupt pending
    pub const NO_INT: u8 = 0x01;
}

/// Line Control Register bits
mod lcr {
    /// Word length: 5, 6, 7, 8 bits
    pub const WLEN_5: u8 = 0x00;
    pub const WLEN_6: u8 = 0x01;
    pub const WLEN_7: u8 = 0x02;
    pub const WLEN_8: u8 = 0x03;
    /// 2 stop bits (1.5 for 5-bit)
    pub const STOP: u8 = 0x04;
    /// Enable parity
    pub const PARITY: u8 = 0x08;
    /// Even parity select
    pub const EPAR: u8 = 0x10;
    /// Stick parity
    pub const SPAR: u8 = 0x20;
    /// Divisor Latch Access Bit
    pub const DLAB: u8 = 0x80;
    /// 8 data bits, no parity, 1 stop bit
    pub const MODE_8N1: u8 = WLEN_8;
}

/// Modem Control Register bits
mod mcr {
    /// Data Terminal Ready
    pub const DTR: u8 = 0x01;
    /// Request To Send
    pub const RTS: u8 = 0x02;
    /// Auxiliary Output 1
    pub const OUT1: u8 = 0x04;
    /// Auxiliary Output 2 (enables interrupts on PC)
    pub const OUT2: u8 = 0x08;
    /// Loopback mode
    pub const LOOP: u8 = 0x10;
}

/// Modem Status Register bits
mod msr {
    /// Delta Data Carrier Detect
    pub const DDCD: u8 = 0x08;
    /// Clear To Send
    pub const CTS: u8 = 0x10;
    /// Data Set Ready
    pub const DSR: u8 = 0x20;
    /// Ring Indicator
    pub const RI: u8 = 0x40;
    /// Data Carrier Detect
    pub const DCD: u8 = 0x80;
}

/// FIFO Control Register bits
mod fcr {
    /// Enable FIFO
    pub const ENABLE: u8 = 0x01;
    /// Clear receive FIFO
    pub const CLEAR_RX: u8 = 0x02;
    /// Clear transmit FIFO
    pub const CLEAR_TX: u8 = 0x04;
    /// 1-byte trigger level (for slow speeds < 2400 baud)
    pub const TRIGGER_1: u8 = 0x00;
    /// 14-byte trigger level
    pub const TRIGGER_14: u8 = 0xC0;
}

/// Serial port (NS16550A UART) driver
///
/// tty output goes through the port's transmit buffer, drained by the
/// THRE interrupt (a timer without one); console output is polled.
/// While the port is up its interrupt is requested and input comes by
/// it (Linux univ8250_setup_irq at startup).
pub struct SerialTty {
    /// I/O port base address (Linux uport->iobase, moved by
    /// TIOCSSERIAL)
    port: AtomicU64,
    /// Its port lock and transmit buffer (Linux uart_port)
    uart: UartPort,
    /// IER as last written (Linux up->ier), under the port lock
    ier: AtomicU8,
    /// Polls the transmitter while it has no interrupt (Linux up->timer)
    poll: &'static TimerList,
    /// Its interrupt while the port is up (Linux serial_link_irq_chain;
    /// spin leaf, thread context, the registration dropped unlocked)
    irq: Spinlock<Option<IrqRegistration<PortIrq>>>,
}

impl SerialTty {
    /// Create a new serial TTY
    ///
    /// ttyS`line` at I/O port `port` (e.g., 0x3F8 for COM1) on
    /// interrupt `irq` (Linux SERIAL_PORT_DFNS); `poll`: its
    /// transmitter poll timer
    pub const fn new(line: i32, port: u16, irq: i32, poll: &'static TimerList) -> Self {
        Self {
            port: AtomicU64::new(port as u64),
            uart: UartPort::new(
                UartDesc {
                    line,
                    mapbase: 0,
                    iotype: UPIO_PORT,
                    regshift: 0,
                },
                // Linux STD_COMX_FLAGS, BASE_BAUD * 16, the 16550A's FIFO
                UartCfg {
                    type_: PORT_16550A,
                    iobase: port as u64,
                    irq,
                    flags: UPF_BOOT_AUTOCONF | UPF_SKIP_TEST,
                    uartclk: 1_843_200,
                    custom_divisor: 0,
                    fifosize: TX_LOADSZ as i32,
                },
            ),
            ier: AtomicU8::new(0),
            poll,
            irq: Spinlock::new(None),
        }
    }

    /// Write IER (under the port lock)
    fn set_ier(&self, v: u8) {
        self.ier.store(v, Ordering::Relaxed);
        // SAFETY: IER is a register of this UART
        unsafe { self.outb(regs::IER, v) };
    }

    /// Initialize the UART hardware
    ///
    /// # Arguments
    /// * `baud_rate` - Desired baud rate (e.g., 115200)
    pub fn init_hardware(&self, baud_rate: u32) {
        // Calculate divisor: 115200 base clock / baud_rate
        let divisor = 115200 / baud_rate;

        // SAFETY: all offsets are standard 8250/16550 UART registers (0..8)
        // within this serial port's claimed I/O port range.
        unsafe {
            // Disable interrupts
            self.outb(regs::IER, 0x00);

            // Enable DLAB to set divisor
            self.outb(regs::LCR, lcr::DLAB);

            // Set divisor
            self.outb(regs::DLL, (divisor & 0xFF) as u8);
            self.outb(regs::DLH, ((divisor >> 8) & 0xFF) as u8);

            // Set 8N1, disable DLAB
            self.outb(regs::LCR, lcr::MODE_8N1);

            // Enable and clear FIFOs, 14-byte trigger
            self.outb(
                regs::FCR,
                fcr::ENABLE | fcr::CLEAR_RX | fcr::CLEAR_TX | fcr::TRIGGER_14,
            );

            // Enable DTR, RTS, and OUT2 (for interrupts)
            self.outb(regs::MCR, mcr::DTR | mcr::RTS | mcr::OUT2);
        }
    }

    /// Write a byte (polled, waits for TX ready)
    fn write_byte(&self, byte: u8) {
        // SAFETY: LSR and THR are valid registers of this UART's port range.
        unsafe {
            // Wait for transmit buffer empty
            while self.inb(regs::LSR) & lsr::THRE == 0 {
                core::hint::spin_loop();
            }
            // Send byte
            self.outb(regs::THR, byte);
        }
    }

    /// Read a byte if available
    fn read_byte(&self) -> Option<u8> {
        // SAFETY: LSR and RBR are valid registers of this UART's port range.
        unsafe { (self.inb(regs::LSR) & lsr::DR != 0).then(|| self.inb(regs::RBR)) }
    }

    /// Drain the receive FIFO into `tty`'s flip buffer (IRQ context;
    /// Linux serial8250_rx_chars). True if the UART had an interrupt
    /// pending
    fn rx_chars(&self, tty: &Tty) -> bool {
        // SAFETY: IIR is a register of this UART
        if unsafe { self.inb(regs::IIR) } & iir::NO_INT != 0 {
            return false;
        }
        let mut buf = [0u8; 64];
        loop {
            let mut n = 0;
            while n < buf.len()
                && let Some(b) = self.read_byte()
            {
                buf[n] = b;
                n += 1;
            }
            crate::tty::flip::receive(tty, &buf[..n]);
            if n < buf.len() {
                return true;
            }
        }
    }

    /// Enable the receive interrupt (IER.RDI; MCR.OUT2 is set already)
    fn enable_rx_irq(&self) {
        self.uart
            .locked(|| self.set_ier(self.ier.load(Ordering::Relaxed) | ier::RDI));
    }

    /// Wait for transmitter to be completely empty (all bytes sent)
    fn flush(&self) {
        // SAFETY: LSR is a valid register of this UART's port range.
        unsafe {
            // Wait for TEMT (Transmitter Empty) - both THR and shift register empty
            while self.inb(regs::LSR) & lsr::TEMT == 0 {
                core::hint::spin_loop();
            }
        }
    }

    /// Read MSR under the port lock and check for a DCD carrier drop while
    /// `!CLOCAL` and `IER.MSI` is enabled (Linux `serial8250_modem_status`).
    fn modem_status_locked(&self, dcd_enabled: bool) -> (u8, bool) {
        // SAFETY: MSR is a register of this UART
        let status = unsafe { self.inb(regs::MSR) };
        let dcd_lost = dcd_enabled
            && (self.ier.load(Ordering::Relaxed) & ier::MSI != 0)
            && (status & msr::DDCD != 0)
            && (status & msr::DCD == 0);
        (status, dcd_lost)
    }

    /// Map an MSR byte to `TIOCM_*` input status bits
    fn msr_to_tiocm(status: u8) -> u32 {
        let mut val = 0u32;
        if status & msr::DCD != 0 {
            val |= TIOCM_CAR;
        }
        if status & msr::RI != 0 {
            val |= TIOCM_RNG;
        }
        if status & msr::DSR != 0 {
            val |= TIOCM_DSR;
        }
        if status & msr::CTS != 0 {
            val |= TIOCM_CTS;
        }
        val
    }

    /// Write byte to I/O port
    ///
    /// # Safety
    /// `offset` is a register of this UART's port range.
    #[inline]
    unsafe fn outb(&self, offset: u16, value: u8) {
        // SAFETY: caller guarantees `offset` is a register of this UART's
        // port range; `out dx, al` performs a single byte port write.
        unsafe {
            core::arch::asm!(
                "out dx, al",
                in("dx") self.port.load(Ordering::Relaxed) as u16 + offset,
                in("al") value,
                options(nostack, preserves_flags)
            );
        }
    }

    /// Read byte from I/O port
    ///
    /// # Safety
    /// As [`Self::outb`].
    #[inline]
    unsafe fn inb(&self, offset: u16) -> u8 {
        let value: u8;
        // SAFETY: caller guarantees `offset` is a register of this UART's
        // port range; `in al, dx` performs a single byte port read.
        unsafe {
            core::arch::asm!(
                "in al, dx",
                in("dx") self.port.load(Ordering::Relaxed) as u16 + offset,
                out("al") value,
                options(nostack, preserves_flags)
            );
        }
        value
    }
}

/// The 8250's transmitter (Linux serial8250_pops), under the port lock
impl UartOps for SerialTty {
    fn tx_burst(&self, _from_irq: bool) -> usize {
        // SAFETY: LSR is a register of this UART
        if unsafe { self.inb(regs::LSR) } & lsr::THRE != 0 {
            TX_LOADSZ
        } else {
            0
        }
    }

    fn tx_put(&self, b: u8) {
        // SAFETY: THR is a register of this UART, empty (tx_burst)
        unsafe { self.outb(regs::THR, b) };
    }

    /// Linux serial8250_tx_chars: the x_char alone in its round
    fn xchar_ends_round(&self) -> bool {
        true
    }

    /// Linux serial8250_start_tx / __stop_tx: IER.THRI
    fn tx_irq(&self, on: bool) {
        let v = self.ier.load(Ordering::Relaxed);
        self.set_ier(if on { v | ier::THRI } else { v & !ier::THRI });
    }

    fn console_putc(&self, b: u8) {
        self.write_byte(b);
    }

    fn tx_drain(&self) {
        SerialTty::flush(self);
    }

    /// Linux serial8250_console_write: IER saved and cleared
    fn console_begin(&self) -> u32 {
        let v = self.ier.load(Ordering::Relaxed);
        // SAFETY: IER is a register of this UART
        unsafe { self.outb(regs::IER, 0) };
        u32::from(v)
    }

    /// ... and restored once the transmitter is empty
    fn console_end(&self, saved: u32) {
        // SAFETY: IER is a register of this UART
        unsafe { self.outb(regs::IER, saved as u8) };
    }

    /// Linux serial8250_do_startup: FIFOs cleared; no UART if LSR reads
    /// 0xff (ENODEV); the port's interrupt requested, if it has one
    /// (univ8250_setup_irq: its error fails the startup), the
    /// transmitter draining by it from then on; then the line set up
    /// (uart_change_line_settings: 115200 8N1 here), DTR, RTS and OUT2
    /// raised and the receive interrupt enabled
    fn startup(&self) -> Result<(), KernelError> {
        // SAFETY: FCR and LSR are registers of this UART
        unsafe {
            self.outb(regs::FCR, fcr::ENABLE | fcr::CLEAR_RX | fcr::CLEAR_TX);
            if self.inb(regs::LSR) == 0xff {
                return Err(KernelError::NoDevice);
            }
        }
        let irq = self.uart.irq_nr();
        if irq > 0 {
            // This port as the static it is, with its tty
            let &(drv, tty) = PORTS
                .iter()
                .find(|(d, _)| core::ptr::eq(*d, self))
                .ok_or(KernelError::NoDevice)?;
            let h = try_arc(PortIrq(drv, tty))?;
            let reg = crate::irq::request_irq(irq as u32, "ttyS", h)?;
            *self.irq.lock() = Some(reg);
            self.uart.set_irq(self, true);
            // Linux serial8250_do_startup: PC 8250 routes IRQs via MCR.OUT2
            self.uart.set_mctrl_bits(TIOCM_OUT2);
        }
        if irq > 0 {
            self.enable_rx_irq();
        }
        Ok(())
    }

    /// Linux serial8250_do_shutdown: interrupts off, OUT2 dropped, the
    /// FIFOs cleared, then the interrupt freed (univ8250_release_irq;
    /// free_irq waits out a running handler) and the transmitter back
    /// on its poll timer. The caller holds no port lock
    fn shutdown(&self) {
        self.uart.clear_mctrl_bits(TIOCM_OUT2);
        let mctrl = self.uart.mctrl();
        self.uart.locked(|| {
            self.set_ier(0);
            self.set_mctrl(mctrl);
        });
        // SAFETY: FCR and RBR are registers of this UART
        unsafe {
            self.outb(regs::FCR, fcr::ENABLE | fcr::CLEAR_RX | fcr::CLEAR_TX);
            self.outb(regs::FCR, 0);
            self.inb(regs::RBR);
        }
        let reg = self.irq.lock().take();
        if reg.is_some() {
            self.uart.set_irq(self, false);
        }
        drop(reg);
    }

    /// Linux serial8250_request_port -> serial8250_request_std_resource
    fn request_port(&self) -> Result<(), KernelError> {
        let base = self.port.load(Ordering::Relaxed);
        crate::base::resource::request_region(base, 8, "serial")
    }

    /// Linux serial8250_release_port -> serial8250_release_std_resource
    fn release_port(&self) {
        let base = self.port.load(Ordering::Relaxed);
        crate::base::resource::release_region(base, 8);
    }

    /// The registers move with the port (Linux reads uport->iobase)
    fn set_port(&self, iobase: u64, _type: i32) {
        self.port.store(iobase, Ordering::Relaxed);
    }

    fn arm_poll(&self) {
        core::pin::Pin::static_ref(self.poll).mod_timer(crate::task::sched::get_ticks() + 1);
    }

    /// Linux serial8250_verify_port: a type of uart_config (PORT_BCM7271
    /// the last), not Cirrus or Startech
    fn verify_port(&self, ss: &crate::tty::SerialStruct) -> Result<(), KernelError> {
        const NR_TYPES: i32 = 77;
        if ss.irq < 0
            || ss.baud_base < 9600
            || ss.type_ < PORT_UNKNOWN
            || ss.type_ >= NR_TYPES
            || ss.type_ == PORT_CIRRUS
            || ss.type_ == PORT_STARTECH
        {
            return Err(KernelError::InvalidArgument);
        }
        Ok(())
    }

    /// Linux `serial8250_do_get_mctrl`: read MSR modem status bits
    fn get_mctrl(&self) -> u32 {
        // SAFETY: MSR is a register of this UART
        Self::msr_to_tiocm(unsafe { self.inb(regs::MSR) })
    }

    /// Linux `serial8250_do_get_mctrl` -> `serial8250_modem_status`: read MSR
    /// and detect any DCD loss cleared by the MSR read.
    fn get_mctrl_checked(&self, dcd_enabled: bool) -> (u32, bool) {
        let (status, dcd_lost) = self.modem_status_locked(dcd_enabled);
        (Self::msr_to_tiocm(status), dcd_lost)
    }

    /// Linux `serial8250_do_set_mctrl`: program MCR modem control bits
    fn set_mctrl(&self, mctrl: u32) {
        let mut mcr = 0u8;
        if mctrl & TIOCM_RTS != 0 {
            mcr |= mcr::RTS;
        }
        if mctrl & TIOCM_DTR != 0 {
            mcr |= mcr::DTR;
        }
        if mctrl & TIOCM_OUT1 != 0 {
            mcr |= mcr::OUT1;
        }
        if mctrl & TIOCM_OUT2 != 0 {
            mcr |= mcr::OUT2;
        }
        if mctrl & TIOCM_LOOP != 0 {
            mcr |= mcr::LOOP;
        }
        // SAFETY: MCR is a register of this UART
        unsafe { self.outb(regs::MCR, mcr) };
    }

    /// Linux `serial8250_do_set_termios`: program divisor, LCR, FCR, and MCR
    /// under the port lock, then encode the actual baud rate into `termios`.
    fn set_termios(&self, termios: &mut KTermios, old: Option<&KTermios>) {
        let mut lcr = match termios.c_cflag & CSIZE {
            CS5 => lcr::WLEN_5,
            CS6 => lcr::WLEN_6,
            CS7 => lcr::WLEN_7,
            _ => lcr::WLEN_8,
        };
        if termios.c_cflag & CSTOPB != 0 {
            lcr |= lcr::STOP;
        }
        if termios.c_cflag & PARENB != 0 {
            lcr |= lcr::PARITY;
            if termios.c_cflag & PARODD == 0 {
                lcr |= lcr::EPAR;
            }
            if termios.c_cflag & CMSPAR != 0 {
                lcr |= lcr::SPAR;
            }
        }

        let uartclk = self.uart.uartclk();
        let min = uartclk / 16 / 65535;
        let max = (uartclk + uartclk / 100) / 16;
        let baud = self.uart.get_baud_rate(termios, old, min, max);
        let quot = ((u64::from(uartclk) + u64::from(baud) * 8) / (u64::from(baud) * 16))
            .clamp(1, 0xffff) as u16;
        let fcr = fcr::ENABLE
            | if baud < 2400 {
                fcr::TRIGGER_1
            } else {
                fcr::TRIGGER_14
            };
        let mctrl = self.uart.mctrl();
        let enable_ms = termios.c_cflag & CLOCAL == 0;

        self.uart.locked(|| {
            // Linux serial8250_set_ier: enable MSI when !CLOCAL
            let mut ier = self.ier.load(Ordering::Relaxed);
            if enable_ms {
                ier |= ier::MSI;
            } else {
                ier &= !ier::MSI;
            }
            self.set_ier(ier);
            // SAFETY: LCR, DLL, DLH, FCR, MCR are registers of this UART
            unsafe {
                self.outb(regs::LCR, lcr | lcr::DLAB);
                self.outb(regs::DLL, (quot & 0xff) as u8);
                self.outb(regs::DLH, ((quot >> 8) & 0xff) as u8);
                self.outb(regs::LCR, lcr);
                self.outb(regs::FCR, fcr);
            }
            self.set_mctrl(mctrl);
        });

        // Linux serial8250_do_set_termios: don't rewrite B0
        if termios.baud() != 0 {
            termios.encode_baud_rate(baud, baud);
        }
    }
}

impl TtyDriver for SerialTty {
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
        SerialTty::flush(self);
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

    /// Linux serial8250_console_write: under the port lock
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
        tty: &Tty,
        port: &mut crate::tty::TtyPort,
        ss: &crate::tty::SerialStruct,
        users: usize,
    ) -> Result<(), KernelError> {
        let admin = crate::task::capable(crate::task::CAP_SYS_ADMIN);
        self.uart.set_info(self, tty, port, ss, users, admin)
    }
}

/// Standard COM port addresses
pub mod ports {
    /// COM1 - Primary serial port
    pub const COM1: u16 = 0x3F8;
    /// COM2 - Secondary serial port
    pub const COM2: u16 = 0x2F8;
}

/// Static serial hardware driver instances for standard COM ports
static SERIAL_DRIVER_S0: SerialTty = SerialTty::new(0, ports::COM1, 4, &POLL_S0);
static SERIAL_DRIVER_S1: SerialTty = SerialTty::new(1, ports::COM2, 3, &POLL_S1);

/// The ports' transmitter poll timers (Linux up->timer), for a port
/// without an interrupt
static POLL_S0: TimerList = TimerList::new(serial8250_timeout, TIMER_HARD);
static POLL_S1: TimerList = TimerList::new(serial8250_timeout, TIMER_HARD);

/// The 8250 ports, each driver with its tty (Linux serial8250_ports)
static PORTS: [(&SerialTty, &Tty); 2] = [
    (&SERIAL_DRIVER_S0, &SERIAL_TTY_S0),
    (&SERIAL_DRIVER_S1, &SERIAL_TTY_S1),
];

/// A port's poll timer (Linux serial8250_timeout): the port is the one
/// whose timer fired (Linux from_timer(up, t, timer))
fn serial8250_timeout(t: &TimerList) {
    let Some(&(drv, tty)) = PORTS.iter().find(|(d, _)| core::ptr::eq(d.poll, t)) else {
        return;
    };
    if drv.uart.poll_tx(drv) {
        tty.write_wakeup();
    }
}

/// Static TTY instances wrapping the serial drivers
///
/// These provide the proper layer separation: Console → TTY → Driver
pub static SERIAL_TTY_S0: Tty = Tty::new("ttyS0", ttys_dev(0), &SERIAL_DRIVER_S0);
pub static SERIAL_TTY_S1: Tty = Tty::new("ttyS1", ttys_dev(1), &SERIAL_DRIVER_S1);

/// ttyS<n> is (4, 64 + n) (Linux devices.txt)
const fn ttys_dev(n: u16) -> DevId {
    DevId::new(major::TTYS, 64 + n)
}

/// Initialize COM1 hardware early (before `console::init_earlycon` so
/// `earlycon`/`earlyprintk` and panic fallback can write immediately).
pub fn init_serial_hardware() {
    SERIAL_DRIVER_S0.init_hardware(115200);
}

/// Register COM1 (`ttyS0`) as a real serial console (Linux 8250 console).
/// Selection against `console=` and log replay via `CON_PRINTBUFFER` are
/// handled by `console::register_console`.
pub fn init_serial_console() {
    use crate::console::ConsoleFlags;

    register_console(&SERIAL_TTY_S0, ConsoleFlags::PRINTBUFFER);
}

/// Write a byte directly to COM1 for panic output
///
/// This bypasses all locking and goes directly to hardware.
/// Only use during panic when normal printk path may deadlock.
pub fn write_byte_com1(byte: u8) {
    SERIAL_DRIVER_S0.write_byte(byte);
}

/// A port's interrupt handler, the port and its tty (Linux
/// serial8250_interrupt for the port on the line's chain,
/// serial8250_handle_irq): with an interrupt pending, its input is fed
/// to its tty, then its transmitter refilled under the port lock, its
/// writers woken after
struct PortIrq(&'static SerialTty, &'static Tty);

impl crate::irq::IrqHandler for PortIrq {
    fn handle(&self, _irq: u32) -> IrqReturn {
        let PortIrq(drv, tty) = *self;
        if !drv.rx_chars(tty) {
            return IrqReturn::None;
        }
        // Check modem status (clears any pending MSI and detects DCD drop)
        let dcd_lost = drv
            .uart
            .locked_dcd(|dcd_en| drv.modem_status_locked(dcd_en).1);
        if dcd_lost {
            tty.carrier_lost();
        }
        if drv.uart.interrupt_tx(drv) {
            tty.write_wakeup();
        }
        IrqReturn::Handled
    }
}

/// The serial ports' ttys (Linux serial8250 ports)
pub fn serial_ttys() -> &'static [&'static Tty] {
    static TTYS: [&Tty; 2] = [&SERIAL_TTY_S0, &SERIAL_TTY_S1];
    &TTYS
}

/// The 8250 platform driver (Linux serial8250_isa_driver): its ports'
/// ttys go below the device
static SERIAL8250_DRIVER: spin::Once<crate::base::DriverReg> = spin::Once::new();

/// Register the built-in `serial8250` platform driver.
pub fn register_serial8250_driver() {
    SERIAL8250_DRIVER.call_once(|| {
        crate::base::Driver::register(
            "serial8250",
            crate::base::platform::platform_bus().clone(),
            None,
            crate::util::kalloc::arc_nofail(crate::base::platform::Names(&["serial8250"])),
            crate::util::kalloc::box_nofail(crate::base::FnDriverOps(serial8250_probe)),
            None,
        )
        .expect("serial8250 driver")
    });
}

/// A bound 8250 device: its ports' tty devices
struct Serial8250 {
    ttys: alloc::vec::Vec<alloc::sync::Arc<crate::base::Device>>,
}

impl crate::base::Bound for Serial8250 {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    /// Linux serial8250_remove, uart_remove_one_port per port: its tty
    /// device goes, its tty is hung up (tty_port_tty_vhangup), its
    /// console goes, a port still up (its /dev/console files) goes
    /// down without a tty, its interrupt freed, then it releases its
    /// registers
    fn remove(&self) {
        for t in self.ttys.iter().rev() {
            t.del();
        }
        for tty in serial_ttys().iter().rev() {
            tty.hangup(false);
        }
        for tty in serial_ttys().iter().rev() {
            crate::console::unregister_console(tty.name());
        }
        for tty in serial_ttys() {
            tty.port_remove();
            crate::tty::flip::flush_work(tty);
        }
        // A port of known type releases its registers
        for d in [&SERIAL_DRIVER_S0, &SERIAL_DRIVER_S1] {
            if d.uart.port().1 != PORT_UNKNOWN {
                d.release_port();
            }
        }
    }
}

fn serial8250_probe(
    dev: &alloc::sync::Arc<crate::base::Device>,
) -> Result<alloc::boxed::Box<dyn crate::base::Bound>, crate::util::error::KernelError> {
    // Allocated first, so ENOMEM leaves nothing registered
    let mut port = try_box(Serial8250 {
        ttys: alloc::vec::Vec::new(),
    })?;
    // Each port's registers (Linux serial8250_request_std_resource:
    // request_region(iobase, 8, "serial"))
    let ports = [&SERIAL_DRIVER_S0, &SERIAL_DRIVER_S1];
    let known = |d: &SerialTty| d.uart.port().1 != PORT_UNKNOWN;
    for (i, d) in ports.iter().enumerate() {
        if !known(d) {
            continue;
        }
        if let Err(e) = d.request_port() {
            for done in ports[..i].iter().filter(|d| known(d)) {
                done.release_port();
            }
            return Err(e);
        }
    }
    // Registered at boot already, or again after an unbind (Linux
    // uart_add_one_port's uart_configure_port -> register_console)
    register_console(&SERIAL_TTY_S0, crate::console::ConsoleFlags::PRINTBUFFER);
    // COM2 is set up as COM1 was at boot (Linux serial8250_config_port)
    SERIAL_DRIVER_S1.init_hardware(115200);
    register_console(&SERIAL_TTY_S1, crate::console::ConsoleFlags::PRINTBUFFER);
    // COM1's interrupt as the device names it (Linux 8250_pnp)
    if let Some(irq) = crate::base::platform::pdev(dev).and_then(|p| p.irq) {
        SERIAL_DRIVER_S0.uart.set_irq_nr(irq as i32);
    }
    for tty in serial_ttys() {
        tty.port_add();
    }
    port.ttys = serial_ttys()
        .iter()
        .filter_map(|t| crate::tty::tty_register_device(t, dev))
        .collect();
    Ok(port)
}
