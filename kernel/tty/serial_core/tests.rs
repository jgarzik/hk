use super::*;
use crate::tty::termios::TIOCM_CAR;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::AtomicUsize;
use std::sync::Mutex;

/// A UART whose transmitter takes 4 bytes a round; its registers
/// can be claimed at `taken` only by someone else, and a startup
/// fails at `absent` (no UART there)
struct Fake {
    out: Mutex<Vec<u8>>,
    irq_on: AtomicBool,
    rounds: AtomicUsize,
    at: core::sync::atomic::AtomicU64,
    claimed: Mutex<Vec<u64>>,
}

const TAKEN: u64 = 0x3f8;
const ABSENT: u64 = 0x3e8;
/// `Fake.at` of a port with no registers claimed
const NO_PORT: u64 = u64::MAX;

fn fake() -> Fake {
    Fake {
        out: Mutex::new(Vec::new()),
        irq_on: AtomicBool::new(false),
        rounds: AtomicUsize::new(0),
        at: core::sync::atomic::AtomicU64::new(0x2f8),
        claimed: Mutex::new(alloc::vec![0x2f8]),
    }
}

/// The tty TIOCSSERIAL marks (TTY_IO_ERROR)
struct NullTty;

impl super::super::TtyDriver for NullTty {
    fn write(&self, _tty: &super::super::Tty, data: &[u8]) -> Result<usize, KernelError> {
        Ok(data.len())
    }
    fn send_xchar(&self, _tty: &super::super::Tty, _ch: u8) {}
    fn console_write(&self, _data: &[u8]) {}
}

fn null_tty(name: &'static str, minor: u32) -> Arc<super::super::Tty> {
    super::super::Tty::new_arc(
        name,
        crate::fs::chardev::DevId::new(crate::fs::chardev::major::TTYS, minor),
        Arc::new(NullTty),
    )
}

/// A driver counting its hangups' `up` (taken down) calls
struct DownTty(AtomicUsize);

impl super::super::TtyDriver for DownTty {
    fn write(&self, _tty: &super::super::Tty, data: &[u8]) -> Result<usize, KernelError> {
        Ok(data.len())
    }
    fn send_xchar(&self, _tty: &super::super::Tty, _ch: u8) {}
    fn console_write(&self, _data: &[u8]) {}
    fn hangup(&self, up: bool, _drop_dtr: bool) {
        if up {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// A removed port still up (Linux serial_core_remove_one_port:
/// uart_shutdown(NULL)) goes down once, the tty's I/O error unset
#[test]
fn port_remove_takes_down() {
    let down = Arc::new(DownTty(AtomicUsize::new(0)));
    let removed = super::super::Tty::new_arc(
        "r",
        crate::fs::chardev::DevId::new(crate::fs::chardev::major::TTYS, 98),
        down.clone(),
    );
    removed.port.lock().initialized = true;
    removed.port_remove();
    assert!(!removed.port.lock().initialized);
    assert_eq!(down.0.load(Ordering::Relaxed), 1);
    assert!(!removed.io_error());
    removed.port_remove();
    assert_eq!(down.0.load(Ordering::Relaxed), 1);
}

impl UartOps for Fake {
    fn tx_burst(&self, _from_irq: bool) -> usize {
        self.rounds.fetch_add(1, Ordering::Relaxed);
        4
    }
    fn tx_put(&self, b: u8) {
        self.out.lock().unwrap().push(b);
    }
    fn tx_irq(&self, on: bool) {
        self.irq_on.store(on, Ordering::Relaxed);
    }
    fn console_putc(&self, b: u8) {
        self.out.lock().unwrap().push(b);
    }
    fn tx_drain(&self) {}
    fn arm_poll(&self) {}
    fn startup(&self) -> Result<(), KernelError> {
        if matches!(self.at.load(Ordering::Relaxed), ABSENT | NO_PORT) {
            return Err(KernelError::NoDevice);
        }
        Ok(())
    }
    fn request_port(&self, at: u64) -> Result<(), KernelError> {
        let mut c = self.claimed.lock().unwrap();
        // Linux __request_region: outside the root or busy
        if at > 0xffff || at == TAKEN || c.contains(&at) {
            return Err(KernelError::Busy);
        }
        c.push(at);
        self.at.store(at, Ordering::Relaxed);
        Ok(())
    }
    fn release_port(&self) {
        let at = self.at.swap(NO_PORT, Ordering::Relaxed);
        self.claimed.lock().unwrap().retain(|&x| x != at);
    }
}

const fn port() -> UartPort {
    UartPort::new(
        UartDesc {
            line: 0,
            mapbase: 0,
            iotype: UPIO_PORT,
            regshift: 0,
        },
        UartCfg {
            type_: PORT_16550A,
            iobase: 0x2f8,
            irq: 4,
            flags: UPF_BOOT_AUTOCONF | UPF_SKIP_TEST,
            uartclk: 1_843_200,
            custom_divisor: 0,
            fifosize: 16,
        },
    )
}

static PORT: UartPort = port();

/// A write queues and sends a burst, the TX interrupt the rest; the
/// interrupt goes off once empty; a console write in between goes
/// out whole
#[test]
fn xmit_drains_by_interrupt() {
    let f = fake();
    let tty = null_tty("t", 99);
    PORT.irq.store(true, Ordering::Relaxed);
    // Down: no transmit buffer, nothing taken (Linux uart_write)
    assert_eq!(PORT.write(&f, b"abcdefghij"), (0, false));
    assert_eq!(PORT.write_room(), 0);
    assert_eq!(PORT.activate(&f, &tty, false), Ok(true));
    assert_eq!(PORT.write(&f, b"abcdefghij"), (10, true));
    assert_eq!(&*f.out.lock().unwrap(), b"abcd");
    assert!(f.irq_on.load(Ordering::Relaxed));
    assert_eq!(PORT.chars_in_buffer(), 6);
    PORT.console_write(&f, b"K\n");
    assert!(PORT.interrupt_tx(&f));
    assert!(PORT.interrupt_tx(&f));
    assert!(!f.irq_on.load(Ordering::Relaxed));
    assert_eq!(&*f.out.lock().unwrap(), b"abcdK\r\nefghij");
    assert_eq!(PORT.write_room(), UART_XMIT_SIZE);
    // Full: a write takes what fits
    let big = [b'x'; UART_XMIT_SIZE + 100];
    let (n, wake) = PORT.write(&f, &big);
    assert_eq!((n, wake), (UART_XMIT_SIZE, false));
    PORT.flush_buffer();
    assert_eq!(PORT.chars_in_buffer(), 0);
}

static STOP_PORT: UartPort = port();

/// Stopped, a write only queues; an x_char still goes out; a
/// restart sends the queue
#[test]
fn xmit_stop_start() {
    let f = fake();
    let tty = null_tty("t", 99);
    STOP_PORT.irq.store(true, Ordering::Relaxed);
    assert_eq!(STOP_PORT.activate(&f, &tty, false), Ok(true));
    STOP_PORT.stop(&f);
    assert_eq!(STOP_PORT.write(&f, b"abcdef"), (6, false));
    assert!(f.out.lock().unwrap().is_empty());
    assert!(!f.irq_on.load(Ordering::Relaxed));
    assert!(!STOP_PORT.send_xchar(&f, 0x13));
    assert_eq!(&*f.out.lock().unwrap(), b"\x13");
    assert!(!f.irq_on.load(Ordering::Relaxed));
    assert_eq!(STOP_PORT.chars_in_buffer(), 6);
    assert!(STOP_PORT.start(&f));
    assert_eq!(&*f.out.lock().unwrap(), b"\x13abcd");
    assert!(f.irq_on.load(Ordering::Relaxed));
    assert!(STOP_PORT.interrupt_tx(&f));
    assert_eq!(&*f.out.lock().unwrap(), b"\x13abcdef");
    assert!(!f.irq_on.load(Ordering::Relaxed));
}

/// TIOCGSERIAL shows the port and tty_port defaults; TIOCSSERIAL
/// without CAP_SYS_ADMIN changes only the user flags and the custom
/// divisor (Linux uart_set_info); with it the close timing too,
/// within verify_port and the generic checks
#[test]
fn serial_info_rules() {
    let f = fake();
    let p = port();
    let tty = null_tty("t", 99);
    let mut tp = TtyPort {
        initialized: true,
        close_delay: 50,
        closing_wait: 3000,
    };
    let ss = p.get_info(&tp).unwrap();
    assert_eq!(
        (ss.type_, ss.port, ss.irq, ss.baud_base, ss.xmit_fifo_size),
        (PORT_16550A, 0x2f8, 4, 115_200, 16)
    );
    assert_eq!((ss.close_delay, ss.closing_wait), (50, 3000));
    let set = |tp: &mut TtyPort, s: &SerialStruct, admin| p.set_info(&f, &tty, tp, s, 1, admin);
    let mut s2 = ss;
    s2.closing_wait = 100;
    assert_eq!(set(&mut tp, &s2, false), Err(KernelError::NotPermitted));
    let mut s3 = ss;
    s3.flags ^= UPF_SKIP_TEST as i32;
    assert_eq!(set(&mut tp, &s3, false), Err(KernelError::NotPermitted));
    let mut s4 = ss;
    s4.flags |= UPF_LOW_LATENCY as i32;
    s4.custom_divisor = 3;
    assert_eq!(set(&mut tp, &s4, false), Ok(()));
    let got = p.get_info(&tp).unwrap();
    assert_eq!((got.flags, got.custom_divisor), (s4.flags, 3));
    let mut s5 = got;
    s5.closing_wait = ASYNC_CLOSING_WAIT_NONE;
    s5.close_delay = 7;
    assert_eq!(set(&mut tp, &s5, true), Ok(()));
    assert_eq!(tp.closing_wait, u32::from(ASYNC_CLOSING_WAIT_NONE));
    let got = p.get_info(&tp).unwrap();
    assert_eq!(
        (got.close_delay, got.closing_wait),
        (7, ASYNC_CLOSING_WAIT_NONE)
    );
    let mut s6 = got;
    s6.baud_base = 0;
    assert_eq!(set(&mut tp, &s6, true), Err(KernelError::InvalidArgument));
    s6.baud_base = 4800;
    assert_eq!(set(&mut tp, &s6, true), Err(KernelError::InvalidArgument));
    let mut s7 = got;
    s7.irq = 3;
    assert_eq!(
        p.set_info(&f, &tty, &mut tp, &s7, 2, true),
        Err(KernelError::Busy)
    );
    assert_eq!(
        p.set_info(&f, &tty, &mut tp, &got, 0, true),
        Err(KernelError::Io)
    );
}

/// A port move (Linux uart_set_info, uart_change_port): to an
/// address with no UART it succeeds for CAP_SYS_ADMIN, the port
/// down and the tty's I/O failing; to taken registers EBUSY, the
/// old ones claimed again; home, the port is up again, the I/O
/// error left for a new open
#[test]
fn port_move() {
    let f = fake();
    let p = port();
    let tty = null_tty("t", 99);
    let mut tp = TtyPort::new();
    assert_eq!(p.activate(&f, &tty, true), Ok(true));
    tp.initialized = true;
    tty.set_io_error(false);
    let home = p.get_info(&tp).unwrap();
    let mut ss = home;
    ss.port = ABSENT as u32;
    assert_eq!(p.set_info(&f, &tty, &mut tp, &ss, 1, true), Ok(()));
    assert!(!tp.initialized && tty.io_error());
    assert_eq!(p.port(), (ABSENT, PORT_16550A));
    assert_eq!(&*f.claimed.lock().unwrap(), &[ABSENT]);
    ss.port = TAKEN as u32;
    assert_eq!(
        p.set_info(&f, &tty, &mut tp, &ss, 1, true),
        Err(KernelError::Busy)
    );
    assert_eq!(p.port(), (ABSENT, PORT_16550A));
    assert_eq!(&*f.claimed.lock().unwrap(), &[ABSENT]);
    assert_eq!(p.set_info(&f, &tty, &mut tp, &home, 1, true), Ok(()));
    assert!(tp.initialized && tty.io_error());
    assert_eq!(&*f.claimed.lock().unwrap(), &[0x2f8]);
    assert_eq!(p.write(&f, b"x"), (1, true));
    // Without CAP_SYS_ADMIN a port that does not start fails the
    // open (Linux uart_port_startup's capable check)
    f.at.store(ABSENT, Ordering::Relaxed);
    p.down(&f, true, true);
    assert_eq!(p.activate(&f, &tty, false), Err(KernelError::NoDevice));
    assert_eq!(p.activate(&f, &tty, true), Ok(false));
}

/// A port whose registers are not claimed is not driven: a move to an
/// unknown type releases the old ones and claims none (Linux
/// uart_change_port), so the driver is left with no port, whatever
/// address came with it; a move that cannot be claimed leaves it on
/// the old one
#[test]
fn unclaimed_port_is_not_driven() {
    let f = fake();
    let p = port();
    let tty = null_tty("t", 99);
    let mut tp = TtyPort::new();
    assert_eq!(p.activate(&f, &tty, true), Ok(true));
    tp.initialized = true;
    let home = p.get_info(&tp).unwrap();
    let mut ss = home;
    ss.port = TAKEN as u32;
    assert_eq!(
        p.set_info(&f, &tty, &mut tp, &ss, 1, true),
        Err(KernelError::Busy)
    );
    assert_eq!(f.at.load(Ordering::Relaxed), 0x2f8);
    let mut ss = home;
    ss.type_ = PORT_UNKNOWN;
    ss.port = 0xffff;
    assert_eq!(p.set_info(&f, &tty, &mut tp, &ss, 1, true), Ok(()));
    assert_eq!(p.port(), (0xffff, PORT_UNKNOWN));
    assert!(f.claimed.lock().unwrap().is_empty());
    assert_eq!(f.at.load(Ordering::Relaxed), NO_PORT);
}

/// TIOCSSERIAL's port_high is the iobase's high half (Linux
/// HIGH_BITS_OFFSET): an address above the I/O space cannot be
/// claimed (EBUSY, the port stays); an IRQ is canonical (x86: 2 is
/// 9)
#[test]
fn port_high_and_irq() {
    let f = fake();
    let p = port();
    let tty = null_tty("t", 99);
    let mut tp = TtyPort::new();
    assert_eq!(p.activate(&f, &tty, true), Ok(true));
    tp.initialized = true;
    let home = p.get_info(&tp).unwrap();
    let mut ss = home;
    ss.port_high = 1;
    assert_eq!(
        p.set_info(&f, &tty, &mut tp, &ss, 1, true),
        Err(KernelError::Busy)
    );
    assert_eq!(p.port(), (0x2f8, PORT_16550A));
    let mut ss = home;
    ss.irq = 2;
    assert_eq!(p.set_info(&f, &tty, &mut tp, &ss, 1, true), Ok(()));
    assert_eq!(
        p.get_info(&tp).unwrap().irq,
        crate::arch::irq_canonicalize(2)
    );
}

/// A port whose device is gone (Linux uart_port_check NULL): an
/// open ENXIO, TIOCSSERIAL EIO, TIOCGSERIAL ENODEV, until it comes
/// back
#[test]
fn detached_port() {
    let f = fake();
    let p = port();
    let tty = null_tty("t", 99);
    let mut tp = TtyPort::new();
    let ss = p.get_info(&tp).unwrap();
    p.detach(true);
    assert_eq!(
        p.activate(&f, &tty, true),
        Err(KernelError::NoDeviceOrAddress)
    );
    assert_eq!(
        p.set_info(&f, &tty, &mut tp, &ss, 1, true),
        Err(KernelError::Io)
    );
    assert_eq!(p.get_info(&tp), Err(KernelError::NoDevice));
    p.detach(false);
    assert_eq!(p.activate(&f, &tty, true), Ok(true));
}

#[test]
fn baud_clamping() {
    use super::super::termios::{B9600, B115200, B230400, BOTHER, Termios};
    let p = port(); // uartclk = 1_843_200 => max ~ 115200
    let min = p.uartclk() / 16 / 65535;
    let max = (p.uartclk() + p.uartclk() / 100) / 16;
    let old = KTermios::from_termios(Termios::serial()); // B115200
    // Out-of-range speed falls back to `old`
    let mut k = old;
    k.c_cflag = (k.c_cflag & !CBAUD) | B230400;
    k.set_speeds();
    let b = p.get_baud_rate(&mut k, Some(&old), min, max);
    assert_eq!(b, 115_200);
    assert_eq!(k.c_cflag & CBAUD, B115200);
    // Valid B9600
    let mut k = old;
    k.c_cflag = (k.c_cflag & !CBAUD) | B9600;
    k.set_speeds();
    assert_eq!(p.get_baud_rate(&mut k, Some(&old), min, max), 9600);
    // Valid custom BOTHER
    let mut k = old;
    k.c_cflag = (k.c_cflag & !CBAUD) | BOTHER;
    k.c_ospeed = 50_000;
    k.set_speeds();
    assert_eq!(p.get_baud_rate(&mut k, Some(&old), min, max), 50_000);
    // B0 returns 9600 without overwriting B0
    let mut k = old;
    k.c_cflag &= !CBAUD;
    k.set_speeds();
    assert_eq!(p.get_baud_rate(&mut k, Some(&old), min, max), 9600);
    assert_eq!(k.c_cflag & CBAUD, B0);
}

#[test]
fn dcd_carrier_loss_hangup() {
    use super::super::termios::Termios;

    struct DcdFake {
        dcd_lost: AtomicBool,
    }
    impl UartOps for DcdFake {
        fn tx_burst(&self, _from_irq: bool) -> usize {
            16
        }
        fn tx_put(&self, _b: u8) {}
        fn tx_irq(&self, _on: bool) {}
        fn console_putc(&self, _b: u8) {}
        fn tx_drain(&self) {}
        fn arm_poll(&self) {}
        fn get_mctrl_checked(&self, dcd_enabled: bool) -> (u32, bool) {
            let lost = dcd_enabled && self.dcd_lost.swap(false, Ordering::AcqRel);
            (0, lost)
        }
    }

    let ops = DcdFake {
        dcd_lost: AtomicBool::new(false),
    };
    let p = port();
    let tty = null_tty("ttyS9", 73);
    tty.store_termios_raw(KTermios::from_termios(Termios::serial())); // CLOCAL set
    assert_eq!(p.activate(&ops, &tty, true), Ok(true));

    // With CLOCAL set, dcd_enable is false: DCD drop does NOT trigger hangup_due
    ops.dcd_lost.store(true, Ordering::Release);
    assert_eq!(p.tiocmget(&ops, &tty), Ok((TIOCM_DTR | TIOCM_RTS) as i32));
    assert!(!tty.has_hangup_due());

    // Clear CLOCAL via set_termios -> dcd_enable becomes true
    let old = tty.get_termios();
    let mut new = old;
    new.c_cflag &= !CLOCAL;
    p.set_termios(&ops, &tty, &mut new, &old);
    tty.store_termios_raw(new);

    // Now a DCD drop triggers carrier_lost -> sets hangup_due
    ops.dcd_lost.store(true, Ordering::Release);
    assert_eq!(p.tiocmget(&ops, &tty), Ok((TIOCM_DTR | TIOCM_RTS) as i32));
    assert!(tty.has_hangup_due());

    // deferred_hangup consumes hangup_due cleanly
    tty.deferred_hangup();
    assert!(!tty.has_hangup_due());

    // Re-setting CLOCAL disables DCD hangup again
    let old2 = tty.get_termios();
    let mut new2 = old2;
    new2.c_cflag |= CLOCAL;
    p.set_termios(&ops, &tty, &mut new2, &old2);
    ops.dcd_lost.store(true, Ordering::Release);
    assert_eq!(p.tiocmget(&ops, &tty), Ok((TIOCM_DTR | TIOCM_RTS) as i32));
    assert!(!tty.has_hangup_due());
}

#[test]
fn hupcl_controls_dtr_rts_on_shutdown_and_hangup() {
    use super::super::termios::{TIOCM_OUT2, Termios};

    struct MctrlFake {
        writes: Mutex<Vec<u32>>,
        shutdowns: AtomicUsize,
    }
    impl UartOps for MctrlFake {
        fn tx_burst(&self, _from_irq: bool) -> usize {
            16
        }
        fn tx_put(&self, _b: u8) {}
        fn tx_irq(&self, _on: bool) {}
        fn console_putc(&self, _b: u8) {}
        fn tx_drain(&self) {}
        fn arm_poll(&self) {}
        fn set_mctrl(&self, mctrl: u32) {
            self.writes.lock().unwrap().push(mctrl);
        }
        fn shutdown(&self) {
            self.shutdowns.fetch_add(1, Ordering::Relaxed);
        }
    }

    let ops = MctrlFake {
        writes: Mutex::new(Vec::new()),
        shutdowns: AtomicUsize::new(0),
    };
    let p = port();
    let tty = null_tty("ttyS8", 72);
    tty.store_termios_raw(KTermios::from_termios(Termios::serial()));

    // Startup raises DTR | RTS; simulate OUT2 set by 8250 startup
    assert_eq!(p.activate(&ops, &tty, true), Ok(true));
    p.set_mctrl_bits(TIOCM_OUT2);
    ops.writes.lock().unwrap().clear();

    // Shutdown with HUPCL (drop_dtr = true) lowers DTR and RTS before ops.shutdown()
    p.shutdown(&ops, true, true);
    assert_eq!(p.mctrl() & (TIOCM_DTR | TIOCM_RTS), 0);
    assert_eq!(p.mctrl() & TIOCM_OUT2, TIOCM_OUT2);
    assert_eq!(*ops.writes.lock().unwrap(), [TIOCM_OUT2]);
    assert_eq!(ops.shutdowns.load(Ordering::Relaxed), 1);

    // Re-activate, then shutdown with HUPCL clear (drop_dtr = false): DTR/RTS stay high
    assert_eq!(p.activate(&ops, &tty, true), Ok(true));
    ops.writes.lock().unwrap().clear();
    p.shutdown(&ops, true, false);
    assert_eq!(p.mctrl() & (TIOCM_DTR | TIOCM_RTS), TIOCM_DTR | TIOCM_RTS);
    assert!(ops.writes.lock().unwrap().is_empty());
    assert_eq!(ops.shutdowns.load(Ordering::Relaxed), 2);

    // Hangup path (`down`) with HUPCL set lowers DTR/RTS
    assert_eq!(p.activate(&ops, &tty, true), Ok(true));
    ops.writes.lock().unwrap().clear();
    p.down(&ops, true, true);
    assert_eq!(p.mctrl() & (TIOCM_DTR | TIOCM_RTS), 0);
    assert_eq!(*ops.writes.lock().unwrap(), [TIOCM_OUT2]);
    assert_eq!(ops.shutdowns.load(Ordering::Relaxed), 3);

    // Hangup path (`down`) with HUPCL clear keeps DTR/RTS asserted
    assert_eq!(p.activate(&ops, &tty, true), Ok(true));
    ops.writes.lock().unwrap().clear();
    p.down(&ops, true, false);
    assert_eq!(p.mctrl() & (TIOCM_DTR | TIOCM_RTS), TIOCM_DTR | TIOCM_RTS);
    assert!(ops.writes.lock().unwrap().is_empty());
    assert_eq!(ops.shutdowns.load(Ordering::Relaxed), 4);
}

#[test]
fn uart_tty_adapter_forwards_to_uart_device() {
    use super::super::TtyDriver;

    struct MockUart {
        uart: UartPort,
        out: Mutex<Vec<u8>>,
        drained: AtomicUsize,
    }

    impl UartOps for MockUart {
        fn tx_burst(&self, _from_irq: bool) -> usize {
            8
        }
        fn tx_put(&self, b: u8) {
            self.out.lock().unwrap().push(b);
        }
        fn tx_irq(&self, _on: bool) {}
        fn console_putc(&self, b: u8) {
            self.out.lock().unwrap().push(b);
        }
        fn tx_drain(&self) {
            self.drained.fetch_add(1, Ordering::Relaxed);
        }
        fn arm_poll(&self) {}
        fn get_mctrl(&self) -> u32 {
            TIOCM_CAR
        }
    }

    impl UartDevice for MockUart {
        fn uart_port(&self) -> &UartPort {
            &self.uart
        }
    }

    let dev = Arc::new(MockUart {
        uart: port(),
        out: Mutex::new(Vec::new()),
        drained: AtomicUsize::new(0),
    });
    let drv = Arc::new(UartTty(dev.clone()));
    let tty = super::super::Tty::new_arc(
        "ttyUart0",
        crate::fs::chardev::DevId::new(crate::fs::chardev::major::TTYS, 97),
        drv.clone(),
    );

    assert!(drv.has_modem());
    assert_eq!(drv.activate(&tty, true), Ok(true));
    assert_eq!(drv.write(&tty, b"hi"), Ok(2));
    assert_eq!(&*dev.out.lock().unwrap(), b"hi");
    drv.flush();
    assert_eq!(dev.drained.load(Ordering::Relaxed), 1);
    drv.console_write(b"ok\n");
    assert_eq!(&*dev.out.lock().unwrap(), b"hiok\r\n");
    assert_eq!(dev.drained.load(Ordering::Relaxed), 2);
}
