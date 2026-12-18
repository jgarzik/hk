//! Input core, `evdev`, and `/dev/uinput` differential tests (`INPUT`).
//!
//! Runs identically on both hk and reference Linux (x86-64 and arm64).

use core::mem::size_of;
use core::sync::atomic::{AtomicU32, Ordering};

use hk_syscall::{
    O_NONBLOCK, O_RDWR, POLLERR, POLLHUP, POLLIN, PollFd, SA_RESTORER, SIG_SETMASK, SIG_UNBLOCK,
    Timespec, sys_close, sys_delete_module, sys_ioctl, sys_nanosleep, sys_open, sys_poll, sys_read,
    sys_reboot_ret, sys_rt_sigaction, sys_rt_sigprocmask, sys_write,
};

use crate::harness::{R, check, report_r};
use crate::helpers::{host_mode, print, println, run_modprobe};
use crate::signal::signals::restorer_addr;

const EV_SYN: u16 = 0x00;
const EV_KEY: u16 = 0x01;
const EV_LED: u16 = 0x11;
#[cfg(target_arch = "x86_64")]
const EV_SND: u16 = 0x12;
const EV_REP: u16 = 0x14;
const SYN_REPORT: u16 = 0;
const KEY_A: u16 = 30;
const KEY_B: u16 = 48;
const LED_CAPSL: u16 = 1;
#[cfg(target_arch = "x86_64")]
const SND_BELL: u16 = 1;
#[cfg(target_arch = "x86_64")]
const SND_TONE: u16 = 2;
const BUS_VIRTUAL: u16 = 0x06;
const CLOCK_MONOTONIC: i32 = 1;
#[cfg(target_arch = "x86_64")]
const KDGETKEYCODE: u64 = 0x4B4C;
#[cfg(target_arch = "x86_64")]
const KDSETKEYCODE: u64 = 0x4B4D;

const ENOENT: i64 = -2;
const EAGAIN: i64 = -11;
const EBUSY: i64 = -16;
const ENODEV: i64 = -19;

// Linux _IOC encoding (x86_64 and aarch64 identical)
const fn ioc(dir: u64, ty: u8, nr: u8, size: usize) -> u64 {
    (dir << 30) | ((size as u64) << 16) | ((ty as u64) << 8) | (nr as u64)
}
const fn io(ty: u8, nr: u8) -> u64 {
    ioc(0, ty, nr, 0)
}
const fn iow(ty: u8, nr: u8, size: usize) -> u64 {
    ioc(1, ty, nr, size)
}
const fn ior(ty: u8, nr: u8, size: usize) -> u64 {
    ioc(2, ty, nr, size)
}

const UI_DEV_CREATE: u64 = io(b'U', 1);
const UI_DEV_DESTROY: u64 = io(b'U', 2);
const UI_DEV_SETUP: u64 = iow(b'U', 3, size_of::<UinputSetup>());
const UI_GET_VERSION: u64 = ior(b'U', 45, 4);
const UI_SET_EVBIT: u64 = iow(b'U', 100, 4);
const UI_SET_KEYBIT: u64 = iow(b'U', 101, 4);
const UI_SET_LEDBIT: u64 = iow(b'U', 105, 4);
const UI_SET_PHYS: u64 = iow(b'U', 108, 8);

const EVIOCGVERSION: u64 = ior(b'E', 0x01, 4);
const EVIOCGID: u64 = ior(b'E', 0x02, size_of::<InputId>());
const EVIOCGRAB: u64 = iow(b'E', 0x90, 4);
const EVIOCREVOKE: u64 = iow(b'E', 0x91, 4);
const EVIOCSMASK: u64 = iow(b'E', 0x93, size_of::<InputMask>());
const EVIOCSCLOCKID: u64 = iow(b'E', 0xa0, 4);

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct InputId {
    bustype: u16,
    vendor: u16,
    product: u16,
    version: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct UinputSetup {
    id: InputId,
    name: [u8; 80],
    ff_effects_max: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct InputEvent {
    tv_sec: i64,
    tv_usec: i64,
    type_: u16,
    code: u16,
    value: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct InputMask {
    type_: u32,
    codes_size: u32,
    codes_ptr: u64,
}

fn emit(ufd: i64, type_: u16, code: u16, value: i32) -> R {
    let ev = InputEvent {
        tv_sec: 0,
        tv_usec: 0,
        type_,
        code,
        value,
    };
    let n = sys_write(
        ufd as u64,
        (&raw const ev) as *const u8,
        size_of::<InputEvent>() as u64,
    );
    check(b"uinput_emit", n == size_of::<InputEvent>() as i64, n)
}

fn find_evdev_by_name(target: &[u8]) -> Option<i64> {
    let mut path = *b"/dev/input/event00\0";
    for i in 0..32usize {
        let len = if i < 10 {
            path[16] = b'0' + i as u8;
            path[17] = 0;
            18
        } else {
            path[16] = b'0' + (i / 10) as u8;
            path[17] = b'0' + (i % 10) as u8;
            path[18] = 0;
            19
        };
        let _ = len;
        let fd = sys_open(path.as_ptr(), O_RDWR | O_NONBLOCK, 0);
        if fd < 0 {
            continue;
        }
        let mut nbuf = [0u8; 64];
        let r = sys_ioctl(
            fd as i32,
            ior(b'E', 0x06, nbuf.len()),
            nbuf.as_mut_ptr() as u64,
        );
        if r > 0 {
            let slen = nbuf.iter().position(|&b| b == 0).unwrap_or(nbuf.len());
            if &nbuf[..slen] == target {
                return Some(fd);
            }
        }
        let _ = sys_close(fd as u64);
    }
    None
}

fn test_input_core() -> Result<Option<&'static [u8]>, (&'static [u8], i64)> {
    let ufd = sys_open(b"/dev/uinput\0".as_ptr(), O_RDWR | O_NONBLOCK, 0);
    if ufd == ENOENT {
        return Ok(Some(b"no /dev/uinput"));
    }
    check(b"open_uinput", ufd >= 0, ufd)?;

    let res = (|| -> R {
        // 1. UI_GET_VERSION >= 5
        let mut ver: u32 = 0;
        let r = sys_ioctl(ufd as i32, UI_GET_VERSION, (&raw mut ver) as u64);
        check(b"ui_ver", r == 0 && ver >= 5, i64::from(ver))?;

        // 2. Configure capabilities + phys + UI_DEV_SETUP + UI_DEV_CREATE
        check(
            b"ui_ev_key",
            sys_ioctl(ufd as i32, UI_SET_EVBIT, u64::from(EV_KEY)) == 0,
            0,
        )?;
        check(
            b"ui_ev_led",
            sys_ioctl(ufd as i32, UI_SET_EVBIT, u64::from(EV_LED)) == 0,
            0,
        )?;
        check(
            b"ui_ev_rep",
            sys_ioctl(ufd as i32, UI_SET_EVBIT, u64::from(EV_REP)) == 0,
            0,
        )?;
        check(
            b"ui_key_a",
            sys_ioctl(ufd as i32, UI_SET_KEYBIT, u64::from(KEY_A)) == 0,
            0,
        )?;
        check(
            b"ui_key_b",
            sys_ioctl(ufd as i32, UI_SET_KEYBIT, u64::from(KEY_B)) == 0,
            0,
        )?;
        check(
            b"ui_led_caps",
            sys_ioctl(ufd as i32, UI_SET_LEDBIT, u64::from(LED_CAPSL)) == 0,
            0,
        )?;
        let phys = b"hk/test0\0";
        check(
            b"ui_phys",
            sys_ioctl(ufd as i32, UI_SET_PHYS, phys.as_ptr() as u64) == 0,
            0,
        )?;

        let mut setup = UinputSetup {
            id: InputId {
                bustype: BUS_VIRTUAL,
                vendor: 0x1234,
                product: 0x5678,
                version: 1,
            },
            name: [0; 80],
            ff_effects_max: 0,
        };
        let dev_name = b"hk-uinput-test";
        setup.name[..dev_name.len()].copy_from_slice(dev_name);
        let r = sys_ioctl(ufd as i32, UI_DEV_SETUP, (&raw const setup) as u64);
        check(b"ui_setup", r == 0, r)?;
        let r = sys_ioctl(ufd as i32, UI_DEV_CREATE, 0);
        check(b"ui_create", r == 0, r)?;

        // 3. UI_GET_SYSNAME -> "inputN"
        let mut sysn = [0u8; 32];
        let r = sys_ioctl(
            ufd as i32,
            ior(b'U', 44, sysn.len()),
            sysn.as_mut_ptr() as u64,
        );
        check(b"ui_sysname", r > 5 && &sysn[..5] == b"input", r)?;

        // 4. Find the matching /dev/input/eventN (retry briefly on Linux udev/devtmpfs)
        let mut evfd_opt = None;
        let ts = Timespec {
            tv_sec: 0,
            tv_nsec: 20_000_000,
        };
        for _ in 0..25 {
            evfd_opt = find_evdev_by_name(dev_name);
            if evfd_opt.is_some() {
                break;
            }
            let _ = sys_nanosleep(&raw const ts, core::ptr::null_mut());
        }
        let Some(ev1) = evfd_opt else {
            return Err((b"find_evdev", -1));
        };

        let inner_res = (|| -> R {
            // 5. EVIOCGVERSION, EVIOCGID, EVIOCGPHYS, EVIOCGBIT
            let mut ev_ver: i32 = 0;
            let r = sys_ioctl(ev1 as i32, EVIOCGVERSION, (&raw mut ev_ver) as u64);
            check(b"ev_ver", r == 0 && ev_ver == 0x010001, i64::from(ev_ver))?;

            let mut gid = InputId::default();
            let r = sys_ioctl(ev1 as i32, EVIOCGID, (&raw mut gid) as u64);
            check(b"ev_id", r == 0 && gid == setup.id, r)?;

            let mut pbuf = [0u8; 32];
            let r = sys_ioctl(
                ev1 as i32,
                ior(b'E', 0x07, pbuf.len()),
                pbuf.as_mut_ptr() as u64,
            );
            check(b"ev_phys", r >= 9 && &pbuf[..8] == b"hk/test0", r)?;

            let mut evbits = [0u8; 8];
            let r = sys_ioctl(
                ev1 as i32,
                ior(b'E', 0x20, evbits.len()),
                evbits.as_mut_ptr() as u64,
            );
            check(b"ev_bit_key", r > 0 && (evbits[0] & (1 << EV_KEY)) != 0, r)?;

            let mut keybits = [0u8; 96];
            let r = sys_ioctl(
                ev1 as i32,
                ior(b'E', 0x20 + EV_KEY as u8, keybits.len()),
                keybits.as_mut_ptr() as u64,
            );
            check(
                b"ev_keybit_a",
                r > 0 && (keybits[(KEY_A / 8) as usize] & (1 << (KEY_A % 8))) != 0,
                r,
            )?;

            // 6. EVIOCSCLOCKID(CLOCK_MONOTONIC)
            let clk = CLOCK_MONOTONIC;
            let r = sys_ioctl(ev1 as i32, EVIOCSCLOCKID, (&raw const clk) as u64);
            check(b"ev_sclockid", r == 0, r)?;

            // 7. Emit KEY_A press + SYN_REPORT -> poll + read + EVIOCGKEY
            emit(ufd, EV_KEY, KEY_A, 1)?;
            emit(ufd, EV_SYN, SYN_REPORT, 0)?;

            let mut pfd = PollFd {
                fd: ev1 as i32,
                events: POLLIN,
                revents: 0,
            };
            let pr = sys_poll(&mut pfd, 1, 500);
            check(
                b"ev_poll_in",
                pr == 1 && (pfd.revents & POLLIN) != 0,
                i64::from(pfd.revents),
            )?;

            // Read into an exact 2-event buffer (verifies read fills full user buffer)
            let mut evs = [InputEvent::default(); 2];
            let rn = sys_read(
                ev1 as u64,
                evs.as_mut_ptr() as *mut u8,
                (evs.len() * size_of::<InputEvent>()) as u64,
            );
            check(
                b"ev_read_press",
                rn == (2 * size_of::<InputEvent>()) as i64
                    && evs[0].type_ == EV_KEY
                    && evs[0].code == KEY_A
                    && evs[0].value == 1
                    && evs[1].type_ == EV_SYN
                    && evs[1].code == SYN_REPORT,
                rn,
            )?;

            let mut gkey = [0u8; 96];
            let r = sys_ioctl(
                ev1 as i32,
                ior(b'E', 0x18, gkey.len()),
                gkey.as_mut_ptr() as u64,
            );
            check(
                b"ev_gkey_down",
                r > 0 && (gkey[(KEY_A / 8) as usize] & (1 << (KEY_A % 8))) != 0,
                r,
            )?;

            // 8. Autorepeat (value == 2) fires after ~250ms while KEY_A is held
            let mut got_repeat = false;
            for _ in 0..8 {
                let mut rpfd = PollFd {
                    fd: ev1 as i32,
                    events: POLLIN,
                    revents: 0,
                };
                if sys_poll(&mut rpfd, 1, 150) == 1 {
                    let mut rev = [InputEvent::default(); 4];
                    let n = sys_read(
                        ev1 as u64,
                        rev.as_mut_ptr() as *mut u8,
                        (rev.len() * size_of::<InputEvent>()) as u64,
                    );
                    if n > 0 {
                        let cnt = (n as usize) / size_of::<InputEvent>();
                        for e in &rev[..cnt] {
                            if e.type_ == EV_KEY && e.code == KEY_A && e.value == 2 {
                                got_repeat = true;
                                break;
                            }
                        }
                    }
                    if got_repeat {
                        break;
                    }
                }
            }
            check(b"ev_autorepeat", got_repeat, 0)?;

            // Release KEY_A and drain
            emit(ufd, EV_KEY, KEY_A, 0)?;
            emit(ufd, EV_SYN, SYN_REPORT, 0)?;
            let mut drain = [InputEvent::default(); 16];
            let _ = sys_read(
                ev1 as u64,
                drain.as_mut_ptr() as *mut u8,
                (drain.len() * size_of::<InputEvent>()) as u64,
            );

            // 9. EVIOCSMASK: filter out KEY_B, verify KEY_B suppressed, restore mask
            let mut mask_bits = [0xffu8; 96];
            mask_bits[(KEY_B / 8) as usize] &= !(1 << (KEY_B % 8));
            let m = InputMask {
                type_: u32::from(EV_KEY),
                codes_size: mask_bits.len() as u32,
                codes_ptr: mask_bits.as_ptr() as u64,
            };
            let r = sys_ioctl(ev1 as i32, EVIOCSMASK, (&raw const m) as u64);
            check(b"ev_smask", r == 0, r)?;
            emit(ufd, EV_KEY, KEY_B, 1)?;
            emit(ufd, EV_SYN, SYN_REPORT, 0)?;
            emit(ufd, EV_KEY, KEY_B, 0)?;
            emit(ufd, EV_SYN, SYN_REPORT, 0)?;
            let mut masked_saw_b = false;
            let n = sys_read(
                ev1 as u64,
                drain.as_mut_ptr() as *mut u8,
                (drain.len() * size_of::<InputEvent>()) as u64,
            );
            if n > 0 {
                let cnt = (n as usize) / size_of::<InputEvent>();
                for e in &drain[..cnt] {
                    if e.type_ == EV_KEY && e.code == KEY_B {
                        masked_saw_b = true;
                    }
                }
            }
            check(b"ev_mask_filtered", !masked_saw_b, 0)?;
            mask_bits[(KEY_B / 8) as usize] |= 1 << (KEY_B % 8);
            let m2 = InputMask {
                type_: u32::from(EV_KEY),
                codes_size: mask_bits.len() as u32,
                codes_ptr: mask_bits.as_ptr() as u64,
            };
            let _ = sys_ioctl(ev1 as i32, EVIOCSMASK, (&raw const m2) as u64);

            // 10. EVIOCGRAB + EVIOCREVOKE with second client fd
            let Some(ev2) = find_evdev_by_name(dev_name) else {
                return Err((b"open_ev2", -1));
            };
            let grab_res = (|| -> R {
                let r = sys_ioctl(ev1 as i32, EVIOCGRAB, 1);
                check(b"ev_grab1", r == 0, r)?;
                // Double grab on same client returns EBUSY (Linux evdev_grab)
                let r = sys_ioctl(ev1 as i32, EVIOCGRAB, 1);
                check(b"ev_grab1_self_busy", r == EBUSY, r)?;
                let r = sys_ioctl(ev2 as i32, EVIOCGRAB, 1);
                check(b"ev_grab2_busy", r == EBUSY, r)?;
                // Opening and closing a third non-grabbing client must preserve ev1's grab
                if let Some(ev3) = find_evdev_by_name(dev_name) {
                    let _ = sys_close(ev3 as u64);
                }
                let r = sys_ioctl(ev2 as i32, EVIOCGRAB, 1);
                check(b"ev_grab_kept_after_close", r == EBUSY, r)?;

                emit(ufd, EV_KEY, KEY_B, 1)?;
                emit(ufd, EV_SYN, SYN_REPORT, 0)?;
                emit(ufd, EV_KEY, KEY_B, 0)?;
                emit(ufd, EV_SYN, SYN_REPORT, 0)?;
                let mut e1 = [InputEvent::default(); 8];
                let n1 = sys_read(
                    ev1 as u64,
                    e1.as_mut_ptr() as *mut u8,
                    (e1.len() * size_of::<InputEvent>()) as u64,
                );
                let n2 = sys_read(
                    ev2 as u64,
                    e1.as_mut_ptr() as *mut u8,
                    (e1.len() * size_of::<InputEvent>()) as u64,
                );
                check(b"ev_grab_excl", n1 > 0 && n2 == EAGAIN, n2)?;

                let r = sys_ioctl(ev1 as i32, EVIOCGRAB, 0);
                check(b"ev_ungrab1", r == 0, r)?;

                // LED write via evdev -> feedback read on uinput + EVIOCGLED
                let led_ev = InputEvent {
                    tv_sec: 0,
                    tv_usec: 0,
                    type_: EV_LED,
                    code: LED_CAPSL,
                    value: 1,
                };
                let wn = sys_write(
                    ev1 as u64,
                    (&raw const led_ev) as *const u8,
                    size_of::<InputEvent>() as u64,
                );
                check(b"ev_write_led", wn == size_of::<InputEvent>() as i64, wn)?;
                let mut gled = [0u8; 8];
                let r = sys_ioctl(
                    ev1 as i32,
                    ior(b'E', 0x19, gled.len()),
                    gled.as_mut_ptr() as u64,
                );
                check(
                    b"ev_gled",
                    r > 0 && (gled[0] & (1 << LED_CAPSL)) != 0,
                    i64::from(gled[0]),
                )?;

                let mut upfd = PollFd {
                    fd: ufd as i32,
                    events: POLLIN,
                    revents: 0,
                };
                let upr = sys_poll(&mut upfd, 1, 500);
                check(
                    b"ui_led_poll",
                    upr == 1 && (upfd.revents & POLLIN) != 0,
                    upr,
                )?;
                let mut fb = InputEvent::default();
                let fn_ = sys_read(
                    ufd as u64,
                    (&raw mut fb) as *mut u8,
                    size_of::<InputEvent>() as u64,
                );
                check(
                    b"ui_led_read",
                    fn_ == size_of::<InputEvent>() as i64
                        && fb.type_ == EV_LED
                        && fb.code == LED_CAPSL
                        && fb.value == 1,
                    fn_,
                )?;

                // EVIOCREVOKE on ev2
                let r = sys_ioctl(ev2 as i32, EVIOCREVOKE, 0);
                check(b"ev_revoke", r == 0, r)?;
                let rn = sys_read(
                    ev2 as u64,
                    (&raw mut fb) as *mut u8,
                    size_of::<InputEvent>() as u64,
                );
                check(b"ev_revoked_enodev", rn == ENODEV, rn)?;
                let mut rev_pfd = PollFd {
                    fd: ev2 as i32,
                    events: POLLIN,
                    revents: 0,
                };
                let _ = sys_poll(&mut rev_pfd, 1, 0);
                check(
                    b"ev_revoked_hup",
                    (rev_pfd.revents & (POLLHUP | POLLERR)) != 0,
                    i64::from(rev_pfd.revents),
                )?;

                Ok(())
            })();
            let _ = sys_close(ev2 as u64);
            grab_res?;

            // 11. UI_DEV_DESTROY disconnects ev1 -> ENODEV
            let r = sys_ioctl(ufd as i32, UI_DEV_DESTROY, 0);
            check(b"ui_destroy", r == 0, r)?;
            let mut dummy = InputEvent::default();
            let rn = sys_read(
                ev1 as u64,
                (&raw mut dummy) as *mut u8,
                size_of::<InputEvent>() as u64,
            );
            check(b"ev_after_destroy", rn == ENODEV, rn)?;

            Ok(())
        })();

        let _ = sys_close(ev1 as u64);
        inner_res
    })();

    let _ = sys_close(ufd as u64);
    res.map(|()| None)
}

pub fn run_tests() {
    match test_input_core() {
        Ok(None) => report_r(b"INPUT", Ok(())),
        Ok(Some(reason)) => {
            print(b"INPUT:SKIP ");
            println(reason);
        }
        Err(e) => report_r(b"INPUT", Err(e)),
    }
    match test_kbd() {
        Ok(None) => report_r(b"KBD", Ok(())),
        Ok(Some(reason)) => {
            print(b"KBD:SKIP ");
            println(reason);
        }
        Err(e) => report_r(b"KBD", Err(e)),
    }
    match test_hw_input_drivers() {
        Ok(None) => report_r(b"INPUT_HW", Ok(())),
        Ok(Some(reason)) => {
            print(b"INPUT_HW:SKIP ");
            println(reason);
        }
        Err(e) => report_r(b"INPUT_HW", Err(e)),
    }
    match test_atkbd_diff() {
        Ok(None) => report_r(b"ATKBD", Ok(())),
        Ok(Some(reason)) => {
            print(b"ATKBD:SKIP ");
            println(reason);
        }
        Err(e) => report_r(b"ATKBD", Err(e)),
    }
}

#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy)]
struct KbKeycode {
    scancode: u32,
    keycode: u32,
}

fn test_atkbd_diff() -> Result<Option<&'static [u8]>, (&'static [u8], i64)> {
    #[cfg(not(target_arch = "x86_64"))]
    {
        Ok(Some(b"x86-only AT keyboard"))
    }
    #[cfg(target_arch = "x86_64")]
    {
        let fd = find_evdev_by_name(b"AT Translated Set 2 keyboard")
            .ok_or((b"atkbd_evdev_missing".as_slice(), 0))?;
        let cap_r = check_kbd_evdev_caps(fd, b"atkbd_caps");
        let _ = sys_close(fd as u64);
        cap_r?;

        let tfd = sys_open(b"/dev/tty1\0".as_ptr(), O_RDWR | O_NONBLOCK | O_NOCTTY, 0);
        if tfd < 0 {
            return Err((b"atkbd_open_tty1", tfd));
        }
        let r = (|| -> R {
            let mut kc = KbKeycode {
                scancode: 0x1e,
                keycode: 0,
            };
            let rc = sys_ioctl(tfd as i32, KDGETKEYCODE, (&raw mut kc) as u64);
            check(
                b"kdgetkeycode_a",
                rc == 0 && kc.keycode == u32::from(KEY_A),
                i64::from(kc.keycode),
            )?;

            let set_b = KbKeycode {
                scancode: 0x1e,
                keycode: u32::from(KEY_B),
            };
            let rc = sys_ioctl(tfd as i32, KDSETKEYCODE, (&raw const set_b) as u64);
            check(b"kdsetkeycode_b", rc == 0, rc)?;
            let mut check_kc = KbKeycode {
                scancode: 0x1e,
                keycode: 0,
            };
            let rc = sys_ioctl(tfd as i32, KDGETKEYCODE, (&raw mut check_kc) as u64);
            let restore = KbKeycode {
                scancode: 0x1e,
                keycode: u32::from(KEY_A),
            };
            let _ = sys_ioctl(tfd as i32, KDSETKEYCODE, (&raw const restore) as u64);
            check(
                b"kdgetkeycode_b",
                rc == 0 && check_kc.keycode == u32::from(KEY_B),
                i64::from(check_kc.keycode),
            )?;
            Ok(())
        })();
        let _ = sys_close(tfd as u64);
        r?;
        Ok(None)
    }
}

fn find_evdev_by_prefix(prefix: &[u8]) -> Option<i64> {
    let mut path = *b"/dev/input/event00\0";
    for i in 0..32usize {
        if i < 10 {
            path[16] = b'0' + i as u8;
            path[17] = 0;
        } else {
            path[16] = b'0' + (i / 10) as u8;
            path[17] = b'0' + (i % 10) as u8;
            path[18] = 0;
        }
        let fd = sys_open(path.as_ptr(), O_RDWR | O_NONBLOCK, 0);
        if fd < 0 {
            continue;
        }
        let mut nbuf = [0u8; 64];
        let r = sys_ioctl(
            fd as i32,
            ior(b'E', 0x06, nbuf.len()),
            nbuf.as_mut_ptr() as u64,
        );
        if r > 0 {
            let slen = nbuf.iter().position(|&b| b == 0).unwrap_or(nbuf.len());
            if slen >= prefix.len() && &nbuf[..prefix.len()] == prefix {
                return Some(fd);
            }
        }
        let _ = sys_close(fd as u64);
    }
    None
}

fn check_kbd_evdev_caps(fd: i64, tag: &'static [u8]) -> R {
    let mut evbits = [0u8; 8];
    let r = sys_ioctl(
        fd as i32,
        ior(b'E', 0x20, evbits.len()),
        evbits.as_mut_ptr() as u64,
    );
    check(tag, r >= 0 && (evbits[0] & (1 << EV_KEY)) != 0, r)?;
    let mut keybits = [0u8; 96];
    let r = sys_ioctl(
        fd as i32,
        ior(b'E', 0x20 + EV_KEY as u8, keybits.len()),
        keybits.as_mut_ptr() as u64,
    );
    let has_a = (keybits[(KEY_A as usize) / 8] & (1 << ((KEY_A as usize) % 8))) != 0;
    let has_enter = (keybits[(KEY_ENTER as usize) / 8] & (1 << ((KEY_ENTER as usize) % 8))) != 0;
    check(tag, r >= 0 && has_a && has_enter, r)
}

fn test_hw_input_drivers() -> Result<Option<&'static [u8]>, (&'static [u8], i64)> {
    if host_mode() {
        return Ok(Some(b"hk loadable input modules"));
    }

    // 1. Verify USB HID boot keyboard (`usbhid.ko`) probed via coldplug
    let usb_fd =
        find_evdev_by_prefix(b"USB HID Keyboard").ok_or((b"usbhid_evdev_missing".as_slice(), 0))?;
    let r = check_kbd_evdev_caps(usb_fd, b"usbhid_caps");
    let _ = sys_close(usb_fd as u64);
    r?;

    // 2. Verify VirtIO keyboard (`virtio_input.ko`) probed via coldplug
    let vi_fd = find_evdev_by_prefix(b"QEMU Virtio Keyboard")
        .ok_or((b"virtio_input_evdev_missing".as_slice(), 0))?;
    check_kbd_evdev_caps(vi_fd, b"virtio_input_caps")?;

    // 3. Unload `virtio_input` WHILE `vi_fd` is still open, then close `vi_fd`
    //    after rmmod (exercises ModInputDevOps synchronous detach).
    let rm = sys_delete_module(b"virtio_input\0".as_ptr(), 0);
    let _ = sys_close(vi_fd as u64);
    check(b"rmmod_virtio_input", rm == 0, rm)?;
    check(
        b"virtio_input_gone",
        find_evdev_by_prefix(b"QEMU Virtio Keyboard").is_none(),
        0,
    )?;
    check(b"modprobe_virtio_input", run_modprobe(b"virtio_input\0"), 0)?;
    let vi_fd2 = find_evdev_by_prefix(b"QEMU Virtio Keyboard")
        .ok_or((b"virtio_input_reprobe_missing".as_slice(), 0))?;
    let r = check_kbd_evdev_caps(vi_fd2, b"virtio_input_reprobe_caps");
    let _ = sys_close(vi_fd2 as u64);
    r?;

    // 4. Clean rmmod + modprobe cycle for `usbhid`
    let rm = sys_delete_module(b"usbhid\0".as_ptr(), 0);
    check(b"rmmod_usbhid", rm == 0, rm)?;
    check(
        b"usbhid_gone",
        find_evdev_by_prefix(b"USB HID Keyboard").is_none(),
        0,
    )?;
    check(b"modprobe_usbhid", run_modprobe(b"usbhid\0"), 0)?;
    let usb_fd2 = find_evdev_by_prefix(b"USB HID Keyboard")
        .ok_or((b"usbhid_reprobe_missing".as_slice(), 0))?;
    let r = check_kbd_evdev_caps(usb_fd2, b"usbhid_reprobe_caps");
    let _ = sys_close(usb_fd2 as u64);
    r?;

    // 5. On x86-64, verify clean rmmod + modprobe for x86-only `atkbd` and `pcspkr`
    #[cfg(target_arch = "x86_64")]
    {
        let rm = sys_delete_module(b"atkbd\0".as_ptr(), 0);
        check(b"rmmod_atkbd", rm == 0, rm)?;
        check(
            b"atkbd_gone",
            find_evdev_by_name(b"AT Translated Set 2 keyboard").is_none(),
            0,
        )?;
        check(b"modprobe_atkbd", run_modprobe(b"atkbd\0"), 0)?;
        let at_fd = find_evdev_by_name(b"AT Translated Set 2 keyboard")
            .ok_or((b"atkbd_reprobe_missing".as_slice(), 0))?;
        let r = check_kbd_evdev_caps(at_fd, b"atkbd_reprobe_caps");
        let _ = sys_close(at_fd as u64);
        r?;

        let spk_fd =
            find_evdev_by_name(b"PC Speaker").ok_or((b"pcspkr_evdev_missing".as_slice(), 0))?;
        let mut evbits = [0u8; 8];
        let mut sndbits = [0u8; 8];
        let r1 = sys_ioctl(
            spk_fd as i32,
            ior(b'E', 0x20, evbits.len()),
            evbits.as_mut_ptr() as u64,
        );
        let r2 = sys_ioctl(
            spk_fd as i32,
            ior(b'E', 0x20 + EV_SND as u8, sndbits.len()),
            sndbits.as_mut_ptr() as u64,
        );
        let _ = sys_close(spk_fd as u64);
        let has_ev_snd = (evbits[(EV_SND as usize) / 8] & (1 << ((EV_SND as usize) % 8))) != 0;
        let has_bell = (sndbits[0] & (1 << SND_BELL)) != 0;
        let has_tone = (sndbits[0] & (1 << SND_TONE)) != 0;
        check(
            b"pcspkr_caps",
            r1 >= 0 && r2 >= 0 && has_ev_snd && has_bell && has_tone,
            i64::from(sndbits[0]),
        )?;
        let rm = sys_delete_module(b"pcspkr\0".as_ptr(), 0);
        check(b"rmmod_pcspkr", rm == 0, rm)?;
        check(
            b"pcspkr_gone",
            find_evdev_by_name(b"PC Speaker").is_none(),
            0,
        )?;
        check(b"modprobe_pcspkr", run_modprobe(b"pcspkr\0"), 0)?;
        let spk_fd2 =
            find_evdev_by_name(b"PC Speaker").ok_or((b"pcspkr_reprobe_missing".as_slice(), 0))?;
        let _ = sys_close(spk_fd2 as u64);
    }

    Ok(None)
}

// =============================================================================
// P6 VT Keyboard Handler & Keymap Differential Test (`KBD`)
// =============================================================================

const O_NOCTTY: u32 = 0o400;
const TCGETS: u64 = 0x5401;
const TCSETS: u64 = 0x5402;
const TCFLSH: u64 = 0x540B;
const TCIFLUSH: u64 = 0;
const KDGETLED: u64 = 0x4B31;
const KDSETLED: u64 = 0x4B32;
const KDGKBMODE: u64 = 0x4B44;
const KDSKBMODE: u64 = 0x4B45;
const KDGKBENT: u64 = 0x4B46;
const KDSKBENT: u64 = 0x4B47;
const KDGKBSENT: u64 = 0x4B48;
const KDSKBSENT: u64 = 0x4B49;
const KDKBDREP: u64 = 0x4B52;
const KDGKBMETA: u64 = 0x4B62;
const KDSKBMETA: u64 = 0x4B63;
const KDGKBLED: u64 = 0x4B64;
const KDGKBDIACRUC: u64 = 0x4BFA;
const VT_GETSTATE: u64 = 0x5603;
const VT_ACTIVATE: u64 = 0x5606;
const VT_WAITACTIVE: u64 = 0x5607;

const K_RAW: u64 = 0;
const K_MEDIUMRAW: u64 = 2;
const K_UNICODE: u64 = 3;
const K_OFF: u64 = 4;
const K_METABIT: u64 = 3;
const K_ESCPREFIX: u64 = 4;

const KEY_ENTER: u16 = 28;
const KEY_LEFTCTRL: u16 = 29;
const KEY_LEFTSHIFT: u16 = 42;
const KEY_X: u16 = 45;
const KEY_C: u16 = 46;
const KEY_LEFTALT: u16 = 56;
const KEY_CAPSLOCK: u16 = 58;
const KEY_F1: u16 = 59;
const KEY_F2: u16 = 60;
const KEY_UP: u16 = 103;
const KEY_LEFT: u16 = 105;
const KEY_DELETE: u16 = 111;

const LED_NUML: u16 = 0;
const LED_SCROLLL: u16 = 2;

const SIGINT: u32 = 2;
const LINUX_REBOOT_MAGIC1: u64 = 0xfee1dead;
const LINUX_REBOOT_MAGIC2: u64 = 0x28121969;
const LINUX_REBOOT_CMD_CAD_ON: u64 = 0x89abcdef;
const LINUX_REBOOT_CMD_CAD_OFF: u64 = 0x0000_0000;

#[repr(C)]
#[derive(Clone, Copy)]
struct Termios {
    c_iflag: u32,
    c_oflag: u32,
    c_cflag: u32,
    c_lflag: u32,
    c_line: u8,
    c_cc: [u8; 19],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct KbEntry {
    kb_table: u8,
    kb_index: u8,
    kb_value: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct KbSEntry {
    kb_func: u8,
    kb_string: [u8; 512],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct KbDiacrUc {
    diacr: u32,
    base: u32,
    result: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct KbDiacrsUc {
    kb_cnt: u32,
    kbdiacruc: [KbDiacrUc; 256],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct KbdRepeat {
    delay: i32,
    period: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SigAction {
    handler: u64,
    flags: u64,
    restorer: u64,
    mask: u64,
}

static CAD_SIGINT_HITS: AtomicU32 = AtomicU32::new(0);

extern "C" fn on_cad_sigint(_: i32) {
    CAD_SIGINT_HITS.store(
        CAD_SIGINT_HITS.load(Ordering::Relaxed) + 1,
        Ordering::Relaxed,
    );
}

fn press_key(ufd: i64, code: u16) -> R {
    emit(ufd, EV_KEY, code, 1)?;
    emit(ufd, EV_SYN, SYN_REPORT, 0)?;
    emit(ufd, EV_KEY, code, 0)?;
    emit(ufd, EV_SYN, SYN_REPORT, 0)
}

fn read_tty_exact(tfd: i64, tag: &'static [u8], expected: &[u8]) -> R {
    let mut got = [0u8; 32];
    let mut total = 0usize;
    let mut pfd = PollFd {
        fd: tfd as i32,
        events: POLLIN,
        revents: 0,
    };
    for _ in 0..25 {
        if total >= expected.len() {
            break;
        }
        pfd.revents = 0;
        let pr = sys_poll(&mut pfd, 1, 20);
        if pr > 0 && (pfd.revents & POLLIN) != 0 {
            let n = sys_read(
                tfd as u64,
                got[total..].as_mut_ptr(),
                (expected.len() - total) as u64,
            );
            if n > 0 {
                total += n as usize;
            }
        }
    }
    let detail = if total > 0 {
        ((total as i64) << 8) | i64::from(got[0])
    } else {
        0
    };
    check(
        tag,
        total == expected.len() && &got[..total] == expected,
        detail,
    )
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VtStat {
    v_active: u16,
    v_signal: u16,
    v_state: u16,
}

fn wait_vt_active(tfd: i64, tag: &'static [u8], expected: u16) -> R {
    let mut st = VtStat::default();
    let ts = Timespec {
        tv_sec: 0,
        tv_nsec: 10_000_000,
    };
    for _ in 0..50 {
        if sys_ioctl(tfd as i32, VT_GETSTATE, (&raw mut st) as u64) == 0 && st.v_active == expected
        {
            return Ok(());
        }
        let _ = sys_nanosleep(&raw const ts, core::ptr::null_mut());
    }
    Err((tag, i64::from(st.v_active)))
}

fn drain_tty(tfd: i64) {
    let mut tmp = [0u8; 64];
    for _ in 0..8 {
        if sys_read(tfd as u64, tmp.as_mut_ptr(), tmp.len() as u64) <= 0 {
            break;
        }
    }
}

fn test_kbd() -> Result<Option<&'static [u8]>, (&'static [u8], i64)> {
    let ufd = sys_open(b"/dev/uinput\0".as_ptr(), O_RDWR | O_NONBLOCK, 0);
    if ufd == ENOENT {
        return Ok(Some(b"no /dev/uinput"));
    }
    check(b"kbd_open_uinput", ufd >= 0, ufd)?;

    let tfd = sys_open(b"/dev/tty1\0".as_ptr(), O_RDWR | O_NONBLOCK | O_NOCTTY, 0);
    if tfd == ENOENT {
        let _ = sys_close(ufd as u64);
        return Ok(Some(b"no /dev/tty1"));
    }
    check(b"kbd_open_tty1", tfd >= 0, tfd)?;

    // Allocate tty2 so Alt+F2 has an allocated target VC (matching Linux set_console).
    let tfd2 = sys_open(b"/dev/tty2\0".as_ptr(), O_RDWR | O_NONBLOCK | O_NOCTTY, 0);
    if tfd2 < 0 {
        let _ = sys_close(tfd as u64);
        let _ = sys_close(ufd as u64);
        return Err((b"kbd_open_tty2", tfd2));
    }

    // Save termios and put tty1 in raw mode (no ICANON/ECHO/ISIG/ICRNL).
    let mut orig_tio = Termios {
        c_iflag: 0,
        c_oflag: 0,
        c_cflag: 0,
        c_lflag: 0,
        c_line: 0,
        c_cc: [0; 19],
    };
    let r = sys_ioctl(tfd as i32, TCGETS, (&raw mut orig_tio) as u64);
    if r < 0 {
        let _ = sys_close(tfd2 as u64);
        let _ = sys_close(tfd as u64);
        let _ = sys_close(ufd as u64);
        return Err((b"kbd_tcgets", r));
    }

    let res = (|| -> R {
        let mut raw_tio = orig_tio;
        raw_tio.c_iflag &= !(0o000_0400 | 0o000_0200 | 0o000_0100 | 0o000_2000 | 0o000_0040);
        raw_tio.c_lflag &= !(0o000_0001 | 0o000_0002 | 0o000_0010 | 0o010_0000);
        raw_tio.c_cc[6] = 1; // VMIN
        raw_tio.c_cc[5] = 0; // VTIME
        check(
            b"kbd_tcsets",
            sys_ioctl(tfd as i32, TCSETS, (&raw const raw_tio) as u64) == 0,
            0,
        )?;
        check(b"kbd_act1", sys_ioctl(tfd as i32, VT_ACTIVATE, 1) == 0, 0)?;
        check(
            b"kbd_wait1",
            sys_ioctl(tfd as i32, VT_WAITACTIVE, 1) == 0,
            0,
        )?;
        // Allow any pre-open flip-buffer bytes (e.g. from test_input_core on Linux)
        // to flush into n_tty, then discard them so test_kbd starts with a clean tty1.
        let settle = Timespec {
            tv_sec: 0,
            tv_nsec: 30_000_000,
        };
        let _ = sys_nanosleep(&raw const settle, core::ptr::null_mut());
        let _ = sys_ioctl(tfd as i32, TCFLSH, TCIFLUSH);
        drain_tty(tfd);

        // Register virtual keyboard via uinput
        for ev in [EV_KEY, EV_LED, EV_REP] {
            check(
                b"kbd_evbit",
                sys_ioctl(ufd as i32, UI_SET_EVBIT, u64::from(ev)) == 0,
                i64::from(ev),
            )?;
        }
        for key in [
            KEY_A,
            KEY_C,
            KEY_X,
            KEY_ENTER,
            KEY_LEFTCTRL,
            KEY_LEFTSHIFT,
            KEY_LEFTALT,
            KEY_CAPSLOCK,
            KEY_F1,
            KEY_F2,
            KEY_UP,
            KEY_LEFT,
            KEY_DELETE,
        ] {
            check(
                b"kbd_keybit",
                sys_ioctl(ufd as i32, UI_SET_KEYBIT, u64::from(key)) == 0,
                i64::from(key),
            )?;
        }
        for led in [LED_SCROLLL, LED_NUML, LED_CAPSL] {
            check(
                b"kbd_ledbit",
                sys_ioctl(ufd as i32, UI_SET_LEDBIT, u64::from(led)) == 0,
                i64::from(led),
            )?;
        }

        let mut setup = UinputSetup {
            id: InputId {
                bustype: BUS_VIRTUAL,
                vendor: 0x1234,
                product: 0x9999,
                version: 1,
            },
            name: [0; 80],
            ff_effects_max: 0,
        };
        let nm = b"hk-virtual-kbd";
        setup.name[..nm.len()].copy_from_slice(nm);
        check(
            b"kbd_ui_setup",
            sys_ioctl(ufd as i32, UI_DEV_SETUP, (&raw const setup) as u64) == 0,
            0,
        )?;
        check(
            b"kbd_ui_create",
            sys_ioctl(ufd as i32, UI_DEV_CREATE, 0) == 0,
            0,
        )?;

        // 1. Plain key + Shift + CapsLock + LED feedback
        press_key(ufd, KEY_A)?;
        read_tty_exact(tfd, b"kbd_a", b"a")?;

        emit(ufd, EV_KEY, KEY_LEFTSHIFT, 1)?;
        emit(ufd, EV_SYN, SYN_REPORT, 0)?;
        press_key(ufd, KEY_A)?;
        emit(ufd, EV_KEY, KEY_LEFTSHIFT, 0)?;
        emit(ufd, EV_SYN, SYN_REPORT, 0)?;
        read_tty_exact(tfd, b"kbd_shift_a", b"A")?;

        press_key(ufd, KEY_CAPSLOCK)?;
        let mut kbled: u8 = 0;
        check(
            b"kbd_gkbled",
            sys_ioctl(tfd as i32, KDGKBLED, (&raw mut kbled) as u64) == 0 && (kbled & 4) != 0,
            i64::from(kbled),
        )?;
        let mut led: u8 = 0;
        for _ in 0..10 {
            if sys_ioctl(tfd as i32, KDGETLED, (&raw mut led) as u64) == 0 && (led & 4) != 0 {
                break;
            }
            let ts = Timespec {
                tv_sec: 0,
                tv_nsec: 10_000_000,
            };
            let _ = sys_nanosleep(&raw const ts, core::ptr::null_mut());
        }
        check(b"kbd_getled", (led & 4) != 0, i64::from(led))?;

        // KDSETLED override to LED_NUM (2), then restore LED_SHOW_FLAGS (0xff)
        check(b"kbd_setled", sys_ioctl(tfd as i32, KDSETLED, 2) == 0, 0)?;
        for _ in 0..10 {
            if sys_ioctl(tfd as i32, KDGETLED, (&raw mut led) as u64) == 0 && led == 2 {
                break;
            }
            let ts = Timespec {
                tv_sec: 0,
                tv_nsec: 10_000_000,
            };
            let _ = sys_nanosleep(&raw const ts, core::ptr::null_mut());
        }
        check(b"kbd_getled_ovr", led == 2, i64::from(led))?;
        check(
            b"kbd_setled_rst",
            sys_ioctl(tfd as i32, KDSETLED, 0xff) == 0,
            0,
        )?;
        for _ in 0..10 {
            if sys_ioctl(tfd as i32, KDGETLED, (&raw mut led) as u64) == 0 && (led & 4) != 0 {
                break;
            }
            let ts = Timespec {
                tv_sec: 0,
                tv_nsec: 10_000_000,
            };
            let _ = sys_nanosleep(&raw const ts, core::ptr::null_mut());
        }
        check(b"kbd_getled_rst", (led & 4) != 0, i64::from(led))?;

        press_key(ufd, KEY_A)?;
        read_tty_exact(tfd, b"kbd_caps_a", b"A")?;
        press_key(ufd, KEY_CAPSLOCK)?;
        check(
            b"kbd_gkbled_off",
            sys_ioctl(tfd as i32, KDGKBLED, (&raw mut kbled) as u64) == 0 && (kbled & 4) == 0,
            i64::from(kbled),
        )?;
        press_key(ufd, KEY_A)?;
        read_tty_exact(tfd, b"kbd_caps_off_a", b"a")?;

        // 2. Ctrl+C, Alt+X (K_ESCPREFIX & K_METABIT), F1, Up, Enter
        emit(ufd, EV_KEY, KEY_LEFTCTRL, 1)?;
        emit(ufd, EV_SYN, SYN_REPORT, 0)?;
        press_key(ufd, KEY_C)?;
        emit(ufd, EV_KEY, KEY_LEFTCTRL, 0)?;
        emit(ufd, EV_SYN, SYN_REPORT, 0)?;
        read_tty_exact(tfd, b"kbd_ctrl_c", &[0x03])?;

        let mut meta: i32 = 0;
        check(
            b"kbd_gkbmeta",
            sys_ioctl(tfd as i32, KDGKBMETA, (&raw mut meta) as u64) == 0
                && meta == K_ESCPREFIX as i32,
            i64::from(meta),
        )?;
        emit(ufd, EV_KEY, KEY_LEFTALT, 1)?;
        emit(ufd, EV_SYN, SYN_REPORT, 0)?;
        press_key(ufd, KEY_X)?;
        emit(ufd, EV_KEY, KEY_LEFTALT, 0)?;
        emit(ufd, EV_SYN, SYN_REPORT, 0)?;
        read_tty_exact(tfd, b"kbd_alt_x_esc", b"\x1bx")?;

        check(
            b"kbd_skbmeta_bit",
            sys_ioctl(tfd as i32, KDSKBMETA, K_METABIT) == 0,
            0,
        )?;
        emit(ufd, EV_KEY, KEY_LEFTALT, 1)?;
        emit(ufd, EV_SYN, SYN_REPORT, 0)?;
        press_key(ufd, KEY_X)?;
        emit(ufd, EV_KEY, KEY_LEFTALT, 0)?;
        emit(ufd, EV_SYN, SYN_REPORT, 0)?;
        read_tty_exact(tfd, b"kbd_alt_x_meta", &[b'x' | 0x80])?;
        check(
            b"kbd_skbmeta_restore",
            sys_ioctl(tfd as i32, KDSKBMETA, K_ESCPREFIX) == 0,
            0,
        )?;

        press_key(ufd, KEY_F1)?;
        read_tty_exact(tfd, b"kbd_f1", b"\x1b[[A")?;
        press_key(ufd, KEY_UP)?;
        read_tty_exact(tfd, b"kbd_up", b"\x1b[A")?;
        press_key(ufd, KEY_ENTER)?;
        read_tty_exact(tfd, b"kbd_enter", b"\r")?;

        // 3. Keymap (KDGKBENT/KDSKBENT), diacritics (KDGKBDIACRUC), func strings (KDGKBSENT/KDSKBSENT), KDKBDREP
        let mut kbe = KbEntry {
            kb_table: 0,
            kb_index: KEY_A as u8,
            kb_value: 0,
        };
        check(
            b"kbd_gkbent",
            sys_ioctl(tfd as i32, KDGKBENT, (&raw mut kbe) as u64) == 0 && kbe.kb_value == 0x0b61,
            i64::from(kbe.kb_value),
        )?;

        let mut diacrs = KbDiacrsUc {
            kb_cnt: 0,
            kbdiacruc: [KbDiacrUc::default(); 256],
        };
        check(
            b"kbd_gkbdiacruc",
            sys_ioctl(tfd as i32, KDGKBDIACRUC, (&raw mut diacrs) as u64) == 0
                && diacrs.kb_cnt == 68,
            i64::from(diacrs.kb_cnt),
        )?;

        // Map KEY_X to K_DGRAVE (0x0400), compose ` + a -> UTF-8 'à' (0xc3 0xa0), restore
        let mut orig_x = KbEntry {
            kb_table: 0,
            kb_index: KEY_X as u8,
            kb_value: 0,
        };
        check(
            b"kbd_gkbent_x",
            sys_ioctl(tfd as i32, KDGKBENT, (&raw mut orig_x) as u64) == 0,
            0,
        )?;
        let set_dgrave = KbEntry {
            kb_table: 0,
            kb_index: KEY_X as u8,
            kb_value: 0x0400, // K_DGRAVE
        };
        check(
            b"kbd_skbent_dgrave",
            sys_ioctl(tfd as i32, KDSKBENT, (&raw const set_dgrave) as u64) == 0,
            0,
        )?;
        press_key(ufd, KEY_X)?;
        press_key(ufd, KEY_A)?;
        let diacr_res = read_tty_exact(tfd, b"kbd_diacr_a", &[0xc3, 0xa0]);
        let _ = sys_ioctl(tfd as i32, KDSKBENT, (&raw const orig_x) as u64);
        diacr_res?;

        // Function string roundtrip
        let mut orig_f1 = KbSEntry {
            kb_func: 0,
            kb_string: [0; 512],
        };
        check(
            b"kbd_gkbsent",
            sys_ioctl(tfd as i32, KDGKBSENT, (&raw mut orig_f1) as u64) == 0
                && &orig_f1.kb_string[..5] == b"\x1b[[A\0",
            0,
        )?;
        let mut custom_f1 = KbSEntry {
            kb_func: 0,
            kb_string: [0; 512],
        };
        custom_f1.kb_string[..5].copy_from_slice(b"TEST\0");
        check(
            b"kbd_skbsent",
            sys_ioctl(tfd as i32, KDSKBSENT, (&raw const custom_f1) as u64) == 0,
            0,
        )?;
        press_key(ufd, KEY_F1)?;
        let fn_res = read_tty_exact(tfd, b"kbd_f1_custom", b"TEST");
        let _ = sys_ioctl(tfd as i32, KDSKBSENT, (&raw const orig_f1) as u64);
        fn_res?;

        // KDKBDREP read current repeat settings
        let mut rep = KbdRepeat {
            delay: 0,
            period: 0,
        };
        check(
            b"kbd_rep_get",
            sys_ioctl(tfd as i32, KDKBDREP, (&raw mut rep) as u64) == 0
                && rep.delay > 0
                && rep.period > 0,
            i64::from(rep.delay),
        )?;

        // 4. Modes: K_MEDIUMRAW, K_RAW, K_OFF, restore K_UNICODE
        check(
            b"kbd_mode_medraw",
            sys_ioctl(tfd as i32, KDSKBMODE, K_MEDIUMRAW) == 0,
            0,
        )?;
        press_key(ufd, KEY_A)?;
        read_tty_exact(tfd, b"kbd_medraw_a", &[KEY_A as u8, (KEY_A as u8) | 0x80])?;

        check(
            b"kbd_mode_raw",
            sys_ioctl(tfd as i32, KDSKBMODE, K_RAW) == 0,
            0,
        )?;
        press_key(ufd, KEY_A)?;
        read_tty_exact(tfd, b"kbd_raw_a", &[KEY_A as u8, (KEY_A as u8) | 0x80])?;

        check(
            b"kbd_mode_off",
            sys_ioctl(tfd as i32, KDSKBMODE, K_OFF) == 0,
            0,
        )?;
        press_key(ufd, KEY_A)?;
        let mut pfd = PollFd {
            fd: tfd as i32,
            events: POLLIN,
            revents: 0,
        };
        let pr = sys_poll(&mut pfd, 1, 30);
        check(b"kbd_off_silent", pr == 0, pr)?;

        check(
            b"kbd_mode_uni",
            sys_ioctl(tfd as i32, KDSKBMODE, K_UNICODE) == 0,
            0,
        )?;
        let mut kbmode: i32 = -1;
        check(
            b"kbd_gkbmode_uni",
            sys_ioctl(tfd as i32, KDGKBMODE, (&raw mut kbmode) as u64) == 0
                && kbmode == K_UNICODE as i32,
            i64::from(kbmode),
        )?;

        // 5. Keyboard VT switch: Alt+F2 -> tty2, Alt+Left -> tty1
        emit(ufd, EV_KEY, KEY_LEFTALT, 1)?;
        emit(ufd, EV_SYN, SYN_REPORT, 0)?;
        press_key(ufd, KEY_F2)?;
        emit(ufd, EV_KEY, KEY_LEFTALT, 0)?;
        emit(ufd, EV_SYN, SYN_REPORT, 0)?;
        wait_vt_active(tfd, b"kbd_alt_f2", 2)?;

        emit(ufd, EV_KEY, KEY_LEFTALT, 1)?;
        emit(ufd, EV_SYN, SYN_REPORT, 0)?;
        press_key(ufd, KEY_LEFT)?;
        emit(ufd, EV_KEY, KEY_LEFTALT, 0)?;
        emit(ufd, EV_SYN, SYN_REPORT, 0)?;
        wait_vt_active(tfd, b"kbd_alt_left", 1)?;

        // 6. Ctrl+Alt+Del with CAD_OFF delivers SIGINT to PID 1
        let mut old_mask: u64 = 0;
        let unblock: u64 = 1u64 << (SIGINT - 1);
        let _ = sys_rt_sigprocmask(
            SIG_UNBLOCK,
            &unblock as *const u64 as u64,
            &mut old_mask as *mut u64 as u64,
            8,
        );
        let mut old_act = SigAction {
            handler: 0,
            flags: 0,
            restorer: 0,
            mask: 0,
        };
        let new_act = SigAction {
            handler: on_cad_sigint as *const () as u64,
            flags: SA_RESTORER,
            restorer: restorer_addr(),
            mask: 0,
        };
        let _ = sys_rt_sigaction(
            SIGINT,
            &new_act as *const SigAction as u64,
            &mut old_act as *mut SigAction as u64,
            8,
        );
        CAD_SIGINT_HITS.store(0, Ordering::Relaxed);

        let cad_r = sys_reboot_ret(
            LINUX_REBOOT_MAGIC1,
            LINUX_REBOOT_MAGIC2,
            LINUX_REBOOT_CMD_CAD_OFF,
        );
        let cad_res = (|| -> R {
            check(b"kbd_cad_off", cad_r == 0, cad_r)?;
            emit(ufd, EV_KEY, KEY_LEFTCTRL, 1)?;
            emit(ufd, EV_KEY, KEY_LEFTALT, 1)?;
            emit(ufd, EV_SYN, SYN_REPORT, 0)?;
            press_key(ufd, KEY_DELETE)?;
            emit(ufd, EV_KEY, KEY_LEFTALT, 0)?;
            emit(ufd, EV_KEY, KEY_LEFTCTRL, 0)?;
            emit(ufd, EV_SYN, SYN_REPORT, 0)?;

            let ts = Timespec {
                tv_sec: 0,
                tv_nsec: 10_000_000,
            };
            for _ in 0..50 {
                if CAD_SIGINT_HITS.load(Ordering::Relaxed) > 0 {
                    break;
                }
                let _ = sys_nanosleep(&raw const ts, core::ptr::null_mut());
            }
            let hits = CAD_SIGINT_HITS.load(Ordering::Relaxed);
            check(b"kbd_cad_sigint", hits >= 1, i64::from(hits))
        })();

        let _ = sys_reboot_ret(
            LINUX_REBOOT_MAGIC1,
            LINUX_REBOOT_MAGIC2,
            LINUX_REBOOT_CMD_CAD_ON,
        );
        let _ = sys_rt_sigaction(SIGINT, &old_act as *const SigAction as u64, 0, 8);
        let _ = sys_rt_sigprocmask(SIG_SETMASK, &old_mask as *const u64 as u64, 0, 8);
        cad_res
    })();

    let _ = sys_ioctl(tfd as i32, KDSKBMODE, K_UNICODE);
    let _ = sys_ioctl(tfd as i32, KDSKBMETA, K_ESCPREFIX);
    let _ = sys_ioctl(tfd as i32, TCSETS, (&raw const orig_tio) as u64);
    let _ = sys_ioctl(ufd as i32, UI_DEV_DESTROY, 0);
    let _ = sys_close(tfd2 as u64);
    let _ = sys_close(tfd as u64);
    let _ = sys_close(ufd as u64);
    res.map(|()| None)
}
