//! Input core, `evdev`, and `/dev/uinput` differential tests (`INPUT`).
//!
//! Runs identically on both hk and reference Linux (x86-64 and arm64).

use core::mem::size_of;

use hk_syscall::{
    O_NONBLOCK, O_RDWR, POLLERR, POLLHUP, POLLIN, PollFd, Timespec, sys_close, sys_ioctl,
    sys_nanosleep, sys_open, sys_poll, sys_read, sys_write,
};

use crate::harness::{R, check, report_r};
use crate::helpers::{print, println};

const EV_SYN: u16 = 0x00;
const EV_KEY: u16 = 0x01;
const EV_LED: u16 = 0x11;
const EV_REP: u16 = 0x14;
const SYN_REPORT: u16 = 0;
const KEY_A: u16 = 30;
const KEY_B: u16 = 48;
const LED_CAPSL: u16 = 1;
const BUS_VIRTUAL: u16 = 0x06;
const CLOCK_MONOTONIC: i32 = 1;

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

            let mut evs = [InputEvent::default(); 4];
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
                let r = sys_ioctl(ev2 as i32, EVIOCGRAB, 1);
                check(b"ev_grab2_busy", r == EBUSY, r)?;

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
}
