//! Family-neutral network interface ioctls (Linux `net/core/dev_ioctl.c`).
//!
//! Link commands (`SIOCGIFCONF`/`INDEX`/`NAME`/`FLAGS`/`MTU`/`HWADDR`/`TXQLEN`
//! and their `SET` forms, plus `SIOCETHTOOL`) work on any socket; address and
//! route commands are registered per address family via [`register_family_ioctl`]
//! and [`register_gifconf`] (e.g. IPv4 in `net/inet/devioctl.rs`). The namespace
//! is the socket's; user memory is accessed only via `uaccess`.

use alloc::sync::Arc;
use core::mem::size_of;

use crate::net::NetNamespace;
use crate::net::core::device::{NetDevice, TXQLEN_MAX};
use crate::net::core::rtnl;
use crate::net::uapi::IFNAMSIZ;
use crate::sync::SpinRwLock;
use crate::uaccess::{UserPtr, ioctl_rw, ioctl_write};
use crate::util::error::KernelError;
use crate::util::pod::{FromBytes, IntoBytes};
use crate::util::string::{strscpy_pad, until_nul};

pub const SIOCGIFNAME: u32 = 0x8910;
pub const SIOCGIFCONF: u32 = 0x8912;
pub const SIOCGIFFLAGS: u32 = 0x8913;
pub const SIOCSIFFLAGS: u32 = 0x8914;
pub const SIOCGIFMTU: u32 = 0x8921;
pub const SIOCSIFMTU: u32 = 0x8922;
pub const SIOCSIFNAME: u32 = 0x8923;
pub const SIOCSIFHWADDR: u32 = 0x8924;
pub const SIOCGIFHWADDR: u32 = 0x8927;
pub const SIOCGIFINDEX: u32 = 0x8933;
pub const SIOCGIFTXQLEN: u32 = 0x8942;
pub const SIOCSIFTXQLEN: u32 = 0x8943;
pub const SIOCETHTOOL: u32 = 0x8946;

// Linux UAPI interface ioctl structures (64-bit LP64), verified zero-padding
// via `pod!` and exact ABI sizes at compile time.

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrHw {
    family: u16,
    mac: [u8; 6],
    zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct Ifreq {
    name: [u8; IFNAMSIZ],
    data: [u8; 24],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Ifconf {
    len: i32,
    _pad: u32,
    buf: u64,
}

crate::pod!(
    SockAddrHw { family, mac, zero };
    Ifreq { name, data };
    Ifconf { len, _pad, buf };
);

const _: () = {
    assert!(size_of::<SockAddrHw>() == 16);
    assert!(size_of::<Ifreq>() == 40);
    assert!(size_of::<Ifconf>() == 16);
};

impl Ifreq {
    /// ifr_name up to the NUL (always NUL-terminated at `IFNAMSIZ - 1`)
    pub(crate) fn name(&self) -> &str {
        core::str::from_utf8(until_nul(&self.name[..IFNAMSIZ - 1])).unwrap_or("")
    }

    pub(crate) fn set_name(&mut self, s: &str) {
        strscpy_pad(&mut self.name, s.as_bytes());
    }

    pub(crate) fn data_get<T: FromBytes>(&self) -> T {
        T::read_from(&self.data).unwrap_or_else(T::zeroed)
    }

    pub(crate) fn data_set<T: IntoBytes>(&mut self, v: &T) {
        let b = v.as_bytes();
        self.data[..b.len()].copy_from_slice(b);
    }

    pub(crate) fn clear_data(&mut self) {
        self.data.fill(0);
    }

    pub(crate) fn i32(&self) -> i32 {
        self.data_get::<i32>()
    }

    pub(crate) fn set_i32(&mut self, v: i32) {
        self.data_set(&v);
    }

    /// ifr_data pointer (64-bit)
    pub(crate) fn data_ptr(&self) -> u64 {
        self.data_get::<u64>()
    }

    pub(crate) fn short(&self) -> u16 {
        self.data_get::<u16>()
    }

    pub(crate) fn set_short(&mut self, v: u16) {
        self.data_set(&v);
    }

    /// Store a hardware address (`struct sockaddr`) in the union
    fn set_hwaddr(&mut self, dev_type: u16, mac: [u8; 6]) {
        self.data.fill(0);
        let sa = SockAddrHw {
            family: dev_type,
            mac,
            zero: [0; 8],
        };
        self.data_set(&sa);
    }
}

pub(crate) fn need_admin() -> Result<(), KernelError> {
    if crate::task::capable(crate::task::CAP_NET_ADMIN) {
        Ok(())
    } else {
        Err(KernelError::NotPermitted)
    }
}

pub(crate) fn dev_by_name(net: &NetNamespace, name: &str) -> Result<Arc<NetDevice>, KernelError> {
    net.get_device(name).ok_or(KernelError::NoDevice)
}

/// Output writer for `SIOCGIFCONF` per-family callbacks (Linux `register_gifconf`).
pub(crate) struct GifconfOut {
    dst: UserPtr<Ifreq>,
    count: usize,
    max_slots: usize,
}

impl GifconfOut {
    /// Emit one `struct ifreq` entry if room remains. Returns `Ok(false)` once
    /// the caller's buffer is full.
    pub(crate) fn push(&mut self, build: impl FnOnce(&mut Ifreq)) -> Result<bool, KernelError> {
        if self.count >= self.max_slots {
            return Ok(false);
        }
        if !self.dst.is_null() {
            let mut r = Ifreq::zeroed();
            build(&mut r);
            self.dst
                .offset(self.count)
                .ok_or(KernelError::BadAddress)?
                .write(&r)?;
        }
        self.count += 1;
        Ok(true)
    }
}

/// Per-family `SIOCGIFCONF` callback (Linux `gifconf_func_t`).
pub(crate) type GifconfFn = fn(&NetNamespace, &mut GifconfOut) -> Result<(), KernelError>;

/// Per-family socket ioctl fallback (e.g. Linux `inet_ioctl`).
pub(crate) type FamilyIoctlFn = fn(&NetNamespace, u32, u64) -> Result<i64, KernelError>;

static GIFCONFS: SpinRwLock<[Option<(u16, GifconfFn)>; 4]> = SpinRwLock::new([None; 4]);
static FAMILY_IOCTLS: SpinRwLock<[Option<(u16, FamilyIoctlFn)>; 8]> = SpinRwLock::new([None; 8]);

/// Register a `SIOCGIFCONF` handler for `family` (idempotent on `family`).
pub(crate) fn register_gifconf(family: u16, f: GifconfFn) {
    let mut g = GIFCONFS.write();
    for slot in g.iter_mut() {
        if let Some((fam, func)) = slot
            && *fam == family
        {
            *func = f;
            return;
        }
    }
    for slot in g.iter_mut() {
        if slot.is_none() {
            *slot = Some((family, f));
            return;
        }
    }
    panic!("devioctl: GIFCONFS registry full");
}

/// Register a family-specific ioctl handler for `family` (idempotent on `family`).
pub(crate) fn register_family_ioctl(family: u16, f: FamilyIoctlFn) {
    let mut g = FAMILY_IOCTLS.write();
    for slot in g.iter_mut() {
        if let Some((fam, func)) = slot
            && *fam == family
        {
            *func = f;
            return;
        }
    }
    for slot in g.iter_mut() {
        if slot.is_none() {
            *slot = Some((family, f));
            return;
        }
    }
    panic!("devioctl: FAMILY_IOCTLS registry full");
}

/// Dispatch a family-specific ioctl (`NotTty` if unhandled or unregistered).
pub(crate) fn family_ioctl(
    net: &NetNamespace,
    family: u16,
    cmd: u32,
    arg: u64,
) -> Result<i64, KernelError> {
    let f = {
        let g = FAMILY_IOCTLS.read();
        g.iter()
            .flatten()
            .find(|(fam, _)| *fam == family)
            .map(|(_, f)| *f)
    };
    match f {
        Some(handler) => handler(net, cmd, arg),
        None => Err(KernelError::NotTty),
    }
}

/// Socket ioctl entry: link-layer ioctls on any socket, then per-family ioctls.
pub fn ioctl(net: &NetNamespace, family: u16, cmd: u32, arg: u64) -> Result<i64, KernelError> {
    match cmd {
        SIOCGIFCONF => ifconf(net, arg),
        SIOCETHTOOL => {
            let ifr = UserPtr::<Ifreq>::new(arg).read()?;
            crate::net::ethtool::ioctl::dev_ethtool(net, ifr.name(), ifr.data_ptr())
        }
        SIOCGIFNAME | SIOCGIFINDEX | SIOCGIFFLAGS | SIOCGIFMTU | SIOCGIFHWADDR | SIOCGIFTXQLEN => {
            ioctl_rw::<Ifreq>(arg, |ifr| dev_ifreq(net, cmd, ifr))
        }
        SIOCSIFFLAGS | SIOCSIFMTU | SIOCSIFNAME | SIOCSIFTXQLEN | SIOCSIFHWADDR => {
            ioctl_write::<Ifreq>(arg, |mut ifr| dev_ifreq(net, cmd, &mut ifr))
        }
        _ => family_ioctl(net, family, cmd, arg),
    }
}

/// Link ioctls (Linux dev_ifsioc_locked / dev_ifsioc)
fn dev_ifreq(net: &NetNamespace, cmd: u32, ifr: &mut Ifreq) -> Result<(), KernelError> {
    if cmd == SIOCGIFNAME {
        let dev = net
            .dev_get_by_index(ifr.i32() as u32)
            .ok_or(KernelError::NoDevice)?;
        ifr.set_name(&dev.name());
        return Ok(());
    }
    // Changes look the device up under RTNL (Linux dev_ifsioc runs
    // under rtnl_lock): an unregistered device is never found
    let r = if matches!(
        cmd,
        SIOCSIFFLAGS | SIOCSIFMTU | SIOCSIFNAME | SIOCSIFTXQLEN | SIOCSIFHWADDR
    ) {
        need_admin()?;
        Some(rtnl::lock())
    } else {
        None
    };
    let dev = dev_by_name(net, ifr.name())?;
    match cmd {
        SIOCGIFINDEX => ifr.set_i32(dev.ifindex() as i32),
        SIOCGIFFLAGS => ifr.set_short(dev.get_flags() as u16),
        SIOCGIFMTU => ifr.set_i32(dev.mtu() as i32),
        SIOCGIFTXQLEN => ifr.set_i32(dev.txqlen() as i32),
        SIOCGIFHWADDR => ifr.set_hwaddr(dev.link().dev_type, dev.mac()),
        SIOCSIFFLAGS => {
            let r = r.as_ref().ok_or(KernelError::InvalidArgument)?;
            crate::net::core::dev::dev_change_flags(r, net, &dev, u32::from(ifr.short()))?;
        }
        SIOCSIFMTU => {
            let r = r.as_ref().ok_or(KernelError::InvalidArgument)?;
            crate::net::core::dev::dev_set_mtu(r, net, &dev, ifr.i32())?;
        }
        SIOCSIFNAME => {
            let r = r.as_ref().ok_or(KernelError::InvalidArgument)?;
            let new_name = core::str::from_utf8(until_nul(&ifr.data[..IFNAMSIZ - 1]))
                .map_err(|_| KernelError::InvalidArgument)?;
            crate::net::core::dev::dev_change_name(r, net, &dev, new_name)?;
        }
        SIOCSIFHWADDR => {
            let r = r.as_ref().ok_or(KernelError::InvalidArgument)?;
            // Linux netif_set_mac_address: the device's own kind
            let sa = ifr.data_get::<SockAddrHw>();
            if sa.family != dev.link().dev_type {
                return Err(KernelError::InvalidArgument);
            }
            crate::net::core::dev::dev_set_mac_address(r, net, &dev, &sa.mac)?;
        }
        SIOCSIFTXQLEN => {
            let q = ifr.i32();
            if q < 0 {
                return Err(KernelError::InvalidArgument);
            }
            let new_q = q as u32;
            if new_q > TXQLEN_MAX {
                return Err(KernelError::Range);
            }
            if dev.txqlen() != new_q {
                dev.store_txqlen(new_q);
                crate::net::netlink::rtnetlink::notify_link(net, &dev, 0);
            }
        }
        _ => return Err(KernelError::NotTty),
    }
    Ok(())
}

/// `SIOCGIFCONF`: gather interface address records from registered families.
fn ifconf(net: &NetNamespace, arg: u64) -> Result<i64, KernelError> {
    let ifc = UserPtr::<Ifconf>::new(arg).read()?;
    let max_slots = if ifc.buf == 0 {
        usize::MAX
    } else {
        ifc.len.max(0) as usize / size_of::<Ifreq>()
    };
    let mut out = GifconfOut {
        dst: UserPtr::<Ifreq>::new(ifc.buf),
        count: 0,
        max_slots,
    };
    let handlers = *GIFCONFS.read();
    for (_, handler) in handlers.into_iter().flatten() {
        handler(net, &mut out)?;
        if out.count >= out.max_slots {
            break;
        }
    }
    let total = out
        .count
        .saturating_mul(size_of::<Ifreq>())
        .min(i32::MAX as usize) as i32;
    UserPtr::<i32>::new(arg).write(&total)?;
    Ok(0)
}
