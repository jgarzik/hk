//! IPv4 address and route ioctls (Linux `net/ipv4/devinet.c` `devinet_ioctl` /
//! `inet_gifconf`, `net/ipv4/fib_frontend.c` `ip_rt_ioctl`).

use alloc::sync::Arc;
use core::mem::size_of;

use crate::net::NetNamespace;
use crate::net::core::device::NetDevice;
use crate::net::core::devioctl::{self, GifconfOut, Ifreq, dev_by_name, need_admin};
use crate::net::core::rtnl;
use crate::net::inet::fib::{self, FibConfig};
use crate::net::inet::ifaddr::{self, InIfaddr, inet_make_mask, inet_mask_len};
use crate::net::inet::ipv4::Ipv4Addr;
use crate::net::netlink::NlInfo;
use crate::net::uapi::{
    AF_INET, IFNAMSIZ, INFINITY_LIFE_TIME, NLM_F_CREATE, RT_SCOPE_HOST, RT_SCOPE_LINK,
    RT_SCOPE_NOWHERE, RT_SCOPE_UNIVERSE, RT_TABLE_MAIN, RTPROT_BOOT, RouteType,
};
use crate::uaccess::{UaccessError, ioctl_rw, ioctl_write, strndup_user_bytes};
use crate::util::error::KernelError;

pub const SIOCADDRT: u32 = 0x890B;
pub const SIOCDELRT: u32 = 0x890C;
pub const SIOCGIFADDR: u32 = 0x8915;
pub const SIOCSIFADDR: u32 = 0x8916;
pub const SIOCGIFBRDADDR: u32 = 0x8919;
pub const SIOCSIFBRDADDR: u32 = 0x891A;
pub const SIOCGIFNETMASK: u32 = 0x891B;
pub const SIOCSIFNETMASK: u32 = 0x891C;

// rtentry.rt_flags
const RTF_GATEWAY: u16 = 0x0002;
const RTF_HOST: u16 = 0x0004;
const RTF_REJECT: u16 = 0x0200;

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrIn {
    family: u16,
    port: [u8; 2],
    addr: [u8; 4],
    zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RtEntry {
    rt_pad1: u64,
    rt_dst: SockAddrIn,
    rt_gateway: SockAddrIn,
    rt_genmask: SockAddrIn,
    rt_flags: u16,
    rt_pad2: i16,
    _align1: u32,
    rt_pad3: u64,
    rt_pad4: u64,
    rt_metric: i16,
    _align2: [u16; 3],
    rt_dev: u64,
    rt_mtu: u64,
    rt_window: u64,
    rt_irtt: u16,
    _tail_pad: [u16; 3],
}

crate::pod!(
    SockAddrIn { family, port, addr, zero };
    RtEntry {
        rt_pad1, rt_dst, rt_gateway, rt_genmask, rt_flags, rt_pad2, _align1,
        rt_pad3, rt_pad4, rt_metric, _align2, rt_dev, rt_mtu, rt_window,
        rt_irtt, _tail_pad
    };
);

const _: () = {
    assert!(size_of::<SockAddrIn>() == 16);
    assert!(size_of::<RtEntry>() == 120);
};

impl SockAddrIn {
    fn ip(self) -> (u16, Ipv4Addr) {
        (self.family, Ipv4Addr::from_be_bytes(self.addr))
    }
}

/// `ifr_addr` as `(family, IPv4 address)`.
fn sin(ifr: &Ifreq) -> (u16, Ipv4Addr) {
    ifr.data_get::<SockAddrIn>().ip()
}

/// Store a `sockaddr_in` in `ifr`'s union.
fn set_sin(ifr: &mut Ifreq, a: Ipv4Addr) {
    ifr.clear_data();
    let sa = SockAddrIn {
        family: AF_INET,
        port: [0; 2],
        addr: a.to_be_bytes(),
        zero: [0; 8],
    };
    ifr.data_set(&sa);
}

/// Register IPv4 `SIOCGIFCONF` and `AF_INET` address/route ioctls.
pub fn init() {
    devioctl::register_gifconf(AF_INET, inet_gifconf);
    devioctl::register_family_ioctl(AF_INET, inet_ioctl);
}

/// `AF_INET` socket ioctl handler (Linux `inet_ioctl` -> `devinet_ioctl` / `ip_rt_ioctl`).
fn inet_ioctl(net: &NetNamespace, cmd: u32, arg: u64) -> Result<i64, KernelError> {
    match cmd {
        SIOCGIFADDR | SIOCGIFBRDADDR | SIOCGIFNETMASK => {
            ioctl_rw::<Ifreq>(arg, |ifr| devinet(net, cmd, ifr))
        }
        SIOCSIFADDR | SIOCSIFBRDADDR | SIOCSIFNETMASK => {
            ioctl_write::<Ifreq>(arg, |mut ifr| devinet(net, cmd, &mut ifr))
        }
        SIOCADDRT | SIOCDELRT => rt_ioctl(net, cmd, arg),
        _ => Err(KernelError::NotTty),
    }
}

/// `SIOCGIFCONF`: one `struct ifreq` `(label, sockaddr_in)` per IPv4 address.
fn inet_gifconf(net: &NetNamespace, out: &mut GifconfOut) -> Result<(), KernelError> {
    for dev in net.devices() {
        for ifa in dev.in_dev().ifa_list.snapshot() {
            if !out.push(|r| {
                r.set_name(ifa.label().as_str());
                set_sin(r, ifa.local);
            })? {
                return Ok(());
            }
        }
    }
    Ok(())
}

/// Classful prefix length (Linux `inet_abc_len`); `None` for class D.
fn abc_len(a: Ipv4Addr) -> Option<u8> {
    let top = a.0 >> 24;
    if top == 0 || a.is_broadcast() {
        Some(0)
    } else if top < 128 {
        Some(8)
    } else if top < 192 {
        Some(16)
    } else if top < 224 {
        Some(24)
    } else if top >= 240 {
        Some(32)
    } else {
        None
    }
}

/// Address ioctls (Linux `devinet_ioctl`): the address is found by label
/// (and, for `AF_INET` requests, address first, 4.4BSD style).
fn devinet(net: &NetNamespace, cmd: u32, ifr: &mut Ifreq) -> Result<(), KernelError> {
    let (family, addr) = sin(ifr);
    if matches!(cmd, SIOCSIFADDR | SIOCSIFBRDADDR | SIOCSIFNETMASK) {
        need_admin()?;
        if family != AF_INET {
            return Err(KernelError::InvalidArgument);
        }
    }
    let label = alloc::string::String::from(ifr.name());
    let r = rtnl::lock();
    let dev = dev_by_name(net, label.split(':').next().unwrap_or(""))?;
    let addrs = &dev.in_dev().ifa_list;
    let found = addrs
        .find(|a| family == AF_INET && a.label().as_str() == label && a.local == addr)
        .or_else(|| addrs.find(|a| a.label().as_str() == label));
    let ctx = Ctx {
        r: &r,
        net,
        dev: &dev,
    };
    if cmd == SIOCSIFADDR {
        return ctx.set_addr(found, addr, &label);
    }
    let ifa = found.ok_or(KernelError::AddressNotAvailable)?;
    match cmd {
        SIOCGIFADDR => set_sin(ifr, ifa.local),
        SIOCGIFBRDADDR => set_sin(ifr, ifa.broadcast),
        SIOCGIFNETMASK => set_sin(ifr, ifa.mask()),
        SIOCSIFBRDADDR => ctx.set_brd(ifa, addr)?,
        SIOCSIFNETMASK => ctx.set_mask(ifa, addr)?,
        _ => return Err(KernelError::InvalidArgument),
    }
    Ok(())
}

/// A device being reconfigured under RTNL.
struct Ctx<'a> {
    r: &'a rtnl::RtnlGuard,
    net: &'a NetNamespace,
    dev: &'a Arc<NetDevice>,
}

impl Ctx<'_> {
    fn del(&self, ifa: &InIfaddr) {
        ifaddr::inet_del_ifa(self.r, self.net, self.dev, ifa, NlInfo::default());
    }

    fn add(&self, ifa: InIfaddr) -> Result<(), KernelError> {
        ifaddr::inet_insert_ifa(self.r, self.net, self.dev, ifa, NlInfo::default(), None)
    }

    fn bcast_ok(&self, plen: u8) -> bool {
        self.dev.admin_flags() & crate::net::core::device::flags::IFF_BROADCAST != 0 && plen < 31
    }

    /// `SIOCSIFADDR`: classful prefix and broadcast; 0.0.0.0 removes.
    fn set_addr(
        &self,
        old: Option<Arc<InIfaddr>>,
        addr: Ipv4Addr,
        label: &str,
    ) -> Result<(), KernelError> {
        let plen = abc_len(addr).ok_or(KernelError::InvalidArgument)?;
        let mut ifa = match old {
            Some(o) if o.local == addr => return Ok(()),
            Some(o) => {
                self.del(&o);
                let mut n = o.dup();
                n.broadcast = Ipv4Addr(0);
                n.scope = RT_SCOPE_UNIVERSE;
                n.set_lifetime(INFINITY_LIFE_TIME, INFINITY_LIFE_TIME);
                n
            }
            None => InIfaddr::new(addr, plen, label),
        };
        if addr.is_unspecified() {
            return Ok(());
        }
        ifa.local = addr;
        ifa.address = addr;
        ifa.prefixlen = plen;
        if self.bcast_ok(plen) {
            ifa.broadcast = Ipv4Addr(addr.0 | !inet_make_mask(plen).0);
        }
        if addr.is_loopback() {
            ifa.scope = RT_SCOPE_HOST;
        }
        // Linux inet_set_ifa
        ifaddr::devconf_setall(self.dev);
        self.add(ifa)
    }

    /// `SIOCSIFBRDADDR`
    fn set_brd(&self, ifa: Arc<InIfaddr>, addr: Ipv4Addr) -> Result<(), KernelError> {
        if ifa.broadcast == addr {
            return Ok(());
        }
        self.del(&ifa);
        let mut n = ifa.dup();
        n.broadcast = addr;
        self.add(n)
    }

    /// `SIOCSIFNETMASK`: a broadcast derived from the old mask follows.
    fn set_mask(&self, ifa: Arc<InIfaddr>, addr: Ipv4Addr) -> Result<(), KernelError> {
        let plen = bad_mask(addr, Ipv4Addr(0)).ok_or(KernelError::InvalidArgument)?;
        if ifa.mask() == addr {
            return Ok(());
        }
        let old_mask = ifa.mask();
        self.del(&ifa);
        let mut n = ifa.dup();
        n.prefixlen = plen;
        if self.bcast_ok(plen) && n.broadcast.0 == n.local.0 | !old_mask.0 {
            n.broadcast = Ipv4Addr(n.local.0 | !addr.0);
        }
        self.add(n)
    }
}

/// Prefix length of `mask` if contiguous and `addr` has no host bits
/// (Linux `!bad_mask`).
fn bad_mask(mask: Ipv4Addr, addr: Ipv4Addr) -> Option<u8> {
    if addr.0 & !mask.0 != 0 {
        return None;
    }
    inet_mask_len(mask)
}

/// `SIOCADDRT` / `SIOCDELRT` with `struct rtentry` (Linux `ip_rt_ioctl`).
fn rt_ioctl(net: &NetNamespace, cmd: u32, arg: u64) -> Result<i64, KernelError> {
    need_admin()?;
    ioctl_write::<RtEntry>(arg, |rt| {
        // Copy rt_dev from user memory BEFORE acquiring global RTNL so a
        // slow/faulting user pointer never stalls RTNL (Linux ip_rt_ioctl).
        let dev_label = if rt.rt_dev != 0 {
            let raw = strndup_user_bytes(rt.rt_dev, IFNAMSIZ).map_err(|e| match e {
                UaccessError::TooLong => KernelError::NoDevice,
                _ => KernelError::BadAddress,
            })?;
            Some(raw)
        } else {
            None
        };
        let r = rtnl::lock();
        let cfg = rtentry_cfg(net, cmd, &rt, dev_label.as_deref())?;
        if cmd == SIOCDELRT {
            fib::fib_table_delete(&r, net, &cfg)?;
        } else {
            fib::fib_table_insert(&r, net, &cfg)?;
        }
        Ok(())
    })
}

/// Linux `rtentry_to_fib_config`.
fn rtentry_cfg(
    net: &NetNamespace,
    cmd: u32,
    rt: &RtEntry,
    dev_label: Option<&[u8]>,
) -> Result<FibConfig, KernelError> {
    let (dfam, dst) = rt.rt_dst.ip();
    let (gfam, gw) = rt.rt_gateway.ip();
    let (mfam, mask) = rt.rt_genmask.ip();
    let flags = rt.rt_flags;
    let metric = rt.rt_metric;
    if dfam != AF_INET {
        return Err(KernelError::AddressFamilyNotSupported);
    }
    let mut cfg = FibConfig {
        dst,
        dst_len: 32,
        ..Default::default()
    };
    if flags & RTF_HOST == 0 {
        if mfam != AF_INET && (!mask.is_unspecified() || mfam != 0) {
            return Err(KernelError::AddressFamilyNotSupported);
        }
        cfg.dst_len = bad_mask(mask, dst).ok_or(KernelError::InvalidArgument)?;
    }
    if cmd != SIOCDELRT {
        cfg.nlflags = NLM_F_CREATE;
        cfg.protocol = RTPROT_BOOT;
    }
    if metric > 0 {
        cfg.priority = metric as u32 - 1;
    }
    if flags & RTF_REJECT != 0 {
        cfg.scope = RT_SCOPE_HOST;
        cfg.rtype = RouteType::Unreachable as u8;
        return Ok(cfg);
    }
    cfg.scope = RT_SCOPE_NOWHERE;
    cfg.rtype = RouteType::Unicast as u8;
    if let Some(raw_name) = dev_label {
        let label = core::str::from_utf8(raw_name).map_err(|_| KernelError::NoDevice)?;
        let devname = label.split(':').next().unwrap_or("");
        let dev = dev_by_name(net, devname)?;
        cfg.oif = dev.ifindex();
        if label.contains(':') {
            let ifa = dev
                .in_dev()
                .ifa_list
                .find(|a| a.label().as_str() == label)
                .ok_or(KernelError::NoDevice)?;
            cfg.prefsrc = Some(ifa.local);
        }
    }
    if gfam == AF_INET && !gw.is_unspecified() {
        cfg.gateway = Some(gw);
        if flags & RTF_GATEWAY != 0 && net.fib.addr_type(gw) == RouteType::Unicast {
            cfg.scope = RT_SCOPE_UNIVERSE;
        }
    }
    cfg.table = RT_TABLE_MAIN;
    if cmd == SIOCDELRT {
        return Ok(cfg);
    }
    if flags & RTF_GATEWAY != 0 && cfg.gateway.is_none() {
        return Err(KernelError::InvalidArgument);
    }
    if cfg.scope == RT_SCOPE_NOWHERE {
        cfg.scope = RT_SCOPE_LINK;
    }
    Ok(cfg)
}
