//! Socket interface ioctls (Linux net/core/dev_ioctl.c,
//! net/ipv4/devinet.c devinet_ioctl, fib_frontend.c ip_rt_ioctl)
//!
//! Link commands (SIOCGIFCONF/INDEX/NAME/FLAGS/MTU/HWADDR and their SET
//! forms) work on any socket; address and route commands
//! (SIOC[GS]IFADDR/NETMASK/BRDADDR, SIOCADDRT/DELRT) need an AF_INET
//! socket. The namespace is the socket's. User memory only via uaccess.

use alloc::sync::Arc;
use core::mem::size_of;

use crate::net::NetNamespace;
use crate::net::device::{NetDevice, TXQLEN_MAX};
use crate::net::inet::fib::{self, FibConfig};
use crate::net::inet::ifaddr::{self, InIfaddr, inet_make_mask, inet_mask_len};
use crate::net::inet::ipv4::Ipv4Addr;
use crate::net::netlink::NlInfo;
use crate::net::rtnl;
use crate::net::uapi::{
    IFNAMSIZ, RT_SCOPE_HOST, RT_SCOPE_LINK, RT_SCOPE_NOWHERE, RT_SCOPE_UNIVERSE,
};
use crate::net::uapi::{NLM_F_CREATE, RT_TABLE_MAIN, RTPROT_BOOT, RouteType};
use crate::uaccess::{UaccessError, UserPtr, ioctl_rw, ioctl_write, strndup_user_bytes};
use crate::util::error::KernelError;
use crate::util::pod::{FromBytes, IntoBytes};

pub const SIOCADDRT: u32 = 0x890B;
pub const SIOCDELRT: u32 = 0x890C;
pub const SIOCGIFNAME: u32 = 0x8910;
pub const SIOCGIFCONF: u32 = 0x8912;
pub const SIOCGIFFLAGS: u32 = 0x8913;
pub const SIOCSIFFLAGS: u32 = 0x8914;
pub const SIOCGIFADDR: u32 = 0x8915;
pub const SIOCSIFADDR: u32 = 0x8916;
pub const SIOCGIFBRDADDR: u32 = 0x8919;
pub const SIOCSIFBRDADDR: u32 = 0x891A;
pub const SIOCGIFNETMASK: u32 = 0x891B;
pub const SIOCSIFNETMASK: u32 = 0x891C;
pub const SIOCGIFMTU: u32 = 0x8921;
pub const SIOCSIFMTU: u32 = 0x8922;
pub const SIOCSIFNAME: u32 = 0x8923;
pub const SIOCSIFHWADDR: u32 = 0x8924;
pub const SIOCGIFHWADDR: u32 = 0x8927;
pub const SIOCGIFINDEX: u32 = 0x8933;
pub const SIOCGIFTXQLEN: u32 = 0x8942;
pub const SIOCSIFTXQLEN: u32 = 0x8943;
pub const SIOCETHTOOL: u32 = 0x8946;

const AF_INET: u16 = 2;

// rtentry.rt_flags
const RTF_GATEWAY: u16 = 0x0002;
const RTF_HOST: u16 = 0x0004;
const RTF_REJECT: u16 = 0x0200;

// Linux UAPI socket/interface/route ioctl structures (64-bit LP64),
// verified zero-padding via `pod!` and exact ABI sizes at compile time.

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
struct SockAddrHw {
    family: u16,
    mac: [u8; 6],
    zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Ifreq {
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
    SockAddrHw { family, mac, zero };
    Ifreq { name, data };
    Ifconf { len, _pad, buf };
    RtEntry {
        rt_pad1, rt_dst, rt_gateway, rt_genmask, rt_flags, rt_pad2, _align1,
        rt_pad3, rt_pad4, rt_metric, _align2, rt_dev, rt_mtu, rt_window,
        rt_irtt, _tail_pad
    };
);

const _: () = {
    assert!(size_of::<SockAddrIn>() == 16);
    assert!(size_of::<SockAddrHw>() == 16);
    assert!(size_of::<Ifreq>() == 40);
    assert!(size_of::<Ifconf>() == 16);
    assert!(size_of::<RtEntry>() == 120);
};

impl SockAddrIn {
    fn ip(self) -> (u16, Ipv4Addr) {
        (self.family, Ipv4Addr::from_be_bytes(self.addr))
    }
}

impl Ifreq {
    /// ifr_name up to the NUL (always NUL-terminated at `IFNAMSIZ - 1`)
    fn name(&self) -> &str {
        let n = self.name[..IFNAMSIZ - 1]
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(IFNAMSIZ - 1);
        core::str::from_utf8(&self.name[..n]).unwrap_or("")
    }

    fn set_name(&mut self, s: &str) {
        self.name.fill(0);
        let n = s.len().min(IFNAMSIZ - 1);
        self.name[..n].copy_from_slice(&s.as_bytes()[..n]);
    }

    fn data_get<T: FromBytes>(&self) -> T {
        T::read_from(&self.data).unwrap_or_else(T::zeroed)
    }

    fn data_set<T: IntoBytes>(&mut self, v: &T) {
        let b = v.as_bytes();
        self.data[..b.len()].copy_from_slice(b);
    }

    fn i32(&self) -> i32 {
        self.data_get::<i32>()
    }

    fn set_i32(&mut self, v: i32) {
        self.data_set(&v);
    }

    /// ifr_data pointer (64-bit)
    fn data_ptr(&self) -> u64 {
        self.data_get::<u64>()
    }

    fn short(&self) -> u16 {
        self.data_get::<u16>()
    }

    fn set_short(&mut self, v: u16) {
        self.data_set(&v);
    }

    /// ifr_addr as (family, IPv4 address)
    fn sin(&self) -> (u16, Ipv4Addr) {
        self.data_get::<SockAddrIn>().ip()
    }

    /// Store a sockaddr_in in the union
    fn set_sin(&mut self, a: Ipv4Addr) {
        self.data.fill(0);
        let sa = SockAddrIn {
            family: AF_INET,
            port: [0; 2],
            addr: a.to_be_bytes(),
            zero: [0; 8],
        };
        self.data_set(&sa);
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

fn need_admin() -> Result<(), KernelError> {
    if crate::task::capable(crate::task::CAP_NET_ADMIN) {
        Ok(())
    } else {
        Err(KernelError::NotPermitted)
    }
}

fn dev_by_name(net: &NetNamespace, name: &str) -> Result<Arc<NetDevice>, KernelError> {
    net.get_device(name).ok_or(KernelError::NoDevice)
}

/// Socket ioctl entry: `inet` = AF_INET socket
pub fn ioctl(net: &NetNamespace, inet: bool, cmd: u32, arg: u64) -> Result<i64, KernelError> {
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
        SIOCGIFADDR | SIOCGIFBRDADDR | SIOCGIFNETMASK if inet => {
            ioctl_rw::<Ifreq>(arg, |ifr| devinet(net, cmd, ifr))
        }
        SIOCSIFADDR | SIOCSIFBRDADDR | SIOCSIFNETMASK if inet => {
            ioctl_write::<Ifreq>(arg, |mut ifr| devinet(net, cmd, &mut ifr))
        }
        SIOCADDRT | SIOCDELRT if inet => rt_ioctl(net, cmd, arg),
        _ => Err(KernelError::NotTty),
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
            rtnl::dev_change_flags(r, net, &dev, u32::from(ifr.short()))?;
        }
        SIOCSIFMTU => {
            let r = r.as_ref().ok_or(KernelError::InvalidArgument)?;
            rtnl::dev_set_mtu(r, net, &dev, ifr.i32())?;
        }
        SIOCSIFNAME => {
            let r = r.as_ref().ok_or(KernelError::InvalidArgument)?;
            let n = ifr.data[..IFNAMSIZ - 1]
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(IFNAMSIZ - 1);
            let new_name =
                core::str::from_utf8(&ifr.data[..n]).map_err(|_| KernelError::InvalidArgument)?;
            rtnl::dev_change_name(r, net, &dev, new_name)?;
        }
        SIOCSIFHWADDR => {
            let r = r.as_ref().ok_or(KernelError::InvalidArgument)?;
            // Linux netif_set_mac_address: the device's own kind
            let sa = ifr.data_get::<SockAddrHw>();
            if sa.family != dev.link().dev_type {
                return Err(KernelError::InvalidArgument);
            }
            rtnl::dev_set_mac_address(r, net, &dev, &sa.mac)?;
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

/// SIOCGIFCONF: one `struct ifreq` (label, sockaddr_in) per IPv4 address
fn ifconf(net: &NetNamespace, arg: u64) -> Result<i64, KernelError> {
    let ifc = UserPtr::<Ifconf>::new(arg).read()?;
    let max_slots = if ifc.buf == 0 {
        usize::MAX
    } else {
        ifc.len.max(0) as usize / size_of::<Ifreq>()
    };
    let dst = UserPtr::<Ifreq>::new(ifc.buf);
    let mut count = 0usize;
    'outer: for dev in net.devices() {
        for ifa in dev.in_dev().ifa_list.snapshot() {
            if count >= max_slots {
                break 'outer;
            }
            if !dst.is_null() {
                let mut r = Ifreq::zeroed();
                r.set_name(ifa.label().as_str());
                r.set_sin(ifa.local);
                dst.offset(count)
                    .ok_or(KernelError::BadAddress)?
                    .write(&r)?;
            }
            count += 1;
        }
    }
    let total = count
        .saturating_mul(size_of::<Ifreq>())
        .min(i32::MAX as usize) as i32;
    UserPtr::<i32>::new(arg).write(&total)?;
    Ok(0)
}

/// Classful prefix length (Linux inet_abc_len); None for class D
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

/// Address ioctls (Linux devinet_ioctl): the address is found by label
/// (and, for AF_INET requests, address first, 4.4BSD style)
fn devinet(net: &NetNamespace, cmd: u32, ifr: &mut Ifreq) -> Result<(), KernelError> {
    let (family, sin) = ifr.sin();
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
        .find(|a| family == AF_INET && a.label().as_str() == label && a.local == sin)
        .or_else(|| addrs.find(|a| a.label().as_str() == label));
    let ctx = Ctx {
        r: &r,
        net,
        dev: &dev,
    };
    if cmd == SIOCSIFADDR {
        return ctx.set_addr(found, sin, &label);
    }
    let ifa = found.ok_or(KernelError::AddressNotAvailable)?;
    match cmd {
        SIOCGIFADDR => ifr.set_sin(ifa.local),
        SIOCGIFBRDADDR => ifr.set_sin(ifa.broadcast),
        SIOCGIFNETMASK => ifr.set_sin(ifa.mask()),
        SIOCSIFBRDADDR => ctx.set_brd(ifa, sin)?,
        SIOCSIFNETMASK => ctx.set_mask(ifa, sin)?,
        _ => return Err(KernelError::InvalidArgument),
    }
    Ok(())
}

/// A device being reconfigured under RTNL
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
        self.dev.admin_flags() & crate::net::device::flags::IFF_BROADCAST != 0 && plen < 31
    }

    /// SIOCSIFADDR: classful prefix and broadcast; 0.0.0.0 removes
    fn set_addr(
        &self,
        old: Option<Arc<InIfaddr>>,
        sin: Ipv4Addr,
        label: &str,
    ) -> Result<(), KernelError> {
        let plen = abc_len(sin).ok_or(KernelError::InvalidArgument)?;
        let mut ifa = match old {
            Some(o) if o.local == sin => return Ok(()),
            Some(o) => {
                self.del(&o);
                let mut n = o.dup();
                n.broadcast = Ipv4Addr(0);
                n.scope = RT_SCOPE_UNIVERSE;
                use crate::net::uapi::INFINITY_LIFE_TIME;
                n.set_lifetime(INFINITY_LIFE_TIME, INFINITY_LIFE_TIME);
                n
            }
            None => InIfaddr::new(sin, plen, label),
        };
        if sin.is_unspecified() {
            return Ok(());
        }
        ifa.local = sin;
        ifa.address = sin;
        ifa.prefixlen = plen;
        if self.bcast_ok(plen) {
            ifa.broadcast = Ipv4Addr(sin.0 | !inet_make_mask(plen).0);
        }
        if sin.is_loopback() {
            ifa.scope = RT_SCOPE_HOST;
        }
        // Linux inet_set_ifa
        ifaddr::devconf_setall(self.dev);
        self.add(ifa)
    }

    /// SIOCSIFBRDADDR
    fn set_brd(&self, ifa: Arc<InIfaddr>, sin: Ipv4Addr) -> Result<(), KernelError> {
        if ifa.broadcast == sin {
            return Ok(());
        }
        self.del(&ifa);
        let mut n = ifa.dup();
        n.broadcast = sin;
        self.add(n)
    }

    /// SIOCSIFNETMASK: a broadcast derived from the old mask follows
    fn set_mask(&self, ifa: Arc<InIfaddr>, sin: Ipv4Addr) -> Result<(), KernelError> {
        let plen = bad_mask(sin, Ipv4Addr(0)).ok_or(KernelError::InvalidArgument)?;
        if ifa.mask() == sin {
            return Ok(());
        }
        let old_mask = ifa.mask();
        self.del(&ifa);
        let mut n = ifa.dup();
        n.prefixlen = plen;
        if self.bcast_ok(plen) && n.broadcast.0 == n.local.0 | !old_mask.0 {
            n.broadcast = Ipv4Addr(n.local.0 | !sin.0);
        }
        self.add(n)
    }
}

/// Prefix length of `mask` if contiguous and `addr` has no host bits
/// (Linux !bad_mask)
fn bad_mask(mask: Ipv4Addr, addr: Ipv4Addr) -> Option<u8> {
    if addr.0 & !mask.0 != 0 {
        return None;
    }
    inet_mask_len(mask)
}

/// SIOCADDRT / SIOCDELRT with `struct rtentry` (Linux ip_rt_ioctl)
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

/// Linux rtentry_to_fib_config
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
