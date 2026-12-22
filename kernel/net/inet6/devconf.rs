//! IPv6 per-device configuration (Linux `net/ipv6/addrconf.c`:
//! `struct ipv6_devconf`, `ipv6_devconf`, `ipv6_devconf_dflt`).
//!
//! Each namespace keeps an `all` and `default` set (`NetNamespace.devconf6_all`,
//! `devconf6_dflt`) and each device keeps its own (`Inet6Dev.cnf`), initialized
//! from `default` on registration. Values are atomics read locklessly
//! (`Ordering::Relaxed`).

use core::sync::atomic::{AtomicI32, Ordering::Relaxed};

use crate::net::NetNamespace;
use crate::net::device::NetDevice;
use crate::net::inet6::ipv6::{IPV6_DEFAULT_HOPLIMIT, IPV6_MIN_MTU};

/// Address generation modes (Linux `in6_addr_gen_mode` in `include/uapi/linux/if_link.h`).
pub mod addr_gen {
    pub const EUI64: i32 = 0;
    pub const NONE: i32 = 1;
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const STABLE_PRIVACY: i32 = 2;
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const RANDOM: i32 = 3;
}

/// Attribute indices matching Linux `DEVCONF_*` (`include/uapi/linux/ipv6.h`).
pub mod ci {
    pub const FORWARDING: usize = 0;
    pub const HOPLIMIT: usize = 1;
    pub const MTU6: usize = 2;
    pub const ACCEPT_RA: usize = 3;
    pub const ACCEPT_REDIRECTS: usize = 4;
    pub const AUTOCONF: usize = 5;
    pub const DAD_TRANSMITS: usize = 6;
    pub const RTR_SOLICITS: usize = 7;
    pub const RTR_SOLICIT_INTERVAL: usize = 8;
    pub const RTR_SOLICIT_DELAY: usize = 9;
    pub const USE_TEMPADDR: usize = 10;
    pub const TEMP_VALID_LFT: usize = 11;
    pub const TEMP_PREFERED_LFT: usize = 12;
    pub const REGEN_MAX_RETRY: usize = 13;
    pub const MAX_DESYNC_FACTOR: usize = 14;
    pub const MAX_ADDRESSES: usize = 15;
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const FORCE_MLD_VERSION: usize = 16;
    pub const ACCEPT_RA_DEFRTR: usize = 17;
    pub const ACCEPT_RA_PINFO: usize = 18;
    pub const ACCEPT_RA_RTR_PREF: usize = 19;
    pub const RTR_PROBE_INTERVAL: usize = 20;
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const ACCEPT_RA_RT_INFO_MAX_PLEN: usize = 21;
    pub const PROXY_NDP: usize = 22;
    pub const OPTIMISTIC_DAD: usize = 23;
    pub const ACCEPT_SOURCE_ROUTE: usize = 24;
    pub const MC_FORWARDING: usize = 25;
    pub const DISABLE_IPV6: usize = 26;
    pub const ACCEPT_DAD: usize = 27;
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const FORCE_TLLAO: usize = 28;
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const NDISC_NOTIFY: usize = 29;
    pub const MLDV1_UNSOLICITED_REPORT_INTERVAL: usize = 30;
    pub const MLDV2_UNSOLICITED_REPORT_INTERVAL: usize = 31;
    pub const SUPPRESS_FRAG_NDISC: usize = 32;
    pub const ACCEPT_RA_FROM_LOCAL: usize = 33;
    pub const USE_OPTIMISTIC: usize = 34;
    pub const ACCEPT_RA_MTU: usize = 35;
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const STABLE_SECRET: usize = 36;
    pub const USE_OIF_ADDRS_ONLY: usize = 37;
    pub const ACCEPT_RA_MIN_HOP_LIMIT: usize = 38;
    pub const IGNORE_ROUTES_WITH_LINKDOWN: usize = 39;
    pub const DROP_UNICAST_IN_L2_MULTICAST: usize = 40;
    pub const DROP_UNSOLICITED_NA: usize = 41;
    pub const KEEP_ADDR_ON_DOWN: usize = 42;
    pub const RTR_SOLICIT_MAX_INTERVAL: usize = 43;
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const SEG6_ENABLED: usize = 44;
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const SEG6_REQUIRE_HMAC: usize = 45;
    pub const ENHANCED_DAD: usize = 46;
    pub const ADDR_GEN_MODE: usize = 47;
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const DISABLE_POLICY: usize = 48;
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const ACCEPT_RA_RT_INFO_MIN_PLEN: usize = 49;
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const NDISC_TCLASS: usize = 50;
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const RPL_SEG_ENABLED: usize = 51;
    pub const RA_DEFRTR_METRIC: usize = 52;
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const IOAM6_ENABLED: usize = 53;
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const IOAM6_ID: usize = 54;
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const IOAM6_ID_WIDE: usize = 55;
    pub const NDISC_EVICT_NOCARRIER: usize = 56;
    pub const ACCEPT_UNTRACKED_NA: usize = 57;
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const ACCEPT_RA_MIN_LFT: usize = 58;
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const FORCE_FORWARDING: usize = 59;
    pub const MAX: usize = 60;
}

/// IPv6 per-device configuration array (Linux `struct ipv6_devconf`).
pub struct DevConf6 {
    data: [AtomicI32; ci::MAX],
}

type Init = &'static [(usize, i32)];

/// Common defaults matching Linux `net/ipv6/addrconf.c` (`ipv6_devconf` / `ipv6_devconf_dflt`).
const COMMON_INIT: Init = &[
    (ci::HOPLIMIT, IPV6_DEFAULT_HOPLIMIT as i32),
    (ci::MTU6, IPV6_MIN_MTU as i32),
    (ci::ACCEPT_RA, 1),
    (ci::ACCEPT_REDIRECTS, 1),
    (ci::AUTOCONF, 1),
    (ci::DAD_TRANSMITS, 1),
    (ci::RTR_SOLICITS, -1),
    (ci::RTR_SOLICIT_INTERVAL, 4000),
    (ci::RTR_SOLICIT_MAX_INTERVAL, 3_600_000),
    (ci::RTR_SOLICIT_DELAY, 1000),
    (ci::TEMP_VALID_LFT, 604_800),
    (ci::TEMP_PREFERED_LFT, 86_400),
    (ci::REGEN_MAX_RETRY, 3),
    (ci::MAX_DESYNC_FACTOR, 600),
    (ci::MAX_ADDRESSES, 16),
    (ci::ACCEPT_RA_DEFRTR, 1),
    (ci::ACCEPT_RA_PINFO, 1),
    (ci::ACCEPT_RA_RTR_PREF, 1),
    (ci::RTR_PROBE_INTERVAL, 60_000),
    (ci::MLDV1_UNSOLICITED_REPORT_INTERVAL, 10_000),
    (ci::MLDV2_UNSOLICITED_REPORT_INTERVAL, 1000),
    (ci::SUPPRESS_FRAG_NDISC, 1),
    (ci::ACCEPT_RA_MTU, 1),
    (ci::ACCEPT_RA_MIN_HOP_LIMIT, 1),
    (ci::ENHANCED_DAD, 1),
    (ci::ADDR_GEN_MODE, addr_gen::EUI64),
    (ci::RA_DEFRTR_METRIC, 1024),
    (ci::NDISC_EVICT_NOCARRIER, 1),
];

impl DevConf6 {
    fn from_common() -> Self {
        let c = Self {
            data: [const { AtomicI32::new(0) }; ci::MAX],
        };
        for &(i, v) in COMMON_INIT {
            c.data[i].store(v, Relaxed);
        }
        c
    }

    /// Linux `ipv6_devconf` (`all`): `accept_dad = 0`.
    pub fn all() -> Self {
        Self::from_common()
    }

    /// Linux `ipv6_devconf_dflt` (`default`): `accept_dad = 1`.
    pub fn dflt() -> Self {
        let c = Self::from_common();
        c.data[ci::ACCEPT_DAD].store(1, Relaxed);
        c
    }

    pub fn get(&self, i: usize) -> i32 {
        self.data[i].load(Relaxed)
    }

    pub fn set(&self, i: usize, v: i32) {
        self.data[i].store(v, Relaxed);
    }

    pub fn copy_from(&self, src: &Self) {
        for (d, s) in self.data.iter().zip(src.data.iter()) {
            d.store(s.load(Relaxed), Relaxed);
        }
    }
}

/// Effective IPv6 forwarding on `dev` (Linux `idev->cnf.forwarding`).
pub fn forwarding(dev: &NetDevice) -> bool {
    dev.in6_dev().cnf.get(ci::FORWARDING) != 0
}

/// Effective IPv6 disable flag on `dev` (`all || dev`).
pub fn disabled(net: &NetNamespace, dev: &NetDevice) -> bool {
    net.devconf6_all.get(ci::DISABLE_IPV6) != 0 || dev.in6_dev().cnf.get(ci::DISABLE_IPV6) != 0
}

/// Effective IPv6 hop limit for `dev` (clamped to `1..=255`).
pub fn hop_limit(dev: &NetDevice) -> u8 {
    let v = dev.in6_dev().cnf.get(ci::HOPLIMIT);
    if (1..=255).contains(&v) {
        v as u8
    } else {
        IPV6_DEFAULT_HOPLIMIT
    }
}

/// Effective IPv6 MTU for `dev` (at least `IPV6_MIN_MTU`, at most device MTU).
pub fn mtu6(dev: &NetDevice) -> u32 {
    let dev_mtu = dev.mtu();
    let cnf_mtu = dev.in6_dev().cnf.get(ci::MTU6).max(0) as u32;
    if cnf_mtu >= IPV6_MIN_MTU {
        cnf_mtu.min(dev_mtu).max(IPV6_MIN_MTU)
    } else {
        dev_mtu.max(IPV6_MIN_MTU)
    }
}

/// Effective `accept_ra` on `dev` (Linux `addrconf_accept_ra`: 0 off,
/// 1 accept if not forwarding, 2 accept even when forwarding).
pub fn accept_ra(dev: &NetDevice) -> bool {
    let v = dev.in6_dev().cnf.get(ci::ACCEPT_RA);
    v >= 2 || (v == 1 && !forwarding(dev))
}

/// Effective `autoconf` on `dev`.
pub fn autoconf(dev: &NetDevice) -> bool {
    dev.in6_dev().cnf.get(ci::AUTOCONF) != 0
}

use crate::net::sysctl::{DevCtl, DevDir, Target};
use crate::util::error::KernelError;
use alloc::vec;
use alloc::vec::Vec;

fn show(net: &NetNamespace, target: &Target, idx: usize) -> Vec<i64> {
    let v = match target {
        Target::All => net.devconf6_all.get(idx),
        Target::Default => net.devconf6_dflt.get(idx),
        Target::Dev(d) => d.in6_dev().cnf.get(idx),
    };
    vec![i64::from(v)]
}

fn validate_range(target: &Target, idx: usize, val: i32) -> Result<(), KernelError> {
    match idx {
        ci::HOPLIMIT if !(1..=255).contains(&val) => Err(KernelError::InvalidArgument),
        ci::MTU6 => {
            let min = IPV6_MIN_MTU as i32;
            if val < min {
                return Err(KernelError::InvalidArgument);
            }
            if let Target::Dev(d) = target
                && val > d.mtu() as i32
            {
                return Err(KernelError::InvalidArgument);
            }
            Ok(())
        }
        ci::ACCEPT_RA if !(0..=2).contains(&val) => Err(KernelError::InvalidArgument),
        ci::DAD_TRANSMITS
        | ci::MAX_ADDRESSES
        | ci::TEMP_VALID_LFT
        | ci::TEMP_PREFERED_LFT
        | ci::RTR_SOLICIT_INTERVAL
        | ci::RTR_SOLICIT_DELAY
            if val < 0 =>
        {
            Err(KernelError::InvalidArgument)
        }
        _ => Ok(()),
    }
}

/// Whether writing `net.ipv6.conf.all.<key>` propagates to existing devices
/// (Linux `addrconf_sysctl_*` only broadcasts selected global switches).
fn all_propagates(idx: usize) -> bool {
    matches!(
        idx,
        ci::FORWARDING
            | ci::DISABLE_IPV6
            | ci::ACCEPT_RA
            | ci::ACCEPT_REDIRECTS
            | ci::PROXY_NDP
            | ci::KEEP_ADDR_ON_DOWN
            | ci::NDISC_EVICT_NOCARRIER
            | ci::OPTIMISTIC_DAD
            | ci::USE_OPTIMISTIC
            | ci::DROP_UNICAST_IN_L2_MULTICAST
            | ci::DROP_UNSOLICITED_NA
    )
}

fn store(net: &NetNamespace, target: &Target, idx: usize, v: &[i64]) -> Result<(), KernelError> {
    let val = i32::try_from(v[0]).map_err(|_| KernelError::Range)?;
    validate_range(target, idx, val)?;

    if idx == ci::DISABLE_IPV6 {
        let dis = i32::from(val != 0);
        match target {
            Target::Default => net.devconf6_dflt.set(idx, dis),
            Target::Dev(d) => {
                let rtnl = crate::net::rtnl::lock();
                let was = disabled(net, d);
                d.in6_dev().cnf.set(idx, dis);
                let now = disabled(net, d);
                if !was && now {
                    crate::net::inet6::ifaddr::inet6dev_down(&rtnl, net, d);
                } else if was && !now && d.is_up() {
                    crate::net::inet6::ifaddr::inet6dev_up(&rtnl, net, d);
                }
            }
            Target::All => {
                let rtnl = crate::net::rtnl::lock();
                let devs = net.devices();
                let prev: Vec<bool> = devs.iter().map(|d| disabled(net, d)).collect();
                net.devconf6_all.set(idx, dis);
                for (d, was) in devs.iter().zip(prev) {
                    d.in6_dev().cnf.set(idx, dis);
                    let now = disabled(net, d);
                    if !was && now {
                        crate::net::inet6::ifaddr::inet6dev_down(&rtnl, net, d);
                    } else if was && !now && d.is_up() {
                        crate::net::inet6::ifaddr::inet6dev_up(&rtnl, net, d);
                    }
                }
            }
        }
        return Ok(());
    }

    if idx == ci::FORWARDING {
        let fwd = i32::from(val != 0);
        match target {
            Target::Default => net.devconf6_dflt.set(idx, fwd),
            Target::Dev(d) => {
                let _rtnl = crate::net::rtnl::lock();
                d.in6_dev().cnf.set(idx, fwd);
                if d.is_up() {
                    d.in6_dev().sync_all_routers(fwd != 0);
                }
            }
            Target::All => {
                let _rtnl = crate::net::rtnl::lock();
                net.devconf6_all.set(idx, fwd);
                for d in net.devices() {
                    d.in6_dev().cnf.set(idx, fwd);
                    if d.is_up() {
                        d.in6_dev().sync_all_routers(fwd != 0);
                    }
                }
            }
        }
        return Ok(());
    }

    match target {
        Target::All => {
            net.devconf6_all.set(idx, val);
            if all_propagates(idx) {
                let g = crate::sync::rcu::read_lock();
                for d in net.devices_rcu(&g) {
                    d.in6_dev().cnf.set(idx, val);
                }
            }
        }
        Target::Default => net.devconf6_dflt.set(idx, val),
        Target::Dev(d) => d.in6_dev().cnf.set(idx, val),
    }
    Ok(())
}

fn fixed(_: &NetNamespace) -> &'static [(&'static str, bool)] {
    &[("all", true), ("default", false)]
}

macro_rules! rw6 {
    ($name:literal, $idx:expr) => {
        DevCtl {
            name: $name,
            mode: 0o644,
            default_only: false,
            show: |n, t| show(n, t, $idx),
            store: |n, t, v| store(n, t, $idx, v),
        }
    };
}

/// `/proc/sys/net/ipv6/conf/{all,default,<dev>}` (Linux `addrconf_sysctl`).
pub static CONF6_DIR: DevDir = DevDir {
    path: "net/ipv6/conf",
    fixed,
    ctls: &[
        rw6!("forwarding", ci::FORWARDING),
        rw6!("hop_limit", ci::HOPLIMIT),
        rw6!("mtu", ci::MTU6),
        rw6!("accept_ra", ci::ACCEPT_RA),
        rw6!("accept_redirects", ci::ACCEPT_REDIRECTS),
        rw6!("autoconf", ci::AUTOCONF),
        rw6!("dad_transmits", ci::DAD_TRANSMITS),
        rw6!("router_solicitations", ci::RTR_SOLICITS),
        rw6!("router_solicitation_interval", ci::RTR_SOLICIT_INTERVAL),
        rw6!("router_solicitation_delay", ci::RTR_SOLICIT_DELAY),
        rw6!("use_tempaddr", ci::USE_TEMPADDR),
        rw6!("temp_valid_lft", ci::TEMP_VALID_LFT),
        rw6!("temp_prefered_lft", ci::TEMP_PREFERED_LFT),
        rw6!("max_addresses", ci::MAX_ADDRESSES),
        rw6!("accept_ra_defrtr", ci::ACCEPT_RA_DEFRTR),
        rw6!("accept_ra_pinfo", ci::ACCEPT_RA_PINFO),
        rw6!("accept_ra_rtr_pref", ci::ACCEPT_RA_RTR_PREF),
        rw6!("proxy_ndp", ci::PROXY_NDP),
        rw6!("optimistic_dad", ci::OPTIMISTIC_DAD),
        rw6!("accept_source_route", ci::ACCEPT_SOURCE_ROUTE),
        rw6!("disable_ipv6", ci::DISABLE_IPV6),
        rw6!("accept_dad", ci::ACCEPT_DAD),
        rw6!("suppress_frag_ndisc", ci::SUPPRESS_FRAG_NDISC),
        rw6!("accept_ra_from_local", ci::ACCEPT_RA_FROM_LOCAL),
        rw6!("accept_ra_mtu", ci::ACCEPT_RA_MTU),
        rw6!("use_oif_addrs_only", ci::USE_OIF_ADDRS_ONLY),
        rw6!("accept_ra_min_hop_limit", ci::ACCEPT_RA_MIN_HOP_LIMIT),
        rw6!(
            "ignore_routes_with_linkdown",
            ci::IGNORE_ROUTES_WITH_LINKDOWN
        ),
        rw6!("keep_addr_on_down", ci::KEEP_ADDR_ON_DOWN),
        rw6!("enhanced_dad", ci::ENHANCED_DAD),
        rw6!("addr_gen_mode", ci::ADDR_GEN_MODE),
        rw6!("ra_defrtr_metric", ci::RA_DEFRTR_METRIC),
        rw6!("ndisc_evict_nocarrier", ci::NDISC_EVICT_NOCARRIER),
        rw6!("accept_untracked_na", ci::ACCEPT_UNTRACKED_NA),
    ],
};
