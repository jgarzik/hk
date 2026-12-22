//! `SIOCETHTOOL` ioctl dispatch (Linux net/ethtool/ioctl.c)

use alloc::sync::Arc;
use core::mem::size_of;

use crate::net::NetNamespace;
use crate::net::device::NetDevice;
use crate::net::ethtool::netlink::{self, Ntf};
use crate::net::ethtool::set::{self, EthtoolSet};
use crate::net::ethtool::{
    ETH_GSTRING_LEN, ETH_SS_FEATURES, ETH_SS_LINK_MODES, ETH_SS_STATS, FEATURE_NAMES,
    LINK_MODE_NAMES, PORT_OTHER, STAT_NAMES, XCVR_INTERNAL, get_link, link_mode, stat_values,
    stats_count,
};
use crate::net::rtnl::{self, RtnlGuard};
use crate::net::{core::features, ethtool};
use crate::uaccess::{UserPtr, ioctl_read};
use crate::util::error::KernelError;
use crate::util::pod::FromBytes;

// Ethtool ioctl command IDs (Linux include/uapi/linux/ethtool.h)
pub const ETHTOOL_GSET: u32 = 0x0000_0001;
pub const ETHTOOL_SSET: u32 = 0x0000_0002;
pub const ETHTOOL_GDRVINFO: u32 = 0x0000_0003;
pub const ETHTOOL_GMSGLVL: u32 = 0x0000_0007;
pub const ETHTOOL_GLINK: u32 = 0x0000_000a;
pub const ETHTOOL_GCOALESCE: u32 = 0x0000_000e;
pub const ETHTOOL_GRINGPARAM: u32 = 0x0000_0010;
pub const ETHTOOL_SRINGPARAM: u32 = 0x0000_0011;
pub const ETHTOOL_GPAUSEPARAM: u32 = 0x0000_0012;
pub const ETHTOOL_GRXCSUM: u32 = 0x0000_0014;
pub const ETHTOOL_GTXCSUM: u32 = 0x0000_0016;
pub const ETHTOOL_SRXCSUM: u32 = 0x0000_0015;
pub const ETHTOOL_STXCSUM: u32 = 0x0000_0017;
pub const ETHTOOL_SSG: u32 = 0x0000_0019;
pub const ETHTOOL_STSO: u32 = 0x0000_001f;
pub const ETHTOOL_SGSO: u32 = 0x0000_0024;
pub const ETHTOOL_SFLAGS: u32 = 0x0000_0026;
pub const ETHTOOL_SGRO: u32 = 0x0000_002c;
pub const ETHTOOL_GSG: u32 = 0x0000_0018;
pub const ETHTOOL_GSTRINGS: u32 = 0x0000_001b;
pub const ETHTOOL_GSTATS: u32 = 0x0000_001d;
pub const ETHTOOL_GTSO: u32 = 0x0000_001e;
pub const ETHTOOL_GPERMADDR: u32 = 0x0000_0020;
pub const ETHTOOL_GUFO: u32 = 0x0000_0021;
pub const ETHTOOL_GGSO: u32 = 0x0000_0023;
pub const ETHTOOL_GFLAGS: u32 = 0x0000_0025;
pub const ETHTOOL_GPFLAGS: u32 = 0x0000_0027;
pub const ETHTOOL_GRXFH: u32 = 0x0000_0029;
pub const ETHTOOL_GGRO: u32 = 0x0000_002b;
pub const ETHTOOL_GRXRINGS: u32 = 0x0000_002d;
pub const ETHTOOL_GRXCLSRLCNT: u32 = 0x0000_002e;
pub const ETHTOOL_GRXCLSRULE: u32 = 0x0000_002f;
pub const ETHTOOL_GRXCLSRLALL: u32 = 0x0000_0030;
pub const ETHTOOL_GSSET_INFO: u32 = 0x0000_0037;
pub const ETHTOOL_GRXFHINDIR: u32 = 0x0000_0038;
pub const ETHTOOL_GFEATURES: u32 = 0x0000_003a;
pub const ETHTOOL_SFEATURES: u32 = 0x0000_003b;
pub const ETHTOOL_GCHANNELS: u32 = 0x0000_003c;
pub const ETHTOOL_SCHANNELS: u32 = 0x0000_003d;
pub const ETHTOOL_GET_TS_INFO: u32 = 0x0000_0041;
pub const ETHTOOL_GEEE: u32 = 0x0000_0044;
pub const ETHTOOL_GRSSH: u32 = 0x0000_0046;
pub const ETHTOOL_GTUNABLE: u32 = 0x0000_0048;
pub const ETHTOOL_GPHYSTATS: u32 = 0x0000_004a;
pub const ETHTOOL_GLINKSETTINGS: u32 = 0x0000_004c;
pub const ETHTOOL_SLINKSETTINGS: u32 = 0x0000_004d;
pub const ETHTOOL_PHY_GTUNABLE: u32 = 0x0000_004e;
pub const ETHTOOL_GFECPARAM: u32 = 0x0000_0050;

// Linux UAPI ethtool structures (include/uapi/linux/ethtool.h), verified
// zero-padding via `pod!` and exact ABI sizes at compile time.

#[repr(C)]
#[derive(Clone, Copy)]
struct EthtoolValue {
    cmd: u32,
    data: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EthtoolDrvInfo {
    cmd: u32,
    driver: [u8; 32],
    version: [u8; 32],
    fw_version: [u8; 32],
    bus_info: [u8; 32],
    erom_version: [u8; 32],
    reserved2: [u8; 12],
    n_priv_flags: u32,
    n_stats: u32,
    testinfo_len: u32,
    eedump_len: u32,
    regdump_len: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EthtoolCmd {
    cmd: u32,
    supported: u32,
    advertising: u32,
    speed: u16,
    duplex: u8,
    port: u8,
    phy_address: u8,
    transceiver: u8,
    autoneg: u8,
    mdio_support: u8,
    maxtxpkt: u32,
    maxrxpkt: u32,
    speed_hi: u16,
    eth_tp_mdix: u8,
    eth_tp_mdix_ctrl: u8,
    lp_advertising: u32,
    reserved: [u32; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EthtoolLinkSettings {
    cmd: u32,
    speed: u32,
    duplex: u8,
    port: u8,
    phy_address: u8,
    autoneg: u8,
    mdio_support: u8,
    eth_tp_mdix: u8,
    eth_tp_mdix_ctrl: u8,
    link_mode_masks_nwords: i8,
    transceiver: u8,
    master_slave_cfg: u8,
    master_slave_state: u8,
    rate_matching: u8,
    reserved: [u32; 7],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EthtoolRingParam {
    cmd: u32,
    rx_max_pending: u32,
    rx_mini_max_pending: u32,
    rx_jumbo_max_pending: u32,
    tx_max_pending: u32,
    rx_pending: u32,
    rx_mini_pending: u32,
    rx_jumbo_pending: u32,
    tx_pending: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EthtoolChannels {
    cmd: u32,
    max_rx: u32,
    max_tx: u32,
    max_other: u32,
    max_combined: u32,
    rx_count: u32,
    tx_count: u32,
    other_count: u32,
    combined_count: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EthtoolPermAddr {
    cmd: u32,
    size: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EthtoolSsetInfo {
    cmd: u32,
    reserved: u32,
    sset_mask: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EthtoolGstrings {
    cmd: u32,
    string_set: u32,
    len: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EthtoolStats {
    cmd: u32,
    n_stats: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EthtoolGfeatures {
    cmd: u32,
    size: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EthtoolSetFeaturesBlock {
    valid: u32,
    requested: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EthtoolGetFeaturesBlock {
    available: u32,
    requested: u32,
    active: u32,
    never_changed: u32,
}

crate::pod!(
    EthtoolValue { cmd, data };
    EthtoolDrvInfo {
        cmd, driver, version, fw_version, bus_info, erom_version, reserved2,
        n_priv_flags, n_stats, testinfo_len, eedump_len, regdump_len
    };
    EthtoolCmd {
        cmd, supported, advertising, speed, duplex, port, phy_address,
        transceiver, autoneg, mdio_support, maxtxpkt, maxrxpkt, speed_hi,
        eth_tp_mdix, eth_tp_mdix_ctrl, lp_advertising, reserved
    };
    EthtoolLinkSettings {
        cmd, speed, duplex, port, phy_address, autoneg, mdio_support,
        eth_tp_mdix, eth_tp_mdix_ctrl, link_mode_masks_nwords, transceiver,
        master_slave_cfg, master_slave_state, rate_matching, reserved
    };
    EthtoolRingParam {
        cmd, rx_max_pending, rx_mini_max_pending, rx_jumbo_max_pending,
        tx_max_pending, rx_pending, rx_mini_pending, rx_jumbo_pending,
        tx_pending
    };
    EthtoolChannels {
        cmd, max_rx, max_tx, max_other, max_combined, rx_count, tx_count,
        other_count, combined_count
    };
    EthtoolPermAddr { cmd, size };
    EthtoolSsetInfo { cmd, reserved, sset_mask };
    EthtoolGstrings { cmd, string_set, len };
    EthtoolStats { cmd, n_stats };
    EthtoolGfeatures { cmd, size };
    EthtoolSetFeaturesBlock { valid, requested };
    EthtoolGetFeaturesBlock { available, requested, active, never_changed };
);

const _: () = {
    assert!(size_of::<EthtoolValue>() == 8);
    assert!(size_of::<EthtoolDrvInfo>() == 196);
    assert!(size_of::<EthtoolCmd>() == 44);
    assert!(size_of::<EthtoolLinkSettings>() == 48);
    assert!(size_of::<EthtoolRingParam>() == 36);
    assert!(size_of::<EthtoolChannels>() == 36);
    assert!(size_of::<EthtoolPermAddr>() == 8);
    assert!(size_of::<EthtoolSsetInfo>() == 16);
    assert!(size_of::<EthtoolGstrings>() == 12);
    assert!(size_of::<EthtoolStats>() == 8);
    assert!(size_of::<EthtoolGfeatures>() == 8);
    assert!(size_of::<EthtoolGetFeaturesBlock>() == 16);
};

/// Commands that read device/driver state without requiring `CAP_NET_ADMIN`
/// (Linux `dev_ethtool` permission allowlist)
fn is_unprivileged_cmd(cmd: u32) -> bool {
    matches!(
        cmd,
        ETHTOOL_GSET
            | ETHTOOL_GDRVINFO
            | ETHTOOL_GMSGLVL
            | ETHTOOL_GLINK
            | ETHTOOL_GCOALESCE
            | ETHTOOL_GRINGPARAM
            | ETHTOOL_GPAUSEPARAM
            | ETHTOOL_GRXCSUM
            | ETHTOOL_GTXCSUM
            | ETHTOOL_GSG
            | ETHTOOL_GSSET_INFO
            | ETHTOOL_GSTRINGS
            | ETHTOOL_GSTATS
            | ETHTOOL_GPHYSTATS
            | ETHTOOL_GTSO
            | ETHTOOL_GPERMADDR
            | ETHTOOL_GUFO
            | ETHTOOL_GGSO
            | ETHTOOL_GGRO
            | ETHTOOL_GFLAGS
            | ETHTOOL_GPFLAGS
            | ETHTOOL_GRXFH
            | ETHTOOL_GRXRINGS
            | ETHTOOL_GRXCLSRLCNT
            | ETHTOOL_GRXCLSRULE
            | ETHTOOL_GRXCLSRLALL
            | ETHTOOL_GRXFHINDIR
            | ETHTOOL_GRSSH
            | ETHTOOL_GFEATURES
            | ETHTOOL_GCHANNELS
            | ETHTOOL_GET_TS_INFO
            | ETHTOOL_GEEE
            | ETHTOOL_GTUNABLE
            | ETHTOOL_PHY_GTUNABLE
            | ETHTOOL_GLINKSETTINGS
            | ETHTOOL_GFECPARAM
    )
}

fn copy_cstr(dst: &mut [u8], s: &str) {
    dst.fill(0);
    let n = s.len().min(dst.len().saturating_sub(1));
    dst[..n].copy_from_slice(&s.as_bytes()[..n]);
}

/// Entry point for `SIOCETHTOOL` (Linux `dev_ethtool`)
pub fn dev_ethtool(net: &NetNamespace, dev_name: &str, useraddr: u64) -> Result<i64, KernelError> {
    let ethcmd = UserPtr::<u32>::new(useraddr).read()?;
    let unpriv = is_unprivileged_cmd(ethcmd);
    let rtnl = rtnl::lock();
    let dev = net.get_device(dev_name).ok_or(KernelError::NoDevice)?;
    if !unpriv && !crate::task::capable(crate::task::CAP_NET_ADMIN) {
        return Err(KernelError::NotPermitted);
    }

    match ethcmd {
        ETHTOOL_GLINK => ioctl_read(useraddr, || {
            Ok(EthtoolValue {
                cmd: ETHTOOL_GLINK,
                data: get_link(&rtnl, &dev)
                    .ok_or(KernelError::OperationNotSupported)?
                    .into(),
            })
        }),
        ETHTOOL_GDRVINFO => ioctl_read(useraddr, || build_drvinfo(&dev)),
        ETHTOOL_GSET => ioctl_read(useraddr, || build_settings(&dev)),
        ETHTOOL_GLINKSETTINGS => get_link_ksettings(&dev, UserPtr::new(useraddr)),
        ETHTOOL_GRINGPARAM => ioctl_read(useraddr, || build_ringparam(&dev)),
        ETHTOOL_GCHANNELS => ioctl_read(useraddr, || build_channels(&dev)),
        ETHTOOL_GPERMADDR => get_perm_addr(&dev, UserPtr::new(useraddr)),
        ETHTOOL_GSSET_INFO => get_sset_info(&dev, UserPtr::new(useraddr)),
        ETHTOOL_GSTRINGS => get_strings(&dev, UserPtr::new(useraddr)),
        ETHTOOL_GSTATS => get_stats(&dev, UserPtr::new(useraddr)),
        ETHTOOL_GFEATURES => get_features(&dev, UserPtr::new(useraddr)),
        ETHTOOL_GMSGLVL => ioctl_read(useraddr, || {
            Ok(EthtoolValue {
                cmd: ETHTOOL_GMSGLVL,
                data: dev
                    .ethtool_info()
                    .msglevel
                    .ok_or(KernelError::OperationNotSupported)?,
            })
        }),
        ETHTOOL_GRXCSUM | ETHTOOL_GTXCSUM | ETHTOOL_GSG | ETHTOOL_GTSO | ETHTOOL_GGSO
        | ETHTOOL_GFLAGS | ETHTOOL_GGRO => ioctl_read(useraddr, || {
            Ok(EthtoolValue {
                cmd: ethcmd,
                data: u32::from(dev.features() & feature_mask(ethcmd) != 0),
            })
        }),
        ETHTOOL_SFEATURES => set_features(&rtnl, net, &dev, UserPtr::new(useraddr)),
        ETHTOOL_SRXCSUM | ETHTOOL_STXCSUM | ETHTOOL_SSG | ETHTOOL_STSO | ETHTOOL_SGSO
        | ETHTOOL_SGRO => set_feature(&rtnl, net, &dev, UserPtr::new(useraddr)),
        ETHTOOL_SFLAGS => set_flags(UserPtr::new(useraddr)),
        ETHTOOL_SSET => set_settings(&rtnl, net, &dev, UserPtr::new(useraddr)),
        ETHTOOL_SLINKSETTINGS => set_link_ksettings(&rtnl, net, &dev, UserPtr::new(useraddr)),
        ETHTOOL_SRINGPARAM => set_ringparam(&rtnl, net, &dev, UserPtr::new(useraddr)),
        ETHTOOL_SCHANNELS => set_channels(&rtnl, net, &dev, UserPtr::new(useraddr)),
        _ => Err(KernelError::OperationNotSupported),
    }
}

/// `ETHTOOL_GDRVINFO` (Linux `ethtool_get_drvinfo`)
fn build_drvinfo(dev: &NetDevice) -> Result<EthtoolDrvInfo, KernelError> {
    let info = dev.ethtool_info();
    // Linux ethtool_get_drvinfo returns EOPNOTSUPP when neither get_drvinfo
    // nor dev->dev.parent is set (e.g. loopback `lo`).
    let driver = info.driver.ok_or(KernelError::OperationNotSupported)?;
    let mut out = EthtoolDrvInfo::zeroed();
    out.cmd = ETHTOOL_GDRVINFO;
    copy_cstr(&mut out.driver, driver.as_str());
    copy_cstr(&mut out.version, crate::ns::uts::UTS_RELEASE);
    if let Some(p) = dev.parent.get() {
        copy_cstr(&mut out.bus_info, &p.name());
    }
    out.n_stats = stats_count(dev) as u32;
    Ok(out)
}

/// `ETHTOOL_GSET` (legacy `struct ethtool_cmd`)
fn build_settings(dev: &NetDevice) -> Result<EthtoolCmd, KernelError> {
    let info = dev.ethtool_info();
    if !info.has_link_settings {
        return Err(KernelError::OperationNotSupported);
    }
    let mut out = EthtoolCmd::zeroed();
    out.cmd = ETHTOOL_GSET;
    out.supported = info.supported;
    out.advertising = info.advertising;
    out.speed = (info.speed & 0xffff) as u16;
    out.duplex = info.duplex;
    out.port = info.port;
    out.transceiver = XCVR_INTERNAL;
    out.autoneg = info.autoneg;
    out.speed_hi = (info.speed >> 16) as u16;
    Ok(out)
}

/// `ETHTOOL_GLINKSETTINGS` (Linux `ethtool_get_link_ksettings`)
fn get_link_ksettings(
    dev: &NetDevice,
    ptr: UserPtr<EthtoolLinkSettings>,
) -> Result<i64, KernelError> {
    let info = dev.ethtool_info();
    if !info.has_link_settings {
        return Err(KernelError::OperationNotSupported);
    }
    let req = ptr.read()?;
    let nwords = link_mode::NWORDS as i8;

    if req.link_mode_masks_nwords != nwords {
        let mut reply = EthtoolLinkSettings::zeroed();
        reply.cmd = ETHTOOL_GLINKSETTINGS;
        reply.link_mode_masks_nwords = -nwords;
        ptr.write(&reply)?;
        return Ok(0);
    }

    let mut reply = EthtoolLinkSettings::zeroed();
    reply.cmd = ETHTOOL_GLINKSETTINGS;
    reply.speed = info.speed;
    reply.duplex = info.duplex;
    reply.port = info.port;
    reply.autoneg = info.autoneg;
    reply.link_mode_masks_nwords = nwords;
    reply.transceiver = XCVR_INTERNAL;
    ptr.write(&reply)?;

    let mut masks = [0u32; 3 * link_mode::NWORDS];
    masks[0] = info.supported;
    masks[link_mode::NWORDS] = info.advertising;
    ptr.tail::<u32>()?.write_slice(&masks)?;
    Ok(0)
}

/// `ETHTOOL_SSET` (Linux `ethtool_set_settings`)
fn set_settings(
    rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    ptr: UserPtr<EthtoolCmd>,
) -> Result<i64, KernelError> {
    let c = ptr.read()?;
    if !dev.ethtool_info().set.link {
        return Err(KernelError::OperationNotSupported);
    }
    // Linux convert_legacy_settings_to_link_ksettings
    if c.maxtxpkt | c.maxrxpkt != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let speed = u32::from(c.speed_hi) << 16 | u32::from(c.speed);
    let plain = c.port == PORT_OTHER
        && c.phy_address | c.autoneg | c.mdio_support | c.eth_tp_mdix | c.eth_tp_mdix_ctrl == 0
        && c.supported | c.lp_advertising == 0;
    set_link(rtnl, net, dev, speed, c.duplex, plain)
}

/// `ETHTOOL_SLINKSETTINGS` (Linux `ethtool_set_link_ksettings`)
fn set_link_ksettings(
    rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    ptr: UserPtr<EthtoolLinkSettings>,
) -> Result<i64, KernelError> {
    const N: usize = link_mode::NWORDS;
    if !dev.ethtool_info().set.link {
        return Err(KernelError::OperationNotSupported);
    }
    let s = ptr.read()?;
    if s.link_mode_masks_nwords != N as i8 {
        return Err(KernelError::InvalidArgument);
    }
    // supported, advertising, lp_advertising
    let tail = ptr.tail::<u32>()?;
    let mut masks = [0u32; 3 * N];
    for (i, m) in masks.iter_mut().enumerate() {
        *m = tail.offset(i).ok_or(KernelError::BadAddress)?.read()?;
    }
    if s.master_slave_cfg | s.master_slave_state != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let zero = s.phy_address
        | s.autoneg
        | s.mdio_support
        | s.eth_tp_mdix
        | s.eth_tp_mdix_ctrl
        | s.transceiver
        | s.rate_matching;
    let plain = s.port == PORT_OTHER
        && zero == 0
        && s.reserved == [0; 7]
        && masks[..N].iter().chain(&masks[2 * N..]).all(|m| *m == 0);
    set_link(rtnl, net, dev, s.speed, s.duplex, plain)
}

fn set_link(
    rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    speed: u32,
    duplex: u8,
    plain: bool,
) -> Result<i64, KernelError> {
    set::link(rtnl, dev, speed, duplex, plain)?;
    netlink::notify(rtnl, net, dev, Ntf::Linkinfo);
    netlink::notify(rtnl, net, dev, Ntf::Linkmodes);
    Ok(0)
}

/// `ETHTOOL_SRINGPARAM` (Linux `ethtool_set_ringparam`)
fn set_ringparam(
    rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    ptr: UserPtr<EthtoolRingParam>,
) -> Result<i64, KernelError> {
    let info = dev.ethtool_info();
    let Some(mut ring) = info.ring.filter(|_| info.set.ring) else {
        return Err(KernelError::OperationNotSupported);
    };
    let r = ptr.read()?;
    ring.rx_pending = r.rx_pending;
    ring.tx_pending = r.tx_pending;
    // No device has mini or jumbo rings
    if set::bad_ring(&ring).is_some() || r.rx_mini_pending | r.rx_jumbo_pending != 0 {
        return Err(KernelError::InvalidArgument);
    }
    dev.ethtool_set(rtnl, &EthtoolSet::Ring(ring))?;
    netlink::notify(rtnl, net, dev, Ntf::Rings);
    Ok(0)
}

/// `ETHTOOL_SCHANNELS` (Linux `ethtool_set_channels`)
fn set_channels(
    rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    ptr: UserPtr<EthtoolChannels>,
) -> Result<i64, KernelError> {
    let info = dev.ethtool_info();
    let Some(old) = info.channels.filter(|_| info.set.channels) else {
        return Err(KernelError::OperationNotSupported);
    };
    let c = ptr.read()?;
    let new = super::EthtoolChannels {
        rx_count: c.rx_count,
        tx_count: c.tx_count,
        other_count: c.other_count,
        combined_count: c.combined_count,
        ..old
    };
    if new == old {
        return Ok(0);
    }
    if set::too_many(&new).or(set::too_few(&new)).is_some() {
        return Err(KernelError::InvalidArgument);
    }
    dev.ethtool_set(rtnl, &EthtoolSet::Channels(new))?;
    netlink::notify(rtnl, net, dev, Ntf::Channels);
    Ok(0)
}

/// `ETHTOOL_GRINGPARAM` (`struct ethtool_ringparam`)
fn build_ringparam(dev: &NetDevice) -> Result<EthtoolRingParam, KernelError> {
    let ring = dev
        .ethtool_info()
        .ring
        .ok_or(KernelError::OperationNotSupported)?;
    let mut out = EthtoolRingParam::zeroed();
    out.cmd = ETHTOOL_GRINGPARAM;
    out.rx_max_pending = ring.rx_max_pending;
    out.tx_max_pending = ring.tx_max_pending;
    out.rx_pending = ring.rx_pending;
    out.tx_pending = ring.tx_pending;
    Ok(out)
}

/// `ETHTOOL_GCHANNELS` (`struct ethtool_channels`)
fn build_channels(dev: &NetDevice) -> Result<EthtoolChannels, KernelError> {
    let ch = dev
        .ethtool_info()
        .channels
        .ok_or(KernelError::OperationNotSupported)?;
    Ok(EthtoolChannels {
        cmd: ETHTOOL_GCHANNELS,
        max_rx: ch.max_rx,
        max_tx: ch.max_tx,
        max_other: ch.max_other,
        max_combined: ch.max_combined,
        rx_count: ch.rx_count,
        tx_count: ch.tx_count,
        other_count: ch.other_count,
        combined_count: ch.combined_count,
    })
}

/// `ETHTOOL_GPERMADDR` (`struct ethtool_perm_addr` + trailing address bytes)
fn get_perm_addr(dev: &NetDevice, ptr: UserPtr<EthtoolPermAddr>) -> Result<i64, KernelError> {
    let req = ptr.read()?;
    let mac = dev.perm_mac();
    if (req.size as usize) < mac.len() {
        return Err(KernelError::TooSmall);
    }
    ptr.write(&EthtoolPermAddr {
        cmd: ETHTOOL_GPERMADDR,
        size: mac.len() as u32,
    })?;
    ptr.tail::<u8>()?.write_slice(&mac)?;
    Ok(0)
}

fn sset_count(dev: &NetDevice, sset: u32) -> Option<u32> {
    match sset {
        ETH_SS_STATS => {
            let n = stats_count(dev);
            (n > 0).then_some(n as u32)
        }
        ETH_SS_FEATURES => Some(FEATURE_NAMES.len() as u32),
        ETH_SS_LINK_MODES => Some(LINK_MODE_NAMES.len() as u32),
        _ => None,
    }
}

/// `ETHTOOL_GSSET_INFO` (`struct ethtool_sset_info` + trailing `u32[]`)
fn get_sset_info(dev: &NetDevice, ptr: UserPtr<EthtoolSsetInfo>) -> Result<i64, KernelError> {
    let req = ptr.read()?;
    if req.sset_mask == 0 {
        return Ok(0);
    }

    let mut out_mask = 0u64;
    let mut counts = [0u32; 64];
    let mut ncounts = 0usize;
    for bit in 0..64u32 {
        if req.sset_mask & (1u64 << bit) == 0 {
            continue;
        }
        if let Some(c) = sset_count(dev, bit) {
            out_mask |= 1u64 << bit;
            counts[ncounts] = c;
            ncounts += 1;
        }
    }

    ptr.write(&EthtoolSsetInfo {
        cmd: ETHTOOL_GSSET_INFO,
        reserved: 0,
        sset_mask: out_mask,
    })?;
    ptr.tail::<u32>()?.write_slice(&counts[..ncounts])?;
    Ok(0)
}

/// `ETHTOOL_GSTRINGS` (`struct ethtool_gstrings` + trailing `N * [u8; 32]`)
fn get_strings(dev: &NetDevice, ptr: UserPtr<EthtoolGstrings>) -> Result<i64, KernelError> {
    let req = ptr.read()?;
    let names: &[&str] = match req.string_set {
        ETH_SS_STATS => {
            if stats_count(dev) == 0 {
                return Err(KernelError::OperationNotSupported);
            }
            STAT_NAMES
        }
        ETH_SS_FEATURES => FEATURE_NAMES,
        ETH_SS_LINK_MODES => LINK_MODE_NAMES,
        _ => return Err(KernelError::OperationNotSupported),
    };
    // Linux ethtool_get_strings: if caller passed a non-zero length that does
    // not match the string set size, write back only the header with len = 0
    // so we never write past a smaller userspace buffer.
    if req.len != 0 && req.len as usize != names.len() {
        ptr.write(&EthtoolGstrings {
            cmd: ETHTOOL_GSTRINGS,
            string_set: req.string_set,
            len: 0,
        })?;
        return Ok(0);
    }

    ptr.write(&EthtoolGstrings {
        cmd: ETHTOOL_GSTRINGS,
        string_set: req.string_set,
        len: names.len() as u32,
    })?;
    let tail = ptr.tail::<[u8; ETH_GSTRING_LEN]>()?;
    for (i, name) in names.iter().enumerate() {
        let mut slot = [0u8; ETH_GSTRING_LEN];
        copy_cstr(&mut slot, name);
        tail.offset(i)
            .ok_or(KernelError::BadAddress)?
            .write(&slot)?;
    }
    Ok(0)
}

/// `ETHTOOL_GSTATS` (`struct ethtool_stats` + trailing `u64[]`)
fn get_stats(dev: &NetDevice, ptr: UserPtr<EthtoolStats>) -> Result<i64, KernelError> {
    let req = ptr.read()?;
    let n = stats_count(dev);
    if n == 0 {
        return Err(KernelError::OperationNotSupported);
    }
    if req.n_stats != 0 && req.n_stats as usize != n {
        ptr.write(&EthtoolStats {
            cmd: ETHTOOL_GSTATS,
            n_stats: 0,
        })?;
        return Ok(0);
    }
    let vals = stat_values(dev);
    ptr.write(&EthtoolStats {
        cmd: ETHTOOL_GSTATS,
        n_stats: n as u32,
    })?;
    ptr.tail::<u64>()?.write_slice(&vals[..n])?;
    Ok(0)
}

/// The features a one-feature command is about (Linux
/// ethtool_get_feature_mask); none for GRO and the flags, which hk lacks
fn feature_mask(cmd: u32) -> u64 {
    match cmd {
        ETHTOOL_GTXCSUM | ETHTOOL_STXCSUM => features::HW_CSUM,
        ETHTOOL_GRXCSUM | ETHTOOL_SRXCSUM => features::RXCSUM,
        ETHTOOL_GSG | ETHTOOL_SSG => features::SG,
        ETHTOOL_GTSO | ETHTOOL_STSO => features::TSO | features::TSO_ECN,
        ETHTOOL_GGSO | ETHTOOL_SGSO => features::GSO,
        _ => 0,
    }
}

/// A command that turns one feature on or off (Linux
/// ethtool_set_one_feature)
fn set_feature(
    rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    ptr: UserPtr<EthtoolValue>,
) -> Result<i64, KernelError> {
    let v = ptr.read()?;
    let mask = feature_mask(v.cmd) & dev.features.hw();
    if mask == 0 {
        return Err(KernelError::OperationNotSupported);
    }
    let val = if v.data != 0 { mask } else { 0 };
    ethtool::want_features(rtnl, net, dev, val, mask);
    Ok(0)
}

/// `ETHTOOL_SFLAGS` (Linux `__ethtool_set_flags`): no device has any of
/// these features, so none can be turned on
fn set_flags(ptr: UserPtr<EthtoolValue>) -> Result<i64, KernelError> {
    const ALL_FLAGS: u32 = 1 << 7 | 1 << 8 | 1 << 15 | 1 << 27 | 1 << 28;
    match ptr.read()?.data {
        0 => Ok(0),
        f if f & !ALL_FLAGS != 0 => Err(KernelError::InvalidArgument),
        _ => Err(KernelError::OperationNotSupported),
    }
}

/// `ETHTOOL_SFEATURES`: ETHTOOL_F_* bits for what was not done (Linux
/// `ethtool_set_features`)
fn set_features(
    rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    ptr: UserPtr<EthtoolGfeatures>,
) -> Result<i64, KernelError> {
    const UNSUPPORTED: i64 = 1;
    const WISH: i64 = 2;
    const BLOCKS: usize = FEATURE_NAMES.len().div_ceil(32);
    if ptr.read()?.size as usize != BLOCKS {
        return Err(KernelError::InvalidArgument);
    }
    let tail = ptr.tail::<EthtoolSetFeaturesBlock>()?;
    let (mut valid, mut wanted) = (0u64, 0u64);
    for i in 0..BLOCKS {
        let b = tail.offset(i).ok_or(KernelError::BadAddress)?.read()?;
        valid |= u64::from(b.valid) << (32 * i);
        wanted |= u64::from(b.requested) << (32 * i);
    }
    if valid >> FEATURE_NAMES.len() != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let mut r = 0;
    if valid & !dev.features.hw() != 0 {
        valid &= dev.features.hw();
        r |= UNSUPPORTED;
    }
    ethtool::want_features(rtnl, net, dev, wanted, valid);
    if (dev.features.wanted() ^ dev.features()) & valid != 0 {
        r |= WISH;
    }
    Ok(r)
}

/// `ETHTOOL_GFEATURES` (`struct ethtool_gfeatures` + trailing blocks)
fn get_features(dev: &NetDevice, ptr: UserPtr<EthtoolGfeatures>) -> Result<i64, KernelError> {
    let req = ptr.read()?;
    let blocks = FEATURE_NAMES.len().div_ceil(32) as u32;
    let copy_blocks = req.size.min(blocks) as usize;

    ptr.write(&EthtoolGfeatures {
        cmd: ETHTOOL_GFEATURES,
        size: blocks,
    })?;
    let tail = ptr.tail::<EthtoolGetFeaturesBlock>()?;
    for blk in 0..copy_blocks {
        let word = |f: u64| (f >> (32 * blk)) as u32;
        let block = EthtoolGetFeaturesBlock {
            available: word(dev.features.hw()),
            requested: word(dev.features.wanted()),
            active: word(dev.features()),
            never_changed: 0,
        };
        tail.offset(blk)
            .ok_or(KernelError::BadAddress)?
            .write(&block)?;
    }
    Ok(0)
}
