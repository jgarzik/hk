//! `SIOCETHTOOL` ioctl dispatch (Linux net/ethtool/ioctl.c)

use crate::net::NetNamespace;
use crate::net::device::NetDevice;
use crate::net::ethtool::{
    ETH_GSTRING_LEN, ETH_SS_FEATURES, ETH_SS_LINK_MODES, ETH_SS_STATS, FEATURE_NAMES,
    LINK_MODE_NAMES, STAT_NAMES, XCVR_INTERNAL, link_mode, stat_values, stats_count,
};
use crate::net::rtnl;
use crate::uaccess::{copy_from_user, copy_to_user};
use crate::util::error::KernelError;

// Ethtool ioctl command IDs (Linux include/uapi/linux/ethtool.h)
pub const ETHTOOL_GSET: u32 = 0x0000_0001;
pub const ETHTOOL_SSET: u32 = 0x0000_0002;
pub const ETHTOOL_GDRVINFO: u32 = 0x0000_0003;
pub const ETHTOOL_GMSGLVL: u32 = 0x0000_0007;
pub const ETHTOOL_GLINK: u32 = 0x0000_000a;
pub const ETHTOOL_GCOALESCE: u32 = 0x0000_000e;
pub const ETHTOOL_GRINGPARAM: u32 = 0x0000_0010;
pub const ETHTOOL_GPAUSEPARAM: u32 = 0x0000_0012;
pub const ETHTOOL_GRXCSUM: u32 = 0x0000_0014;
pub const ETHTOOL_GTXCSUM: u32 = 0x0000_0016;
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
pub const ETHTOOL_GET_TS_INFO: u32 = 0x0000_0041;
pub const ETHTOOL_GEEE: u32 = 0x0000_0044;
pub const ETHTOOL_GRSSH: u32 = 0x0000_0046;
pub const ETHTOOL_GTUNABLE: u32 = 0x0000_0048;
pub const ETHTOOL_GPHYSTATS: u32 = 0x0000_004a;
pub const ETHTOOL_GLINKSETTINGS: u32 = 0x0000_004c;
pub const ETHTOOL_SLINKSETTINGS: u32 = 0x0000_004d;
pub const ETHTOOL_PHY_GTUNABLE: u32 = 0x0000_004e;
pub const ETHTOOL_GFECPARAM: u32 = 0x0000_0050;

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

fn read_u32(addr: u64) -> Result<u32, KernelError> {
    let mut b = [0u8; 4];
    copy_from_user(&mut b, addr, 4).map_err(|_| KernelError::BadAddress)?;
    Ok(u32::from_ne_bytes(b))
}

fn write_value(useraddr: u64, cmd: u32, data: u32) -> Result<i64, KernelError> {
    let mut buf = [0u8; 8];
    buf[0..4].copy_from_slice(&cmd.to_ne_bytes());
    buf[4..8].copy_from_slice(&data.to_ne_bytes());
    copy_to_user(useraddr, &buf).map_err(|_| KernelError::BadAddress)?;
    Ok(0)
}

/// Entry point for `SIOCETHTOOL` (Linux `dev_ethtool`)
pub fn dev_ethtool(net: &NetNamespace, dev_name: &str, useraddr: u64) -> Result<i64, KernelError> {
    let ethcmd = read_u32(useraddr)?;
    let unpriv = is_unprivileged_cmd(ethcmd);
    let _rtnl = (!unpriv).then(rtnl::lock);
    let dev = net.get_device(dev_name).ok_or(KernelError::NoDevice)?;
    if !unpriv && !crate::task::capable(crate::task::CAP_NET_ADMIN) {
        return Err(KernelError::NotPermitted);
    }

    match ethcmd {
        ETHTOOL_GLINK => write_value(useraddr, ETHTOOL_GLINK, u32::from(dev.carrier_ok())),
        ETHTOOL_GDRVINFO => get_drvinfo(&dev, useraddr),
        ETHTOOL_GSET => get_settings(&dev, useraddr),
        ETHTOOL_GLINKSETTINGS => get_link_ksettings(&dev, useraddr),
        ETHTOOL_GRINGPARAM => get_ringparam(&dev, useraddr),
        ETHTOOL_GCHANNELS => get_channels(&dev, useraddr),
        ETHTOOL_GPERMADDR => get_perm_addr(&dev, useraddr),
        ETHTOOL_GSSET_INFO => get_sset_info(&dev, useraddr),
        ETHTOOL_GSTRINGS => get_strings(&dev, useraddr),
        ETHTOOL_GSTATS => get_stats(&dev, useraddr),
        ETHTOOL_GFEATURES => get_features(&dev, useraddr),
        ETHTOOL_GMSGLVL => {
            if dev.ethtool_info().driver.is_none() {
                return Err(KernelError::OperationNotSupported);
            }
            write_value(useraddr, ETHTOOL_GMSGLVL, 0)
        }
        ETHTOOL_GRXCSUM | ETHTOOL_GTXCSUM | ETHTOOL_GSG | ETHTOOL_GTSO | ETHTOOL_GGSO
        | ETHTOOL_GFLAGS | ETHTOOL_GGRO => write_value(useraddr, ethcmd, 0),
        ETHTOOL_SSET | ETHTOOL_SFEATURES | ETHTOOL_SLINKSETTINGS => {
            Err(KernelError::OperationNotSupported)
        }
        _ => Err(KernelError::OperationNotSupported),
    }
}

/// `ETHTOOL_GDRVINFO` (Linux `ethtool_get_drvinfo`, 196 bytes)
fn get_drvinfo(dev: &NetDevice, useraddr: u64) -> Result<i64, KernelError> {
    let info = dev.ethtool_info();
    // Linux ethtool_get_drvinfo returns EOPNOTSUPP when neither get_drvinfo
    // nor dev->dev.parent is set (e.g. loopback `lo`).
    let driver = info.driver.ok_or(KernelError::OperationNotSupported)?;
    let parent = dev.parent.get();

    let mut out = [0u8; 196];
    out[0..4].copy_from_slice(&ETHTOOL_GDRVINFO.to_ne_bytes());
    copy_cstr(&mut out[4..36], driver);
    copy_cstr(&mut out[36..68], crate::ns::uts::UTS_RELEASE);
    // fw_version [68..100]: empty
    if let Some(p) = parent {
        copy_cstr(&mut out[100..132], p.name());
    }
    // erom_version [132..164], reserved2 [164..176]: empty
    // n_priv_flags [176..180]: 0
    let n_stats = stats_count(dev) as u32;
    out[180..184].copy_from_slice(&n_stats.to_ne_bytes());
    // testinfo_len, eedump_len, regdump_len [184..196]: 0
    copy_to_user(useraddr, &out).map_err(|_| KernelError::BadAddress)?;
    Ok(0)
}

/// `ETHTOOL_GSET` (legacy `struct ethtool_cmd`, 44 bytes)
fn get_settings(dev: &NetDevice, useraddr: u64) -> Result<i64, KernelError> {
    let info = dev.ethtool_info();
    if !info.has_link_settings {
        return Err(KernelError::OperationNotSupported);
    }
    let mut out = [0u8; 44];
    out[0..4].copy_from_slice(&ETHTOOL_GSET.to_ne_bytes());
    out[4..8].copy_from_slice(&info.supported.to_ne_bytes());
    out[8..12].copy_from_slice(&info.advertising.to_ne_bytes());
    out[12..14].copy_from_slice(&((info.speed & 0xffff) as u16).to_ne_bytes());
    out[14] = info.duplex;
    out[15] = info.port;
    out[16] = 0; // phy_address
    out[17] = XCVR_INTERNAL;
    out[18] = info.autoneg;
    out[19] = 0; // mdio_support
    // maxtxpkt [20..24], maxrxpkt [24..28]: 0
    out[28..30].copy_from_slice(&((info.speed >> 16) as u16).to_ne_bytes());
    // eth_tp_mdix [30], eth_tp_mdix_ctrl [31], lp_advertising [32..36], reserved [36..44]: 0
    copy_to_user(useraddr, &out).map_err(|_| KernelError::BadAddress)?;
    Ok(0)
}

/// `ETHTOOL_GLINKSETTINGS` (Linux `ethtool_get_link_ksettings`, 48-byte base + 3*NWORDS*4)
fn get_link_ksettings(dev: &NetDevice, useraddr: u64) -> Result<i64, KernelError> {
    let info = dev.ethtool_info();
    if !info.has_link_settings {
        return Err(KernelError::OperationNotSupported);
    }
    let mut base = [0u8; 48];
    copy_from_user(&mut base, useraddr, 48).map_err(|_| KernelError::BadAddress)?;
    let req_nwords = base[15] as i8;
    let nwords = link_mode::NWORDS as i8;

    if req_nwords != nwords {
        let mut reply = [0u8; 48];
        reply[0..4].copy_from_slice(&ETHTOOL_GLINKSETTINGS.to_ne_bytes());
        reply[15] = (-nwords) as u8;
        copy_to_user(useraddr, &reply).map_err(|_| KernelError::BadAddress)?;
        return Ok(0);
    }

    let mut reply = [0u8; 48 + 3 * link_mode::NWORDS * 4];
    reply[0..4].copy_from_slice(&ETHTOOL_GLINKSETTINGS.to_ne_bytes());
    reply[4..8].copy_from_slice(&info.speed.to_ne_bytes());
    reply[8] = info.duplex;
    reply[9] = info.port;
    reply[10] = 0; // phy_address
    reply[11] = info.autoneg;
    reply[12] = 0; // mdio_support
    reply[13] = 0; // eth_tp_mdix
    reply[14] = 0; // eth_tp_mdix_ctrl
    reply[15] = nwords as u8;
    reply[16] = XCVR_INTERNAL;
    // master_slave_cfg [17], master_slave_state [18], rate_matching [19], reserved[7] [20..48]: 0

    let stride = link_mode::NWORDS * 4;
    // map_supported[0]
    reply[48..52].copy_from_slice(&info.supported.to_ne_bytes());
    // map_advertising[0]
    reply[48 + stride..48 + stride + 4].copy_from_slice(&info.advertising.to_ne_bytes());
    // map_lp_advertising: 0

    copy_to_user(useraddr, &reply).map_err(|_| KernelError::BadAddress)?;
    Ok(0)
}

/// `ETHTOOL_GRINGPARAM` (`struct ethtool_ringparam`, 36 bytes)
fn get_ringparam(dev: &NetDevice, useraddr: u64) -> Result<i64, KernelError> {
    let ring = dev
        .ethtool_info()
        .ring
        .ok_or(KernelError::OperationNotSupported)?;
    let mut out = [0u8; 36];
    out[0..4].copy_from_slice(&ETHTOOL_GRINGPARAM.to_ne_bytes());
    out[4..8].copy_from_slice(&ring.rx_max_pending.to_ne_bytes());
    out[16..20].copy_from_slice(&ring.tx_max_pending.to_ne_bytes());
    out[20..24].copy_from_slice(&ring.rx_pending.to_ne_bytes());
    out[32..36].copy_from_slice(&ring.tx_pending.to_ne_bytes());
    copy_to_user(useraddr, &out).map_err(|_| KernelError::BadAddress)?;
    Ok(0)
}

/// `ETHTOOL_GCHANNELS` (`struct ethtool_channels`, 36 bytes)
fn get_channels(dev: &NetDevice, useraddr: u64) -> Result<i64, KernelError> {
    let ch = dev
        .ethtool_info()
        .channels
        .ok_or(KernelError::OperationNotSupported)?;
    let mut out = [0u8; 36];
    out[0..4].copy_from_slice(&ETHTOOL_GCHANNELS.to_ne_bytes());
    out[4..8].copy_from_slice(&ch.max_rx.to_ne_bytes());
    out[8..12].copy_from_slice(&ch.max_tx.to_ne_bytes());
    out[12..16].copy_from_slice(&ch.max_other.to_ne_bytes());
    out[16..20].copy_from_slice(&ch.max_combined.to_ne_bytes());
    out[20..24].copy_from_slice(&ch.rx_count.to_ne_bytes());
    out[24..28].copy_from_slice(&ch.tx_count.to_ne_bytes());
    out[28..32].copy_from_slice(&ch.other_count.to_ne_bytes());
    out[32..36].copy_from_slice(&ch.combined_count.to_ne_bytes());
    copy_to_user(useraddr, &out).map_err(|_| KernelError::BadAddress)?;
    Ok(0)
}

/// `ETHTOOL_GPERMADDR` (`struct ethtool_perm_addr`, 8-byte header + addr)
fn get_perm_addr(dev: &NetDevice, useraddr: u64) -> Result<i64, KernelError> {
    let mut hdr = [0u8; 8];
    copy_from_user(&mut hdr, useraddr, 8).map_err(|_| KernelError::BadAddress)?;
    let cap = u32::from_ne_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    let mac = dev.mac();
    if (cap as usize) < mac.len() {
        return Err(KernelError::ArgListTooLong);
    }
    let mut out = [0u8; 14];
    out[0..4].copy_from_slice(&ETHTOOL_GPERMADDR.to_ne_bytes());
    out[4..8].copy_from_slice(&(mac.len() as u32).to_ne_bytes());
    out[8..14].copy_from_slice(&mac);
    copy_to_user(useraddr, &out).map_err(|_| KernelError::BadAddress)?;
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

/// `ETHTOOL_GSSET_INFO` (`struct ethtool_sset_info`, 16-byte header + u32[])
fn get_sset_info(dev: &NetDevice, useraddr: u64) -> Result<i64, KernelError> {
    let mut hdr = [0u8; 16];
    copy_from_user(&mut hdr, useraddr, 16).map_err(|_| KernelError::BadAddress)?;
    let req_mask = u64::from_ne_bytes(hdr[8..16].try_into().unwrap());
    if req_mask == 0 {
        return Ok(0);
    }

    let mut out_mask = 0u64;
    let mut counts = [0u32; 64];
    let mut ncounts = 0usize;
    for bit in 0..64u32 {
        if req_mask & (1u64 << bit) == 0 {
            continue;
        }
        if let Some(c) = sset_count(dev, bit) {
            out_mask |= 1u64 << bit;
            counts[ncounts] = c;
            ncounts += 1;
        }
    }

    let mut out = [0u8; 16 + 64 * 4];
    out[0..4].copy_from_slice(&ETHTOOL_GSSET_INFO.to_ne_bytes());
    // reserved [4..8]: 0
    out[8..16].copy_from_slice(&out_mask.to_ne_bytes());
    for (i, &c) in counts[..ncounts].iter().enumerate() {
        let off = 16 + i * 4;
        out[off..off + 4].copy_from_slice(&c.to_ne_bytes());
    }
    copy_to_user(useraddr, &out[..16 + ncounts * 4]).map_err(|_| KernelError::BadAddress)?;
    Ok(0)
}

/// `ETHTOOL_GSTRINGS` (`struct ethtool_gstrings`, 12-byte header + N * 32B)
fn get_strings(dev: &NetDevice, useraddr: u64) -> Result<i64, KernelError> {
    let mut hdr = [0u8; 12];
    copy_from_user(&mut hdr, useraddr, 12).map_err(|_| KernelError::BadAddress)?;
    let sset = u32::from_ne_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    let req_len = u32::from_ne_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    let names: &[&str] = match sset {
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
    if req_len != 0 && req_len as usize != names.len() {
        let mut reply = [0u8; 12];
        reply[0..4].copy_from_slice(&ETHTOOL_GSTRINGS.to_ne_bytes());
        reply[4..8].copy_from_slice(&sset.to_ne_bytes());
        copy_to_user(useraddr, &reply).map_err(|_| KernelError::BadAddress)?;
        return Ok(0);
    }
    let mut out = crate::util::kmem::try_vec(12 + names.len() * ETH_GSTRING_LEN, 0u8)?;
    out[0..4].copy_from_slice(&ETHTOOL_GSTRINGS.to_ne_bytes());
    out[4..8].copy_from_slice(&sset.to_ne_bytes());
    out[8..12].copy_from_slice(&(names.len() as u32).to_ne_bytes());
    for (i, name) in names.iter().enumerate() {
        let off = 12 + i * ETH_GSTRING_LEN;
        copy_cstr(&mut out[off..off + ETH_GSTRING_LEN], name);
    }
    copy_to_user(useraddr, &out).map_err(|_| KernelError::BadAddress)?;
    Ok(0)
}

/// `ETHTOOL_GSTATS` (`struct ethtool_stats`, 8-byte header + n_stats * u64)
fn get_stats(dev: &NetDevice, useraddr: u64) -> Result<i64, KernelError> {
    let mut hdr = [0u8; 8];
    copy_from_user(&mut hdr, useraddr, 8).map_err(|_| KernelError::BadAddress)?;
    let req_n = u32::from_ne_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    let n = stats_count(dev);
    if n == 0 {
        return Err(KernelError::OperationNotSupported);
    }
    if req_n != 0 && req_n as usize != n {
        let mut reply = [0u8; 8];
        reply[0..4].copy_from_slice(&ETHTOOL_GSTATS.to_ne_bytes());
        copy_to_user(useraddr, &reply).map_err(|_| KernelError::BadAddress)?;
        return Ok(0);
    }
    let vals = stat_values(dev);
    let mut out = [0u8; 8 + 8 * 8];
    out[0..4].copy_from_slice(&ETHTOOL_GSTATS.to_ne_bytes());
    out[4..8].copy_from_slice(&(n as u32).to_ne_bytes());
    for (i, v) in vals.iter().enumerate() {
        let off = 8 + i * 8;
        out[off..off + 8].copy_from_slice(&v.to_ne_bytes());
    }
    copy_to_user(useraddr, &out).map_err(|_| KernelError::BadAddress)?;
    Ok(0)
}

/// `ETHTOOL_GFEATURES` (`struct ethtool_gfeatures`, 8-byte header + blocks * 16B)
fn get_features(_dev: &NetDevice, useraddr: u64) -> Result<i64, KernelError> {
    let mut hdr = [0u8; 8];
    copy_from_user(&mut hdr, useraddr, 8).map_err(|_| KernelError::BadAddress)?;
    let req_size = u32::from_ne_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    let blocks = FEATURE_NAMES.len().div_ceil(32) as u32;
    let copy_blocks = req_size.min(blocks) as usize;
    let mut out = crate::util::kmem::try_vec(8 + copy_blocks * 16, 0u8)?;
    out[0..4].copy_from_slice(&ETHTOOL_GFEATURES.to_ne_bytes());
    out[4..8].copy_from_slice(&blocks.to_ne_bytes());
    // Feature block: available=0, requested=0, active=0, never_changed=mask
    for blk in 0..copy_blocks {
        let rem = FEATURE_NAMES.len().saturating_sub(blk * 32);
        let mask: u32 = if rem >= 32 {
            u32::MAX
        } else if rem == 0 {
            0
        } else {
            (1u32 << rem) - 1
        };
        let off = 8 + blk * 16 + 12;
        out[off..off + 4].copy_from_slice(&mask.to_ne_bytes());
    }
    copy_to_user(useraddr, &out).map_err(|_| KernelError::BadAddress)?;
    Ok(0)
}
