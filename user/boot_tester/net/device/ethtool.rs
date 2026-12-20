//! SIOCETHTOOL, SIOC[GS]IFTXQLEN, and /proc/net/fib_trie (hk and Linux)

use hk_syscall::{
    AF_INET, Deep, IfReq, Out, SIOCGIFFLAGS, SIOCGIFNAME, SOCK_DGRAM, cmds, sys_close, sys_ioctl,
    sys_ioctl_deep, sys_socket,
};

use crate::harness::T;
use crate::helpers::{host_mode, println, read_file};
use crate::net::device::vdev::{create_dummy_req, create_veth_req, get_link_by_name};
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::{
    IFLA_ADDRESS, IFLA_IFNAME, Nl, RTM_GETLINK, RTM_NEWLINK, Req, each_msg, ifinfo, rxbuf,
};

// SAFETY: numbers and arguments as in Linux include/uapi/linux/sockios.h
cmds! {
    unsafe Ioctl {
        SIOCGIFTXQLEN = 0x8942 => Out<[u8; 40]>;
        SIOCSIFTXQLEN = 0x8943 => Out<[u8; 40]>;
        SIOCETHTOOL = 0x8946 => Deep<IfReq>;
    }
}

const IFF_LOOPBACK: u16 = 0x8;
const IFLA_PERM_ADDRESS: u16 = 54;

const ETHTOOL_GDRVINFO: u32 = 0x0000_0003;
const ETHTOOL_GLINK: u32 = 0x0000_000a;
const ETHTOOL_GRINGPARAM: u32 = 0x0000_0010;
const ETHTOOL_GRXCSUM: u32 = 0x0000_0014;
const ETHTOOL_GTXCSUM: u32 = 0x0000_0016;
const ETHTOOL_GSG: u32 = 0x0000_0018;
const ETHTOOL_GTSO: u32 = 0x0000_001e;
const ETHTOOL_GGSO: u32 = 0x0000_0023;
const ETHTOOL_GSTRINGS: u32 = 0x0000_001b;
const ETHTOOL_GPERMADDR: u32 = 0x0000_0020;
const ETHTOOL_GSSET_INFO: u32 = 0x0000_0037;
const ETHTOOL_GFEATURES: u32 = 0x0000_003a;
const ETHTOOL_GLINKSETTINGS: u32 = 0x0000_004c;

const ETH_SS_FEATURES: u32 = 4;

const ENODEV: i64 = -19;
const EINVAL: i64 = -22;
const ERANGE: i64 = -34;
const EOPNOTSUPP: i64 = -95;

fn ifr_with_name(name: &[u8]) -> [u8; 40] {
    let mut ifr = [0u8; 40];
    let n = name.len().min(15);
    ifr[..n].copy_from_slice(&name[..n]);
    ifr
}

fn eth_ioctl(fd: i32, name: &[u8], data: &mut [u8]) -> i64 {
    let mut ifr = ifr_with_name(name);
    let ptr = data.as_mut_ptr() as u64;
    ifr[16..24].copy_from_slice(&ptr.to_ne_bytes());
    // SAFETY: `data` is as long as its ethtool command says
    unsafe { sys_ioctl_deep(fd, SIOCETHTOOL, &mut ifr) }
}

fn find_ether(fd: i32) -> ([u8; 16], usize) {
    for idx in 1..16i32 {
        let mut ifr = [0u8; 40];
        ifr[16..20].copy_from_slice(&idx.to_ne_bytes());
        if sys_ioctl(fd, SIOCGIFNAME, &mut ifr) != 0 {
            continue;
        }
        let len = ifr[..16].iter().position(|&b| b == 0).unwrap_or(16);
        let mut fl = ifr_with_name(&ifr[..len]);
        if sys_ioctl(fd, SIOCGIFFLAGS, &mut fl) != 0 {
            continue;
        }
        let flags = u16::from_ne_bytes([fl[16], fl[17]]);
        if flags & IFF_LOOPBACK == 0 {
            let mut out = [0u8; 16];
            out[..len].copy_from_slice(&ifr[..len]);
            return (out, len);
        }
    }
    ([0; 16], 0)
}

/// `dev` has the feature that the kernel calls `name`
fn active(fd: i32, dev: &[u8], name: &[u8]) -> bool {
    const MAX: usize = 128;
    let mut sset = [0u8; 20];
    sset[0..4].copy_from_slice(&ETHTOOL_GSSET_INFO.to_ne_bytes());
    sset[8..16].copy_from_slice(&(1u64 << ETH_SS_FEATURES).to_ne_bytes());
    if eth_ioctl(fd, dev, &mut sset) != 0 {
        return false;
    }
    let n = u32::from_ne_bytes([sset[16], sset[17], sset[18], sset[19]]) as usize;
    if n == 0 || n > MAX {
        return false;
    }
    let mut gs = [0u8; 12 + MAX * 32];
    gs[0..4].copy_from_slice(&ETHTOOL_GSTRINGS.to_ne_bytes());
    gs[4..8].copy_from_slice(&ETH_SS_FEATURES.to_ne_bytes());
    gs[8..12].copy_from_slice(&(n as u32).to_ne_bytes());
    // struct ethtool_get_features_block: available, requested, active,
    // never_changed
    let mut gf = [0u8; 8 + 16 * MAX / 32];
    gf[0..4].copy_from_slice(&ETHTOOL_GFEATURES.to_ne_bytes());
    gf[4..8].copy_from_slice(&((MAX / 32) as u32).to_ne_bytes());
    if eth_ioctl(fd, dev, &mut gs) != 0 || eth_ioctl(fd, dev, &mut gf) != 0 {
        return false;
    }
    let bit = gs[12..]
        .chunks(32)
        .take(n)
        .position(|s| s.starts_with(name) && s.get(name.len()) == Some(&0));
    bit.is_some_and(|b| gf[8 + b / 32 * 16 + 8 + b % 32 / 8] >> (b % 8) & 1 != 0)
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// ETHTOOL_GPERMADDR of `dev` with room for `size` bytes
fn perm_addr(fd: i32, dev: &[u8], size: u32) -> (i64, [u8; 6]) {
    let mut b = [0u8; 40];
    b[..4].copy_from_slice(&ETHTOOL_GPERMADDR.to_ne_bytes());
    b[4..8].copy_from_slice(&size.to_ne_bytes());
    // What is not written shows
    b[8..].fill(0xee);
    let r = eth_ioctl(fd, dev, &mut b);
    (r, core::array::from_fn(|i| b[8 + i]))
}

/// The 6-byte attribute `ty` of the link `dev`, if it has one
fn link_mac(nl: &mut Nl, dev: &[u8], ty: u16) -> Option<[u8; 6]> {
    let mut r = Req::new(RTM_GETLINK, 0, &ifinfo(0, 0, 0));
    r.attr(IFLA_IFNAME, dev);
    let seq = nl.send(&mut r);
    let buf = &mut *rxbuf();
    let n = nl.recv(buf, 0).max(0) as usize;
    let mut v = None;
    each_msg(&buf[..n], &mut |m| {
        if m.seq == seq && m.ty == RTM_NEWLINK {
            v = m.attr(16, ty).and_then(|a| a.try_into().ok());
        }
    });
    v
}

/// Only an address the hardware has is permanent, not one made up or
/// given, and zeroes stand for none
fn test_perm_addr(name: &'static [u8]) -> bool {
    const ETOOSMALL: i64 = -525;
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return false;
    };
    let fd = sys_socket(AF_INET, SOCK_DGRAM, 0) as i32;
    t.eq(b"dummy", create_dummy_req(&mut nl, b"pa0\0"), 0);
    t.eq(
        b"veth",
        create_veth_req(&mut nl, b"pa1\0", b"pa2\0", None),
        0,
    );
    for dev in [b"pa0\0", b"pa1\0", b"pa2\0"] {
        let mac = get_link_by_name(&mut nl, dev).map_or([0; 6], |q| q.mac);
        t.ok(b"has an address", mac != [0; 6], 0);
        let (r, perm) = perm_addr(fd, &dev[..3], 32);
        t.eq(b"GPERMADDR", r, 0);
        t.ok(b"zeroes", perm == [0; 6], i64::from(perm[0]));
        let a = link_mac(&mut nl, dev, IFLA_PERM_ADDRESS);
        t.ok(b"no IFLA_PERM_ADDRESS", a.is_none(), 0);
    }
    t.eq(b"too small", perm_addr(fd, b"pa0", 5).0, ETOOSMALL);
    sys_close(fd as u64);
    !t.failed()
}

/// The address of the Ethernet device `dev` is its own
fn test_eth_perm(t: &mut T, fd: i32, dev: &[u8]) {
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return;
    };
    let mac = link_mac(&mut nl, dev, IFLA_ADDRESS);
    let (r, perm) = perm_addr(fd, dev, 32);
    t.ok(b"eth_gpermaddr", r == 0 && mac == Some(perm), r);
    let a = link_mac(&mut nl, dev, IFLA_PERM_ADDRESS);
    t.ok(b"eth_perm_attr", a == Some(perm), 0);
    sys_close(nl.fd as u64);
}

pub fn run_tests() {
    println(b"=== Ethtool & FIB Trie Tests ===");
    in_netns(b"NET_PERM_ADDR", test_perm_addr);
    let mut t = T::new(b"NET_ETHTOOL");
    let fd = sys_socket(AF_INET, SOCK_DGRAM, 0) as i32;
    if fd < 0 {
        t.ok(b"socket", false, i64::from(fd));
        t.done();
        return;
    }

    // 1. Loopback: GLINK == 1, GPERMADDR size == 6, GDRVINFO & GLINKSETTINGS == EOPNOTSUPP
    let mut val = [0u8; 8];
    val[0..4].copy_from_slice(&ETHTOOL_GLINK.to_ne_bytes());
    let r = eth_ioctl(fd, b"lo", &mut val);
    let link = u32::from_ne_bytes([val[4], val[5], val[6], val[7]]);
    t.ok(b"lo_glink", r == 0 && link == 1, r);

    let mut perm = [0u8; 40];
    perm[0..4].copy_from_slice(&ETHTOOL_GPERMADDR.to_ne_bytes());
    perm[4..8].copy_from_slice(&32u32.to_ne_bytes());
    let r = eth_ioctl(fd, b"lo", &mut perm);
    let psz = u32::from_ne_bytes([perm[4], perm[5], perm[6], perm[7]]);
    t.ok(b"lo_gpermaddr", r == 0 && psz == 6, r);

    let mut drv = [0u8; 196];
    drv[0..4].copy_from_slice(&ETHTOOL_GDRVINFO.to_ne_bytes());
    t.eq(
        b"lo_gdrvinfo_eopnotsupp",
        eth_ioctl(fd, b"lo", &mut drv),
        EOPNOTSUPP,
    );

    let mut ks = [0u8; 48];
    ks[0..4].copy_from_slice(&ETHTOOL_GLINKSETTINGS.to_ne_bytes());
    t.eq(
        b"lo_glinksettings_eopnotsupp",
        eth_ioctl(fd, b"lo", &mut ks),
        EOPNOTSUPP,
    );

    // What lo can do: ask one by one, then as a set of named bits
    for (name, cmd) in [
        (&b"lo_grxcsum"[..], ETHTOOL_GRXCSUM),
        (b"lo_gtxcsum", ETHTOOL_GTXCSUM),
        (b"lo_gsg", ETHTOOL_GSG),
        (b"lo_gtso", ETHTOOL_GTSO),
        (b"lo_ggso", ETHTOOL_GGSO),
    ] {
        let mut v = [0u8; 8];
        v[0..4].copy_from_slice(&cmd.to_ne_bytes());
        let r = eth_ioctl(fd, b"lo", &mut v);
        t.ok(name, r == 0 && v[4..] == 1u32.to_ne_bytes(), r);
    }
    for (name, feature) in [
        (&b"lo_feat_sg"[..], &b"tx-scatter-gather"[..]),
        (b"lo_feat_csum", b"tx-checksum-ip-generic"),
        (b"lo_feat_rxcsum", b"rx-checksum"),
        (b"lo_feat_tso", b"tx-tcp-segmentation"),
        (b"lo_feat_uso", b"tx-udp-segmentation"),
        (b"lo_feat_gso", b"tx-generic-segmentation"),
    ] {
        t.ok(name, active(fd, b"lo", feature), 0);
    }

    // Nonexistent device -> ENODEV
    val[0..4].copy_from_slice(&ETHTOOL_GLINK.to_ne_bytes());
    t.eq(
        b"nonexistent_enodev",
        eth_ioctl(fd, b"no_such_nic0", &mut val),
        ENODEV,
    );

    // Unknown command -> EOPNOTSUPP
    let mut bad = [0u8; 8];
    bad[0..4].copy_from_slice(&0xffff_fff0u32.to_ne_bytes());
    t.eq(
        b"bad_cmd_eopnotsupp",
        eth_ioctl(fd, b"lo", &mut bad),
        EOPNOTSUPP,
    );

    // 2. Ethernet NIC: GDRVINFO, GLINK, GLINKSETTINGS handshake + read, GRINGPARAM, GFEATURES
    let (eth_buf, eth_len) = find_ether(fd);
    if eth_len > 0 {
        let eth = &eth_buf[..eth_len];
        // With its NUL
        test_eth_perm(&mut t, fd, &eth_buf[..=eth_len]);

        let mut drv = [0u8; 196];
        drv[0..4].copy_from_slice(&ETHTOOL_GDRVINFO.to_ne_bytes());
        let r = eth_ioctl(fd, eth, &mut drv);
        t.ok(b"eth_gdrvinfo", r == 0 && drv[4] != 0, r);

        let mut val = [0u8; 8];
        val[0..4].copy_from_slice(&ETHTOOL_GLINK.to_ne_bytes());
        let r = eth_ioctl(fd, eth, &mut val);
        let l = u32::from_ne_bytes([val[4], val[5], val[6], val[7]]);
        t.ok(b"eth_glink", r == 0 && l <= 1, r);

        // GLINKSETTINGS two-step handshake
        let mut ks_probe = [0u8; 48];
        ks_probe[0..4].copy_from_slice(&ETHTOOL_GLINKSETTINGS.to_ne_bytes());
        let r1 = eth_ioctl(fd, eth, &mut ks_probe);
        let neg = ks_probe[15] as i8;
        t.ok(
            b"eth_glinksettings_probe",
            r1 == 0 && (-16..0).contains(&neg),
            i64::from(neg),
        );
        if r1 == 0 && (-16..0).contains(&neg) {
            let nwords = (-neg) as usize;
            let mut ks_full = [0u8; 48 + 3 * 16 * 4];
            ks_full[0..4].copy_from_slice(&ETHTOOL_GLINKSETTINGS.to_ne_bytes());
            ks_full[15] = nwords as u8;
            let r2 = eth_ioctl(fd, eth, &mut ks_full[..48 + 3 * nwords * 4]);
            t.ok(
                b"eth_glinksettings_read",
                r2 == 0 && ks_full[15] as usize == nwords,
                r2,
            );
        }

        let mut ring = [0u8; 36];
        ring[0..4].copy_from_slice(&ETHTOOL_GRINGPARAM.to_ne_bytes());
        let r = eth_ioctl(fd, eth, &mut ring);
        let rx_max = u32::from_ne_bytes([ring[4], ring[5], ring[6], ring[7]]);
        let tx_max = u32::from_ne_bytes([ring[16], ring[17], ring[18], ring[19]]);
        t.ok(b"eth_gringparam", r == 0 && rx_max > 0 && tx_max > 0, r);

        // GSSET_INFO + GSTRINGS + GFEATURES for ETH_SS_FEATURES
        let mut sset = [0u8; 20];
        sset[0..4].copy_from_slice(&ETHTOOL_GSSET_INFO.to_ne_bytes());
        sset[8..16].copy_from_slice(&(1u64 << ETH_SS_FEATURES).to_ne_bytes());
        let r = eth_ioctl(fd, eth, &mut sset);
        let out_mask = u64::from_ne_bytes(sset[8..16].try_into().unwrap());
        let nfeat = u32::from_ne_bytes([sset[16], sset[17], sset[18], sset[19]]);
        t.ok(
            b"eth_sset_features",
            r == 0 && (out_mask & (1u64 << ETH_SS_FEATURES)) != 0 && nfeat > 0,
            i64::from(nfeat),
        );

        let mut gf = [0u8; 8 + 16];
        gf[0..4].copy_from_slice(&ETHTOOL_GFEATURES.to_ne_bytes());
        gf[4..8].copy_from_slice(&1u32.to_ne_bytes());
        let r = eth_ioctl(fd, eth, &mut gf);
        let blocks = u32::from_ne_bytes([gf[4], gf[5], gf[6], gf[7]]);
        t.ok(b"eth_gfeatures", r == 0 && blocks >= 1, r);

        // GSTRINGS for ETH_SS_FEATURES (only when small enough for stack buf)
        if nfeat > 0 && nfeat <= 128 {
            let mut gs = [0u8; 12 + 128 * 32];
            gs[0..4].copy_from_slice(&ETHTOOL_GSTRINGS.to_ne_bytes());
            gs[4..8].copy_from_slice(&ETH_SS_FEATURES.to_ne_bytes());
            gs[8..12].copy_from_slice(&nfeat.to_ne_bytes());
            let r = eth_ioctl(fd, eth, &mut gs[..12 + (nfeat as usize) * 32]);
            t.ok(b"eth_gstrings_features", r == 0 && gs[12] != 0, r);
        }
    }

    // 3. SIOCGIFTXQLEN / SIOCSIFTXQLEN on lo
    let mut ifr = ifr_with_name(b"lo");
    let r = sys_ioctl(fd, SIOCGIFTXQLEN, &mut ifr);
    let orig_q = i32::from_ne_bytes([ifr[16], ifr[17], ifr[18], ifr[19]]);
    t.ok(b"siocgiftxqlen", r == 0 && orig_q >= 0, r);

    ifr[16..20].copy_from_slice(&512i32.to_ne_bytes());
    t.eq(
        b"siocsiftxqlen_set",
        sys_ioctl(fd, SIOCSIFTXQLEN, &mut ifr),
        0,
    );
    ifr[16..20].fill(0);
    let r = sys_ioctl(fd, SIOCGIFTXQLEN, &mut ifr);
    let new_q = i32::from_ne_bytes([ifr[16], ifr[17], ifr[18], ifr[19]]);
    t.ok(
        b"siocgiftxqlen_verify",
        r == 0 && new_q == 512,
        i64::from(new_q),
    );

    // Negative txqlen -> EINVAL
    ifr[16..20].copy_from_slice(&(-1i32).to_ne_bytes());
    t.eq(
        b"siocsiftxqlen_neg",
        sys_ioctl(fd, SIOCSIFTXQLEN, &mut ifr),
        EINVAL,
    );

    // Above S16_MAX -> ERANGE (a 6.8 kernel takes it)
    ifr[16..20].copy_from_slice(&0x8000i32.to_ne_bytes());
    let r = sys_ioctl(fd, SIOCSIFTXQLEN, &mut ifr);
    t.ok(
        b"siocsiftxqlen_long",
        r == ERANGE || (host_mode() && r == 0),
        r,
    );

    // Restore original txqlen
    ifr[16..20].copy_from_slice(&orig_q.to_ne_bytes());
    let _ = sys_ioctl(fd, SIOCSIFTXQLEN, &mut ifr);

    // 4. /proc/net/fib_trie & /proc/net/fib_triestat
    let mut buf = [0u8; 4096];
    let n = read_file(c"/proc/net/fib_trie", &mut buf);
    t.ok(
        b"proc_net_fib_trie",
        n > 0
            && contains(&buf[..n as usize], b"Main:")
            && contains(&buf[..n as usize], b"127.0.0.1"),
        n,
    );
    let n = read_file(c"/proc/net/fib_triestat", &mut buf);
    t.ok(
        b"proc_net_fib_triestat",
        n > 0 && contains(&buf[..n as usize], b"Main:"),
        n,
    );

    sys_close(fd as u64);
    t.done();
}
