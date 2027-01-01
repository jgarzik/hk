//! Mount option and `host:/export` source parser for `nfs.ko`.

use alloc::string::String;
use alloc::vec::Vec;

use hk_mod::err::{EINVAL, ModResult};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NfsAddr {
    V4([u8; 4]),
    V6([u8; 16]),
}

#[derive(Clone, Debug)]
pub struct NfsMountOpts {
    pub addr: NfsAddr,
    pub port: u16,
    pub minorversion: u32,
    pub export_comps: Vec<String>,
    pub raw_addr: String,
}

/// Parse an IPv4 dotted-quad string.
pub fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut count = 0usize;
    for part in s.split('.') {
        if count >= 4 || part.is_empty() {
            return None;
        }
        let v: u8 = part.parse().ok()?;
        out[count] = v;
        count += 1;
    }
    (count == 4).then_some(out)
}

/// Parse an IPv6 literal string (supporting `::` compression and optional brackets).
pub fn parse_ipv6(s: &str) -> Option<[u8; 16]> {
    let s = s.strip_prefix('[').unwrap_or(s);
    let s = s.strip_suffix(']').unwrap_or(s);
    let mut out = [0u8; 16];
    let mut left = Vec::new();
    let mut right = Vec::new();
    let has_double = if let Some((l, r)) = s.split_once("::") {
        if r.contains("::") {
            return None;
        }
        if !l.is_empty() {
            for p in l.split(':') {
                left.push(u16::from_str_radix(p, 16).ok()?);
            }
        }
        if !r.is_empty() {
            for p in r.split(':') {
                right.push(u16::from_str_radix(p, 16).ok()?);
            }
        }
        true
    } else {
        for p in s.split(':') {
            left.push(u16::from_str_radix(p, 16).ok()?);
        }
        false
    };

    if has_double {
        if left.len() + right.len() > 7 {
            return None;
        }
        let zeros = 8 - left.len() - right.len();
        let mut idx = 0usize;
        for g in left {
            out[idx * 2..idx * 2 + 2].copy_from_slice(&g.to_be_bytes());
            idx += 1;
        }
        idx += zeros;
        for g in right {
            out[idx * 2..idx * 2 + 2].copy_from_slice(&g.to_be_bytes());
            idx += 1;
        }
    } else {
        if left.len() != 8 {
            return None;
        }
        for (idx, g) in left.into_iter().enumerate() {
            out[idx * 2..idx * 2 + 2].copy_from_slice(&g.to_be_bytes());
        }
    }
    Some(out)
}

fn parse_addr(s: &str) -> Option<NfsAddr> {
    if let Some(v4) = parse_ipv4(s) {
        Some(NfsAddr::V4(v4))
    } else {
        parse_ipv6(s).map(NfsAddr::V6)
    }
}

/// Split NFS mount `source` (`host:/export` or `[ipv6]:/export`) into `(host, export_path)`.
fn split_source(src: &str) -> Option<(&str, &str)> {
    if let Some(rest) = src.strip_prefix('[') {
        let (host, after) = rest.split_once("]:")?;
        Some((host, after))
    } else {
        src.split_once(':')
    }
}

/// Parse NFS mount `source` and comma-separated `opts` string.
pub fn parse_mount_opts(source: &[u8], opts: &[u8]) -> ModResult<NfsMountOpts> {
    let src_str = core::str::from_utf8(source).map_err(|_| EINVAL)?;
    let opts_str = core::str::from_utf8(opts).map_err(|_| EINVAL)?;

    let (src_host, export_path) = split_source(src_str).unwrap_or(("", "/"));
    let mut addr_str: Option<&str> = None;
    let mut port: u16 = 2049;
    let mut minorversion: u32 = 1;

    for tok in opts_str.split(',').filter(|s| !s.is_empty()) {
        if let Some((k, v)) = tok.split_once('=') {
            match k {
                "addr" => addr_str = Some(v),
                "port" => {
                    port = v.parse::<u16>().map_err(|_| EINVAL)?;
                    if port == 0 {
                        return Err(EINVAL);
                    }
                }
                "vers" | "nfsvers" => match v {
                    "4" | "4.0" | "4.1" => minorversion = 1,
                    "4.2" => minorversion = 2,
                    _ => return Err(EINVAL),
                },
                "minorversion" => {
                    minorversion = v.parse::<u32>().map_err(|_| EINVAL)?;
                    if minorversion == 0 {
                        minorversion = 1;
                    }
                }
                "proto" if v != "tcp" && v != "tcp6" => return Err(EINVAL),
                _ => {}
            }
        }
    }

    let chosen_addr = addr_str.unwrap_or(src_host);
    let addr = parse_addr(chosen_addr).ok_or(EINVAL)?;
    let export_comps: Vec<String> = export_path
        .split('/')
        .filter(|c| !c.is_empty())
        .map(String::from)
        .collect();

    Ok(NfsMountOpts {
        addr,
        port,
        minorversion,
        export_comps,
        raw_addr: String::from(chosen_addr),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_v4_and_v6_mount_options() {
        let m = parse_mount_opts(
            b"10.0.2.100:/srv/export",
            b"vers=4.1,proto=tcp,port=2049,nolock,addr=10.0.2.100",
        )
        .unwrap();
        assert_eq!(m.addr, NfsAddr::V4([10, 0, 2, 100]));
        assert_eq!(m.port, 2049);
        assert_eq!(m.minorversion, 1);
        assert_eq!(m.export_comps, ["srv", "export"]);

        let m6 = parse_mount_opts(b"[fd00::1]:/", b"vers=4.2,port=2050").unwrap();
        assert_eq!(
            m6.addr,
            NfsAddr::V6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        );
        assert_eq!(m6.port, 2050);
        assert_eq!(m6.minorversion, 2);
        assert!(m6.export_comps.is_empty());
    }
}
