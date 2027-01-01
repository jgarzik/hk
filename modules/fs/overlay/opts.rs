//! OverlayFS mount option parsing (`lowerdir=a:b,upperdir=u,workdir=w,...`).

use alloc::string::String;
use alloc::vec::Vec;

use hk_mod::err::{EINVAL, ENOMEM, ModResult};

/// Parsed OverlayFS mount options.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct OvlOpts {
    /// Ordered lower directories (highest priority first).
    pub lowers: Vec<String>,
    /// Optional upper writable directory.
    pub upper: Option<String>,
    /// Optional work directory (required when `upper` is specified).
    pub work: Option<String>,
    /// Raw `lowerdir=` value for `show_options`.
    pub lower_raw: String,
    /// Use `user.overlay.*` xattr namespace instead of `trusted.overlay.*`.
    pub userxattr: bool,
}

/// Split a colon-separated `lowerdir=` list respecting `\:` and `\\` escapes.
pub fn split_lowers(raw: &str) -> ModResult<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(next) = chars.next() {
                    cur.push(next);
                } else {
                    cur.push('\\');
                }
            }
            ':' => {
                if cur.is_empty() {
                    return Err(EINVAL);
                }
                out.try_reserve(1).map_err(|_| ENOMEM)?;
                out.push(core::mem::take(&mut cur));
            }
            other => cur.push(other),
        }
    }
    if cur.is_empty() {
        return Err(EINVAL);
    }
    out.try_reserve(1).map_err(|_| ENOMEM)?;
    out.push(cur);
    Ok(out)
}

/// Split comma-separated mount options respecting `\,` escapes.
fn split_commas(raw: &str) -> ModResult<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(next) = chars.next() {
                    if next != ',' {
                        cur.push('\\');
                    }
                    cur.push(next);
                } else {
                    cur.push('\\');
                }
            }
            ',' => {
                if !cur.is_empty() {
                    out.try_reserve(1).map_err(|_| ENOMEM)?;
                    out.push(core::mem::take(&mut cur));
                }
            }
            other => cur.push(other),
        }
    }
    if !cur.is_empty() {
        out.try_reserve(1).map_err(|_| ENOMEM)?;
        out.push(cur);
    }
    Ok(out)
}

/// Parse OverlayFS mount options (`opts` bytes from `mount(2)`).
pub fn parse_opts(opts: &[u8]) -> ModResult<OvlOpts> {
    let raw = core::str::from_utf8(opts).map_err(|_| EINVAL)?;
    let mut out = OvlOpts::default();
    for item in split_commas(raw)? {
        if item.is_empty() || hk_mod::fs::sb_flag_word(item.as_bytes()) {
            continue;
        }
        let (key, val) = match item.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (item.as_str(), None),
        };
        match (key, val) {
            ("lowerdir", Some(v)) if !v.is_empty() => {
                out.lowers = split_lowers(v)?;
                out.lower_raw = String::from(v);
            }
            ("lowerdir+", Some(v)) if !v.is_empty() => {
                out.lowers.try_reserve(1).map_err(|_| ENOMEM)?;
                out.lowers.push(String::from(v));
                if !out.lower_raw.is_empty() {
                    out.lower_raw.push(':');
                }
                out.lower_raw.push_str(v);
            }
            ("upperdir", Some(v)) if !v.is_empty() => {
                out.upper = Some(String::from(v));
            }
            ("workdir", Some(v)) if !v.is_empty() => {
                out.work = Some(String::from(v));
            }
            ("userxattr", None) => {
                out.userxattr = true;
            }
            // Recognized Linux overlayfs mount options accepted for compatibility.
            (
                "index" | "metacopy" | "redirect_dir" | "xino" | "nfs_export" | "uuid" | "verity"
                | "datadir+",
                Some(_),
            )
            | ("default_permissions" | "volatile", None) => {}
            _ => return Err(EINVAL),
        }
    }

    if out.lowers.is_empty() {
        return Err(EINVAL);
    }
    if out.upper.is_some() != out.work.is_some() {
        return Err(EINVAL);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn split_lowers_basic_and_escaped() {
        assert_eq!(split_lowers("/a:/b:/c").unwrap(), vec!["/a", "/b", "/c"]);
        assert_eq!(split_lowers(r"/a\:1:/b").unwrap(), vec!["/a:1", "/b"]);
        assert_eq!(split_lowers(""), Err(EINVAL));
        assert_eq!(split_lowers("/a::/b"), Err(EINVAL));
        assert_eq!(split_lowers("/a:"), Err(EINVAL));
    }

    #[test]
    fn parse_opts_validation() {
        // Test parsing without calling kernel `sb_flag_word` by exercising
        // `split_lowers` and `split_commas` directly.
        assert_eq!(
            split_commas("lowerdir=/l1:/l2,upperdir=/u,workdir=/w").unwrap(),
            vec!["lowerdir=/l1:/l2", "upperdir=/u", "workdir=/w"]
        );
        assert_eq!(
            split_commas(r"lowerdir=/l\,1:/l2,userxattr").unwrap(),
            vec!["lowerdir=/l,1:/l2", "userxattr"]
        );
    }
}
