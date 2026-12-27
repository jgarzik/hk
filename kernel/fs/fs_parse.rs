//! Table-driven mount-option parser (Linux `fs/fs_parser.c`).
//!
//! Filesystems declare a static `&[OptSpec]` table describing their accepted
//! mount parameters and call [`fs_parse`] (or [`fs_parse_bytes`] on raw mount
//! data) to split comma-separated `key` / `key=val` tokens, skip generic VFS
//! superblock flag words (`ro`, `rw`, `sync`, ...), parse typed values, and
//! enforce [`UnknownOptPolicy`].

use crate::fs::KernelError;
use crate::fs::superblock::sb_flag_word;
use crate::util::kstrtox::kstrtouint;

/// Expected value kind for a mount option in [`OptSpec`] (Linux `fsparam_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptKind {
    /// Valueless flag (`key`; rejects `key=val`).
    Flag,
    /// Unsigned 32-bit decimal integer (`key=<u32>`).
    U32,
    /// Octal permission mode (`key=<octal>`, masked to `0o7777`).
    OctalMode,
    /// Arbitrary string value (`key=<str>`, Linux `fsparam_string`; rejects bare `key`).
    Str,
}

/// Parsed value delivered to the [`fs_parse`] callback (Linux `struct fs_parse_result`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptVal<'a> {
    /// Valueless flag.
    Flag,
    /// Parsed `u32` decimal integer.
    U32(u32),
    /// Parsed octal mode masked to `0o7777`.
    OctalMode(u16),
    /// Borrowed string value (may be empty for `key=`).
    Str(&'a str),
}

/// Single entry in a filesystem's mount-option table (Linux `struct fs_parameter_spec`).
#[derive(Debug, Clone, Copy)]
pub struct OptSpec {
    /// Option name matched before `=` (or the whole token for [`OptKind::Flag`]).
    pub name: &'static str,
    /// Expected value kind.
    pub kind: OptKind,
}

impl OptSpec {
    /// Valueless flag option (`key`).
    pub const fn flag(name: &'static str) -> Self {
        Self {
            name,
            kind: OptKind::Flag,
        }
    }

    /// Unsigned 32-bit decimal option (`key=<u32>`).
    pub const fn u32(name: &'static str) -> Self {
        Self {
            name,
            kind: OptKind::U32,
        }
    }

    /// Octal permission mode option (`key=<octal>`).
    pub const fn octal_mode(name: &'static str) -> Self {
        Self {
            name,
            kind: OptKind::OctalMode,
        }
    }

    /// String option (`key=<str>`, Linux `fsparam_string`).
    pub const fn string(name: &'static str) -> Self {
        Self {
            name,
            kind: OptKind::Str,
        }
    }
}

/// Policy for tokens not listed in `specs` (and not generic superblock flag
/// words recognized by [`sb_flag_word`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownOptPolicy {
    /// Return `Err(KernelError::InvalidArgument)` on unknown options (Linux default).
    Reject,
    /// Silently ignore unknown options (e.g. `debugfs`).
    Ignore,
}

/// Parse a comma-separated mount option string against `specs` (Linux
/// `vfs_parse_sb_flag` + `fs_parse`).
///
/// Stops at the first embedded NUL if present, skips empty segments and
/// generic superblock flag words (`ro`, `rw`, ...), parses each matched option
/// according to its [`OptKind`], and invokes `on_opt(name, val)`. Returns
/// `Err(KernelError::InvalidArgument)` on malformed values, missing/unexpected
/// `=`, or unknown options under [`UnknownOptPolicy::Reject`].
pub fn fs_parse<'a, F>(
    opts: &'a str,
    specs: &[OptSpec],
    unknown: UnknownOptPolicy,
    mut on_opt: F,
) -> Result<(), KernelError>
where
    F: FnMut(&'a str, OptVal<'a>) -> Result<(), KernelError>,
{
    let opts = opts.split('\0').next().unwrap_or("");
    for token in opts.split(',').filter(|t| !t.is_empty()) {
        if sb_flag_word(token.as_bytes()) {
            continue;
        }
        let (key, val) = match token.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (token, None),
        };
        let Some(spec) = specs.iter().find(|s| s.name == key) else {
            match unknown {
                UnknownOptPolicy::Reject => return Err(KernelError::InvalidArgument),
                UnknownOptPolicy::Ignore => continue,
            }
        };
        let parsed = match (spec.kind, val) {
            (OptKind::Flag, None) => OptVal::Flag,
            (OptKind::Flag, Some(_)) => return Err(KernelError::InvalidArgument),
            (OptKind::U32, Some(v)) => {
                // Linux fs_param_is_u32, base 0
                let n = kstrtouint(v.as_bytes(), 0).map_err(|_| KernelError::InvalidArgument)?;
                OptVal::U32(n)
            }
            (OptKind::OctalMode, Some(v)) => {
                // Linux fsparam_u32oct: fs_param_is_u32, base 8
                let n = kstrtouint(v.as_bytes(), 8).map_err(|_| KernelError::InvalidArgument)?;
                OptVal::OctalMode((n & 0o7777) as u16)
            }
            (OptKind::Str, Some(v)) => OptVal::Str(v),
            (OptKind::U32 | OptKind::OctalMode | OptKind::Str, None) => {
                return Err(KernelError::InvalidArgument);
            }
        };
        on_opt(key, parsed)?;
    }
    Ok(())
}

/// Convenience wrapper around [`fs_parse`] for raw NUL-terminated mount data
/// bytes (`SuperOps::remount`, `FsContext::data`).
pub fn fs_parse_bytes<'a, F>(
    data: &'a [u8],
    specs: &[OptSpec],
    unknown: UnknownOptPolicy,
    on_opt: F,
) -> Result<(), KernelError>
where
    F: FnMut(&'a str, OptVal<'a>) -> Result<(), KernelError>,
{
    let raw = data.split(|&c| c == 0).next().unwrap_or(b"");
    let s = core::str::from_utf8(raw).map_err(|_| KernelError::InvalidArgument)?;
    fs_parse(s, specs, unknown, on_opt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fs_parse_flags_numbers_octal_and_policies() {
        const SPECS: &[OptSpec] = &[
            OptSpec::flag("newinstance"),
            OptSpec::u32("uid"),
            OptSpec::u32("gid"),
            OptSpec::octal_mode("mode"),
        ];
        assert_eq!(SPECS[0].kind, OptKind::Flag);
        assert_eq!(SPECS[1].kind, OptKind::U32);
        assert_eq!(SPECS[3].kind, OptKind::OctalMode);

        let mut flag = false;
        let mut uid = None;
        let mut gid = None;
        let mut mode = None;

        fs_parse(
            "rw,newinstance,uid=1000,gid=42,mode=0750,,sync",
            SPECS,
            UnknownOptPolicy::Reject,
            |k, v| {
                match (k, v) {
                    ("newinstance", OptVal::Flag) => flag = true,
                    ("uid", OptVal::U32(u)) => uid = Some(u),
                    ("gid", OptVal::U32(g)) => gid = Some(g),
                    ("mode", OptVal::OctalMode(m)) => mode = Some(m),
                    _ => return Err(KernelError::InvalidArgument),
                }
                Ok(())
            },
        )
        .unwrap();
        assert!(flag);
        assert_eq!((uid, gid, mode), (Some(1000), Some(42), Some(0o750)));

        // Invalid values and missing/unexpected '=' are rejected under both policies
        for bad in [
            "uid=abc",
            "uid=",
            "uid",
            "mode=888",
            "mode",
            "newinstance=1",
        ] {
            assert_eq!(
                fs_parse(bad, SPECS, UnknownOptPolicy::Reject, |_, _| Ok(())),
                Err(KernelError::InvalidArgument),
                "expected EINVAL for {bad:?}"
            );
            assert_eq!(
                fs_parse(bad, SPECS, UnknownOptPolicy::Ignore, |_, _| Ok(())),
                Err(KernelError::InvalidArgument),
                "expected EINVAL under Ignore for known key {bad:?}"
            );
        }

        // Unknown options: rejected under Reject, ignored under Ignore
        assert_eq!(
            fs_parse(
                "uid=1,bogus,x=y",
                SPECS,
                UnknownOptPolicy::Reject,
                |_, _| { Ok(()) }
            ),
            Err(KernelError::InvalidArgument)
        );
        let mut seen_uid = None;
        fs_parse_bytes(
            b"uid=7,bogus,x=y,mode=17777\0trailing=garbage",
            SPECS,
            UnknownOptPolicy::Ignore,
            |k, v| {
                match (k, v) {
                    ("uid", OptVal::U32(u)) => seen_uid = Some(u),
                    ("mode", OptVal::OctalMode(m)) => assert_eq!(m, 0o7777),
                    _ => {}
                }
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(seen_uid, Some(7));
    }

    /// Numbers as Linux fs_param_is_u32: kstrtouint, base 0 for a u32
    /// (0x hex, leading-0 octal), base 8 for a mode, past 32 bits
    /// refused
    #[test]
    fn numbers_as_kstrtouint() {
        const SPECS: &[OptSpec] = &[OptSpec::u32("uid"), OptSpec::octal_mode("mode")];
        fn one(opts: &str) -> Result<Option<OptVal<'_>>, KernelError> {
            let mut got = None;
            fs_parse(opts, SPECS, UnknownOptPolicy::Reject, |_, v| {
                got = Some(v);
                Ok(())
            })
            .map(|()| got)
        }
        assert_eq!(one("uid=0x10"), Ok(Some(OptVal::U32(16))));
        assert_eq!(one("uid=010"), Ok(Some(OptVal::U32(8))));
        assert_eq!(one("uid=+7"), Ok(Some(OptVal::U32(7))));
        assert_eq!(one("mode=0755"), Ok(Some(OptVal::OctalMode(0o755))));
        for bad in ["uid=08", "uid=-1", "uid=4294967296", "uid=1 ", "mode=0x1ed"] {
            assert_eq!(one(bad), Err(KernelError::InvalidArgument), "{bad:?}");
        }
    }

    #[test]
    fn string_opt_accepts_empty_and_rejects_bare_key() {
        const SPECS: &[OptSpec] = &[OptSpec::string("subset"), OptSpec::string("hidepid")];
        assert_eq!(SPECS[0].kind, OptKind::Str);

        let mut subset = None;
        let mut hidepid = None;
        fs_parse(
            "subset=pid,hidepid=invisible",
            SPECS,
            UnknownOptPolicy::Reject,
            |k, v| {
                match (k, v) {
                    ("subset", OptVal::Str(s)) => subset = Some(s),
                    ("hidepid", OptVal::Str(s)) => hidepid = Some(s),
                    _ => return Err(KernelError::InvalidArgument),
                }
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(subset, Some("pid"));
        assert_eq!(hidepid, Some("invisible"));

        let mut empty_val = None;
        fs_parse("subset=", SPECS, UnknownOptPolicy::Reject, |k, v| {
            if let ("subset", OptVal::Str(s)) = (k, v) {
                empty_val = Some(s.is_empty());
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(empty_val, Some(true));

        assert_eq!(
            fs_parse("subset", SPECS, UnknownOptPolicy::Reject, |_, _| Ok(())),
            Err(KernelError::InvalidArgument)
        );
    }
}
