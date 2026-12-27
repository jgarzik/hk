//! Integer parsing (Linux `lib/kstrtox.c`, backed by `hk_abi::kstrtox` and
//! mapped to [`ModResult`]).

use hk_abi::kstrtox as abi;
pub use hk_abi::kstrtox::{ParseIntError, memparse, simple_strtoull, sscanf_uint};

use crate::err::ModResult;

/// Linux strtoul_lenient: as `simple_strtoull`, but ERANGE past u64
pub fn strtoull_lenient(s: &[u8], base: u32) -> ModResult<(u64, &[u8])> {
    abi::strtoull_lenient(s, base).map_err(ParseIntError::to_errno)
}

/// Linux kstrtoull: optional '+', then digits in `base`
pub fn kstrtoull(s: &[u8], base: u32) -> ModResult<u64> {
    abi::kstrtoull(s, base).map_err(ParseIntError::to_errno)
}

/// Linux kstrtouint: `kstrtoull` within u32
pub fn kstrtouint(s: &[u8], base: u32) -> ModResult<u32> {
    abi::kstrtouint(s, base).map_err(ParseIntError::to_errno)
}

/// Linux kstrtoll: optional sign, then digits in `base`, within i64
pub fn kstrtoll(s: &[u8], base: u32) -> ModResult<i64> {
    abi::kstrtoll(s, base).map_err(ParseIntError::to_errno)
}

/// Linux kstrtoint: `kstrtoll` within i32
pub fn kstrtoint(s: &[u8], base: u32) -> ModResult<i32> {
    abi::kstrtoint(s, base).map_err(ParseIntError::to_errno)
}

/// Linux kstrtobool: y/Y/t/T/e/E/1/on true, n/N/f/F/d/D/0/off false
pub fn kstrtobool(s: &[u8]) -> ModResult<bool> {
    abi::kstrtobool(s).map_err(ParseIntError::to_errno)
}
