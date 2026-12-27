//! Integer parsing (Linux `lib/kstrtox.c`, backed by `hk_abi::kstrtox` and
//! mapped to [`KernelError`]).

use hk_abi::kstrtox as abi;
pub use hk_abi::kstrtox::{memparse, simple_strtoull, sscanf_uint};

use super::error::KernelError;

fn map_err(e: abi::ParseIntError) -> KernelError {
    match e {
        abi::ParseIntError::InvalidArgument => KernelError::InvalidArgument,
        abi::ParseIntError::Range => KernelError::Range,
    }
}

/// Linux strtoul_lenient (kernel/sysctl.c): as `simple_strtoull`, but
/// ERANGE past u64
pub fn strtoull_lenient(s: &[u8], base: u32) -> Result<(u64, &[u8]), KernelError> {
    abi::strtoull_lenient(s, base).map_err(map_err)
}

/// Linux kstrtoull: an optional '+', then digits in `base`
pub fn kstrtoull(s: &[u8], base: u32) -> Result<u64, KernelError> {
    abi::kstrtoull(s, base).map_err(map_err)
}

/// Linux kstrtouint: `kstrtoull` within u32
pub fn kstrtouint(s: &[u8], base: u32) -> Result<u32, KernelError> {
    abi::kstrtouint(s, base).map_err(map_err)
}

/// Linux kstrtoll: optional sign, then digits in `base`, within i64
pub fn kstrtoll(s: &[u8], base: u32) -> Result<i64, KernelError> {
    abi::kstrtoll(s, base).map_err(map_err)
}

/// Linux kstrtoint: `kstrtoll` within i32
pub fn kstrtoint(s: &[u8], base: u32) -> Result<i32, KernelError> {
    abi::kstrtoint(s, base).map_err(map_err)
}

/// Linux kstrtobool: y/Y/t/T/e/E/1/on true, n/N/f/F/d/D/0/off false
pub fn kstrtobool(s: &[u8]) -> Result<bool, KernelError> {
    abi::kstrtobool(s).map_err(map_err)
}
