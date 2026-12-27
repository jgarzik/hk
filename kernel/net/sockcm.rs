//! SOL_SOCKET control messages of a send (Linux struct sockcm_cookie,
//! __sock_cmsg_send): the mark and priority of this message alone

use core::sync::atomic::Ordering;

use super::core::sock::Sock;
use super::core::sock::{SO_MARK, SO_PRIORITY, SOL_SOCKET, mark_allowed, prio_allowed};
use super::msg::cmsgs;
use super::unix::scm::{SCM_CREDENTIALS, SCM_RIGHTS};
use crate::util::error::KernelError;

const SO_TIMESTAMPING_OLD: i32 = 37;
/// TX_HARDWARE, TX_SOFTWARE, TX_SCHED, TX_ACK and TX_COMPLETION
const SOF_TIMESTAMPING_TX_RECORD_MASK: u32 = 1 | 1 << 1 | 1 << 8 | 1 << 9 | 1 << 18;

/// A send's parameters, the socket's unless given
#[derive(Clone, Copy, Default)]
pub struct SockCm {
    pub mark: u32,
    pub priority: u32,
}

impl SockCm {
    /// Linux sockcm_init
    pub fn new(sk: &Sock) -> Self {
        Self {
            mark: sk.mark.load(Ordering::Relaxed),
            priority: sk.priority.load(Ordering::Relaxed),
        }
    }

    /// Linux sock_cmsg_send: the SOL_SOCKET messages of `c`, others
    /// passed over
    pub fn parse(sk: &Sock, c: &[u8]) -> Result<Self, KernelError> {
        let mut t = Self::new(sk);
        for r in cmsgs(c) {
            let (level, ty, d) = r?;
            if level == SOL_SOCKET {
                t.set(ty, d)?;
            }
        }
        Ok(t)
    }

    /// One SOL_SOCKET message `ty` (Linux __sock_cmsg_send)
    pub fn set(&mut self, ty: i32, d: &[u8]) -> Result<(), KernelError> {
        let val = || {
            d.try_into()
                .map(u32::from_ne_bytes)
                .map_err(|_| KernelError::InvalidArgument)
        };
        match ty {
            // Ignored but on AF_UNIX
            SCM_RIGHTS | SCM_CREDENTIALS => {}
            SO_MARK => {
                if !mark_allowed() {
                    return Err(KernelError::NotPermitted);
                }
                self.mark = val()?;
            }
            SO_PRIORITY => {
                let v = val()?;
                if !prio_allowed(v as i32) {
                    return Err(KernelError::NotPermitted);
                }
                self.priority = v;
            }
            // The flags to record of a send: hk stamps none, as a socket
            // without SO_TIMESTAMPING
            SO_TIMESTAMPING_OLD => {
                if val()? & !SOF_TIMESTAMPING_TX_RECORD_MASK != 0 {
                    return Err(KernelError::InvalidArgument);
                }
            }
            // SCM_TXTIME too: it needs SO_TXTIME, which hk has not
            _ => return Err(KernelError::InvalidArgument),
        }
        Ok(())
    }
}
