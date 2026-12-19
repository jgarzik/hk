//! Network device tests: flags and promiscuity, the order and content of
//! link announcements, carrier changes, frames between veth ends

use hk_syscall::{sys_recvfrom, sys_setsockopt};

use crate::net::nl::*;

mod carrier;
mod ethnl;
mod notify;
mod promisc;
mod veth_rx;

const MSG_DONTWAIT: i32 = 0x40;

pub fn run_tests() {
    crate::helpers::println(b"=== Network Device Tests ===");
    promisc::run_tests();
    notify::run_tests();
    carrier::run_tests();
    veth_rx::run_tests();
    ethnl::run_tests();
}

/// A NETLINK_ROUTE socket in multicast `groups`
fn listener(groups: &[i32]) -> Option<Nl> {
    let nl = Nl::open()?;
    for g in groups {
        let r = sys_setsockopt(
            nl.fd,
            SOL_NETLINK,
            NETLINK_ADD_MEMBERSHIP,
            core::ptr::from_ref(g).cast(),
            4,
        );
        if r != 0 {
            return None;
        }
    }
    Some(nl)
}

/// Call `f` for each message on `nl` until none came for `quiet` ms
fn drain(nl: &Nl, quiet: i32, f: &mut dyn FnMut(&Msg)) {
    while wait_readable(nl.fd, quiet) {
        let buf = rxbuf();
        let n = sys_recvfrom(
            nl.fd,
            buf.as_mut_ptr(),
            buf.len(),
            MSG_DONTWAIT,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        if n <= 0 {
            return;
        }
        each_msg(&buf[..n as usize], f);
    }
}

/// u32 attribute `ty` of link `idx`, or -1
fn link_u32(nl: &mut Nl, idx: u32, ty: u16) -> i64 {
    let seq = nl.send(&mut Req::new(RTM_GETLINK, 0, &ifinfo(idx, 0, 0)));
    let buf = rxbuf();
    let n = nl.recv(buf, 0);
    let mut v = -1;
    if n > 0 {
        each_msg(&buf[..n as usize], &mut |m| {
            if m.seq == seq && m.ty == RTM_NEWLINK {
                v = m.attr_u32(16, ty).map_or(-1, i64::from);
            }
        });
    }
    v
}

/// Change flags `mask` of link `idx` to `flags`
pub fn set_flags(nl: &mut Nl, idx: u32, flags: u32, mask: u32) -> i64 {
    i64::from(nl.ack(&mut Req::new(RTM_NEWLINK, 0, &ifinfo(idx, flags, mask))))
}

/// Index of the link `name`, 0 if there is none
pub fn index(nl: &mut Nl, name: &[u8]) -> u32 {
    crate::net::vdev::get_link_by_name(nl, name).map_or(0, |q| q.ifindex)
}
