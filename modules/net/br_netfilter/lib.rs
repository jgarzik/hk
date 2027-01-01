//! Loadable bridge-netfilter integration module (`br_netfilter.ko`).
//!
//! Exposes `/proc/sys/net/bridge/bridge-nf-call-{iptables,ip6tables,arptables}`
//! and forwards bridged IPv4/IPv6 frames through the IPv4/IPv6 Netfilter hooks
//! when enabled.

#![cfg_attr(not(test), no_std)]
#![cfg_attr(test, allow(dead_code))]

extern crate alloc;

use alloc::vec::Vec;
use core::ffi::c_void;

use hk_mod::drv_abi::{
    HK_NF_ACCEPT, HK_NF_INET_FORWARD, HK_NF_INET_LOCAL_IN, HK_NF_INET_LOCAL_OUT,
    HK_NF_INET_POST_ROUTING, HK_NF_INET_PRE_ROUTING, HK_NFPROTO_BRIDGE, HK_NFPROTO_IPV4,
    HK_NFPROTO_IPV6, HkNfHookState, HkSkb,
};
use hk_mod::err::ModResult;
use hk_mod::net::Skb;
use hk_mod::net_ext::{NetSysctlInt, NfHookReg, nf_hook_run, skb_pull, skb_unpull};
use hk_mod::{ModuleSlot, define_module};

const ETH_HLEN: usize = 14;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;

struct BrNfSysctls {
    call_iptables: NetSysctlInt,
    call_ip6tables: NetSysctlInt,
    _call_arptables: NetSysctlInt,
    _filter_vlan: NetSysctlInt,
    _filter_pppoe: NetSysctlInt,
    _pass_vlan_dev: NetSysctlInt,
}

static SYSCTLS: ModuleSlot<BrNfSysctls> = ModuleSlot::new();

extern "C" fn br_nf_hook(
    _ctx: *mut c_void,
    raw_skb: *mut HkSkb,
    state: *const HkNfHookState,
) -> u32 {
    if raw_skb.is_null() || state.is_null() {
        return HK_NF_ACCEPT;
    }
    // SAFETY: kernel passes valid borrowed `state`.
    let st = unsafe { *state };
    // SAFETY: temporarily borrow `raw_skb` without taking drop ownership.
    let mut skb = core::mem::ManuallyDrop::new(unsafe { Skb::from_raw(raw_skb) });
    if !skb.may_pull(ETH_HLEN) {
        return HK_NF_ACCEPT;
    }
    let data = skb.head();
    if data.len() < ETH_HLEN {
        return HK_NF_ACCEPT;
    }
    let ethertype = u16::from_be_bytes([data[12], data[13]]);

    let target_pf = match ethertype {
        ETH_P_IP => {
            let enabled = SYSCTLS
                .with(|s| s.call_iptables.get() != 0)
                .unwrap_or(false);
            if !enabled {
                return HK_NF_ACCEPT;
            }
            HK_NFPROTO_IPV4
        }
        ETH_P_IPV6 => {
            let enabled = SYSCTLS
                .with(|s| s.call_ip6tables.get() != 0)
                .unwrap_or(false);
            if !enabled {
                return HK_NF_ACCEPT;
            }
            HK_NFPROTO_IPV6
        }
        _ => return HK_NF_ACCEPT,
    };

    // Temporarily strip Ethernet header so IPv4/IPv6 Netfilter hooks see the
    // network header at offset 0, then restore the Ethernet header afterward.
    // SAFETY: `raw_skb` has at least `ETH_HLEN` linear bytes.
    if !unsafe { skb_pull(raw_skb, ETH_HLEN) } {
        return HK_NF_ACCEPT;
    }
    // SAFETY: `raw_skb` and device pointers are live for the duration of the hook.
    let verdict = unsafe {
        nf_hook_run(
            target_pf,
            st.hook,
            st.netns_id,
            st.in_dev,
            st.out_dev,
            raw_skb,
        )
    };
    // SAFETY: restore the 14 bytes just pulled above.
    let _ = unsafe { skb_unpull(raw_skb, ETH_HLEN) };
    verdict
}

struct BrNfState {
    _hooks: Vec<NfHookReg>,
}

impl Drop for BrNfState {
    fn drop(&mut self) {
        self._hooks.clear();
        SYSCTLS.clear();
    }
}

fn br_netfilter_init() -> ModResult<BrNfState> {
    let sys = BrNfSysctls {
        call_iptables: NetSysctlInt::register("net/bridge/bridge-nf-call-iptables", 1, 0, 1)?,
        call_ip6tables: NetSysctlInt::register("net/bridge/bridge-nf-call-ip6tables", 1, 0, 1)?,
        _call_arptables: NetSysctlInt::register("net/bridge/bridge-nf-call-arptables", 1, 0, 1)?,
        _filter_vlan: NetSysctlInt::register("net/bridge/bridge-nf-filter-vlan-tagged", 0, 0, 1)?,
        _filter_pppoe: NetSysctlInt::register("net/bridge/bridge-nf-filter-pppoe-tagged", 0, 0, 1)?,
        _pass_vlan_dev: NetSysctlInt::register(
            "net/bridge/bridge-nf-pass-vlan-input-dev",
            0,
            0,
            1,
        )?,
    };
    SYSCTLS.store(sys);

    let mut hooks = Vec::new();
    for h in [
        HK_NF_INET_PRE_ROUTING,
        HK_NF_INET_LOCAL_IN,
        HK_NF_INET_FORWARD,
        HK_NF_INET_LOCAL_OUT,
        HK_NF_INET_POST_ROUTING,
    ] {
        // SAFETY: `br_nf_hook` stays valid until `BrNfState::drop` unregisters hooks.
        let reg = match unsafe {
            NfHookReg::register(HK_NFPROTO_BRIDGE, h, 0, br_nf_hook, core::ptr::null_mut())
        } {
            Ok(r) => r,
            Err(e) => {
                hooks.clear();
                SYSCTLS.clear();
                return Err(e);
            }
        };
        if hooks.try_reserve(1).is_err() {
            hooks.clear();
            SYSCTLS.clear();
            return Err(hk_mod::err::ENOMEM);
        }
        hooks.push(reg);
    }

    Ok(BrNfState { _hooks: hooks })
}

define_module! {
    name: "br_netfilter",
    license: "MIT",
    description: "Loadable bridge-to-netfilter integration module",
    state: BrNfState,
    init: br_netfilter_init,
}
