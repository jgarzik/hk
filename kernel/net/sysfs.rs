//! Network devices in sysfs (Linux net/core/net-sysfs.c)
//!
//! Each registered device is a "net" class device below its hardware
//! device (or /sys/devices/virtual/net), tagged with its namespace so
//! each namespace's sysfs mounts show only its own devices, with the
//! attributes ip, ifupdown and udev read and INTERFACE/IFINDEX uevents.
//! Devices registered before the class exist (the initial namespace's
//! loopback) are added when it does (Linux netdev_kobject_init running
//! the pernet registrations for existing namespaces).
//!
//! ## Locking
//!
//! `NetDevice.kdev` is set once, when its sysfs device is created (under
//! RTNL for driver registrations); `NET_SYSFS` is set once at init.
//! Attributes read the device without RTNL, as its receive path does, but
//! for `carrier`, which takes it with its file's protection broken
//! (`Carrier::rtnl`): an unregistration waits for running reads under RTNL.

use crate::util::kalloc::try_arc;
use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use spin::Once;

use super::core::device::NetDevice;
use super::core::link_watch;
use super::core::rtnl::{self, RtnlGuard};
use crate::base::{Class, ClassOps, ClassReg, Device, DeviceInfo, device_create};
use crate::fs::filesystems::kernfs::{self, KNode};
use crate::util::error::KernelError;
use crate::util::kalloc::box_nofail;

struct NetClassOps;

impl ClassOps for NetClassOps {
    fn uevent(&self, dev: &Arc<Device>, env: &mut Vec<Vec<u8>>) {
        net_uevent(dev, env);
    }
}

/// The net class (Linux net_class)
static NET_CLASS: Once<ClassReg> = Once::new();

fn net_class() -> &'static Arc<Class> {
    NET_CLASS.get().expect("net_sysfs_init").class()
}

/// The class exists: devices register their sysfs entries
static NET_SYSFS: Once<()> = Once::new();

/// A net class device's data: its interface
struct NetDevRef(Weak<NetDevice>);

fn netdev_of(dev: &Device) -> Option<Arc<NetDevice>> {
    dev.data::<NetDevRef>()?.0.upgrade()
}

/// Linux netdev_uevent
fn net_uevent(dev: &Device, env: &mut Vec<Vec<u8>>) {
    if let Some(n) = netdev_of(dev) {
        env.push(format!("INTERFACE={}", n.name()).into_bytes());
        env.push(format!("IFINDEX={}", n.ifindex()).into_bytes());
    }
}

fn mac_str(m: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        m[0], m[1], m[2], m[3], m[4], m[5]
    )
}

/// Linux operstates[]
fn operstate_name(s: u8) -> &'static str {
    match s {
        1 => "notpresent",
        2 => "down",
        3 => "lowerlayerdown",
        4 => "testing",
        5 => "dormant",
        6 => "up",
        _ => "unknown",
    }
}

/// An attribute: its name and its value, from the interface
type NAttr = (&'static [u8], fn(&NetDevice) -> Result<String, KernelError>);

const ATTRS: [NAttr; 16] = [
    (b"address", |n| Ok(format!("{}\n", mac_str(&n.mac())))),
    (b"broadcast", |n| {
        Ok(format!("{}\n", mac_str(&n.broadcast())))
    }),
    (b"addr_len", |_| Ok(String::from("6\n"))),
    (b"addr_assign_type", |n| {
        Ok(format!("{}\n", n.addr_assign_type()))
    }),
    (b"type", |n| Ok(format!("{}\n", n.link().dev_type))),
    (b"ifindex", |n| Ok(format!("{}\n", n.ifindex()))),
    (b"iflink", |n| Ok(format!("{}\n", n.iflink()))),
    // The device's own flags (Linux dev->flags), unlike netlink's
    (b"flags", |n| Ok(format!("{:#x}\n", n.admin_flags()))),
    (b"mtu", |n| Ok(format!("{}\n", n.mtu()))),
    (b"tx_queue_len", |n| Ok(format!("{}\n", n.txqlen()))),
    (b"netdev_group", |n| Ok(format!("{}\n", n.group()))),
    // Linux ifalias_show: the alias, or nothing when unset
    (b"ifalias", |n| {
        Ok(n.ifalias().map_or(String::new(), |a| format!("{}\n", a)))
    }),
    (b"operstate", |n| {
        Ok(format!("{}\n", operstate_name(n.operstate())))
    }),
    (b"link_mode", |n| Ok(format!("{}\n", n.link_mode()))),
    (b"carrier_changes", |n| {
        Ok(format!("{}\n", n.carrier_changes()))
    }),
    (b"dev_id", |_| Ok(String::from("0x0\n"))),
];

/// An interface's attribute file
struct NetAttr(
    Weak<NetDevice>,
    fn(&NetDevice) -> Result<String, KernelError>,
);

impl kernfs::Attr for NetAttr {
    fn show(&self, out: &mut crate::fs::seq_file::SeqBuf) -> Result<(), KernelError> {
        let n = self.0.upgrade().ok_or(KernelError::NoDevice)?;
        let _ = out.write_bytes((self.1)(&n)?.as_bytes());
        Ok(())
    }
}

/// The file `carrier` of an interface in its directory `dir`
struct Carrier {
    dev: Weak<NetDevice>,
    dir: Weak<KNode>,
}

impl Carrier {
    const NAME: &'static [u8] = b"carrier";

    /// RTNL, for a read (Linux sysfs_rtnl_lock). An unregistration holds
    /// it while it waits for reads to end, so this one does not count
    /// while it waits; ENODEV once the device is going.
    fn rtnl(&self, n: &NetDevice) -> Result<RtnlGuard, KernelError> {
        let kn = self.dir.upgrade().and_then(|d| d.find(Self::NAME));
        let kn = kn.ok_or(KernelError::NoDevice)?;
        let _unprotected = kn.break_active_protection();
        let r = rtnl::lock_interruptible().map_err(|_| KernelError::RestartSys)?;
        if n.is_gone() {
            return Err(KernelError::NoDevice);
        }
        Ok(r)
    }
}

impl kernfs::Attr for Carrier {
    /// Linux carrier_show: EINVAL while the interface is down; a change of
    /// the carrier is put into effect first, so frames are sent on one
    /// that is there
    fn show(&self, out: &mut crate::fs::seq_file::SeqBuf) -> Result<(), KernelError> {
        let n = self.dev.upgrade().ok_or(KernelError::NoDevice)?;
        let r = self.rtnl(&n)?;
        if !n.netif_running() {
            return Err(KernelError::InvalidArgument);
        }
        link_watch::sync_dev(&r, &n);
        let _ = out.write_bytes(if n.carrier_ok() { b"1\n" } else { b"0\n" });
        Ok(())
    }
}

fn add_attrs(dir: &Arc<KNode>, n: &Arc<NetDevice>) -> Result<(), KernelError> {
    for (name, f) in ATTRS {
        dir.create_file(name, 0o444, try_arc(NetAttr(Arc::downgrade(n), f))?)?;
    }
    let carrier = Carrier {
        dev: Arc::downgrade(n),
        dir: Arc::downgrade(dir),
    };
    dir.create_file(Carrier::NAME, 0o444, try_arc(carrier)?)?;
    let st = dir.create_dir(b"statistics", 0o755)?;
    let stats: [NAttr; 8] = [
        (b"rx_packets", |n| {
            Ok(format!(
                "{}\n",
                n.stats.get(crate::net::core::device::stat::RX_PACKETS)
            ))
        }),
        (b"tx_packets", |n| {
            Ok(format!(
                "{}\n",
                n.stats.get(crate::net::core::device::stat::TX_PACKETS)
            ))
        }),
        (b"rx_bytes", |n| {
            Ok(format!(
                "{}\n",
                n.stats.get(crate::net::core::device::stat::RX_BYTES)
            ))
        }),
        (b"tx_bytes", |n| {
            Ok(format!(
                "{}\n",
                n.stats.get(crate::net::core::device::stat::TX_BYTES)
            ))
        }),
        (b"rx_errors", |n| {
            Ok(format!(
                "{}\n",
                n.stats.get(crate::net::core::device::stat::RX_ERRORS)
            ))
        }),
        (b"tx_errors", |n| {
            Ok(format!(
                "{}\n",
                n.stats.get(crate::net::core::device::stat::TX_ERRORS)
            ))
        }),
        (b"rx_dropped", |n| {
            Ok(format!(
                "{}\n",
                n.stats.get(crate::net::core::device::stat::RX_DROPPED)
            ))
        }),
        (b"tx_dropped", |n| {
            Ok(format!(
                "{}\n",
                n.stats.get(crate::net::core::device::stat::TX_DROPPED)
            ))
        }),
    ];
    for (name, f) in stats {
        st.create_file(name, 0o444, try_arc(NetAttr(Arc::downgrade(n), f))?)?;
    }
    Ok(())
}

fn net_attrs(dev: &Arc<Device>) -> Result<(), KernelError> {
    let n = netdev_of(dev).ok_or(KernelError::NoDevice)?;
    add_attrs(dev.kobj(), &n)
}

/// Register `n`'s sysfs device in its namespace (Linux
/// netdev_register_kobject); nothing before the class exists
pub fn netdev_register_kobject(n: &Arc<NetDevice>) {
    if NET_SYSFS.get().is_none() || n.kdev.get().is_some() {
        return;
    }
    let Some(net) = n.net() else { return };
    let parent = n.parent.get();
    let r = try_arc(NetDevRef(Arc::downgrade(n))).and_then(|data| {
        device_create(DeviceInfo {
            parent,
            class: Some(net_class().clone()),
            data: Some(data),
            attrs: Some(&net_attrs),
            ns: net.id,
            ..DeviceInfo::named(&n.name())
        })
    });
    match r {
        Ok(d) => {
            n.kdev.call_once(|| d);
        }
        Err(e) => crate::printkln!("net: {}: sysfs: {:?}", n.name(), e),
    }
}

/// Remove `n`'s sysfs device (Linux netdev_unregister_kobject)
pub fn netdev_unregister_kobject(n: &NetDevice) {
    if let Some(d) = n.kdev.get() {
        d.del();
    }
}

/// Emit a `"remove"` uevent for `n` in its current namespace before a
/// cross-namespace move (Linux `__dev_change_net_namespace` ->
/// `kobject_uevent(KOBJ_REMOVE)`).
pub fn netdev_uevent_remove(n: &NetDevice) {
    if let Some(d) = n.kdev.get() {
        d.uevent_remove();
    }
}

/// Rename `n`'s sysfs device and/or move it to namespace tag `new_ns`
/// (Linux `device_rename` / `netdev_change_net_namespace`).
pub fn netdev_rename_kobject(
    n: &NetDevice,
    new_name: &str,
    new_ns: u64,
) -> Result<(), KernelError> {
    if let Some(d) = n.kdev.get() {
        d.rename_ns(new_name, new_ns)?;
    }
    Ok(())
}

/// Linux netdev_kobject_init: the class, then the devices already
/// registered in every namespace
pub fn net_sysfs_init() {
    NET_CLASS.call_once(|| {
        Class::register("net", box_nofail(NetClassOps), false, None).expect("net class")
    });
    NET_SYSFS.call_once(|| ());
    for net in crate::net::core::netns::all_net_ns() {
        for n in net.devices() {
            netdev_register_kobject(&n);
        }
    }
}
