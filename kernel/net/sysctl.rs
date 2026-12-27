//! Network sysctls (Linux net/ipv4/sysctl_net_ipv4.c,
//! net/core/sysctl_net_core.c subset)
//!
//! Values are per network namespace (`NetNamespace.sysctl`, plus
//! `port_range`), atomics only. A namespace's files are `CTLS`, plus
//! `INIT_CTLS` in the initial one (Linux register_net_sysctl of
//! ipv4_net_table / netns_core_table per namespace, ipv4_table /
//! net_core_table for init_net only); a /proc/sys/net file acts on the
//! namespace it was looked up in (`sysctl::Entry`), whoever reads it.
//! Per-device directories (`DevDir`: net/ipv4/conf, net/ipv4/neigh)
//! hold one set of files (`DevCtl`) per fixed name and device.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{
    AtomicBool, AtomicI32, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};

use alloc::sync::{Arc, Weak};

use crate::mm::PAGE_SHIFT;
use crate::net::NetNamespace;
use crate::net::device::NetDevice;
use crate::sysctl::range;
use crate::util::error::KernelError;

/// GID_T_MAX: largest gid in ping_group_range
const GID_MAX: i64 = 0x7fff_ffff;
/// MAX_TCP_SYNCNT
const MAX_SYNCNT: i64 = 127;
/// Linux tcp_min_rcvbuf
const TCP_MIN_RCVBUF: i64 = 4096;

/// Per-namespace values
pub struct NetSysctl {
    /// ping_group_range as (high << 32) | low
    ping_group: AtomicU64,
    /// Forwarded packets keep to learned path MTUs (Linux
    /// sysctl_ip_fwd_use_pmtu) and take their priority from their TOS
    /// (sysctl_ip_fwd_update_priority)
    ip_fwd_use_pmtu: AtomicU8,
    ip_fwd_update_priority: AtomicU8,
    pub icmp_echo_ignore_all: AtomicU8,
    pub icmp_echo_ignore_bcast: AtomicU8,
    /// icmp_ratelimit in ms
    pub icmp_ratelimit: AtomicI32,
    /// net.ipv6.icmp.ratelimit in ms (Linux 6.8 default: 1000)
    pub icmp6_ratelimit: AtomicI32,
    pub icmp_ratemask: AtomicI32,
    pub icmp_msgs_per_sec: AtomicI32,
    pub icmp_msgs_burst: AtomicI32,
    /// Below this receive RTT (us) the receive buffer grows less
    pub tcp_rcvbuf_low_rtt: AtomicI32,
    /// connect() may pick a TIME_WAIT entry's tuple again: 0 never, 1
    /// always, 2 over loopback
    pub tcp_tw_reuse: AtomicU8,
    /// How old (ms) the entry must be for that
    pub tcp_tw_reuse_delay: AtomicU32,
    pub tcp_syn_retries: AtomicU8,
    /// SYN timeouts without backoff, on top of tcp_syn_retries
    pub tcp_syn_linear_timeouts: AtomicU8,
    pub tcp_synack_retries: AtomicU8,
    /// SYN cookies: 0 never, 1 when the SYN queue is full, 2 always
    pub tcp_syncookies: AtomicU8,
    /// Without SYN cookies, the last quarter of this many requests is
    /// kept for proven peers (Linux sysctl_max_syn_backlog)
    pub tcp_max_syn_backlog: AtomicI32,
    /// Fast Open bits (Linux TFO_CLIENT_ENABLE 1, TFO_SERVER_ENABLE 2,
    /// TFO_SERVER_COOKIE_NOT_REQD 0x200, TFO_SERVER_WO_SOCKOPT1 0x400)
    pub tcp_fastopen: AtomicI32,
    /// Active Fast Open's first pause after a suspected blackhole, s
    /// (0: never paused; Linux sysctl_tcp_fastopen_blackhole_timeout)
    pub tcp_fastopen_blackhole_timeout: AtomicI32,
    pub tcp_retries2: AtomicU8,
    /// tcp_retries1: timeouts after which the path is suspected
    pub tcp_retries1: AtomicU8,
    /// Path MTU probing (`net/tcp/mtup.rs`); the interval in seconds
    pub tcp_mtu_probing: AtomicU8,
    pub tcp_base_mss: AtomicI32,
    pub tcp_min_snd_mss: AtomicI32,
    pub tcp_mtu_probe_floor: AtomicI32,
    pub tcp_probe_threshold: AtomicI32,
    pub tcp_probe_interval: AtomicI32,
    /// tcp_fin_timeout in seconds
    pub tcp_fin_timeout: AtomicI32,
    pub tcp_window_scaling: AtomicU8,
    /// 0 off, 1 on with a random offset per address pair, 2 no offset
    pub tcp_timestamps: AtomicU8,
    /// Nonzero: offer and accept SACK (RFC 2018)
    pub tcp_sack: AtomicU8,
    /// Nonzero: report duplicate segments in D-SACK blocks (RFC 2883)
    pub tcp_dsack: AtomicU8,
    /// Initial reordering degree of a connection (packets) and its bound
    pub tcp_reordering: AtomicI32,
    pub tcp_max_reordering: AtomicI32,
    /// RACK option bits (1 loss detection, 2 static reordering window,
    /// 4 no dupthresh)
    pub tcp_recovery: AtomicU8,
    /// Tail loss probes when 3 or 4
    pub tcp_early_retrans: AtomicU8,
    /// Nonzero: a TIME_WAIT entry ignores an in-window RST (RFC 1337)
    pub tcp_rfc1337: AtomicU8,
    /// tcp_rmem min / default / max (a connection's floor, initial
    /// SO_RCVBUF, autotuning's bound)
    pub tcp_rmem: [AtomicI32; 3],
    /// tcp_wmem min / default / max (a connection's floor, initial
    /// SO_SNDBUF, tcp_sndbuf_expand's bound)
    pub tcp_wmem: [AtomicI32; 3],
    /// tcp_app_win: 1/2^n of the window kept for the application
    pub tcp_app_win: AtomicU8,
    /// tcp_moderate_rcvbuf: receive buffer autotuning
    pub tcp_moderate_rcvbuf: AtomicU8,
    /// tcp_keepalive_time / _intvl in seconds
    pub tcp_keepalive_time: AtomicI32,
    pub tcp_keepalive_intvl: AtomicI32,
    pub tcp_keepalive_probes: AtomicU8,
    /// tcp_frto: F-RTO (RFC 5682) after a timeout when nonzero
    pub tcp_frto: AtomicU8,
    /// tcp_min_rtt_wlen: the windowed minimum RTT's window, s
    pub tcp_min_rtt_wlen: AtomicI32,
    /// tcp_limit_output_bytes: what a socket may have in this host's
    /// queues
    pub tcp_limit_output_bytes: AtomicI32,
    /// tcp_autocorking: small sends wait for what is in those queues
    pub tcp_autocorking: AtomicU8,
    /// SACK compression: ACKs held back at most, and for how long, as a
    /// share of the RTT and in ns
    pub tcp_comp_sack_nr: AtomicU8,
    pub tcp_comp_sack_rtt_percent: AtomicI32,
    pub tcp_comp_sack_delay_ns: AtomicU64,
    /// tcp_slow_start_after_idle (RFC 2861 window validation)
    pub tcp_slow_start_after_idle: AtomicU8,
    /// tcp_orphan_retries: an orphan's retransmissions (0: 8 while its
    /// RTO is below the maximum)
    pub tcp_orphan_retries: AtomicU8,
    /// Default congestion control (index into tcp::cong::ALGOS)
    pub tcp_ca: AtomicU8,
    pub somaxconn: AtomicI32,
    pub frag_high: AtomicUsize,
    pub frag_low: AtomicUsize,
    /// ipfrag_time in seconds
    pub frag_time: AtomicI32,
    /// ipfrag_max_dist: fragments from one source another datagram's
    /// may fall behind before its queue restarts (0: no check)
    pub frag_max_dist: AtomicI32,
    /// net.unix.max_dgram_qlen (queue limit of new AF_UNIX sockets)
    pub unix_max_dgram_qlen: AtomicI32,
    /// udp_rmem_min: bytes a UDP socket may queue past udp_mem[0]
    pub udp_rmem_min: AtomicI32,
    /// udp_wmem_min (Linux uses it for SK_MEM_SEND charges, which UDP
    /// never makes)
    pub udp_wmem_min: AtomicI32,
    /// net.ipv6.bindv6only: default IPV6_V6ONLY for new AF_INET6 sockets (0 or 1)
    pub ipv6_bindv6only: AtomicU8,
    /// net.ipv6.ip_nonlocal_bind: any socket may bind an IPv6 address
    /// that is not local (Linux ipv6_can_nonlocal_bind)
    pub ipv6_nonlocal_bind: AtomicU8,
}

impl Default for NetSysctl {
    fn default() -> Self {
        Self {
            // "1 0": nobody may create ping sockets
            ping_group: AtomicU64::new(1),
            ip_fwd_use_pmtu: AtomicU8::new(0),
            ip_fwd_update_priority: AtomicU8::new(1),
            icmp_echo_ignore_all: AtomicU8::new(0),
            icmp_echo_ignore_bcast: AtomicU8::new(1),
            icmp_ratelimit: AtomicI32::new(1000),
            icmp6_ratelimit: AtomicI32::new(1000),
            icmp_ratemask: AtomicI32::new(0x1818),
            icmp_msgs_per_sec: AtomicI32::new(10_000),
            icmp_msgs_burst: AtomicI32::new(10_000),
            tcp_rcvbuf_low_rtt: AtomicI32::new(1000),
            tcp_tw_reuse: AtomicU8::new(2),
            tcp_tw_reuse_delay: AtomicU32::new(1000),
            tcp_syn_retries: AtomicU8::new(6),
            tcp_syn_linear_timeouts: AtomicU8::new(4),
            tcp_synack_retries: AtomicU8::new(5),
            // Linux tcp_sk_init
            tcp_syncookies: AtomicU8::new(1),
            tcp_max_syn_backlog: AtomicI32::new(crate::net::tcp::table::max_syn_backlog()),
            // Linux tcp_sk_init: TFO_CLIENT_ENABLE
            tcp_fastopen: AtomicI32::new(1),
            // Linux tcp_sk_init (since 5.14)
            tcp_fastopen_blackhole_timeout: AtomicI32::new(0),
            tcp_retries2: AtomicU8::new(15),
            tcp_retries1: AtomicU8::new(3),
            tcp_mtu_probing: AtomicU8::new(0),
            tcp_base_mss: AtomicI32::new(1024),
            tcp_min_snd_mss: AtomicI32::new(48),
            tcp_mtu_probe_floor: AtomicI32::new(48),
            tcp_probe_threshold: AtomicI32::new(8),
            tcp_probe_interval: AtomicI32::new(600),
            tcp_fin_timeout: AtomicI32::new(60),
            tcp_window_scaling: AtomicU8::new(1),
            tcp_timestamps: AtomicU8::new(1),
            tcp_sack: AtomicU8::new(1),
            tcp_dsack: AtomicU8::new(1),
            tcp_reordering: AtomicI32::new(3),
            tcp_max_reordering: AtomicI32::new(300),
            tcp_recovery: AtomicU8::new(1),
            tcp_early_retrans: AtomicU8::new(3),
            tcp_rfc1337: AtomicU8::new(0),
            tcp_rmem: [
                AtomicI32::new(4096),
                AtomicI32::new(131_072),
                AtomicI32::new(6_291_456),
            ],
            tcp_wmem: [
                AtomicI32::new(4096),
                AtomicI32::new(16_384),
                AtomicI32::new(4_194_304),
            ],
            tcp_app_win: AtomicU8::new(31),
            tcp_moderate_rcvbuf: AtomicU8::new(1),
            tcp_keepalive_time: AtomicI32::new(7200),
            tcp_keepalive_intvl: AtomicI32::new(75),
            tcp_keepalive_probes: AtomicU8::new(9),
            tcp_frto: AtomicU8::new(2),
            tcp_min_rtt_wlen: AtomicI32::new(300),
            tcp_limit_output_bytes: AtomicI32::new(4 << 20),
            tcp_autocorking: AtomicU8::new(1),
            tcp_comp_sack_nr: AtomicU8::new(44),
            tcp_comp_sack_rtt_percent: AtomicI32::new(33),
            tcp_comp_sack_delay_ns: AtomicU64::new(1_000_000),
            tcp_slow_start_after_idle: AtomicU8::new(1),
            tcp_orphan_retries: AtomicU8::new(0),
            tcp_ca: AtomicU8::new(crate::net::tcp::cong::DEFAULT as u8),
            somaxconn: AtomicI32::new(4096),
            frag_high: AtomicUsize::new(4 * 1024 * 1024),
            frag_low: AtomicUsize::new(3 * 1024 * 1024),
            frag_time: AtomicI32::new(30),
            frag_max_dist: AtomicI32::new(64),
            unix_max_dgram_qlen: AtomicI32::new(10),
            // Linux udp_sysctl_init: PAGE_SIZE
            udp_rmem_min: AtomicI32::new(4096),
            udp_wmem_min: AtomicI32::new(4096),
            ipv6_bindv6only: AtomicU8::new(0),
            ipv6_nonlocal_bind: AtomicU8::new(0),
        }
    }
}

impl NetSysctl {
    /// The initial namespace's largest TCP buffers, 1/128 of memory each
    /// within 4 MB to send and 32 MB to receive (Linux tcp_init)
    pub fn tcp_init(&self) {
        let limit = crate::FRAME_ALLOCATOR.buffer_pages() << (PAGE_SHIFT - 7);
        let wmem = limit.clamp(64 << 10, 4 << 20);
        let rmem = limit.clamp(128 << 10, 32 << 20);
        self.tcp_wmem[2].store(wmem as i32, Ordering::Relaxed);
        self.tcp_rmem[2].store(rmem as i32, Ordering::Relaxed);
    }

    /// What a new namespace takes over from the initial one, `init`
    /// (Linux tcp_sk_init)
    pub fn inherit(&self, init: &Self) {
        self.tcp_ca
            .store(init.tcp_ca.load(Ordering::Relaxed), Ordering::Relaxed);
        for (new, old) in [
            (&self.tcp_rmem, &init.tcp_rmem),
            (&self.tcp_wmem, &init.tcp_wmem),
        ] {
            for (n, o) in new.iter().zip(old) {
                n.store(o.load(Ordering::Relaxed), Ordering::Relaxed);
            }
        }
    }

    /// (low, high) of ping_group_range
    pub fn ping_group(&self) -> (u32, u32) {
        let v = self.ping_group.load(Ordering::Acquire);
        (v as u32, (v >> 32) as u32)
    }

    fn set_ping_group(&self, lo: u32, hi: u32) {
        self.ping_group
            .store((u64::from(hi) << 32) | u64::from(lo), Ordering::Release);
    }

    pub fn ip_fwd_use_pmtu(&self) -> bool {
        self.ip_fwd_use_pmtu.load(Ordering::Relaxed) != 0
    }

    pub fn ip_fwd_update_priority(&self) -> bool {
        self.ip_fwd_update_priority.load(Ordering::Relaxed) != 0
    }

    pub fn icmp_echo_ignore_all(&self) -> bool {
        self.icmp_echo_ignore_all.load(Ordering::Relaxed) != 0
    }

    pub fn icmp_echo_ignore_bcast(&self) -> bool {
        self.icmp_echo_ignore_bcast.load(Ordering::Relaxed) != 0
    }

    pub fn somaxconn(&self) -> u32 {
        self.somaxconn.load(Ordering::Relaxed).max(0) as u32
    }
}

/// A namespace's sysctl registration (Linux the ctl_table_headers of
/// net->sysctls): shared by its /proc/sys/net inodes, which hold it,
/// not the namespace, and marked unregistering once the namespace's
/// teardown starts (Linux start_unregistering from the pernet exits in
/// cleanup_net)
#[derive(Default)]
pub struct SysctlSet {
    /// Linux header->unregistering: set once, by `cleanup_net`; read
    /// with no lock and no reference by revalidate and d_delete
    /// (proc_sys_revalidate, proc_sys_delete)
    unregistering: AtomicBool,
}

impl SysctlSet {
    /// The namespace is going: its sysctls are no longer found
    pub fn unregistering(&self) -> bool {
        self.unregistering.load(Ordering::Acquire)
    }

    /// Mark it going (Linux start_unregistering)
    pub fn start_unregistering(&self) {
        self.unregistering.store(true, Ordering::Release);
    }
}

/// One network sysctl, in every namespace or the initial one only
/// (Linux a ctl_table of net_sysctl_root, its data pointer moved into
/// each namespace's copy: here the namespace is an argument)
pub struct NetCtl {
    /// Path below /proc/sys ("net/ipv4/ip_local_port_range")
    pub path: &'static str,
    /// File mode bits (0644, 0444)
    pub mode: u16,
    /// Its data is global, not the namespace's (Linux an
    /// ipv4_net_table entry without a data pointer): read-only outside
    /// the initial namespace ([`NetCtl::mode_in`])
    pub global: bool,
    /// Current value in a namespace
    pub show: fn(&NetNamespace) -> Vec<i64>,
    /// Validate and store a value (as `sysctl::Ctl::store`)
    pub store: fn(&NetNamespace, &[i64]) -> Result<(), KernelError>,
    /// A string value instead (as `sysctl::Ctl::text`)
    pub text: Option<NetText>,
}

/// Show / store of a string network sysctl
pub struct NetText {
    pub show: fn(&NetNamespace) -> String,
    pub store: fn(&NetNamespace, &str) -> Result<(), KernelError>,
}

impl NetCtl {
    /// Its mode in `net` (Linux ipv4_net_table_dup: an entry without
    /// per-net data loses its write bits outside init_net)
    pub fn mode_in(&self, net: &NetNamespace) -> u16 {
        if self.global && !is_init(net) {
            self.mode & !0o222
        } else {
            self.mode
        }
    }
}

/// A device's registration of its per-device sysctl tables (Linux the
/// ctl_table_headers devinet_sysctl_register and neigh_sysctl_register
/// make for it): its directories' name, and whether it was taken back
/// (Linux header->unregistering). A device registers as it registers
/// (inetdev_init), unregisters as it is unregistered
/// (inetdev_destroy), and does both on a rename (NETDEV_CHANGENAME):
/// `InDevice::sysctl_register` / `sysctl_unregister`.
pub struct DevSysctl {
    pub name: String,
    unregistering: AtomicBool,
}

impl DevSysctl {
    pub fn new(name: String) -> Self {
        Self {
            name,
            unregistering: AtomicBool::new(false),
        }
    }

    /// Taken back: its directories and files are ENOENT from now on
    pub fn unregistering(&self) -> bool {
        self.unregistering.load(Ordering::Acquire)
    }

    /// Take it back (Linux unregister_net_sysctl_table)
    pub fn start_unregistering(&self) {
        self.unregistering.store(true, Ordering::Release);
    }
}

/// What a per-device sysctl directory stands for (Linux the data a
/// devinet or neigh table registered for "all", "default" or a device
/// points at): a device by a weak reference, with the registration it
/// was found through
#[derive(Clone)]
pub enum Sel {
    All,
    Default,
    Dev {
        dev: Weak<NetDevice>,
        reg: Arc<DevSysctl>,
    },
}

impl Sel {
    /// A device's directory whose registration was taken back (Linux
    /// its header unregistering): the device was unregistered or
    /// renamed
    pub fn gone(&self) -> bool {
        match self {
            Self::All | Self::Default => false,
            Self::Dev { reg, .. } => reg.unregistering(),
        }
    }

    /// In use: what a show or store acts on (ENOENT for a device gone)
    fn grab(&self) -> Result<Target, KernelError> {
        match self {
            Self::All => Ok(Target::All),
            Self::Default => Ok(Target::Default),
            Self::Dev { dev, .. } if !self.gone() => {
                dev.upgrade().map(Target::Dev).ok_or(KernelError::NotFound)
            }
            Self::Dev { .. } => Err(KernelError::NotFound),
        }
    }
}

/// A [`Sel`] in use
pub enum Target {
    All,
    Default,
    Dev(Arc<NetDevice>),
}

/// One file of a per-device directory (Linux an entry of
/// devinet_sysctl or neigh_sysctl_template)
pub struct DevCtl {
    pub name: &'static str,
    pub mode: u16,
    /// Only in the "default" directory (Linux neigh's gc_interval and
    /// gc_thresh*, cut from a device's table)
    pub default_only: bool,
    pub show: fn(&NetNamespace, &Target) -> Vec<i64>,
    /// Validate and store; the namespace's other directories follow as
    /// Linux propagates (devinet_copy_dflt_conf, neigh_copy_dflt_parms)
    pub store: fn(&NetNamespace, &Target, &[i64]) -> Result<(), KernelError>,
}

/// A directory of per-device directories (Linux net/ipv4/conf/<name>,
/// net/ipv4/neigh/<name>: one table registered per name)
pub struct DevDir {
    /// "net/ipv4/conf"
    pub path: &'static str,
    /// The fixed names it has in a namespace ("all", "default")
    pub fixed: fn(&NetNamespace) -> &'static [(&'static str, bool)],
    /// The files of each name
    pub ctls: &'static [DevCtl],
}

/// A network sysctl file: a namespace-wide one, or one of a per-device
/// directory with what that directory stands for
#[derive(Clone)]
pub enum CtlRef {
    Net(&'static NetCtl),
    Dev(&'static DevCtl, Sel),
}

impl CtlRef {
    /// Its mode in `net`
    pub fn mode_in(&self, net: &NetNamespace) -> u16 {
        match self {
            Self::Net(c) => c.mode_in(net),
            Self::Dev(c, _) => c.mode,
        }
    }

    /// A string sysctl
    pub fn is_text(&self) -> bool {
        matches!(self, Self::Net(c) if c.text.is_some())
    }

    /// A device's file whose device was unregistered or renamed
    pub fn gone(&self) -> bool {
        matches!(self, Self::Dev(_, s) if s.gone())
    }

    /// In use in `net`
    pub fn grab(&self) -> Result<CtlGrab, KernelError> {
        Ok(match self {
            Self::Net(c) => CtlGrab::Net(c),
            Self::Dev(c, s) => CtlGrab::Dev(c, s.grab()?),
        })
    }
}

/// A [`CtlRef`] in use
pub enum CtlGrab {
    Net(&'static NetCtl),
    Dev(&'static DevCtl, Target),
}

impl CtlGrab {
    pub fn show(&self, n: &NetNamespace) -> Vec<i64> {
        match self {
            Self::Net(c) => (c.show)(n),
            Self::Dev(c, t) => (c.show)(n, t),
        }
    }

    pub fn store(&self, n: &NetNamespace, v: &[i64]) -> Result<(), KernelError> {
        match self {
            Self::Net(c) => (c.store)(n, v),
            Self::Dev(c, t) => (c.store)(n, t, v),
        }
    }

    pub fn text(&self) -> Option<&'static NetText> {
        match self {
            Self::Net(c) => c.text.as_ref(),
            Self::Dev(..) => None,
        }
    }
}

/// A network sysctl entry bound to a specific network namespace (Linux
/// `net_sysctl_root`'s inode `ctl_table_header` + `ctl_table` entry).
///
/// Implements [`crate::sysctl::CtlSet`] so generic `kernel/sysctl.rs` has
/// no dependency on the network stack.
pub struct NetCtlEntry {
    ctl: CtlRef,
    net: Weak<NetNamespace>,
    id: u64,
    mode: u16,
    set: Arc<SysctlSet>,
}

/// Live grabbed network sysctl handle holding an active [`NetRef`] so
/// namespace teardown waits for in-flight reads and writes.
struct NetCtlHandle {
    ctl: CtlGrab,
    net: crate::net::NetRef,
}

impl crate::sysctl::CtlHandle for NetCtlHandle {
    fn read(&self) -> crate::sysctl::CtlVal {
        match self.ctl.text() {
            Some(t) => crate::sysctl::CtlVal::Text((t.show)(&self.net)),
            None => crate::sysctl::CtlVal::Ints(self.ctl.show(&self.net)),
        }
    }

    fn store_ints(&self, v: &[i64]) -> Result<(), KernelError> {
        self.ctl.store(&self.net, v)
    }

    fn store_text(&self, s: &str) -> Result<(), KernelError> {
        match self.ctl.text() {
            Some(t) => (t.store)(&self.net, s),
            None => Err(KernelError::InvalidArgument),
        }
    }
}

impl crate::sysctl::CtlSet for NetCtlEntry {
    fn grab(&self) -> Result<alloc::boxed::Box<dyn crate::sysctl::CtlHandle>, KernelError> {
        if self.set.unregistering() {
            return Err(KernelError::NotFound);
        }
        let net = self
            .net
            .upgrade()
            .and_then(|n| n.maybe_get())
            .ok_or(KernelError::NotFound)?;
        let ctl = self.ctl.grab()?;
        let handle = crate::util::kalloc::try_box(NetCtlHandle { ctl, net })?;
        Ok(handle as alloc::boxed::Box<dyn crate::sysctl::CtlHandle>)
    }

    fn unregistering(&self) -> bool {
        self.set.unregistering() || self.ctl.gone()
    }

    fn perm(&self) -> crate::sysctl::Perm {
        crate::sysctl::Perm::with_cap(self.mode, crate::task::CAP_NET_ADMIN)
    }

    fn is_text(&self) -> bool {
        self.ctl.is_text()
    }

    fn ns_id(&self) -> Option<u64> {
        Some(self.id)
    }
}

impl NetCtlEntry {
    /// Construct a type-erased [`crate::sysctl::Entry`] bound to `net`.
    pub fn entry(
        ctl: CtlRef,
        net: &Arc<NetNamespace>,
    ) -> Result<crate::sysctl::Entry, KernelError> {
        let e = crate::util::kalloc::try_arc(Self {
            mode: ctl.mode_in(net),
            ctl,
            net: Arc::downgrade(net),
            id: net.id,
            set: net.sysctls.clone(),
        })?;
        Ok(crate::sysctl::Entry::new(e))
    }
}

/// The per-device directories (Linux devinet's, addrconf's, and neigh's tables)
pub static DEV_DIRS: &[&DevDir] = &[
    &crate::net::inet::devconf::CONF_DIR,
    &crate::net::inet6::devconf::CONF6_DIR,
    &crate::net::core::neigh_sysctl::NEIGH_DIR,
];

/// `net` is the initial namespace (Linux net_eq(net, &init_net))
pub fn is_init(net: &NetNamespace) -> bool {
    let init: &NetNamespace = crate::net::init_net();
    core::ptr::eq(net, init)
}

/// The sysctls registered in `net` (Linux net->sysctls: the per-net
/// tables, and the init_net-only ones there); for None every one,
/// whichever namespaces register it (what the links of the root set's
/// /proc/sys/net name: Linux insert_links)
pub fn registered(net: Option<&NetNamespace>) -> impl Iterator<Item = &'static NetCtl> + use<> {
    let init: &'static [NetCtl] = if net.is_none_or(is_init) {
        INIT_CTLS
    } else {
        &[]
    };
    CTLS.iter().chain(init)
}

fn get_i32(n: &NetNamespace, f: fn(&NetSysctl) -> &AtomicI32) -> Vec<i64> {
    vec![i64::from(f(&n.sysctl).load(Ordering::Relaxed))]
}

fn get_u8(n: &NetNamespace, f: fn(&NetSysctl) -> &AtomicU8) -> Vec<i64> {
    vec![i64::from(f(&n.sysctl).load(Ordering::Relaxed))]
}

/// A u8 sysctl (Linux proc_dou8vec_minmax: 0..=255)
fn set_u8(n: &NetNamespace, f: fn(&NetSysctl) -> &AtomicU8, v: &[i64]) -> Result<(), KernelError> {
    range(v[0], 0, 255)?;
    f(&n.sysctl).store(v[0] as u8, Ordering::Relaxed);
    Ok(())
}

fn set_bool(
    n: &NetNamespace,
    f: fn(&NetSysctl) -> &AtomicU8,
    v: &[i64],
) -> Result<(), KernelError> {
    range(v[0], 0, 1)?;
    f(&n.sysctl).store(v[0] as u8, Ordering::Relaxed);
    Ok(())
}

fn set_int(
    n: &NetNamespace,
    f: fn(&NetSysctl) -> &AtomicI32,
    v: &[i64],
    lo: i64,
    hi: i64,
) -> Result<(), KernelError> {
    range(v[0], lo, hi)?;
    f(&n.sysctl).store(v[0] as i32, Ordering::Relaxed);
    Ok(())
}

const INT_MAX: i64 = i32::MAX as i64;
const INT_MIN: i64 = i32::MIN as i64;

/// Linux ipv4_ping_group_range: an inverted range means "nobody" (1 0)
fn ping_group_store(n: &NetNamespace, v: &[i64]) -> Result<(), KernelError> {
    range(v[0], 0, GID_MAX)?;
    range(v[1], 0, GID_MAX)?;
    let (lo, hi) = if v[1] < v[0] {
        (1, 0)
    } else {
        (v[0] as u32, v[1] as u32)
    };
    n.sysctl.set_ping_group(lo, hi);
    Ok(())
}

fn ping_group_show(n: &NetNamespace) -> Vec<i64> {
    let (lo, hi) = n.sysctl.ping_group();
    vec![i64::from(lo), i64::from(hi)]
}

/// Linux ipv4_local_port_range: 1..65535, low <= high, low above the
/// privileged ports
fn port_range_store(n: &NetNamespace, v: &[i64]) -> Result<(), KernelError> {
    range(v[0], 1, 65535)?;
    range(v[1], 1, 65535)?;
    if v[1] < v[0] || v[0] < i64::from(crate::net::inet::af_inet::PROT_SOCK) {
        return Err(KernelError::InvalidArgument);
    }
    n.port_range.set(v[0] as u16, v[1] as u16);
    Ok(())
}

fn port_range_show(n: &NetNamespace) -> Vec<i64> {
    let (lo, hi) = n.port_range.get();
    vec![i64::from(lo), i64::from(hi)]
}

fn frag_show(n: &NetNamespace, high: bool) -> Vec<i64> {
    let s = &n.sysctl;
    let v = if high { &s.frag_high } else { &s.frag_low };
    vec![v.load(Ordering::Relaxed) as i64]
}

/// ipfrag_high_thresh >= ipfrag_low_thresh (Linux extra1/extra2 bounds)
fn frag_store(n: &NetNamespace, high: bool, v: &[i64]) -> Result<(), KernelError> {
    let s = &n.sysctl;
    if high {
        range(v[0], s.frag_low.load(Ordering::Relaxed) as i64, i64::MAX)?;
        s.frag_high.store(v[0] as usize, Ordering::Relaxed);
    } else {
        range(v[0], 0, s.frag_high.load(Ordering::Relaxed) as i64)?;
        s.frag_low.store(v[0] as usize, Ordering::Relaxed);
    }
    Ok(())
}

fn mem3_show(m: &[AtomicI32; 3]) -> Vec<i64> {
    m.iter()
        .map(|v| i64::from(v.load(Ordering::Relaxed)))
        .collect()
}

/// tcp_rmem / tcp_wmem: three integers, each at least `min` (Linux
/// proc_dointvec_minmax)
fn mem3_store(m: &[AtomicI32; 3], v: &[i64], min: i64) -> Result<(), KernelError> {
    for &x in v {
        range(x, min, INT_MAX)?;
    }
    for (a, &x) in m.iter().zip(v) {
        a.store(x as i32, Ordering::Relaxed);
    }
    Ok(())
}

fn ca_show(n: &NetNamespace) -> String {
    let i = n.sysctl.tcp_ca.load(Ordering::Relaxed) as usize;
    String::from(crate::net::tcp::cong::ALGOS[i].name())
}

/// tcp_congestion_control: a built-in algorithm (Linux
/// tcp_set_default_congestion_control: ENOENT when no module provides
/// it, EPERM for a restricted one outside the initial namespace)
fn ca_store(n: &NetNamespace, name: &str) -> Result<(), KernelError> {
    use crate::net::tcp::cong;
    let i = cong::find(name).ok_or(KernelError::NotFound)?;
    cong::set_default(is_init(n), i)?;
    n.sysctl.tcp_ca.store(i as u8, Ordering::Relaxed);
    Ok(())
}

fn ro_text(_: &NetNamespace, _: &str) -> Result<(), KernelError> {
    Err(KernelError::PermissionDenied)
}

fn no_ints(_: &NetNamespace) -> Vec<i64> {
    Vec::new()
}

fn ro(_: &NetNamespace, _: &[i64]) -> Result<(), KernelError> {
    Err(KernelError::PermissionDenied)
}

/// The /proc/sys/net files of every namespace (Linux ipv4_net_table,
/// netns_core_table, ip4_frags_ns_ctl_table, devinet's ip_forward,
/// unix_table)
pub static CTLS: &[NetCtl] = &[
    NetCtl {
        path: "net/ipv4/ping_group_range",
        mode: 0o644,
        global: false,
        show: ping_group_show,
        store: ping_group_store,
        text: None,
    },
    NetCtl {
        path: "net/ipv4/ip_local_port_range",
        mode: 0o644,
        global: false,
        show: port_range_show,
        store: port_range_store,
        text: None,
    },
    NetCtl {
        path: "net/ipv4/icmp_echo_ignore_all",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.icmp_echo_ignore_all),
        store: |n, v| set_bool(n, |s| &s.icmp_echo_ignore_all, v),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/icmp_echo_ignore_broadcasts",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.icmp_echo_ignore_bcast),
        store: |n, v| set_bool(n, |s| &s.icmp_echo_ignore_bcast, v),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/icmp_ratelimit",
        mode: 0o644,
        global: false,
        show: |n| get_i32(n, |s| &s.icmp_ratelimit),
        store: |n, v| set_int(n, |s| &s.icmp_ratelimit, v, 0, INT_MAX),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/icmp_ratemask",
        mode: 0o644,
        global: false,
        show: |n| get_i32(n, |s| &s.icmp_ratemask),
        store: |n, v| set_int(n, |s| &s.icmp_ratemask, v, INT_MIN, INT_MAX),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/icmp_msgs_per_sec",
        mode: 0o644,
        global: false,
        show: |n| get_i32(n, |s| &s.icmp_msgs_per_sec),
        store: |n, v| set_int(n, |s| &s.icmp_msgs_per_sec, v, 0, INT_MAX),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/icmp_msgs_burst",
        mode: 0o644,
        global: false,
        show: |n| get_i32(n, |s| &s.icmp_msgs_burst),
        store: |n, v| set_int(n, |s| &s.icmp_msgs_burst, v, 0, INT_MAX),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_syn_retries",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.tcp_syn_retries),
        store: |n, v| {
            range(v[0], 1, MAX_SYNCNT)?;
            n.sysctl
                .tcp_syn_retries
                .store(v[0] as u8, Ordering::Relaxed);
            Ok(())
        },
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_syn_linear_timeouts",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.tcp_syn_linear_timeouts),
        store: |n, v| {
            range(v[0], 0, MAX_SYNCNT)?;
            n.sysctl
                .tcp_syn_linear_timeouts
                .store(v[0] as u8, Ordering::Relaxed);
            Ok(())
        },
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_synack_retries",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.tcp_synack_retries),
        store: |n, v| set_u8(n, |s| &s.tcp_synack_retries, v),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_syncookies",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.tcp_syncookies),
        store: |n, v| set_u8(n, |s| &s.tcp_syncookies, v),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_max_syn_backlog",
        mode: 0o644,
        global: false,
        show: |n| get_i32(n, |s| &s.tcp_max_syn_backlog),
        store: |n, v| set_int(n, |s| &s.tcp_max_syn_backlog, v, INT_MIN, INT_MAX),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_fastopen",
        mode: 0o644,
        global: false,
        show: |n| get_i32(n, |s| &s.tcp_fastopen),
        store: |n, v| set_int(n, |s| &s.tcp_fastopen, v, INT_MIN, INT_MAX),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_fastopen_blackhole_timeout_sec",
        mode: 0o644,
        global: false,
        show: |n| get_i32(n, |s| &s.tcp_fastopen_blackhole_timeout),
        // Linux proc_tfo_blackhole_detect_timeout: a write restarts the
        // pauses
        store: |n, v| {
            set_int(n, |s| &s.tcp_fastopen_blackhole_timeout, v, 0, INT_MAX)?;
            n.tcp.tfo_disable_times.store(0, Ordering::Relaxed);
            Ok(())
        },
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_fastopen_key",
        mode: 0o600,
        global: false,
        show: no_ints,
        store: ro,
        text: Some(NetText {
            show: |n| crate::net::tcp::fastopen::key_show(n.tcp.fastopen_ctx().as_ref()),
            store: |n, s| {
                n.tcp
                    .fastopen_reset(crate::net::tcp::fastopen::key_store(s)?);
                Ok(())
            },
        }),
    },
    NetCtl {
        path: "net/ipv4/tcp_retries1",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.tcp_retries1),
        store: |n, v| set_u8(n, |s| &s.tcp_retries1, v),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_mtu_probing",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.tcp_mtu_probing),
        store: |n, v| set_u8(n, |s| &s.tcp_mtu_probing, v),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_base_mss",
        mode: 0o644,
        global: false,
        show: |n| get_i32(n, |s| &s.tcp_base_mss),
        store: |n, v| set_int(n, |s| &s.tcp_base_mss, v, i64::from(i32::MIN), INT_MAX),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_min_snd_mss",
        mode: 0o644,
        global: false,
        show: |n| get_i32(n, |s| &s.tcp_min_snd_mss),
        store: |n, v| set_int(n, |s| &s.tcp_min_snd_mss, v, 48, 65535),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_mtu_probe_floor",
        mode: 0o644,
        global: false,
        show: |n| get_i32(n, |s| &s.tcp_mtu_probe_floor),
        store: |n, v| set_int(n, |s| &s.tcp_mtu_probe_floor, v, 48, 65535),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_probe_threshold",
        mode: 0o644,
        global: false,
        show: |n| get_i32(n, |s| &s.tcp_probe_threshold),
        store: |n, v| {
            set_int(
                n,
                |s| &s.tcp_probe_threshold,
                v,
                i64::from(i32::MIN),
                INT_MAX,
            )
        },
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_probe_interval",
        mode: 0o644,
        global: false,
        show: |n| get_i32(n, |s| &s.tcp_probe_interval),
        store: |n, v| set_int(n, |s| &s.tcp_probe_interval, v, 0, 4_294_967),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_retries2",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.tcp_retries2),
        store: |n, v| set_u8(n, |s| &s.tcp_retries2, v),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_fin_timeout",
        mode: 0o644,
        global: false,
        show: |n| get_i32(n, |s| &s.tcp_fin_timeout),
        store: |n, v| set_int(n, |s| &s.tcp_fin_timeout, v, 1, INT_MAX / 1000),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_window_scaling",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.tcp_window_scaling),
        store: |n, v| set_u8(n, |s| &s.tcp_window_scaling, v),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_timestamps",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.tcp_timestamps),
        store: |n, v| set_u8(n, |s| &s.tcp_timestamps, v),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_sack",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.tcp_sack),
        store: |n, v| set_u8(n, |s| &s.tcp_sack, v),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_dsack",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.tcp_dsack),
        store: |n, v| set_u8(n, |s| &s.tcp_dsack, v),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_reordering",
        mode: 0o644,
        global: false,
        show: |n| get_i32(n, |s| &s.tcp_reordering),
        store: |n, v| {
            let max = n.sysctl.tcp_max_reordering.load(Ordering::Relaxed);
            set_int(n, |s| &s.tcp_reordering, v, 1, i64::from(max))
        },
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_max_reordering",
        mode: 0o644,
        global: false,
        show: |n| get_i32(n, |s| &s.tcp_max_reordering),
        store: |n, v| set_int(n, |s| &s.tcp_max_reordering, v, 1, INT_MAX),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_recovery",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.tcp_recovery),
        store: |n, v| set_u8(n, |s| &s.tcp_recovery, v),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_early_retrans",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.tcp_early_retrans),
        store: |n, v| {
            range(v[0], 0, 4)?;
            n.sysctl
                .tcp_early_retrans
                .store(v[0] as u8, Ordering::Relaxed);
            Ok(())
        },
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_rfc1337",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.tcp_rfc1337),
        store: |n, v| set_u8(n, |s| &s.tcp_rfc1337, v),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_rmem",
        mode: 0o644,
        global: false,
        show: |n| mem3_show(&n.sysctl.tcp_rmem),
        store: |n, v| mem3_store(&n.sysctl.tcp_rmem, v, TCP_MIN_RCVBUF),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_wmem",
        mode: 0o644,
        global: false,
        show: |n| mem3_show(&n.sysctl.tcp_wmem),
        store: |n, v| mem3_store(&n.sysctl.tcp_wmem, v, 1),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_app_win",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.tcp_app_win),
        store: |n, v| {
            range(v[0], 0, 31)?;
            n.sysctl.tcp_app_win.store(v[0] as u8, Ordering::Relaxed);
            Ok(())
        },
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_rcvbuf_low_rtt",
        mode: 0o644,
        global: false,
        show: |n| get_i32(n, |s| &s.tcp_rcvbuf_low_rtt),
        store: |n, v| set_int(n, |s| &s.tcp_rcvbuf_low_rtt, v, 0, INT_MAX),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_tw_reuse",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.tcp_tw_reuse),
        store: |n, v| {
            range(v[0], 0, 2)?;
            n.sysctl.tcp_tw_reuse.store(v[0] as u8, Ordering::Relaxed);
            Ok(())
        },
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_tw_reuse_delay",
        mode: 0o644,
        global: false,
        show: |n| {
            vec![i64::from(
                n.sysctl.tcp_tw_reuse_delay.load(Ordering::Relaxed),
            )]
        },
        store: |n, v| {
            // Linux tcp_tw_reuse_delay_max: TCP_PAWS_MSL
            range(v[0], 1, 60_000)?;
            n.sysctl
                .tcp_tw_reuse_delay
                .store(v[0] as u32, Ordering::Relaxed);
            Ok(())
        },
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_max_tw_buckets",
        mode: 0o644,
        global: false,
        show: |n| vec![i64::from(n.tcp_net.max_tw_buckets())],
        store: |n, v| n.tcp_net.set_max_tw_buckets(v[0]),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_challenge_ack_limit",
        mode: 0o644,
        global: false,
        show: |n| vec![i64::from(n.tcp_net.challenge_limit())],
        store: |n, v| n.tcp_net.set_challenge_limit(v[0]),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_moderate_rcvbuf",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.tcp_moderate_rcvbuf),
        store: |n, v| set_u8(n, |s| &s.tcp_moderate_rcvbuf, v),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_keepalive_time",
        mode: 0o644,
        global: false,
        show: |n| get_i32(n, |s| &s.tcp_keepalive_time),
        store: |n, v| set_int(n, |s| &s.tcp_keepalive_time, v, 1, INT_MAX / 1000),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_keepalive_intvl",
        mode: 0o644,
        global: false,
        show: |n| get_i32(n, |s| &s.tcp_keepalive_intvl),
        store: |n, v| set_int(n, |s| &s.tcp_keepalive_intvl, v, 1, INT_MAX / 1000),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_keepalive_probes",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.tcp_keepalive_probes),
        store: |n, v| set_u8(n, |s| &s.tcp_keepalive_probes, v),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_frto",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.tcp_frto),
        store: |n, v| set_u8(n, |s| &s.tcp_frto, v),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_min_rtt_wlen",
        mode: 0o644,
        global: false,
        show: |n| get_i32(n, |s| &s.tcp_min_rtt_wlen),
        store: |n, v| set_int(n, |s| &s.tcp_min_rtt_wlen, v, 0, 86400),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_autocorking",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.tcp_autocorking),
        store: |n, v| set_bool(n, |s| &s.tcp_autocorking, v),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_limit_output_bytes",
        mode: 0o644,
        global: false,
        show: |n| get_i32(n, |s| &s.tcp_limit_output_bytes),
        store: |n, v| {
            set_int(
                n,
                |s| &s.tcp_limit_output_bytes,
                v,
                i64::from(i32::MIN),
                INT_MAX,
            )
        },
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_comp_sack_nr",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.tcp_comp_sack_nr),
        store: |n, v| set_u8(n, |s| &s.tcp_comp_sack_nr, v),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_comp_sack_rtt_percent",
        mode: 0o644,
        global: false,
        show: |n| get_i32(n, |s| &s.tcp_comp_sack_rtt_percent),
        store: |n, v| set_int(n, |s| &s.tcp_comp_sack_rtt_percent, v, 1, 1000),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_comp_sack_delay_ns",
        mode: 0o644,
        global: false,
        show: |n| vec![n.sysctl.tcp_comp_sack_delay_ns.load(Ordering::Relaxed) as i64],
        store: |n, v| {
            let ns = v.first().and_then(|&v| u64::try_from(v).ok());
            let ns = ns.ok_or(KernelError::InvalidArgument)?;
            n.sysctl.tcp_comp_sack_delay_ns.store(ns, Ordering::Relaxed);
            Ok(())
        },
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_slow_start_after_idle",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.tcp_slow_start_after_idle),
        store: |n, v| set_u8(n, |s| &s.tcp_slow_start_after_idle, v),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_orphan_retries",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.tcp_orphan_retries),
        store: |n, v| set_u8(n, |s| &s.tcp_orphan_retries, v),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_congestion_control",
        mode: 0o644,
        global: false,
        show: no_ints,
        store: ro,
        text: Some(NetText {
            show: ca_show,
            store: ca_store,
        }),
    },
    NetCtl {
        path: "net/ipv4/tcp_available_congestion_control",
        mode: 0o444,
        global: true,
        show: no_ints,
        store: ro,
        text: Some(NetText {
            show: |_| crate::net::tcp::cong::names(),
            store: ro_text,
        }),
    },
    // Linux ipv4_net_table, its data global (tcp_cong_list's flags):
    // read-only outside init_net
    NetCtl {
        path: "net/ipv4/tcp_allowed_congestion_control",
        mode: 0o644,
        global: true,
        show: no_ints,
        store: ro,
        text: Some(NetText {
            show: |_| crate::net::tcp::cong::allowed_names(),
            store: |_, s| crate::net::tcp::cong::set_allowed(s),
        }),
    },
    // Linux ipv4_route_netns_table: a write bumps the namespace's route
    // cache generation (ipv4_sysctl_rtcache_flush)
    NetCtl {
        path: "net/ipv4/route/flush",
        mode: 0o200,
        global: false,
        show: no_ints,
        store: ro,
        text: Some(NetText {
            show: |_| String::new(),
            store: crate::net::inet::route::rtcache_flush,
        }),
    },
    NetCtl {
        path: "net/ipv4/udp_rmem_min",
        mode: 0o644,
        global: false,
        show: |n| get_i32(n, |s| &s.udp_rmem_min),
        store: |n, v| set_int(n, |s| &s.udp_rmem_min, v, 1, INT_MAX),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/udp_wmem_min",
        mode: 0o644,
        global: false,
        show: |n| get_i32(n, |s| &s.udp_wmem_min),
        store: |n, v| set_int(n, |s| &s.udp_wmem_min, v, 1, INT_MAX),
        text: None,
    },
    // Linux devinet's ctl_forward_entry: "all"'s forwarding
    NetCtl {
        path: "net/ipv4/ip_forward",
        mode: 0o644,
        global: false,
        show: |n| {
            let v = n.devconf_all.get(crate::net::inet::devconf::ci::FORWARDING);
            vec![i64::from(v)]
        },
        store: |n, v| crate::net::inet::devconf::forward_store(n, &Target::All, v),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/ip_forward_use_pmtu",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.ip_fwd_use_pmtu),
        store: |n, v| set_u8(n, |s| &s.ip_fwd_use_pmtu, v),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/ip_forward_update_priority",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.ip_fwd_update_priority),
        store: |n, v| set_bool(n, |s| &s.ip_fwd_update_priority, v),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/ipfrag_high_thresh",
        mode: 0o644,
        global: false,
        show: |n| frag_show(n, true),
        store: |n, v| frag_store(n, true, v),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/ipfrag_low_thresh",
        mode: 0o644,
        global: false,
        show: |n| frag_show(n, false),
        store: |n, v| frag_store(n, false, v),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/ipfrag_time",
        mode: 0o644,
        global: false,
        show: |n| get_i32(n, |s| &s.frag_time),
        store: |n, v| set_int(n, |s| &s.frag_time, v, 1, INT_MAX),
        text: None,
    },
    // Linux ip4_frags_ns_ctl_table: proc_dointvec_minmax, at least 0
    NetCtl {
        path: "net/ipv4/ipfrag_max_dist",
        mode: 0o644,
        global: false,
        show: |n| get_i32(n, |s| &s.frag_max_dist),
        store: |n, v| set_int(n, |s| &s.frag_max_dist, v, 0, INT_MAX),
        text: None,
    },
    NetCtl {
        path: "net/core/somaxconn",
        mode: 0o644,
        global: false,
        show: |n| get_i32(n, |s| &s.somaxconn),
        store: |n, v| set_int(n, |s| &s.somaxconn, v, 0, INT_MAX),
        text: None,
    },
    NetCtl {
        path: "net/unix/max_dgram_qlen",
        mode: 0o644,
        global: false,
        show: |n| get_i32(n, |s| &s.unix_max_dgram_qlen),
        store: |n, v| set_int(n, |s| &s.unix_max_dgram_qlen, v, 0, INT_MAX),
        text: None,
    },
    NetCtl {
        path: "net/ipv6/icmp/ratelimit",
        mode: 0o644,
        global: false,
        show: |n| get_i32(n, |s| &s.icmp6_ratelimit),
        store: |n, v| set_int(n, |s| &s.icmp6_ratelimit, v, 0, INT_MAX),
        text: None,
    },
    NetCtl {
        path: "net/ipv6/bindv6only",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.ipv6_bindv6only),
        store: |n, v| set_bool(n, |s| &s.ipv6_bindv6only, v),
        text: None,
    },
    NetCtl {
        path: "net/ipv6/ip_nonlocal_bind",
        mode: 0o644,
        global: false,
        show: |n| get_u8(n, |s| &s.ipv6_nonlocal_bind),
        store: |n, v| set_u8(n, |s| &s.ipv6_nonlocal_bind, v),
        text: None,
    },
    NetCtl {
        path: "net/ipv6/ip6frag_high_thresh",
        mode: 0o644,
        global: false,
        show: |n| vec![n.frags6.high_thresh.load(Ordering::Relaxed) as i64],
        store: |n, v| {
            range(
                v[0],
                n.frags6.low_thresh.load(Ordering::Relaxed) as i64,
                i64::MAX,
            )?;
            n.frags6.high_thresh.store(v[0] as usize, Ordering::Relaxed);
            Ok(())
        },
        text: None,
    },
    NetCtl {
        path: "net/ipv6/ip6frag_low_thresh",
        mode: 0o644,
        global: false,
        show: |n| vec![n.frags6.low_thresh.load(Ordering::Relaxed) as i64],
        store: |n, v| {
            range(v[0], 0, n.frags6.high_thresh.load(Ordering::Relaxed) as i64)?;
            n.frags6.low_thresh.store(v[0] as usize, Ordering::Relaxed);
            Ok(())
        },
        text: None,
    },
    NetCtl {
        path: "net/ipv6/ip6frag_time",
        mode: 0o644,
        global: false,
        show: |n| vec![(n.frags6.timeout_ms.load(Ordering::Relaxed) / 1000) as i64],
        store: |n, v| {
            range(v[0], 1, INT_MAX)?;
            n.frags6
                .timeout_ms
                .store((v[0] as usize).saturating_mul(1000), Ordering::Relaxed);
            Ok(())
        },
        text: None,
    },
    NetCtl {
        path: "net/ipv6/route/flush",
        mode: 0o200,
        global: false,
        show: no_ints,
        store: ro,
        text: Some(NetText {
            show: |_| String::new(),
            store: crate::net::inet::route::rtcache_flush,
        }),
    },
];

/// The machine-wide network sysctls, registered for the initial
/// namespace only (Linux ipv4_table, net_core_table): absent elsewhere
pub static INIT_CTLS: &[NetCtl] = &[
    NetCtl {
        path: "net/ipv4/tcp_mem",
        mode: 0o644,
        global: false,
        show: |_| crate::net::tcp::mem::sysctl_show(),
        store: |_, v| crate::net::tcp::mem::sysctl_store(v),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/tcp_max_orphans",
        mode: 0o644,
        global: false,
        show: |_| crate::net::tcp::mem::max_orphans_show(),
        store: |_, v| crate::net::tcp::mem::max_orphans_store(v),
        text: None,
    },
    NetCtl {
        path: "net/ipv4/udp_mem",
        mode: 0o644,
        global: false,
        show: |_| crate::net::udp::mem::sysctl_show(),
        store: |_, v| crate::net::udp::mem::sysctl_store(v),
        text: None,
    },
    NetCtl {
        path: "net/core/netdev_unregister_timeout_secs",
        mode: 0o644,
        global: false,
        show: |_| {
            let s = crate::net::rtnl::UNREGISTER_TIMEOUT_SECS.load(Ordering::Relaxed);
            vec![i64::from(s)]
        },
        store: |_, v| {
            range(v[0], 1, 3600)?;
            crate::net::rtnl::UNREGISTER_TIMEOUT_SECS.store(v[0] as u32, Ordering::Relaxed);
            Ok(())
        },
        text: None,
    },
    NetCtl {
        path: "net/core/mem_pcpu_rsv",
        mode: 0o644,
        global: false,
        show: |_| crate::net::core::proto_mem::rsv_show(),
        store: |_, v| crate::net::core::proto_mem::rsv_store(v),
        text: None,
    },
];
