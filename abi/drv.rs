//! `#[repr(C)]` ABI types and constants shared across the kernel / driver
//! `.ko` boundary.
//!
//! Strictly generic kernel-wide primitives only — zero subsystem-specific
//! (SCSI, USB, etc.) types live here.

use core::ffi::c_void;

use crate::fs::HkFile;
pub use crate::fs::HkTimespec;

// ============================================================================
// Opaque kernel handles
// ============================================================================

/// Opaque handle to a kernel sleeping `sync::Mutex<()>`.
#[repr(C)]
pub struct HkSleepMutex {
    _opaque: [u8; 0],
}

/// Opaque handle to a kernel `sync::Spinlock<()>` (tracked by lockdep).
#[repr(C)]
pub struct HkSpinLock {
    _opaque: [u8; 0],
}

/// Opaque weak reference to a loadable module (`Box<Weak<Module>>`).
/// Does NOT increment `Module.refcnt`; used to pin owning modules on `open()`.
#[repr(C)]
pub struct HkModWeak {
    _opaque: [u8; 0],
}

/// Opaque counted reference to a loadable module (`ModuleRef`).
#[repr(C)]
pub struct HkModRef {
    _opaque: [u8; 0],
}

/// Opaque kernel IRQ-safe spinlock (`sync::IrqSpinlock<()>`).
#[repr(C)]
pub struct HkIrqSpinLock {
    _opaque: [u8; 0],
}

/// Opaque kernel reader/writer semaphore (`sync::RwSem<()>`).
#[repr(C)]
pub struct HkRwSem {
    _opaque: [u8; 0],
}

/// Opaque kernel wait queue (`sync::waitqueue::WaitQueue`).
#[repr(C)]
pub struct HkWaitQueue {
    _opaque: [u8; 0],
}

/// Opaque kernel poll table (`&mut PollTable`).
#[repr(C)]
pub struct HkPollTable {
    _opaque: [u8; 0],
}

/// Opaque kernel completion (`sync::completion::Completion`).
#[repr(C)]
pub struct HkCompletion {
    _opaque: [u8; 0],
}

/// Opaque kernel workqueue (`&'static Workqueue`).
#[repr(C)]
pub struct HkWorkqueue {
    _opaque: [u8; 0],
}

/// Opaque kernel work item (`Arc<IrqSpinlock<Work>>`).
#[repr(C)]
pub struct HkWork {
    _opaque: [u8; 0],
}

/// Opaque kernel delayed work item (`Arc<IrqSpinlock<DelayedWork>>`).
#[repr(C)]
pub struct HkDelayedWork {
    _opaque: [u8; 0],
}

/// Opaque kernel timer (`TimerList`).
#[repr(C)]
pub struct HkTimer {
    _opaque: [u8; 0],
}

/// Opaque kernel IDA allocator (`util::ida::Ida`).
#[repr(C)]
pub struct HkIda {
    _opaque: [u8; 0],
}

/// Opaque kernel device-model bus (`&'static BusType`).
#[repr(C)]
pub struct HkBus {
    _opaque: [u8; 0],
}

/// Opaque kernel device-model class (`&'static Class`).
#[repr(C)]
pub struct HkClass {
    _opaque: [u8; 0],
}

/// Opaque kernel device-model driver (`&'static Driver`).
#[repr(C)]
pub struct HkDriver {
    _opaque: [u8; 0],
}

/// Opaque kernel device (`Device`, owned `Arc` or borrowed per API).
#[repr(C)]
pub struct HkDevice {
    _opaque: [u8; 0],
}

/// Opaque kernfs node (`&KNode`).
#[repr(C)]
pub struct HkKNode {
    _opaque: [u8; 0],
}

/// Opaque sysfs text output buffer (the kernel's `SeqBuf`).
#[repr(C)]
pub struct HkSysBuf {
    _opaque: [u8; 0],
}

/// Opaque uevent environment collector (`&mut Vec<Vec<u8>>`).
#[repr(C)]
pub struct HkUeventEnv {
    _opaque: [u8; 0],
}

/// Opaque kernfs active-protection break guard (`OwnedActiveBreak`).
#[repr(C)]
pub struct HkActiveBreak {
    _opaque: [u8; 0],
}

/// Opaque IRQ registration handle.
#[repr(C)]
pub struct HkIrqHandle {
    _opaque: [u8; 0],
}

/// Opaque unified PCI IRQ vector set (`Arc<PciIrqVectors>`).
#[repr(C)]
pub struct HkPciIrqVectors {
    _opaque: [u8; 0],
}

/// Opaque unified PCI IRQ per-vector handler (`Box<PciIrqHandler<_>>`).
#[repr(C)]
pub struct HkPciIrqHandler {
    _opaque: [u8; 0],
}

/// Opaque loaded firmware image (`Box<Firmware>`).
#[repr(C)]
pub struct HkFirmware {
    _opaque: [u8; 0],
}

/// Opaque `IovDest` cursor (`&mut IovDest`).
#[repr(C)]
pub struct HkIovDest {
    _opaque: [u8; 0],
}

/// Opaque `IovSource` cursor (`&mut IovSource`).
#[repr(C)]
pub struct HkIovSource {
    _opaque: [u8; 0],
}

/// Opaque bio (`Box<Bio>`) for bio-based drivers, or blk-mq `Box<Request>`
/// for blk-mq drivers.
#[repr(C)]
pub struct HkBio {
    _opaque: [u8; 0],
}

/// One physical segment from a `Bio` or `Request::segs()` (used by `hk_bio_fill_segs`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct HkBioSeg {
    pub frame: u64,
    pub offset: usize,
    pub len: usize,
}

/// Opaque completion list (`&mut RequestList`) passed to `HkMqOps::complete`.
#[repr(C)]
pub struct HkBioList {
    _opaque: [u8; 0],
}

/// Opaque blk-mq queue set (`Arc<BlkMq>`).
#[repr(C)]
pub struct HkBlkMq {
    _opaque: [u8; 0],
}

/// Opaque registered gendisk handle.
#[repr(C)]
pub struct HkDiskHandle {
    _opaque: [u8; 0],
}

/// Opaque network device (`Arc<NetDevice>`).
#[repr(C)]
pub struct HkNetDev {
    _opaque: [u8; 0],
}

/// Opaque weak reference to a network device (`Box<Weak<NetDevice>>`).
#[repr(C)]
pub struct HkNetDevWeak {
    _opaque: [u8; 0],
}

/// Opaque NAPI polling context (`Arc<Napi>`).
#[repr(C)]
pub struct HkNapi {
    _opaque: [u8; 0],
}

/// Opaque network packet buffer (`Box<SkBuff>`).
#[repr(C)]
pub struct HkSkb {
    _opaque: [u8; 0],
}

/// Opaque dynamic TTY handle.
#[repr(C)]
pub struct HkTtyHandle {
    _opaque: [u8; 0],
}

/// Opaque dynamic console handle.
#[repr(C)]
pub struct HkConsoleHandle {
    _opaque: [u8; 0],
}

/// Opaque registered trace system (`&'static TraceSystem`).
#[repr(C)]
pub struct HkTraceSystem {
    _opaque: [u8; 0],
}

/// Opaque registered trace event (`&'static TraceEvent`).
#[repr(C)]
pub struct HkTraceEvent {
    _opaque: [u8; 0],
}

/// Opaque input device builder (`Box<InputDevConfig>`) before registration.
#[repr(C)]
pub struct HkInputBuilder {
    _opaque: [u8; 0],
}

/// Opaque registered input device (`Arc<InputDev>`).
#[repr(C)]
pub struct HkInputDev {
    _opaque: [u8; 0],
}

/// Opaque borrowed netlink socket (`&NlSock`) passed to netlink handlers.
#[repr(C)]
pub struct HkNlSock {
    _opaque: [u8; 0],
}

/// Opaque owned kernel socket (`Arc<dyn ProtoOps>`).
#[repr(C)]
pub struct HkKSock {
    _opaque: [u8; 0],
}

/// Opaque owned dynamic integer network sysctl (`Arc<DynNetCtl>`).
#[repr(C)]
pub struct HkNetSysctl {
    _opaque: [u8; 0],
}

// ============================================================================
// Constants
// ============================================================================

/// Workqueue flags (match `task::workqueue::wq_flags`).
pub const HK_WQ_MEM_RECLAIM: u32 = 1 << 0;
pub const HK_WQ_UNBOUND: u32 = 1 << 1;
pub const HK_WQ_HIGHPRI: u32 = 1 << 2;

/// DMA transfer direction (match `mm::dma::DmaDirection`).
pub const HK_DMA_TO_DEVICE: u32 = 0;
pub const HK_DMA_FROM_DEVICE: u32 = 1;
pub const HK_DMA_BIDIRECTIONAL: u32 = 2;

/// IRQ handler return values (match `irq::IrqReturn`).
pub const HK_IRQ_NONE: i32 = 0;
pub const HK_IRQ_HANDLED: i32 = 1;

/// Bio operation codes (match `block::bio::BioOp`).
pub const HK_BIO_READ: u32 = 0;
pub const HK_BIO_WRITE: u32 = 1;
pub const HK_BIO_FLUSH: u32 = 2;

/// blk-mq `queue_rq` return codes (match `block::blk_mq::Queued`).
pub const HK_MQ_STARTED: i32 = 0;
pub const HK_MQ_BUSY: i32 = 1;
pub const HK_MQ_FAILED: i32 = 2;
pub const HK_MQ_RESOURCE: i32 = 3;

/// Default NAPI poll weight (match `net::dev::NAPI_POLL_WEIGHT`).
pub const HK_NAPI_POLL_WEIGHT: usize = 64;

/// Standard RX skb headroom (match `net::skb::NET_SKB_PAD`).
pub const HK_NET_SKB_PAD: usize = 64;

/// Ethtool driver string length (match `net::ethtool::ETH_GSTRING_LEN`).
pub const HK_ETH_GSTRING_LEN: usize = 32;

/// Console flags (match `printk::console::ConsoleFlags`).
pub const HK_CON_ENABLED: u16 = 1 << 0;
pub const HK_CON_BOOT: u16 = 1 << 1;
pub const HK_CON_PRINTBUFFER: u16 = 1 << 2;
pub const HK_CON_CONSDEV: u16 = 1 << 3;

/// Standard wakeup threshold for TTY write buffers (Linux `WAKEUP_CHARS`).
pub const HK_TTY_WAKEUP_CHARS: usize = 256;

/// PCI wildcard ID (match `hw::pci::driver::PCI_ANY_ID`).
pub const HK_PCI_ANY_ID: u32 = !0;

/// Flags for `hk_pci_alloc_irq_vectors` (match Linux `PCI_IRQ_*`).
pub const HK_PCI_IRQ_LEGACY: u32 = 1 << 0;
pub const HK_PCI_IRQ_MSI: u32 = 1 << 1;
pub const HK_PCI_IRQ_MSIX: u32 = 1 << 2;
pub const HK_PCI_IRQ_ALL_TYPES: u32 = HK_PCI_IRQ_LEGACY | HK_PCI_IRQ_MSI | HK_PCI_IRQ_MSIX;

/// Selected interrupt mode returned by `hk_pci_irq_vectors_mode`.
pub const HK_PCI_IRQ_MODE_LEGACY: u32 = 0;
pub const HK_PCI_IRQ_MODE_MSI: u32 = 1;
pub const HK_PCI_IRQ_MODE_MSIX: u32 = 2;

/// Capability bitmap selector for `hk_input_builder_set_bit`.
pub const HK_INPUT_BIT_EV: u32 = 0;
pub const HK_INPUT_BIT_KEY: u32 = 1;
pub const HK_INPUT_BIT_REL: u32 = 2;
pub const HK_INPUT_BIT_ABS: u32 = 3;
pub const HK_INPUT_BIT_MSC: u32 = 4;
pub const HK_INPUT_BIT_LED: u32 = 5;
pub const HK_INPUT_BIT_SND: u32 = 6;
pub const HK_INPUT_BIT_SW: u32 = 7;
pub const HK_INPUT_BIT_PROP: u32 = 8;

// ============================================================================
// Block open/medium/write-cache ABI types
// ============================================================================

/// The volatile write cache of a disk, if any (Linux `BLK_FEAT_WRITE_CACHE`,
/// `BLK_FEAT_FUA`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteCache {
    /// None: what is written is on the medium.
    Through = 0,
    /// Written data is safe after a flush.
    Back = 1,
    /// The same, and the disk takes writes that bypass it (FUA).
    BackFua = 2,
}

impl WriteCache {
    /// Decode a `WriteCache` discriminant stored atomically as `u8`.
    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Through,
            1 => Self::Back,
            _ => Self::BackFua,
        }
    }
}

/// What a removable disk has in it now.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Medium {
    /// Its size in 512-byte sectors.
    pub sectors: u64,
    pub cache: WriteCache,
}

/// Whether the file an ioctl came through may write (Linux `BLK_OPEN_WRITE`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read = 0,
    Write = 1,
}

/// What of the disk the file has open (Linux `bdev_is_partition`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Extent {
    Disk = 0,
    Partition = 1,
}

/// The open block device an ioctl came through, for a driver that must not
/// let it do more than the file can.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BdevOpen {
    pub access: Access,
    pub extent: Extent,
}

// ============================================================================
// Device model & sysfs ops tables
// ============================================================================

/// Operations table for a dynamically registered `BusType`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkBusOps {
    pub ctx: *mut c_void,
    pub matches:
        unsafe extern "C" fn(ctx: *mut c_void, dev: *const HkDevice, drv: *const HkDriver) -> bool,
    pub uevent:
        Option<unsafe extern "C" fn(ctx: *mut c_void, dev: *const HkDevice, env: *mut HkUeventEnv)>,
    pub drv_attrs:
        Option<unsafe extern "C" fn(ctx: *mut c_void, drv: *const HkDriver, dir: *const HkKNode)>,
    pub drop_ctx: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
}

/// Devnode naming callback signature for classes and individual devices.
pub type HkDevnodeFn = unsafe extern "C" fn(
    ctx: *mut c_void,
    dev: *const HkDevice,
    buf: *mut u8,
    cap: usize,
    len_out: *mut usize,
    mode_out: *mut u16,
) -> bool;

/// Operations table for a dynamically registered `Class`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkClassOps {
    pub ctx: *mut c_void,
    pub devnode: Option<HkDevnodeFn>,
    pub uevent:
        Option<unsafe extern "C" fn(ctx: *mut c_void, dev: *const HkDevice, env: *mut HkUeventEnv)>,
    pub drop_ctx: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
    pub is_block: bool,
    pub _pad: [u8; 7],
}

/// Operations table for a dynamically registered `Driver`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkDriverOps {
    pub ctx: *mut c_void,
    pub probe: unsafe extern "C" fn(
        ctx: *mut c_void,
        dev: *const HkDevice,
        bound_out: *mut *mut c_void,
    ) -> i32,
    pub remove: Option<unsafe extern "C" fn(bound: *mut c_void)>,
    pub shutdown: Option<unsafe extern "C" fn(bound: *mut c_void)>,
    pub drop_bound: Option<unsafe extern "C" fn(bound: *mut c_void)>,
    pub drop_ctx: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
}

/// Arguments for `hk_device_create`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkDeviceCreateArgs {
    pub name: *const u8,
    pub name_len: usize,
    pub parent: *const HkDevice,
    pub bus: *const HkBus,
    pub class: *const HkClass,
    pub devtype: *const u8,
    pub devtype_len: usize,
    pub data: *mut c_void,
    pub drop_data: Option<unsafe extern "C" fn(data: *mut c_void)>,
    pub devnode: Option<HkDevnodeFn>,
    pub devnode_ctx: *mut c_void,
    pub drop_devnode_ctx: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
    pub attrs: Option<unsafe extern "C" fn(ctx: *mut c_void, dev: *const HkDevice) -> i32>,
    pub attrs_ctx: *mut c_void,
    pub major: u16,
    pub minor: u16,
    pub has_devt: bool,
    pub _pad: [u8; 3],
}

/// Operations table for a sysfs text attribute (`kernfs::Attr`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkAttrOps {
    pub ctx: *mut c_void,
    pub show: Option<unsafe extern "C" fn(ctx: *mut c_void, out: *mut HkSysBuf) -> i32>,
    pub store: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            data: *const u8,
            len: usize,
            accepted_out: *mut usize,
        ) -> i32,
    >,
    pub drop_ctx: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
}

/// Operations table for a sysfs binary attribute (`kernfs::BinAttr`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkBinAttrOps {
    pub ctx: *mut c_void,
    pub size: unsafe extern "C" fn(ctx: *mut c_void) -> u64,
    pub read: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            off: u64,
            buf: *mut u8,
            len: usize,
            read_out: *mut usize,
        ) -> i32,
    >,
    pub write: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            off: u64,
            data: *const u8,
            len: usize,
            written_out: *mut usize,
        ) -> i32,
    >,
    pub drop_ctx: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
}

// ============================================================================
// PCI, CharDev, GenDisk, NetDev, TTY, Input, DRM ops tables
// ============================================================================

/// One PCI device ID match entry (matches `hw::pci::driver::PciDeviceId`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HkPciId {
    pub vendor: u32,
    pub device: u32,
    pub subvendor: u32,
    pub subdevice: u32,
    pub class: u32,
    pub class_mask: u32,
}

impl HkPciId {
    /// Match any PCI device whose class code matches `(class, class_mask)`.
    pub const fn class(class: u32, class_mask: u32) -> Self {
        Self {
            vendor: HK_PCI_ANY_ID,
            device: HK_PCI_ANY_ID,
            subvendor: HK_PCI_ANY_ID,
            subdevice: HK_PCI_ANY_ID,
            class,
            class_mask,
        }
    }

    /// Match a specific `(vendor, device)` PCI ID pair.
    pub const fn device(vendor: u16, device: u16) -> Self {
        Self {
            vendor: vendor as u32,
            device: device as u32,
            subvendor: HK_PCI_ANY_ID,
            subdevice: HK_PCI_ANY_ID,
            class: 0,
            class_mask: 0,
        }
    }

    /// Match any PCI device from `vendor`.
    pub const fn vendor(vendor: u16) -> Self {
        Self {
            vendor: vendor as u32,
            device: HK_PCI_ANY_ID,
            subvendor: HK_PCI_ANY_ID,
            subdevice: HK_PCI_ANY_ID,
            class: 0,
            class_mask: 0,
        }
    }
}

/// Operations table for a dynamically registered character device.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkCharDevOps {
    pub ctx: *mut c_void,
    pub open: Option<unsafe extern "C" fn(ctx: *mut c_void, file: *const HkFile) -> i32>,
    pub release: Option<unsafe extern "C" fn(ctx: *mut c_void, file: *const HkFile)>,
    pub read: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            file: *const HkFile,
            dst: *mut HkIovDest,
            has_pos: bool,
            pos: u64,
            read_out: *mut usize,
        ) -> i32,
    >,
    pub write: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            file: *const HkFile,
            src: *mut HkIovSource,
            has_pos: bool,
            pos: u64,
            written_out: *mut usize,
        ) -> i32,
    >,
    pub llseek: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            file: *const HkFile,
            offset: i64,
            whence: i32,
            new_pos_out: *mut u64,
        ) -> i32,
    >,
    pub ioctl: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            file: *const HkFile,
            cmd: u32,
            arg: u64,
            ret_out: *mut i64,
        ) -> i32,
    >,
    pub poll: Option<
        unsafe extern "C" fn(ctx: *mut c_void, file: *const HkFile, pt: *mut HkPollTable) -> u16,
    >,
    pub drop_ctx: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
    pub can_poll: bool,
    pub positional: bool,
    pub _pad: [u8; 6],
}

/// Queue limits passed to `hk_disk_add`.
/// Zero fields inherit `QueueLimits::default()`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct HkQueueLimits {
    pub logical_block_size: u32,
    pub physical_block_size: u32,
    pub max_sectors: u32,
    pub max_hw_sectors: u32,
    pub max_segments: u32,
    pub max_segment_size: u32,
    pub dma_alignment: u32,
    pub io_min: u32,
    pub io_opt: u32,
    pub alignment_offset: u32,
    pub rotational: bool,
    pub nowait: bool,
    pub _pad: [u8; 2],
}

impl Default for HkQueueLimits {
    fn default() -> Self {
        Self {
            logical_block_size: 0,
            physical_block_size: 0,
            max_sectors: 0,
            max_hw_sectors: 0,
            max_segments: 0,
            max_segment_size: 0,
            dma_alignment: 0,
            io_min: 0,
            io_opt: 0,
            alignment_offset: 0,
            rotational: true,
            nowait: false,
            _pad: [0; 2],
        }
    }
}

/// Disk geometry for `HDIO_GETGEO` (matches `block::genhd::HdGeometry`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct HkHdGeometry {
    pub heads: u8,
    pub sectors: u8,
    pub cylinders: u16,
    pub _pad: u32,
    pub start: u64,
}

/// Operations table for one blk-mq hardware or poll queue (`MqOps`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkMqOps {
    pub ctx: *mut c_void,
    pub queue_rq: unsafe extern "C" fn(ctx: *mut c_void, bio: *mut HkBio, err_out: *mut i32) -> i32,
    pub commit: unsafe extern "C" fn(ctx: *mut c_void),
    pub complete: unsafe extern "C" fn(ctx: *mut c_void, done: *mut HkBioList),
    pub depth: usize,
    pub drop_ctx: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
}

/// Ethtool ring parameters (`net::ethtool::EthtoolRing`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct HkEthtoolRing {
    pub rx_max_pending: u32,
    pub tx_max_pending: u32,
    pub rx_pending: u32,
    pub tx_pending: u32,
}

/// Ethtool channel parameters (`net::ethtool::EthtoolChannels`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct HkEthtoolChannels {
    pub max_rx: u32,
    pub max_tx: u32,
    pub max_other: u32,
    pub max_combined: u32,
    pub rx_count: u32,
    pub tx_count: u32,
    pub other_count: u32,
    pub combined_count: u32,
}

/// Ethtool metadata returned by a loadable NIC driver (`net::ethtool::EthtoolInfo`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct HkEthtoolInfo {
    pub driver: [u8; HK_ETH_GSTRING_LEN],
    pub driver_len: u8,
    pub has_driver: bool,
    pub has_link_settings: bool,
    pub duplex: u8,
    pub port: u8,
    pub autoneg: u8,
    pub has_ring: bool,
    pub has_channels: bool,
    pub speed: u32,
    pub supported: u32,
    pub advertising: u32,
    pub ring: HkEthtoolRing,
    pub channels: HkEthtoolChannels,
    /// The driver keeps a message mask, `msglevel`.
    pub has_msglevel: bool,
    pub msglevel: u32,
}

/// Features a driver announces in `HkNetDevOps::features` (Linux
/// `NETIF_F_SG`, `HW_CSUM`, `RXCSUM`, `TSO`, `TSO_ECN`, `GSO_UDP_L4`).
pub const HK_NETIF_F_SG: u64 = 1 << 0;
pub const HK_NETIF_F_HW_CSUM: u64 = 1 << 1;
pub const HK_NETIF_F_RXCSUM: u64 = 1 << 2;
pub const HK_NETIF_F_TSO: u64 = 1 << 3;
pub const HK_NETIF_F_TSO_ECN: u64 = 1 << 4;
pub const HK_NETIF_F_GSO_UDP_L4: u64 = 1 << 5;

/// `HkSkbTx::gso_type`.
pub const HK_GSO_NONE: u8 = 0;
pub const HK_GSO_TCP4: u8 = 1;
pub const HK_GSO_UDP_L4: u8 = 2;

/// Most DMA segments of one skb: its head and `MAX_SKB_FRAGS` fragments.
pub const HK_SKB_MAX_SEGS: usize = 18;

/// What a driver needs to know to send an skb (Linux `skb->len`, `ip_summed`,
/// `csum_start`, `csum_offset` and `skb_shinfo`'s `gso_*`). Offsets are from
/// the start of the frame.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HkSkbTx {
    pub len: u32,
    /// Bytes in the head; all headers of a GSO skb are there.
    pub headlen: u32,
    /// The device sums from here to the end (`CHECKSUM_PARTIAL`, `csum`).
    pub csum_start: u16,
    /// and stores the sum this far after `csum_start`.
    pub csum_offset: u16,
    /// The network header.
    pub nh_off: u16,
    pub gso_size: u16,
    pub gso_segs: u16,
    pub gso_type: u8,
    pub csum: bool,
    /// CWR is set (`SKB_GSO_TCP_ECN`).
    pub gso_ecn: bool,
    pub _pad: [u8; 3],
}

/// One piece of an skb as the device sees it.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HkDmaSeg {
    pub addr: u64,
    pub len: u32,
    pub _pad: u32,
}

/// What a device shall receive (`RxMode`); the lists are valid during the call.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkRxMode {
    pub uc: *const [u8; 6],
    pub uc_count: usize,
    pub mc: *const [u8; 6],
    pub mc_count: usize,
    pub promisc: bool,
    pub allmulti: bool,
}

/// Operations table for a loadable network device (`NetDeviceOps`).
///
/// `xmit` takes ownership of `skb` and must eventually release it via
/// `hk_skb_free` (immediately for bounce-buffer NICs or upon TX DMA
/// completion for zero-copy NICs).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkNetDevOps {
    pub ctx: *mut c_void,
    /// Send `skb`, which is the driver's from now on (Linux
    /// `ndo_start_xmit`); 0, or an errno if it was dropped. It has
    /// fragments, a checksum to finish or several segments only as far as
    /// `features` says so (`hk_skb_tx_info`); fragments are reached by
    /// `hk_skb_dma_map` alone, as others may write their pages.
    pub xmit: unsafe extern "C" fn(ctx: *mut c_void, skb: *mut HkSkb) -> i32,
    pub open: Option<unsafe extern "C" fn(ctx: *mut c_void, dev: *const HkNetDev) -> i32>,
    pub stop: Option<unsafe extern "C" fn(ctx: *mut c_void, dev: *const HkNetDev) -> i32>,
    pub set_rx_mode: Option<unsafe extern "C" fn(ctx: *mut c_void, mode: *const HkRxMode)>,
    pub ethtool_info: Option<unsafe extern "C" fn(ctx: *mut c_void, out: *mut HkEthtoolInfo)>,
    pub post_alloc: Option<unsafe extern "C" fn(ctx: *mut c_void, dev: *const HkNetDev) -> i32>,
    pub drop_ctx: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
    pub mtu: u32,
    pub max_mtu: u32,
    /// `HK_NETIF_F_*`.
    pub features: u64,
    /// The device filters by a list of unicast addresses.
    pub unicast_filter: bool,
    /// Set the speed and duplex a virtual device tells (Linux
    /// `->set_link_ksettings`).
    pub set_link: Option<unsafe extern "C" fn(ctx: *mut c_void, speed: u32, duplex: u8) -> i32>,
    /// Set the ring sizes, which are not above the maxima (Linux
    /// `->set_ringparam`).
    pub set_ring: Option<unsafe extern "C" fn(ctx: *mut c_void, rx: u32, tx: u32) -> i32>,
    /// Set the number of queue pairs, from 1 to the maximum (Linux
    /// `->set_channels`).
    pub set_channels: Option<unsafe extern "C" fn(ctx: *mut c_void, combined: u32) -> i32>,
}

/// Operations table for a dynamically registered `Disk` (bio-based or blk-mq).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkDiskOps {
    pub ctx: *mut c_void,
    /// Required for bio-based disks (`mq == null`); `None` for blk-mq disks.
    pub submit_bio: Option<unsafe extern "C" fn(ctx: *mut c_void, bio: *mut HkBio)>,
    pub getgeo: Option<unsafe extern "C" fn(ctx: *mut c_void, geo_out: *mut HkHdGeometry) -> i32>,
    pub ioctl: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            from: BdevOpen,
            cmd: u32,
            arg: u64,
            ret_out: *mut i64,
        ) -> i32,
    >,
    pub drop_ctx: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
    /// A removable disk's check for another medium, at the first open: 1
    /// if it changed, what it is in `*medium`; 0 if not; -ENOMEDIUM
    /// without one.
    pub check_media: Option<unsafe extern "C" fn(ctx: *mut c_void, medium: *mut Medium) -> i32>,
}

/// Subset of `KTermios` passed across the module TTY `set_termios` boundary.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HkTtyTermios {
    pub c_cflag: u32,
    pub c_ispeed: u32,
    pub c_ospeed: u32,
}

/// Operations table for a dynamically registered TTY / console driver.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkTtyOps {
    pub ctx: *mut c_void,
    pub write: unsafe extern "C" fn(
        ctx: *mut c_void,
        data: *const u8,
        len: usize,
        written_out: *mut usize,
    ) -> i32,
    pub stop: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
    pub start: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
    pub send_xchar: Option<unsafe extern "C" fn(ctx: *mut c_void, ch: u8)>,
    pub write_room: Option<unsafe extern "C" fn(ctx: *mut c_void) -> usize>,
    pub chars_in_buffer: Option<unsafe extern "C" fn(ctx: *mut c_void) -> usize>,
    pub flush_buffer: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
    pub shutdown: Option<unsafe extern "C" fn(ctx: *mut c_void, down: bool, drop_dtr: bool)>,
    pub activate:
        Option<unsafe extern "C" fn(ctx: *mut c_void, admin: bool, up_out: *mut bool) -> i32>,
    /// Apply hardware line settings (baud rate, data bits, parity, stop bits).
    /// Runs in thread context under `Tty.ldata` (sleeping Mutex); may update
    /// `*new` in place to reflect hardware-clamped settings.
    pub set_termios: Option<
        unsafe extern "C" fn(ctx: *mut c_void, new: *mut HkTtyTermios, old: *const HkTtyTermios),
    >,
    pub console_write: Option<unsafe extern "C" fn(ctx: *mut c_void, data: *const u8, len: usize)>,
    pub console_kick: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
    pub drop_ctx: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
}

/// Input device identity (`input::codes::InputId`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HkInputId {
    pub bustype: u16,
    pub vendor: u16,
    pub product: u16,
    pub version: u16,
}

/// Input absolute-axis parameters (`input::codes::InputAbsInfo`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HkInputAbsInfo {
    pub value: i32,
    pub minimum: i32,
    pub maximum: i32,
    pub fuzz: i32,
    pub flat: i32,
    pub resolution: i32,
}

/// Operations table for a loadable input device (`input::InputDevOps`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkInputDevOps {
    pub ctx: *mut c_void,
    /// Device-directed event (`EV_LED`, `EV_SND`, `EV_REP`). Runs under
    /// `InputDev.event_lock` (`IrqSpinlock`) — MUST NOT sleep or allocate.
    pub event:
        Option<unsafe extern "C" fn(ctx: *mut c_void, type_: u16, code: u16, value: i32) -> i32>,
    pub open: Option<unsafe extern "C" fn(ctx: *mut c_void) -> i32>,
    pub close: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
    pub drop_ctx: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
}

// ============================================================================
// 2D DRM / fbcon scanout devices (`kernel/gfx/core.rs`, `kernel/module/exports/drm.rs`)
// ============================================================================

/// Firmware-provided linear framebuffer descriptor (`BOOT_FRAMEBUFFER`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HkBootFbInfo {
    /// Physical base address of the firmware framebuffer.
    pub phys_addr: u64,
    /// Total framebuffer size in bytes.
    pub size: u64,
    /// Display width in pixels.
    pub width: u32,
    /// Display height in pixels.
    pub height: u32,
    /// Bytes per scanline (may exceed `width * bytes_per_pixel`).
    pub pitch: u32,
    /// Pixel format: 0 = Xrgb8888, 1 = Xbgr8888, 2 = Rgb888, 3 = Rgb565.
    pub format: u32,
}

/// Opaque handle returned by `hk_drm_register`.
#[repr(C)]
pub struct HkDrmDev {
    _opaque: [u8; 0],
}

// ============================================================================
// Virtual netdev, RTNL link ops, Netfilter, Genetlink, UDP encap, iSCSI NL
// ============================================================================

/// Receive handler return values (Linux `rx_handler_result_t`).
pub const HK_RX_HANDLER_CONSUMED: u32 = 0;
pub const HK_RX_HANDLER_ANOTHER: u32 = 1;
pub const HK_RX_HANDLER_PASS: u32 = 2;

/// Virtual link-layer header type for [`HkVirtNetDevOps::link_type`].
pub const HK_LINK_INFO_ETHER: u8 = 0;
pub const HK_LINK_INFO_NONE: u8 = 1;

/// Netfilter protocol families (Linux `NFPROTO_*`).
pub const HK_NFPROTO_INET: u8 = 1;
pub const HK_NFPROTO_IPV4: u8 = 2;
pub const HK_NFPROTO_ARP: u8 = 3;
pub const HK_NFPROTO_BRIDGE: u8 = 7;
pub const HK_NFPROTO_IPV6: u8 = 10;

/// Netfilter hook points (Linux `NF_INET_*` / `NF_BR_*`).
pub const HK_NF_INET_PRE_ROUTING: u8 = 0;
pub const HK_NF_INET_LOCAL_IN: u8 = 1;
pub const HK_NF_INET_FORWARD: u8 = 2;
pub const HK_NF_INET_LOCAL_OUT: u8 = 3;
pub const HK_NF_INET_POST_ROUTING: u8 = 4;

/// Netfilter verdicts (Linux `NF_*`).
pub const HK_NF_DROP: u32 = 0;
pub const HK_NF_ACCEPT: u32 = 1;
pub const HK_NF_STOLEN: u32 = 2;

/// Per-skb conntrack state tags.
pub const HK_NF_CT_NONE: u8 = 0;
pub const HK_NF_CT_NEW: u8 = 1;
pub const HK_NF_CT_ESTABLISHED: u8 = 2;
pub const HK_NF_CT_RELATED: u8 = 3;
pub const HK_NF_CT_INVALID: u8 = 4;

/// Genetlink operation capability flags (Linux `GENL_*`).
pub const HK_GENL_CMD_CAP_DO: u32 = 0x02;
pub const HK_GENL_CMD_CAP_DUMP: u32 = 0x04;
pub const HK_GENL_UNS_ADMIN_PERM: u32 = 0x10;

/// Context passed to a registered Netfilter hook callback.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkNfHookState {
    pub pf: u8,
    pub hook: u8,
    pub _pad: [u8; 2],
    pub netns_id: u64,
    pub in_ifindex: u32,
    pub out_ifindex: u32,
    pub in_dev: *const HkNetDev,
    pub out_dev: *const HkNetDev,
}

/// Netfilter hook callback signature.
pub type HkNfHookFn =
    extern "C" fn(ctx: *mut c_void, skb: *mut HkSkb, state: *const HkNfHookState) -> u32;

/// `NETLINK_NETFILTER` subsystem handler callback signature.
pub type HkNfnlHandlerFn = extern "C" fn(
    ctx: *mut c_void,
    nl_sock: *const HkNlSock,
    netns_id: u64,
    portid: u32,
    data: *const u8,
    len: usize,
) -> i32;

/// `NETLINK_ISCSI` kernel handler callback signature.
pub type HkIscsiNlFn = extern "C" fn(
    ctx: *mut c_void,
    nl_sock: *const HkNlSock,
    netns_id: u64,
    portid: u32,
    data: *const u8,
    len: usize,
) -> i32;

/// Port receive handler callback (Linux `rx_handler_func_t`).
pub type HkRxHandlerFn = unsafe extern "C" fn(ctx: *mut c_void, skb: *mut HkSkb) -> u32;

/// Kernel UDP encapsulation receive callback (`vxlan`, `wireguard`).
pub type HkUdpEncapFn = unsafe extern "C" fn(
    ctx: *mut c_void,
    skb: *mut HkSkb,
    src_family: u16,
    src_addr: *const u8,
    src_port: u16,
    dst_addr: *const u8,
    dst_port: u16,
) -> i32;

/// Dynamic RTNL link kind operations (Linux `struct rtnl_link_ops`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkRtnlLinkOps {
    pub ctx: *mut c_void,
    /// Allocate a virtual `NetDevice` (without registering it; RTNL is held).
    /// Must store the owned `*mut HkNetDev` (from `hk_netdev_alloc_rtnl`) into
    /// `*dev_out` and return 0, or return negative errno.
    pub newlink: unsafe extern "C" fn(
        ctx: *mut c_void,
        netns_id: u64,
        name: *const u8,
        name_len: usize,
        mac: *const u8,
        has_mac: bool,
        info_data: *const u8,
        info_data_len: usize,
        dev_out: *mut *mut HkNetDev,
    ) -> i32,
    /// Optional `RTM_NEWLINK` `IFLA_INFO_DATA` update on an existing link.
    pub changelink: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            dev: *const HkNetDev,
            info_data: *const u8,
            info_data_len: usize,
        ) -> i32,
    >,
    /// Optional `RTM_DELLINK` pre-unregister notification under RTNL.
    pub dellink: Option<unsafe extern "C" fn(ctx: *mut c_void, dev: *const HkNetDev)>,
}

/// Extended operations table for a loadable virtual network device (`bridge`,
/// `vxlan`, `wireguard`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkVirtNetDevOps {
    pub ops: HkNetDevOps,
    pub link_kind: *const u8,
    pub link_kind_len: usize,
    /// `HK_LINK_INFO_ETHER` or `HK_LINK_INFO_NONE`.
    pub link_type: u8,
    pub _pad: [u8; 7],
    pub add_slave: Option<
        unsafe extern "C" fn(ctx: *mut c_void, dev: *const HkNetDev, slave: *const HkNetDev) -> i32,
    >,
    pub del_slave: Option<
        unsafe extern "C" fn(ctx: *mut c_void, dev: *const HkNetDev, slave: *const HkNetDev) -> i32,
    >,
    /// Optional callback writing `IFLA_INFO_DATA` attribute bytes into `buf[..cap]`,
    /// returning the number of bytes written.
    pub fill_link_info:
        Option<unsafe extern "C" fn(ctx: *mut c_void, buf: *mut u8, cap: usize) -> usize>,
}

/// Generic netlink command descriptor for a dynamic family.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct HkGenlOp {
    pub cmd: u8,
    pub _pad: [u8; 3],
    pub flags: u32,
}

/// Generic netlink handler callback for a dynamic module family.
///
/// Return `0` on success (kernel sends ACK if `NLM_F_ACK`), `> 0` if a dump
/// was completed/started (suppressing extra ACK), or `< 0` for negative errno.
pub type HkGenlHandlerFn = unsafe extern "C" fn(
    ctx: *mut c_void,
    nl_sock: *const HkNlSock,
    netns_id: u64,
    portid: u32,
    seq: u32,
    cmd: u8,
    nl_flags: u16,
    attrs: *const u8,
    attrs_len: usize,
) -> i32;

/// 2D rectangle in framebuffer pixel coordinates.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HkDrmRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// One physical scatter-gather run (`phys_addr`, `len` bytes) for backing memory.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HkDrmSgEntry {
    pub addr: u64,
    pub len: u32,
    pub _pad: u32,
}

/// Borrowed framebuffer descriptor passed to `HkDrmOps::fb_create` and
/// embedded in `HkDrmPlaneUpdate`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkDrmFbInfo {
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    /// Pixel format: 0 = Xrgb8888, 1 = Xbgr8888, 2 = Rgb888, 3 = Rgb565.
    pub format: u32,
    pub sg: *const HkDrmSgEntry,
    pub sg_len: usize,
}

/// Flag on [`HkDrmPlaneUpdate::flags`]: active framebuffer or scanout geometry
/// changed (`SETCRTC` / `fbcon` attach & restore) rather than an incremental
/// damage update (`DIRTYFB` / `fbcon` flush).
pub const HK_DRM_PLANE_FB_CHANGED: u32 = 1 << 0;

/// Primary-plane commit descriptor passed to `HkDrmOps::plane_update`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkDrmPlaneUpdate {
    pub crtc_idx: u32,
    pub flags: u32,
    pub fb_priv: u64,
    pub fb: HkDrmFbInfo,
    pub src: HkDrmRect,
    pub damage: HkDrmRect,
}

/// Static display geometry and metadata for a loadable 2D DRM/fbcon driver.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkDrmConfig {
    pub name: *const u8,
    pub name_len: usize,
    pub desc: *const u8,
    pub desc_len: usize,
    pub width: u32,
    pub height: u32,
    /// Pixel format: 0 = Xrgb8888, 1 = Xbgr8888, 2 = Rgb888, 3 = Rgb565.
    pub format: u32,
    /// Refresh rate in Hz (default 60 if 0).
    pub refresh_hz: u32,
    /// Non-zero to also attach the primary scanout to `fbcon`.
    pub attach_fbcon: u8,
    pub _pad: [u8; 7],
}

/// Hardware callbacks for a loadable 2D DRM/KMS driver (always thread context).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkDrmOps {
    pub ctx: *mut c_void,
    pub fb_create: Option<
        unsafe extern "C" fn(ctx: *mut c_void, fb: *const HkDrmFbInfo, out_priv: *mut u64) -> i32,
    >,
    pub fb_destroy: Option<unsafe extern "C" fn(ctx: *mut c_void, fb_priv: u64)>,
    pub plane_update:
        Option<unsafe extern "C" fn(ctx: *mut c_void, update: *const HkDrmPlaneUpdate) -> i32>,
    pub crtc_disable: Option<unsafe extern "C" fn(ctx: *mut c_void, crtc_idx: u32) -> i32>,
    pub drop_ctx: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_cache_roundtrip() {
        assert_eq!(
            WriteCache::from_u8(WriteCache::Through as u8),
            WriteCache::Through
        );
        assert_eq!(
            WriteCache::from_u8(WriteCache::Back as u8),
            WriteCache::Back
        );
        assert_eq!(
            WriteCache::from_u8(WriteCache::BackFua as u8),
            WriteCache::BackFua
        );
    }

    #[test]
    fn pci_irq_flags_disjoint() {
        assert_eq!(HK_PCI_IRQ_LEGACY & HK_PCI_IRQ_MSI, 0);
        assert_eq!(HK_PCI_IRQ_LEGACY & HK_PCI_IRQ_MSIX, 0);
        assert_eq!(HK_PCI_IRQ_MSI & HK_PCI_IRQ_MSIX, 0);
        assert_eq!(
            HK_PCI_IRQ_ALL_TYPES,
            HK_PCI_IRQ_LEGACY | HK_PCI_IRQ_MSI | HK_PCI_IRQ_MSIX
        );
    }

    #[test]
    fn drm_abi_layouts() {
        use core::mem::size_of;
        assert_eq!(size_of::<HkDrmRect>(), 16);
        assert_eq!(size_of::<HkDrmSgEntry>(), 16);
        assert_eq!(size_of::<HkDrmFbInfo>(), 32);
        assert_eq!(size_of::<HkDrmPlaneUpdate>(), 80);
        assert_eq!(size_of::<HkDrmOps>(), 48);
    }
}
