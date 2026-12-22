//! `#[repr(C)]` driver ABI types and `extern "C"` kernel imports for loadable
//! driver `.ko` modules (`__ksymtab`).
//!
//! All struct layouts and function signatures MUST match `hk-kernel`'s
//! `kernel/module/drv_abi.rs` (note: `tools/genmodcrc.py` stamps module CRCs
//! from kernel `Module.symvers` by symbol name and does not inspect module
//! declarations).

use core::ffi::c_void;

use crate::abi::HkFile;

// ============================================================================
// Opaque kernel handles
// ============================================================================

#[repr(C)]
pub struct HkModWeak {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkModRef {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkIrqSpinLock {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkRwSem {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkWaitQueue {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkPollTable {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkCompletion {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkWorkqueue {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkWork {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkDelayedWork {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkTimer {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkIda {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkBus {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkClass {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkDriver {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkDevice {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkKNode {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkSysBuf {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkUeventEnv {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkActiveBreak {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkIrqHandle {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkMsixVectors {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkMsixHandler {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkPciIrqVectors {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkPciIrqHandler {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkFirmware {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkIovDest {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkIovSource {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkBio {
    _opaque: [u8; 0],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct HkBioSeg {
    pub frame: u64,
    pub offset: usize,
    pub len: usize,
}

#[repr(C)]
pub struct HkBioList {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkBlkMq {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkDiskHandle {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkNetDev {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkNetDevWeak {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkNapi {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkSkb {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkTtyHandle {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkConsoleHandle {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkTraceSystem {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkTraceEvent {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkInputBuilder {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct HkInputDev {
    _opaque: [u8; 0],
}

// ============================================================================
// Constants
// ============================================================================

pub const HK_WQ_MEM_RECLAIM: u32 = 1 << 0;
pub const HK_WQ_UNBOUND: u32 = 1 << 1;
pub const HK_WQ_HIGHPRI: u32 = 1 << 2;

pub const HK_DMA_TO_DEVICE: u32 = 0;
pub const HK_DMA_FROM_DEVICE: u32 = 1;
pub const HK_DMA_BIDIRECTIONAL: u32 = 2;

pub const HK_IRQ_NONE: i32 = 0;
pub const HK_IRQ_HANDLED: i32 = 1;

pub const HK_BIO_READ: u32 = 0;
pub const HK_BIO_WRITE: u32 = 1;
pub const HK_BIO_FLUSH: u32 = 2;

pub const HK_MQ_STARTED: i32 = 0;
pub const HK_MQ_BUSY: i32 = 1;
pub const HK_MQ_FAILED: i32 = 2;
pub const HK_MQ_RESOURCE: i32 = 3;

pub const HK_NAPI_POLL_WEIGHT: usize = 64;
pub const HK_NET_SKB_PAD: usize = 64;
pub const HK_ETH_GSTRING_LEN: usize = 32;

pub const HK_CON_ENABLED: u16 = 1 << 0;
pub const HK_CON_BOOT: u16 = 1 << 1;
pub const HK_CON_PRINTBUFFER: u16 = 1 << 2;
pub const HK_CON_CONSDEV: u16 = 1 << 3;

pub const HK_PCI_ANY_ID: u32 = !0;

pub const HK_PCI_IRQ_LEGACY: u32 = 1 << 0;
pub const HK_PCI_IRQ_MSI: u32 = 1 << 1;
pub const HK_PCI_IRQ_MSIX: u32 = 1 << 2;
pub const HK_PCI_IRQ_ALL_TYPES: u32 = HK_PCI_IRQ_LEGACY | HK_PCI_IRQ_MSI | HK_PCI_IRQ_MSIX;

pub const HK_PCI_IRQ_MODE_LEGACY: u32 = 0;
pub const HK_PCI_IRQ_MODE_MSI: u32 = 1;
pub const HK_PCI_IRQ_MODE_MSIX: u32 = 2;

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
// Ops tables (exact mirror of `module/drv_abi.rs`)
// ============================================================================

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

pub type HkDevnodeFn = unsafe extern "C" fn(
    ctx: *mut c_void,
    dev: *const HkDevice,
    buf: *mut u8,
    cap: usize,
    len_out: *mut usize,
    mode_out: *mut u16,
) -> bool;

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

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct HkHdGeometry {
    pub heads: u8,
    pub sectors: u8,
    pub cylinders: u16,
    pub _pad: u32,
    pub start: u64,
}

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

/// The volatile write cache of a disk, if any (Linux BLK_FEAT_WRITE_CACHE,
/// BLK_FEAT_FUA)
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteCache {
    /// None: what is written is on the medium
    Through = 0,
    /// Written data is safe after a flush
    Back = 1,
    /// The same, and the disk takes writes that bypass it (FUA)
    BackFua = 2,
}

/// What a removable disk has in it now
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Medium {
    /// Its size in 512-byte sectors
    pub sectors: u64,
    pub cache: WriteCache,
}

/// Whether the file an ioctl came through may write (Linux BLK_OPEN_WRITE)
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read = 0,
    Write = 1,
}

/// What of the disk the file has open (Linux bdev_is_partition)
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Extent {
    Disk = 0,
    Partition = 1,
}

/// The open block device an ioctl came through
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BdevOpen {
    pub access: Access,
    pub extent: Extent,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkMqDiskCallbacks {
    pub ctx: *mut c_void,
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
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct HkEthtoolRing {
    pub rx_max_pending: u32,
    pub tx_max_pending: u32,
    pub rx_pending: u32,
    pub tx_pending: u32,
}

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
    /// The driver keeps a message mask, `msglevel`
    pub has_msglevel: bool,
    pub msglevel: u32,
}

/// Features a driver announces in `HkNetDevOps::features` (Linux
/// NETIF_F_SG, HW_CSUM, RXCSUM, TSO, TSO_ECN, GSO_UDP_L4)
pub const HK_NETIF_F_SG: u64 = 1 << 0;
pub const HK_NETIF_F_HW_CSUM: u64 = 1 << 1;
pub const HK_NETIF_F_RXCSUM: u64 = 1 << 2;
pub const HK_NETIF_F_TSO: u64 = 1 << 3;
pub const HK_NETIF_F_TSO_ECN: u64 = 1 << 4;
pub const HK_NETIF_F_GSO_UDP_L4: u64 = 1 << 5;

/// `HkSkbTx::gso_type`
pub const HK_GSO_NONE: u8 = 0;
pub const HK_GSO_TCP4: u8 = 1;
pub const HK_GSO_UDP_L4: u8 = 2;

/// Most DMA segments of one skb: its head and MAX_SKB_FRAGS fragments
pub const HK_SKB_MAX_SEGS: usize = 18;

/// What a driver needs to know to send an skb (Linux skb->len, ip_summed,
/// csum_start, csum_offset and skb_shinfo's gso_*). Offsets are from the
/// start of the frame.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HkSkbTx {
    pub len: u32,
    /// Bytes in the head; all headers of a GSO skb are there
    pub headlen: u32,
    /// The device sums from here to the end (CHECKSUM_PARTIAL, `csum`)
    pub csum_start: u16,
    /// and stores the sum this far after `csum_start`
    pub csum_offset: u16,
    /// The network header
    pub nh_off: u16,
    pub gso_size: u16,
    pub gso_segs: u16,
    pub gso_type: u8,
    pub csum: bool,
    /// CWR is set (SKB_GSO_TCP_ECN)
    pub gso_ecn: bool,
    pub _pad: [u8; 3],
}

/// One piece of an skb as the device sees it
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HkDmaSeg {
    pub addr: u64,
    pub len: u32,
    pub _pad: u32,
}

/// What a device shall receive (`RxMode`); the lists are valid during
/// the call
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

#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkNetDevOps {
    pub ctx: *mut c_void,
    /// Send `skb`, which is the driver's from now on (Linux
    /// ndo_start_xmit); 0, or an errno if it was dropped. It has
    /// fragments, a checksum to finish or several segments only as far as
    /// `features` says so (`hk_skb_tx_info`); fragments are reached by
    /// `hk_skb_dma_map` alone, as others may write their pages
    pub xmit: unsafe extern "C" fn(ctx: *mut c_void, skb: *mut HkSkb) -> i32,
    pub open: Option<unsafe extern "C" fn(ctx: *mut c_void, dev: *const HkNetDev) -> i32>,
    pub stop: Option<unsafe extern "C" fn(ctx: *mut c_void, dev: *const HkNetDev) -> i32>,
    pub set_rx_mode: Option<unsafe extern "C" fn(ctx: *mut c_void, mode: *const HkRxMode)>,
    pub ethtool_info: Option<unsafe extern "C" fn(ctx: *mut c_void, out: *mut HkEthtoolInfo)>,
    pub post_alloc: Option<unsafe extern "C" fn(ctx: *mut c_void, dev: *const HkNetDev) -> i32>,
    pub drop_ctx: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
    pub mtu: u32,
    pub max_mtu: u32,
    /// `HK_NETIF_F_*`
    pub features: u64,
    /// The device filters by a list of unicast addresses
    pub unicast_filter: bool,
    /// Set the speed and duplex a virtual device tells (Linux
    /// ->set_link_ksettings)
    pub set_link: Option<unsafe extern "C" fn(ctx: *mut c_void, speed: u32, duplex: u8) -> i32>,
    /// Set the ring sizes, which are not above the maxima (Linux
    /// ->set_ringparam)
    pub set_ring: Option<unsafe extern "C" fn(ctx: *mut c_void, rx: u32, tx: u32) -> i32>,
    /// Set the number of queue pairs, from 1 to the maximum (Linux
    /// ->set_channels)
    pub set_channels: Option<unsafe extern "C" fn(ctx: *mut c_void, combined: u32) -> i32>,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkDiskOps {
    pub ctx: *mut c_void,
    pub submit_bio: unsafe extern "C" fn(ctx: *mut c_void, bio: *mut HkBio),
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
    /// without one
    pub check_media: Option<unsafe extern "C" fn(ctx: *mut c_void, medium: *mut Medium) -> i32>,
}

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
    pub console_write: Option<unsafe extern "C" fn(ctx: *mut c_void, data: *const u8, len: usize)>,
    pub console_kick: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
    pub drop_ctx: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HkInputId {
    pub bustype: u16,
    pub vendor: u16,
    pub product: u16,
    pub version: u16,
}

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

#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkInputDevOps {
    pub ctx: *mut c_void,
    pub event:
        Option<unsafe extern "C" fn(ctx: *mut c_void, type_: u16, code: u16, value: i32) -> i32>,
    pub open: Option<unsafe extern "C" fn(ctx: *mut c_void) -> i32>,
    pub close: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
    pub drop_ctx: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HkBootFbInfo {
    pub phys_addr: u64,
    pub size: u64,
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub format: u32,
}

#[repr(C)]
pub struct HkDrmDev {
    _opaque: [u8; 0],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HkDrmSgEntry {
    pub addr: u64,
    pub len: u32,
    pub _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkDrmConfig {
    pub name: *const u8,
    pub name_len: usize,
    pub desc: *const u8,
    pub desc_len: usize,
    pub width: u32,
    pub height: u32,
    pub format: u32,
    pub refresh_hz: u32,
    pub attach_fbcon: u8,
    pub _pad: [u8; 7],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkDrmOps {
    pub ctx: *mut c_void,
    pub create_resource: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            resource_id: u32,
            width: u32,
            height: u32,
            format: u32,
            sg: *const HkDrmSgEntry,
            sg_len: usize,
        ) -> i32,
    >,
    pub destroy_resource: Option<unsafe extern "C" fn(ctx: *mut c_void, resource_id: u32)>,
    pub set_scanout: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            scanout_id: u32,
            resource_id: u32,
            x: u32,
            y: u32,
            w: u32,
            h: u32,
        ) -> i32,
    >,
    pub flush_2d: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            resource_id: u32,
            x: u32,
            y: u32,
            w: u32,
            h: u32,
        ) -> i32,
    >,
    pub drop_ctx: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
}

// ============================================================================
// Exported kernel functions (`__ksymtab`)
// ============================================================================

unsafe extern "C" {
    // Module self-ref
    pub fn hk_this_module_weak() -> *mut HkModWeak;
    pub fn hk_module_weak_clone(w: *const HkModWeak) -> *mut HkModWeak;
    pub fn hk_module_weak_free(w: *mut HkModWeak);
    pub fn hk_module_try_get(w: *const HkModWeak) -> *mut HkModRef;
    pub fn hk_module_put(r: *mut HkModRef);

    // Sync, wait queues, completions
    pub fn hk_irq_lock_new(class_key: u64) -> *mut HkIrqSpinLock;
    pub fn hk_irq_lock_acquire(l: *mut HkIrqSpinLock) -> u64;
    pub fn hk_irq_lock_release(l: *mut HkIrqSpinLock, irq_flags: u64);
    pub fn hk_irq_lock_free(l: *mut HkIrqSpinLock);

    pub fn hk_rwsem_new(class_key: u64) -> *mut HkRwSem;
    pub fn hk_rwsem_down_read(r: *mut HkRwSem);
    pub fn hk_rwsem_up_read(r: *mut HkRwSem);
    pub fn hk_rwsem_down_write(r: *mut HkRwSem);
    pub fn hk_rwsem_up_write(r: *mut HkRwSem);
    pub fn hk_rwsem_free(r: *mut HkRwSem);

    pub fn hk_wq_new() -> *mut HkWaitQueue;
    pub fn hk_wq_wake_one(wq: *const HkWaitQueue);
    pub fn hk_wq_wake_all(wq: *const HkWaitQueue);
    pub fn hk_wq_wait_event(
        wq: *const HkWaitQueue,
        pred: unsafe extern "C" fn(*mut c_void) -> bool,
        ctx: *mut c_void,
    );
    pub fn hk_wq_wait_event_interruptible(
        wq: *const HkWaitQueue,
        pred: unsafe extern "C" fn(*mut c_void) -> bool,
        ctx: *mut c_void,
    ) -> i32;
    pub fn hk_wq_wait_event_timeout_ms(
        wq: *const HkWaitQueue,
        pred: unsafe extern "C" fn(*mut c_void) -> bool,
        ctx: *mut c_void,
        timeout_ms: u64,
    ) -> bool;
    pub fn hk_poll_wait(pt: *mut HkPollTable, wq: *const HkWaitQueue);
    pub fn hk_wq_free(wq: *mut HkWaitQueue);

    pub fn hk_comp_new() -> *mut HkCompletion;
    pub fn hk_comp_complete(c: *const HkCompletion);
    pub fn hk_comp_complete_all(c: *const HkCompletion);
    pub fn hk_comp_reinit(c: *const HkCompletion);
    pub fn hk_comp_wait(c: *const HkCompletion);
    pub fn hk_comp_wait_timeout_ms(c: *const HkCompletion, timeout_ms: u64) -> bool;
    pub fn hk_comp_is_done(c: *const HkCompletion) -> bool;
    pub fn hk_comp_free(c: *mut HkCompletion);

    // Workqueues and timers
    pub fn hk_workqueue_create(name: *const u8, name_len: usize, flags: u32) -> *mut HkWorkqueue;
    pub fn hk_workqueue_flush(wq: *mut HkWorkqueue);
    pub fn hk_workqueue_destroy(wq: *mut HkWorkqueue);

    pub fn hk_work_new(
        func: unsafe extern "C" fn(*mut c_void),
        ctx: *mut c_void,
        drop_ctx: Option<unsafe extern "C" fn(*mut c_void)>,
    ) -> *mut HkWork;
    pub fn hk_work_queue(wq: *mut HkWorkqueue, work: *const HkWork) -> bool;
    pub fn hk_work_flush(work: *const HkWork) -> bool;
    pub fn hk_work_free(work: *mut HkWork);

    pub fn hk_delayed_work_new(
        func: unsafe extern "C" fn(*mut c_void),
        ctx: *mut c_void,
        drop_ctx: Option<unsafe extern "C" fn(*mut c_void)>,
    ) -> *mut HkDelayedWork;
    pub fn hk_delayed_work_mod_ms(
        wq: *mut HkWorkqueue,
        dw: *const HkDelayedWork,
        delay_ms: u64,
    ) -> bool;
    pub fn hk_delayed_work_cancel(wq: *mut HkWorkqueue, dw: *const HkDelayedWork) -> bool;
    pub fn hk_delayed_work_cancel_sync(wq: *mut HkWorkqueue, dw: *const HkDelayedWork) -> bool;
    pub fn hk_delayed_work_free(dw: *mut HkDelayedWork);

    pub fn hk_timer_new(
        func: unsafe extern "C" fn(*mut c_void),
        ctx: *mut c_void,
        drop_ctx: Option<unsafe extern "C" fn(*mut c_void)>,
        hard: bool,
    ) -> *mut HkTimer;
    pub fn hk_timer_mod_ms(t: *const HkTimer, delay_ms: u64) -> bool;
    pub fn hk_timer_del_sync(t: *const HkTimer) -> bool;
    pub fn hk_timer_free(t: *mut HkTimer);

    // Time, sleep, alloc scopes, IDA, uaccess
    pub fn hk_monotonic_ns() -> u64;
    pub fn hk_mdelay(ms: u64);
    pub fn hk_msleep(ms: u64);
    pub fn hk_udelay(us: u64);
    pub fn hk_might_sleep();
    pub fn hk_with_gfp_atomic(
        cb: unsafe extern "C" fn(*mut c_void) -> isize,
        ctx: *mut c_void,
    ) -> isize;
    pub fn hk_with_memalloc_noio(
        cb: unsafe extern "C" fn(*mut c_void) -> isize,
        ctx: *mut c_void,
    ) -> isize;

    pub fn hk_ida_new() -> *mut HkIda;
    pub fn hk_ida_alloc(ida: *const HkIda) -> u32;
    pub fn hk_ida_free_id(ida: *const HkIda, id: u32);
    pub fn hk_ida_destroy(ida: *mut HkIda);

    pub fn hk_copy_from_user(dst: *mut u8, user_src: u64, len: usize) -> i32;
    pub fn hk_copy_to_user(user_dst: u64, src: *const u8, len: usize) -> i32;

    // Device model & sysfs
    pub fn hk_uevent_add(env: *mut HkUeventEnv, kv: *const u8, len: usize);
    pub fn hk_bus_register(name: *const u8, name_len: usize, ops: *const HkBusOps) -> *mut HkBus;
    pub fn hk_bus_unregister(bus: *mut HkBus);
    pub fn hk_bus_for_each_dev(
        bus: *const HkBus,
        cb: unsafe extern "C" fn(*const HkDevice, *mut c_void) -> bool,
        ctx: *mut c_void,
    );
    pub fn hk_class_register(
        name: *const u8,
        name_len: usize,
        ops: *const HkClassOps,
    ) -> *mut HkClass;
    pub fn hk_class_unregister(cls: *mut HkClass);
    pub fn hk_driver_register(
        name: *const u8,
        name_len: usize,
        bus: *const HkBus,
        mod_name: *const u8,
        mod_name_len: usize,
        ops: *const HkDriverOps,
    ) -> *mut HkDriver;
    pub fn hk_driver_unregister(drv: *mut HkDriver);
    pub fn hk_driver_ctx(drv: *const HkDriver) -> *mut c_void;
    pub fn hk_driver_name(drv: *const HkDriver, buf: *mut u8, cap: usize) -> usize;
    pub fn hk_driver_attach(drv: *const HkDriver);
    pub fn hk_driver_probe_device(drv: *const HkDriver, dev: *const HkDevice) -> i32;

    pub fn hk_device_create(args: *const HkDeviceCreateArgs, err_out: *mut i32) -> *mut HkDevice;
    pub fn hk_device_get(dev: *const HkDevice) -> *mut HkDevice;
    pub fn hk_device_put(dev: *mut HkDevice);
    pub fn hk_device_del(dev: *const HkDevice);
    pub fn hk_device_data(dev: *const HkDevice) -> *mut c_void;
    pub fn hk_device_drvdata(dev: *const HkDevice) -> *mut c_void;
    pub fn hk_device_parent(dev: *const HkDevice) -> *mut HkDevice;
    pub fn hk_device_driver(dev: *const HkDevice) -> *const HkDriver;
    pub fn hk_device_name(dev: *const HkDevice, buf: *mut u8, cap: usize) -> usize;
    pub fn hk_device_attach(dev: *const HkDevice) -> bool;
    pub fn hk_device_release_driver(dev: *const HkDevice);

    pub fn hk_sysbuf_write(out: *mut HkSysBuf, data: *const u8, len: usize);
    pub fn hk_dev_create_file(
        dev: *const HkDevice,
        name: *const u8,
        name_len: usize,
        mode: u16,
        ops: *const HkAttrOps,
    ) -> i32;
    pub fn hk_dev_create_bin(
        dev: *const HkDevice,
        name: *const u8,
        name_len: usize,
        mode: u16,
        ops: *const HkBinAttrOps,
    ) -> i32;
    pub fn hk_dev_create_link(
        dev: *const HkDevice,
        name: *const u8,
        name_len: usize,
        target: *const HkDevice,
    ) -> i32;
    pub fn hk_dev_remove_child(dev: *const HkDevice, name: *const u8, name_len: usize);
    pub fn hk_dev_break_active_protection(
        dev: *const HkDevice,
        attr_name: *const u8,
        name_len: usize,
    ) -> *mut HkActiveBreak;
    pub fn hk_active_break_drop(guard: *mut HkActiveBreak);
    pub fn hk_knode_create_file(
        dir: *const HkKNode,
        name: *const u8,
        name_len: usize,
        mode: u16,
        ops: *const HkAttrOps,
    ) -> i32;
    pub fn hk_bus_hex_fields(data: *const u8, len: usize, out: *mut u32, max: usize) -> usize;

    // PCI
    pub fn hk_pci_driver_register(
        name: *const u8,
        name_len: usize,
        mod_name: *const u8,
        mod_name_len: usize,
        ids: *const HkPciId,
        id_count: usize,
        ops: *const HkDriverOps,
    ) -> *mut HkDriver;
    pub fn hk_pci_driver_unregister(drv: *mut HkDriver);
    pub fn hk_pci_bar_addr(dev: *const HkDevice, bar: u32, addr_out: *mut u64) -> bool;
    pub fn hk_pci_bar_size(dev: *const HkDevice, bar: u32) -> u64;
    pub fn hk_pci_bar_is_mmio(dev: *const HkDevice, bar: u32) -> bool;
    pub fn hk_pci_enable_mem(dev: *const HkDevice);
    pub fn hk_pci_enable_bus_master(dev: *const HkDevice);
    pub fn hk_pci_disable_device(dev: *const HkDevice);
    pub fn hk_pci_set_power_d3hot(dev: *const HkDevice);
    pub fn hk_pci_disable_intel_ports(dev: *const HkDevice);
    pub fn hk_pci_vendor_id(dev: *const HkDevice) -> u16;
    pub fn hk_pci_device_id(dev: *const HkDevice) -> u16;
    pub fn hk_pci_bus_id(dev: *const HkDevice, buf: *mut u8, cap: usize) -> usize;
    pub fn hk_pci_cfg_read32(dev: *const HkDevice, off: u8) -> u32;
    pub fn hk_pci_cfg_write32(dev: *const HkDevice, off: u8, val: u32);
    pub fn hk_pci_request_irq(
        dev: *const HkDevice,
        handler: unsafe extern "C" fn(u32, *mut c_void) -> i32,
        ctx: *mut c_void,
        drop_ctx: Option<unsafe extern "C" fn(*mut c_void)>,
        err_out: *mut i32,
    ) -> *mut HkIrqHandle;

    // MMIO / DMA / IRQ
    pub fn hk_ioremap(phys: u64, len: usize) -> *mut u8;
    pub fn hk_ioremap_wc(phys: u64, len: usize) -> *mut u8;
    pub fn hk_iounmap(virt: *mut u8, len: usize);
    pub fn hk_dma_alloc_coherent(
        dma_mask: u64,
        size: usize,
        align: usize,
        gfp_atomic: bool,
        dma_addr_out: *mut u64,
    ) -> *mut u8;
    pub fn hk_dma_free_coherent(cpu_addr: *mut u8, dma_addr: u64, size: usize);
    pub fn hk_dma_alloc_frame(gfp_atomic: bool) -> u64;
    pub fn hk_dma_free_frame(phys: u64);
    pub fn hk_phys_to_virt(phys: u64) -> *mut u8;
    pub fn hk_virt_to_phys(virt: *const u8) -> u64;
    pub fn hk_dma_sync_for_cpu(dma_addr: u64, size: usize, dir: u32);
    pub fn hk_dma_sync_for_device(dma_addr: u64, size: usize, dir: u32);
    pub fn hk_request_irq(
        irq_num: u32,
        handler: unsafe extern "C" fn(u32, *mut c_void) -> i32,
        ctx: *mut c_void,
        drop_ctx: Option<unsafe extern "C" fn(*mut c_void)>,
        err_out: *mut i32,
    ) -> *mut HkIrqHandle;
    pub fn hk_free_irq(handle: *mut HkIrqHandle);

    // CharDev
    pub fn hk_register_chardev(
        major: u16,
        minor: u16,
        name: *const u8,
        name_len: usize,
        owner: *const HkModWeak,
        ops: *const HkCharDevOps,
    ) -> i32;
    pub fn hk_unregister_chardev(major: u16, minor: u16);
    pub fn hk_file_set_private(file: *const HkFile, priv_ptr: *mut c_void);
    pub fn hk_file_get_private(file: *const HkFile) -> *mut c_void;
    pub fn hk_file_pos(file: *const HkFile) -> u64;
    pub fn hk_file_set_pos(file: *const HkFile, pos: u64);
    pub fn hk_file_flags(file: *const HkFile) -> u32;
    pub fn hk_file_rdev(file: *const HkFile, major_out: *mut u16, minor_out: *mut u16) -> bool;
    pub fn hk_generic_llseek(
        file: *const HkFile,
        size: u64,
        offset: i64,
        whence: i32,
        new_pos_out: *mut u64,
    ) -> i32;
    pub fn hk_iov_dest_len(dst: *const HkIovDest) -> usize;
    pub fn hk_iov_dest_copy_to(
        dst: *mut HkIovDest,
        src: *const u8,
        len: usize,
        copied_out: *mut usize,
    ) -> i32;
    pub fn hk_iov_src_len(src: *const HkIovSource) -> usize;
    pub fn hk_iov_src_copy_from(
        src: *mut HkIovSource,
        dst: *mut u8,
        len: usize,
        copied_out: *mut usize,
    ) -> i32;

    // GenDisk / Bio
    pub fn hk_register_blkdev(major: u16, name: *const u8, name_len: usize) -> i32;
    pub fn hk_disk_name(
        prefix: *const u8,
        prefix_len: usize,
        index: u32,
        buf: *mut u8,
        cap: usize,
    ) -> usize;
    pub fn hk_disk_add(
        major: u16,
        first_minor: u16,
        minors: u16,
        name: *const u8,
        name_len: usize,
        sectors: u64,
        limits: *const HkQueueLimits,
        cache: WriteCache,
        read_only: bool,
        parent: *const HkDevice,
        owner: *const HkModWeak,
        ops: *const HkDiskOps,
        err_out: *mut i32,
    ) -> *mut HkDiskHandle;
    pub fn hk_disk_del(handle: *mut HkDiskHandle) -> u64;
    pub fn hk_bio_op(bio: *const HkBio) -> u32;
    pub fn hk_bio_fua(bio: *const HkBio) -> bool;
    pub fn hk_bio_sector(bio: *const HkBio) -> u64;
    pub fn hk_bio_seg_count(bio: *const HkBio) -> usize;
    pub fn hk_bio_seg(
        bio: *const HkBio,
        idx: usize,
        frame_out: *mut u64,
        offset_out: *mut usize,
        len_out: *mut usize,
    ) -> bool;
    pub fn hk_bio_endio(bio: *mut HkBio, errno: i32);

    // TTY / Console
    pub fn hk_tty_create(
        name: *const u8,
        name_len: usize,
        major: u16,
        minor: u16,
        parent: *const HkDevice,
        owner: *const HkModWeak,
        serial_termios: bool,
        ops: *const HkTtyOps,
        err_out: *mut i32,
    ) -> *mut HkTtyHandle;
    pub fn hk_tty_hangup(tty: *const HkTtyHandle);
    pub fn hk_tty_write_wakeup(tty: *const HkTtyHandle);
    pub fn hk_tty_flush_flip(tty: *const HkTtyHandle);
    pub fn hk_tty_destroy(tty: *mut HkTtyHandle);
    pub fn hk_console_register_tty(tty: *const HkTtyHandle, flags: u16) -> *mut HkConsoleHandle;
    pub fn hk_console_unregister(con: *mut HkConsoleHandle);
    pub fn hk_console_defer_kick();

    // Tracepoints
    pub fn hk_trace_register_system(
        name: *const u8,
        name_len: usize,
        event_names: *const *const u8,
        event_lens: *const usize,
        event_count: usize,
        events_out: *mut *const HkTraceEvent,
    ) -> *mut HkTraceSystem;
    pub fn hk_trace_unregister_system(sys: *mut HkTraceSystem);
    pub fn hk_trace_event_enabled(ev: *const HkTraceEvent) -> bool;
    pub fn hk_trace_emit(ev: *const HkTraceEvent, msg: *const u8, len: usize);

    // Module parameters, CPU topology, barriers
    pub fn hk_modparam_get(
        modname: *const u8,
        modname_len: usize,
        param: *const u8,
        param_len: usize,
        buf: *mut u8,
        cap: usize,
        found_out: *mut bool,
    ) -> usize;
    pub fn hk_nr_cpu_ids() -> u32;
    pub fn hk_group_cpus_first_cpu(group: u32, nr_cpus: u32, nr_groups: u32) -> u32;
    pub fn hk_dma_rmb();
    pub fn hk_dma_wmb();
    pub fn hk_wmb();

    // Extended PCI / MSI-X / Streaming DMA
    pub fn hk_pci_cfg_read8(dev: *const HkDevice, off: u8) -> u8;
    pub fn hk_pci_cfg_read16(dev: *const HkDevice, off: u8) -> u16;
    pub fn hk_pci_cfg_write16(dev: *const HkDevice, off: u8, val: u16);
    pub fn hk_pci_cap_next(dev: *const HkDevice, prev_pos: u8, cap_id_out: *mut u8) -> u8;
    pub fn hk_pci_irq_num(handle: *const HkIrqHandle) -> u32;
    pub fn hk_pci_msix_enable(
        dev: *const HkDevice,
        cpus: *const u32,
        nr_cpus: usize,
        err_out: *mut i32,
    ) -> *mut HkMsixVectors;
    pub fn hk_pci_msix_len(vecs: *const HkMsixVectors) -> usize;
    pub fn hk_pci_msix_request(
        vecs: *const HkMsixVectors,
        index: usize,
        handler: unsafe extern "C" fn(u32, *mut c_void) -> i32,
        ctx: *mut c_void,
        drop_ctx: Option<unsafe extern "C" fn(*mut c_void)>,
        err_out: *mut i32,
    ) -> *mut HkMsixHandler;
    pub fn hk_pci_msix_free_handler(handle: *mut HkMsixHandler);
    pub fn hk_pci_msix_free_vectors(vecs: *mut HkMsixVectors);
    pub fn hk_pci_alloc_irq_vectors(
        dev: *const HkDevice,
        min_vecs: u32,
        max_vecs: u32,
        flags: u32,
        err_out: *mut i32,
    ) -> *mut HkPciIrqVectors;
    pub fn hk_pci_irq_vectors_len(vecs: *const HkPciIrqVectors) -> usize;
    pub fn hk_pci_irq_vectors_mode(vecs: *const HkPciIrqVectors) -> u32;
    pub fn hk_pci_irq_vector(vecs: *const HkPciIrqVectors, index: usize) -> i32;
    pub fn hk_pci_irq_vectors_request(
        vecs: *const HkPciIrqVectors,
        index: usize,
        handler: unsafe extern "C" fn(u32, *mut c_void) -> i32,
        ctx: *mut c_void,
        drop_ctx: Option<unsafe extern "C" fn(*mut c_void)>,
        err_out: *mut i32,
    ) -> *mut HkPciIrqHandler;
    pub fn hk_pci_irq_vectors_free_handler(handle: *mut HkPciIrqHandler);
    pub fn hk_pci_free_irq_vectors(vecs: *mut HkPciIrqVectors);
    pub fn hk_dma_map_single(dma_mask: u64, cpu_addr: *const u8, size: usize, dir: u32) -> u64;
    pub fn hk_dma_unmap_single(dma_addr: u64, size: usize, dir: u32);
    pub fn hk_dma_max_mapping_size(dma_mask: u64) -> usize;

    // Block major unregister & blk-mq
    pub fn hk_unregister_blkdev(major: u16, name: *const u8, name_len: usize);
    pub fn hk_bio_set_status(bio: *mut HkBio, errno: i32);
    pub fn hk_bio_rq_nr_segs(bio: *const HkBio) -> usize;
    pub fn hk_bio_rq_seg(
        bio: *const HkBio,
        idx: usize,
        frame_out: *mut u64,
        offset_out: *mut usize,
        len_out: *mut usize,
    ) -> bool;
    pub fn hk_bio_rq_fill_segs(bio: *const HkBio, out: *mut HkBioSeg, cap: usize) -> usize;
    pub fn hk_get_random_bytes(buf: *mut u8, len: usize);
    pub fn hk_bio_list_push(list: *mut HkBioList, bio: *mut HkBio);
    pub fn hk_blkmq_create(
        hw_ops: *const HkMqOps,
        nr_hw: usize,
        poll_ops: *const HkMqOps,
        nr_poll: usize,
        err_out: *mut i32,
    ) -> *mut HkBlkMq;
    pub fn hk_blkmq_complete(mq: *const HkBlkMq, hctx_idx: usize);
    pub fn hk_blkmq_poll_all(mq: *const HkBlkMq);
    pub fn hk_blkmq_release(mq: *const HkBlkMq);
    pub fn hk_blkmq_free(mq: *mut HkBlkMq);
    pub fn hk_disk_add_mq(
        major: u16,
        first_minor: u16,
        minors: u16,
        name: *const u8,
        name_len: usize,
        sectors: u64,
        limits: *const HkQueueLimits,
        cache: WriteCache,
        read_only: bool,
        parent: *const HkDevice,
        owner: *const HkModWeak,
        mq: *const HkBlkMq,
        cbs: *const HkMqDiskCallbacks,
        err_out: *mut i32,
    ) -> *mut HkDiskHandle;

    // SkBuff, NetDevice, NAPI
    pub fn hk_skb_alloc(headroom: usize, data_len: usize, gfp_atomic: bool) -> *mut HkSkb;
    pub fn hk_skb_put(skb: *mut HkSkb, len: usize) -> *mut u8;
    pub fn hk_skb_data(skb: *const HkSkb) -> *const u8;
    pub fn hk_skb_len(skb: *const HkSkb) -> usize;
    pub fn hk_skb_tx_info(skb: *const HkSkb, out: *mut HkSkbTx);
    pub fn hk_skb_head_mut(skb: *mut HkSkb) -> *mut u8;
    pub fn hk_skb_may_pull(skb: *mut HkSkb, len: usize) -> bool;
    pub fn hk_skb_pad_to(skb: *mut HkSkb, len: usize) -> bool;
    pub fn hk_skb_dma_map(
        skb: *const HkSkb,
        dma_mask: u64,
        out: *mut HkDmaSeg,
        max: usize,
    ) -> usize;
    pub fn hk_skb_dma_unmap(segs: *const HkDmaSeg, n: usize);
    pub fn hk_skb_free(skb: *mut HkSkb);
    pub fn hk_netif_receive_skb(dev: *const HkNetDev, skb: *mut HkSkb);
    pub fn hk_netdev_register(
        template: *const u8,
        template_len: usize,
        mac: *const u8,
        mac_random: bool,
        parent: *const HkDevice,
        init_carrier_off: bool,
        ops: *const HkNetDevOps,
        err_out: *mut i32,
    ) -> *mut HkNetDev;
    pub fn hk_netdev_unregister(dev: *mut HkNetDev);
    pub fn hk_netdev_downgrade(dev: *const HkNetDev) -> *mut HkNetDevWeak;
    pub fn hk_netdev_weak_upgrade(weak: *const HkNetDevWeak) -> *mut HkNetDev;
    pub fn hk_netdev_put(dev: *mut HkNetDev);
    pub fn hk_netdev_weak_free(weak: *mut HkNetDevWeak);
    pub fn hk_netdev_name(dev: *const HkNetDev, buf: *mut u8, cap: usize) -> usize;
    pub fn hk_netdev_carrier_ok(dev: *const HkNetDev) -> bool;
    pub fn hk_netdev_carrier_on(dev: *const HkNetDev);
    pub fn hk_netdev_carrier_off(dev: *const HkNetDev);
    pub fn hk_netdev_running(dev: *const HkNetDev) -> bool;
    pub fn hk_netdev_restart(dev: *const HkNetDev);
    pub fn hk_netdev_rx_packet(dev: *const HkNetDev, len: usize);
    pub fn hk_netdev_tx_sent(dev: *const HkNetDev, packets: u64, bytes: u64);
    pub fn hk_netdev_inc_multicast(dev: *const HkNetDev);
    pub fn hk_netdev_inc_rx_errors(dev: *const HkNetDev);
    pub fn hk_netdev_inc_rx_dropped(dev: *const HkNetDev);
    pub fn hk_napi_create(
        weight: usize,
        poll_fn: unsafe extern "C" fn(*mut c_void, usize) -> usize,
        ctx: *mut c_void,
        drop_ctx: Option<unsafe extern "C" fn(*mut c_void)>,
        err_out: *mut i32,
    ) -> *mut HkNapi;
    pub fn hk_napi_enable(napi: *const HkNapi);
    pub fn hk_napi_disable(napi: *const HkNapi);
    pub fn hk_napi_schedule(napi: *const HkNapi);
    pub fn hk_napi_complete_done(napi: *const HkNapi, work_done: usize) -> bool;
    pub fn hk_napi_polls(napi: *const HkNapi) -> u64;
    pub fn hk_napi_destroy(napi: *mut HkNapi);

    // x86 I/O ports
    pub fn hk_ioport_inb(port: u16) -> u8;
    pub fn hk_ioport_outb(port: u16, val: u8);

    // Input devices
    pub fn hk_input_builder_new(
        name: *const u8,
        name_len: usize,
        phys: *const u8,
        phys_len: usize,
        uniq: *const u8,
        uniq_len: usize,
        id: *const HkInputId,
        err_out: *mut i32,
    ) -> *mut HkInputBuilder;
    pub fn hk_input_builder_set_bit(builder: *mut HkInputBuilder, kind: u32, bit: u16);
    pub fn hk_input_builder_set_abs(
        builder: *mut HkInputBuilder,
        axis: u16,
        info: *const HkInputAbsInfo,
    );
    pub fn hk_input_builder_set_keymap(
        builder: *mut HkInputBuilder,
        map: *const u16,
        len: usize,
    ) -> i32;
    pub fn hk_input_builder_set_ops(builder: *mut HkInputBuilder, ops: *const HkInputDevOps)
    -> i32;
    pub fn hk_input_builder_free(builder: *mut HkInputBuilder);
    pub fn hk_input_register(builder: *mut HkInputBuilder, err_out: *mut i32) -> *mut HkInputDev;
    pub fn hk_input_unregister(dev: *const HkInputDev);
    pub fn hk_input_put(dev: *mut HkInputDev);
    pub fn hk_input_event(dev: *const HkInputDev, type_: u16, code: u16, value: i32);
    pub fn hk_input_sync(dev: *const HkInputDev);
    pub fn hk_input_lookup_keycode(dev: *const HkInputDev, index: usize) -> u16;

    // 2D DRM / fbcon scanout devices
    pub fn hk_boot_fb_info(out: *mut HkBootFbInfo) -> i32;
    pub fn hk_drm_register(
        cfg: *const HkDrmConfig,
        ops: *const HkDrmOps,
        out_minor: *mut u32,
        err_out: *mut i32,
    ) -> *mut HkDrmDev;
    pub fn hk_drm_unregister(dev: *const HkDrmDev);
    pub fn hk_drm_put(dev: *mut HkDrmDev);

    // Firmware loader (`firmware_class`)
    pub fn hk_request_firmware(
        name: *const u8,
        name_len: usize,
        err_out: *mut i32,
    ) -> *mut HkFirmware;
    pub fn hk_firmware_request_nowarn(
        name: *const u8,
        name_len: usize,
        err_out: *mut i32,
    ) -> *mut HkFirmware;
    pub fn hk_firmware_data(fw: *const HkFirmware) -> *const u8;
    pub fn hk_firmware_size(fw: *const HkFirmware) -> usize;
    pub fn hk_release_firmware(fw: *mut HkFirmware);
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    #[test]
    fn drv_abi_layouts_match_kernel() {
        assert_eq!(size_of::<HkBusOps>(), 40);
        assert_eq!(size_of::<HkClassOps>(), 40);
        assert_eq!(offset_of!(HkClassOps, is_block), 32);
        assert_eq!(size_of::<HkDriverOps>(), 48);
        assert_eq!(size_of::<HkDeviceCreateArgs>(), 120);
        assert_eq!(offset_of!(HkDeviceCreateArgs, major), 112);
        assert_eq!(offset_of!(HkDeviceCreateArgs, has_devt), 116);
        assert_eq!(size_of::<HkAttrOps>(), 32);
        assert_eq!(size_of::<HkBinAttrOps>(), 40);
        assert_eq!(size_of::<HkPciId>(), 24);
        assert_eq!(size_of::<HkCharDevOps>(), 80);
        assert_eq!(offset_of!(HkCharDevOps, can_poll), 72);
        assert_eq!(offset_of!(HkCharDevOps, positional), 73);
        assert_eq!(size_of::<HkQueueLimits>(), 44);
        assert_eq!(offset_of!(HkQueueLimits, rotational), 40);
        assert_eq!(offset_of!(HkQueueLimits, nowait), 41);
        assert_eq!(size_of::<HkHdGeometry>(), 16);
        assert_eq!(offset_of!(HkHdGeometry, start), 8);
        assert_eq!(size_of::<HkMqOps>(), 48);
        assert_eq!(size_of::<HkMqDiskCallbacks>(), 32);
        assert_eq!(size_of::<HkEthtoolRing>(), 16);
        assert_eq!(size_of::<HkEthtoolChannels>(), 32);
        assert_eq!(size_of::<HkEthtoolInfo>(), 108);
        assert_eq!(offset_of!(HkEthtoolInfo, speed), 40);
        assert_eq!(offset_of!(HkEthtoolInfo, ring), 52);
        assert_eq!(offset_of!(HkEthtoolInfo, channels), 68);
        assert_eq!(size_of::<HkNetDevOps>(), 112);
        assert_eq!(size_of::<HkSkbTx>(), 24);
        assert_eq!(offset_of!(HkSkbTx, gso_type), 18);
        assert_eq!(size_of::<HkDmaSeg>(), 16);
        assert_eq!(size_of::<HkRxMode>(), 40);
        assert_eq!(offset_of!(HkNetDevOps, mtu), 64);
        assert_eq!(size_of::<HkDiskOps>(), 40);
        assert_eq!(size_of::<BdevOpen>(), 2);
        assert_eq!(size_of::<Medium>(), 16);
        assert_eq!(size_of::<HkTtyOps>(), 104);
        assert_eq!(size_of::<HkInputId>(), 8);
        assert_eq!(size_of::<HkInputAbsInfo>(), 24);
        assert_eq!(size_of::<HkInputDevOps>(), 40);
        assert_eq!(size_of::<HkBootFbInfo>(), 32);
        assert_eq!(offset_of!(HkBootFbInfo, format), 28);
        assert_eq!(size_of::<HkDrmSgEntry>(), 16);
        assert_eq!(size_of::<HkDrmConfig>(), 56);
        assert_eq!(offset_of!(HkDrmConfig, attach_fbcon), 48);
        assert_eq!(size_of::<HkDrmOps>(), 48);
    }
}
