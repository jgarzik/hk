//! DRM ioctl definitions and dispatch
//!
//! This module defines the DRM ioctl command numbers following the Linux ABI
//! and implements the dispatch logic for the dumb buffer path.

use alloc::string::ToString;

use super::mode::GfxModeInfo;
use super::{GfxDriver, GfxError};
use crate::uaccess::UserPtr;
use core::mem::size_of;

/// DRM ioctl base (from Linux)
const GFX_IOCTL_BASE: u8 = b'd';

/// Build a DRM _IOWR ioctl number
const fn gfx_iowr<T>(nr: u8) -> u32 {
    crate::fs::IoctlCmd::iowr::<T>(GFX_IOCTL_BASE, nr).raw()
}

// DRM ioctl command numbers (Linux ABI)

/// Get driver version
pub const GFX_IOCTL_VERSION: u32 = gfx_iowr::<GfxVersion>(0x00);

/// Get capabilities
pub const GFX_IOCTL_GET_CAP: u32 = gfx_iowr::<GfxGetCap>(0x0c);

/// Get mode resources
pub const GFX_IOCTL_MODE_GETRESOURCES: u32 = gfx_iowr::<GfxModeCardRes>(0xa0);

/// Get CRTC info
pub const GFX_IOCTL_MODE_GETCRTC: u32 = gfx_iowr::<GfxModeCrtc>(0xa1);

/// Set CRTC
pub const GFX_IOCTL_MODE_SETCRTC: u32 = gfx_iowr::<GfxModeCrtc>(0xa2);

/// Get encoder info
pub const GFX_IOCTL_MODE_GETENCODER: u32 = gfx_iowr::<GfxModeGetEncoder>(0xa6);

/// Get connector info
pub const GFX_IOCTL_MODE_GETCONNECTOR: u32 = gfx_iowr::<GfxModeGetConnector>(0xa7);

/// Add framebuffer
pub const GFX_IOCTL_MODE_ADDFB: u32 = gfx_iowr::<GfxModeFbCmd>(0xae);

/// Remove framebuffer
pub const GFX_IOCTL_MODE_RMFB: u32 = gfx_iowr::<u32>(0xaf);

/// Mark framebuffer regions dirty (Linux `DRM_IOCTL_MODE_DIRTYFB`)
pub const GFX_IOCTL_MODE_DIRTYFB: u32 = gfx_iowr::<GfxModeFbDirtyCmd>(0xb1);

/// Create dumb buffer
pub const GFX_IOCTL_MODE_CREATE_DUMB: u32 = gfx_iowr::<GfxModeCreateDumb>(0xb2);

/// Map dumb buffer
pub const GFX_IOCTL_MODE_MAP_DUMB: u32 = gfx_iowr::<GfxModeMapDumb>(0xb3);

/// Destroy dumb buffer
pub const GFX_IOCTL_MODE_DESTROY_DUMB: u32 = gfx_iowr::<GfxModeDestroyDumb>(0xb4);

// Capability constants
pub const GFX_CAP_DUMB_BUFFER: u64 = 0x1;
pub const GFX_CAP_PRIME: u64 = 0x5;
pub const GFX_CAP_TIMESTAMP_MONOTONIC: u64 = 0x6;

// Connector status
pub const GFX_MODE_CONNECTED: u32 = 1;
pub const GFX_MODE_DISCONNECTED: u32 = 2;
#[expect(dead_code, reason = "Linux uapi constant")]
pub const GFX_MODE_UNKNOWNCONNECTION: u32 = 3;

// Connector types (names match Linux DRM header for ABI compatibility)
#[expect(non_upper_case_globals)]
#[expect(dead_code, reason = "Linux uapi constant")]
pub const GFX_MODE_CONNECTOR_Unknown: u32 = 0;
#[expect(dead_code, reason = "Linux uapi constant")]
pub const GFX_MODE_CONNECTOR_VGA: u32 = 1;
#[expect(dead_code, reason = "Linux uapi constant")]
pub const GFX_MODE_CONNECTOR_DVII: u32 = 2;
#[expect(dead_code, reason = "Linux uapi constant")]
pub const GFX_MODE_CONNECTOR_DVID: u32 = 3;
#[expect(dead_code, reason = "Linux uapi constant")]
pub const GFX_MODE_CONNECTOR_DVIA: u32 = 4;
#[expect(non_upper_case_globals)]
#[expect(dead_code, reason = "Linux uapi constant")]
pub const GFX_MODE_CONNECTOR_Composite: u32 = 5;
#[expect(dead_code, reason = "Linux uapi constant")]
pub const GFX_MODE_CONNECTOR_SVIDEO: u32 = 6;
#[expect(dead_code, reason = "Linux uapi constant")]
pub const GFX_MODE_CONNECTOR_LVDS: u32 = 7;
#[expect(non_upper_case_globals)]
#[expect(dead_code, reason = "Linux uapi constant")]
pub const GFX_MODE_CONNECTOR_Component: u32 = 8;
#[expect(non_upper_case_globals)]
#[expect(dead_code, reason = "Linux uapi constant")]
pub const GFX_MODE_CONNECTOR_9PinDIN: u32 = 9;
#[expect(non_upper_case_globals)]
#[expect(dead_code, reason = "Linux uapi constant")]
pub const GFX_MODE_CONNECTOR_DisplayPort: u32 = 10;
#[expect(dead_code, reason = "Linux uapi constant")]
pub const GFX_MODE_CONNECTOR_HDMIA: u32 = 11;
#[expect(dead_code, reason = "Linux uapi constant")]
pub const GFX_MODE_CONNECTOR_HDMIB: u32 = 12;
#[expect(dead_code, reason = "Linux uapi constant")]
pub const GFX_MODE_CONNECTOR_TV: u32 = 13;
#[expect(non_upper_case_globals)]
#[expect(dead_code, reason = "Linux uapi constant")]
pub const GFX_MODE_CONNECTOR_eDP: u32 = 14;
pub const GFX_MODE_CONNECTOR_VIRTUAL: u32 = 15;

// Encoder types
#[expect(dead_code, reason = "Linux uapi constant")]
pub const GFX_MODE_ENCODER_NONE: u32 = 0;
#[expect(dead_code, reason = "Linux uapi constant")]
pub const GFX_MODE_ENCODER_DAC: u32 = 1;
#[expect(dead_code, reason = "Linux uapi constant")]
pub const GFX_MODE_ENCODER_TMDS: u32 = 2;
#[expect(dead_code, reason = "Linux uapi constant")]
pub const GFX_MODE_ENCODER_LVDS: u32 = 3;
#[expect(dead_code, reason = "Linux uapi constant")]
pub const GFX_MODE_ENCODER_TVDAC: u32 = 4;
pub const GFX_MODE_ENCODER_VIRTUAL: u32 = 5;

/// DRM version structure (matches Linux ABI)
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct GfxVersion {
    pub version_major: i32,
    pub version_minor: i32,
    pub version_patchlevel: i32,
    /// Explicit padding (always zero; implicit in Linux drm_version)
    pub _pad0: u32,
    pub name_len: u64,
    pub name: u64, // pointer
    pub date_len: u64,
    pub date: u64, // pointer
    pub desc_len: u64,
    pub desc: u64, // pointer
}
crate::pod!(GfxVersion {
    version_major,
    version_minor,
    version_patchlevel,
    _pad0,
    name_len,
    name,
    date_len,
    date,
    desc_len,
    desc
});

/// DRM get capability structure
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct GfxGetCap {
    pub capability: u64,
    pub value: u64,
}
crate::pod!(GfxGetCap { capability, value });

/// Mode info structure (matches Linux gfx_mode_modeinfo)
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct GfxModeModeinfo {
    pub clock: u32,
    pub hdisplay: u16,
    pub hsync_start: u16,
    pub hsync_end: u16,
    pub htotal: u16,
    pub hskew: u16,
    pub vdisplay: u16,
    pub vsync_start: u16,
    pub vsync_end: u16,
    pub vtotal: u16,
    pub vscan: u16,
    pub vrefresh: u32,
    pub flags: u32,
    pub type_: u32,
    pub name: [u8; 32],
}
crate::pod!(GfxModeModeinfo {
    clock,
    hdisplay,
    hsync_start,
    hsync_end,
    htotal,
    hskew,
    vdisplay,
    vsync_start,
    vsync_end,
    vtotal,
    vscan,
    vrefresh,
    flags,
    type_,
    name
});

impl From<&GfxModeInfo> for GfxModeModeinfo {
    fn from(m: &GfxModeInfo) -> Self {
        let mut name = [0u8; 32];
        let name_bytes = m.name.as_bytes();
        let copy_len = name_bytes.len().min(31);
        name[..copy_len].copy_from_slice(&name_bytes[..copy_len]);

        Self {
            clock: m.clock,
            hdisplay: m.hdisplay as u16,
            hsync_start: m.hsync_start as u16,
            hsync_end: m.hsync_end as u16,
            htotal: m.htotal as u16,
            hskew: 0,
            vdisplay: m.vdisplay as u16,
            vsync_start: m.vsync_start as u16,
            vsync_end: m.vsync_end as u16,
            vtotal: m.vtotal as u16,
            vscan: 0,
            vrefresh: m.vrefresh,
            flags: m.flags,
            type_: m.type_,
            name,
        }
    }
}

/// Mode card resources structure
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct GfxModeCardRes {
    pub fb_id_ptr: u64,
    pub crtc_id_ptr: u64,
    pub connector_id_ptr: u64,
    pub encoder_id_ptr: u64,
    pub count_fbs: u32,
    pub count_crtcs: u32,
    pub count_connectors: u32,
    pub count_encoders: u32,
    pub min_width: u32,
    pub max_width: u32,
    pub min_height: u32,
    pub max_height: u32,
}
crate::pod!(GfxModeCardRes {
    fb_id_ptr,
    crtc_id_ptr,
    connector_id_ptr,
    encoder_id_ptr,
    count_fbs,
    count_crtcs,
    count_connectors,
    count_encoders,
    min_width,
    max_width,
    min_height,
    max_height
});

/// Mode CRTC structure
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct GfxModeCrtc {
    pub set_connectors_ptr: u64,
    pub count_connectors: u32,
    pub crtc_id: u32,
    pub fb_id: u32,
    pub x: u32,
    pub y: u32,
    pub gamma_size: u32,
    pub mode_valid: u32,
    pub mode: GfxModeModeinfo,
}
crate::pod!(GfxModeCrtc {
    set_connectors_ptr,
    count_connectors,
    crtc_id,
    fb_id,
    x,
    y,
    gamma_size,
    mode_valid,
    mode
});

/// Mode get encoder structure
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct GfxModeGetEncoder {
    pub encoder_id: u32,
    pub encoder_type: u32,
    pub crtc_id: u32,
    pub possible_crtcs: u32,
    pub possible_clones: u32,
}
crate::pod!(GfxModeGetEncoder {
    encoder_id,
    encoder_type,
    crtc_id,
    possible_crtcs,
    possible_clones
});

/// Mode get connector structure
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct GfxModeGetConnector {
    pub encoders_ptr: u64,
    pub modes_ptr: u64,
    pub props_ptr: u64,
    pub prop_values_ptr: u64,
    pub count_modes: u32,
    pub count_props: u32,
    pub count_encoders: u32,
    pub encoder_id: u32,
    pub connector_id: u32,
    pub connector_type: u32,
    pub connector_type_id: u32,
    pub connection: u32,
    pub mm_width: u32,
    pub mm_height: u32,
    pub subpixel: u32,
    pub pad: u32,
}
crate::pod!(GfxModeGetConnector {
    encoders_ptr,
    modes_ptr,
    props_ptr,
    prop_values_ptr,
    count_modes,
    count_props,
    count_encoders,
    encoder_id,
    connector_id,
    connector_type,
    connector_type_id,
    connection,
    mm_width,
    mm_height,
    subpixel,
    pad
});

/// Framebuffer command structure
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct GfxModeFbCmd {
    pub fb_id: u32,
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub bpp: u32,
    pub depth: u32,
    pub handle: u32,
}
crate::pod!(GfxModeFbCmd {
    fb_id,
    width,
    height,
    pitch,
    bpp,
    depth,
    handle
});

/// Create dumb buffer structure
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct GfxModeCreateDumb {
    pub height: u32,
    pub width: u32,
    pub bpp: u32,
    pub flags: u32,
    pub handle: u32,
    pub pitch: u32,
    pub size: u64,
}
crate::pod!(GfxModeCreateDumb {
    height,
    width,
    bpp,
    flags,
    handle,
    pitch,
    size
});

/// Map dumb buffer structure
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct GfxModeMapDumb {
    pub handle: u32,
    pub pad: u32,
    pub offset: u64,
}
crate::pod!(GfxModeMapDumb {
    handle,
    pad,
    offset
});

/// Destroy dumb buffer structure
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct GfxModeDestroyDumb {
    pub handle: u32,
}
crate::pod!(GfxModeDestroyDumb { handle });

/// Clip rectangle for `DRM_IOCTL_MODE_DIRTYFB` (Linux `struct drm_clip_rect`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct GfxClipRect {
    pub x1: u16,
    pub y1: u16,
    pub x2: u16,
    pub y2: u16,
}
crate::pod!(GfxClipRect { x1, y1, x2, y2 });

/// Dirty framebuffer command (Linux `struct drm_mode_fb_dirty_cmd`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct GfxModeFbDirtyCmd {
    pub fb_id: u32,
    pub flags: u32,
    pub color: u32,
    pub num_clips: u32,
    pub clips_ptr: u64,
}
crate::pod!(GfxModeFbDirtyCmd {
    fb_id,
    flags,
    color,
    num_clips,
    clips_ptr,
});

/// Maximum clip rectangles accepted by `DRM_IOCTL_MODE_DIRTYFB` (Linux `DRM_MODE_FB_DIRTY_MAX_CLIPS`).
const MAX_DIRTYFB_CLIPS: usize = 256;

/// Maximum connector IDs accepted in a single `DRM_IOCTL_MODE_SETCRTC`
/// (bounds user-controlled allocation; Linux caps per-CRTC connectors too)
const MAX_SETCRTC_CONNECTORS: usize = 64;

const _: () = {
    assert!(size_of::<GfxVersion>() == 64);
    assert!(size_of::<GfxGetCap>() == 16);
    assert!(size_of::<GfxModeModeinfo>() == 68);
    assert!(size_of::<GfxModeCardRes>() == 64);
    assert!(size_of::<GfxModeCrtc>() == 104);
    assert!(size_of::<GfxModeGetEncoder>() == 20);
    assert!(size_of::<GfxModeGetConnector>() == 80);
    assert!(size_of::<GfxModeFbCmd>() == 28);
    assert!(size_of::<GfxModeCreateDumb>() == 32);
    assert!(size_of::<GfxModeMapDumb>() == 16);
    assert!(size_of::<GfxModeDestroyDumb>() == 4);
    assert!(size_of::<GfxClipRect>() == 8);
    assert!(size_of::<GfxModeFbDirtyCmd>() == 24);
};

/// Dispatch a DRM ioctl to the appropriate handler.
///
/// Matches exact `_IOWR('d', nr, T)` command numbers so magic byte,
/// direction, and ABI struct size are all verified before touching `arg`.
pub fn dispatch_ioctl(
    driver: &dyn GfxDriver,
    file_id: u64,
    cmd: u32,
    arg: u64,
) -> Result<i64, GfxError> {
    match cmd {
        GFX_IOCTL_VERSION => handle_version(driver, UserPtr::new(arg)),
        GFX_IOCTL_GET_CAP => handle_get_cap(driver, UserPtr::new(arg)),
        GFX_IOCTL_MODE_GETRESOURCES => handle_getresources(driver, file_id, UserPtr::new(arg)),
        GFX_IOCTL_MODE_GETCRTC => handle_getcrtc(driver, UserPtr::new(arg)),
        GFX_IOCTL_MODE_SETCRTC => handle_setcrtc(driver, file_id, UserPtr::new(arg)),
        GFX_IOCTL_MODE_GETENCODER => handle_getencoder(driver, UserPtr::new(arg)),
        GFX_IOCTL_MODE_GETCONNECTOR => handle_getconnector(driver, UserPtr::new(arg)),
        GFX_IOCTL_MODE_ADDFB => handle_addfb(driver, file_id, UserPtr::new(arg)),
        GFX_IOCTL_MODE_RMFB => handle_rmfb(driver, file_id, UserPtr::new(arg)),
        GFX_IOCTL_MODE_DIRTYFB => handle_dirtyfb(driver, file_id, UserPtr::new(arg)),
        GFX_IOCTL_MODE_CREATE_DUMB => handle_create_dumb(driver, file_id, UserPtr::new(arg)),
        GFX_IOCTL_MODE_MAP_DUMB => handle_map_dumb(driver, file_id, UserPtr::new(arg)),
        GFX_IOCTL_MODE_DESTROY_DUMB => handle_destroy_dumb(driver, file_id, UserPtr::new(arg)),
        _ => Err(GfxError::InvalidIoctl),
    }
}

/// Copy an ioctl argument struct in from user space
fn read_arg<T: crate::util::pod::FromBytes>(ptr: UserPtr<T>) -> Result<T, GfxError> {
    if ptr.is_null() {
        return Err(GfxError::InvalidArg);
    }
    ptr.read().map_err(|_| GfxError::Fault)
}

/// Copy an ioctl argument struct back out to user space
fn write_arg<T: crate::util::pod::IntoBytes>(ptr: UserPtr<T>, val: &T) -> Result<(), GfxError> {
    ptr.write(val).map_err(|_| GfxError::Fault)
}

/// Copy an object-ID array out to a user `u32 *` (zero allocation)
fn write_ids(addr: u64, ids: &[u32]) -> Result<(), GfxError> {
    UserPtr::<u32>::new(addr)
        .write_slice(ids)
        .map_err(|_| GfxError::Fault)
}

/// Handle GFX_IOCTL_VERSION
fn handle_version(driver: &dyn GfxDriver, ptr: UserPtr<GfxVersion>) -> Result<i64, GfxError> {
    let (major, minor, patch) = driver.version();

    // Read current struct to get buffer pointers
    let mut ver = read_arg(ptr)?;

    ver.version_major = major as i32;
    ver.version_minor = minor as i32;
    ver.version_patchlevel = patch as i32;
    ver._pad0 = 0;

    // Copy name if buffer provided
    let name = driver.name();
    if ver.name != 0 && ver.name_len > 0 {
        let copy_len = (ver.name_len as usize).min(name.len());
        UserPtr::<u8>::new(ver.name)
            .write_slice(&name.as_bytes()[..copy_len])
            .map_err(|_| GfxError::Fault)?;
    }
    ver.name_len = name.len() as u64;

    // Copy date if buffer provided
    let date = driver.date();
    if ver.date != 0 && ver.date_len > 0 {
        let copy_len = (ver.date_len as usize).min(date.len());
        UserPtr::<u8>::new(ver.date)
            .write_slice(&date.as_bytes()[..copy_len])
            .map_err(|_| GfxError::Fault)?;
    }
    ver.date_len = date.len() as u64;

    // Copy desc if buffer provided
    let desc = driver.desc();
    if ver.desc != 0 && ver.desc_len > 0 {
        let copy_len = (ver.desc_len as usize).min(desc.len());
        UserPtr::<u8>::new(ver.desc)
            .write_slice(&desc.as_bytes()[..copy_len])
            .map_err(|_| GfxError::Fault)?;
    }
    ver.desc_len = desc.len() as u64;

    write_arg(ptr, &ver)?;
    Ok(0)
}

/// Handle GFX_IOCTL_GET_CAP
fn handle_get_cap(driver: &dyn GfxDriver, ptr: UserPtr<GfxGetCap>) -> Result<i64, GfxError> {
    let mut cap = read_arg(ptr)?;
    cap.value = driver.get_cap(cap.capability)?;
    write_arg(ptr, &cap)?;
    Ok(0)
}

/// Handle GFX_IOCTL_MODE_GETRESOURCES
fn handle_getresources(
    driver: &dyn GfxDriver,
    file_id: u64,
    ptr: UserPtr<GfxModeCardRes>,
) -> Result<i64, GfxError> {
    let mut res = read_arg(ptr)?;
    let resources = driver.get_resources(file_id);

    // Copy connector IDs if buffer provided
    if res.connector_id_ptr != 0 && res.count_connectors > 0 {
        let copy_count = (res.count_connectors as usize).min(resources.connector_ids.len());
        write_ids(res.connector_id_ptr, &resources.connector_ids[..copy_count])?;
    }
    res.count_connectors = resources.connector_ids.len() as u32;

    // Copy CRTC IDs if buffer provided
    if res.crtc_id_ptr != 0 && res.count_crtcs > 0 {
        let copy_count = (res.count_crtcs as usize).min(resources.crtc_ids.len());
        write_ids(res.crtc_id_ptr, &resources.crtc_ids[..copy_count])?;
    }
    res.count_crtcs = resources.crtc_ids.len() as u32;

    // Copy encoder IDs if buffer provided
    if res.encoder_id_ptr != 0 && res.count_encoders > 0 {
        let copy_count = (res.count_encoders as usize).min(resources.encoder_ids.len());
        write_ids(res.encoder_id_ptr, &resources.encoder_ids[..copy_count])?;
    }
    res.count_encoders = resources.encoder_ids.len() as u32;

    // Copy FB IDs if buffer provided
    if res.fb_id_ptr != 0 && res.count_fbs > 0 {
        let copy_count = (res.count_fbs as usize).min(resources.fb_ids.len());
        write_ids(res.fb_id_ptr, &resources.fb_ids[..copy_count])?;
    }
    res.count_fbs = resources.fb_ids.len() as u32;

    res.min_width = resources.min_width;
    res.max_width = resources.max_width;
    res.min_height = resources.min_height;
    res.max_height = resources.max_height;

    write_arg(ptr, &res)?;
    Ok(0)
}

/// Handle GFX_IOCTL_MODE_GETCRTC
fn handle_getcrtc(driver: &dyn GfxDriver, ptr: UserPtr<GfxModeCrtc>) -> Result<i64, GfxError> {
    let mut crtc_cmd = read_arg(ptr)?;
    let crtc = driver.get_crtc(crtc_cmd.crtc_id)?;

    crtc_cmd.fb_id = crtc.fb_id;
    crtc_cmd.x = crtc.x;
    crtc_cmd.y = crtc.y;
    crtc_cmd.gamma_size = crtc.gamma_size;
    crtc_cmd.mode_valid = if crtc.mode_valid { 1 } else { 0 };

    if let Some(ref mode) = crtc.mode {
        crtc_cmd.mode = GfxModeModeinfo::from(mode);
    }

    write_arg(ptr, &crtc_cmd)?;
    Ok(0)
}

/// Handle GFX_IOCTL_MODE_SETCRTC
fn handle_setcrtc(
    driver: &dyn GfxDriver,
    file_id: u64,
    ptr: UserPtr<GfxModeCrtc>,
) -> Result<i64, GfxError> {
    let crtc_cmd = read_arg(ptr)?;

    // Read connector IDs (bounded + fallible allocation + checked pointer math)
    let count = crtc_cmd.count_connectors as usize;
    if count > MAX_SETCRTC_CONNECTORS {
        return Err(GfxError::InvalidArg);
    }
    let connectors = if count > 0 && crtc_cmd.set_connectors_ptr != 0 {
        let mut buf = crate::util::kmem::try_vec(count, 0u32).map_err(|_| GfxError::NoMemory)?;
        let base = UserPtr::<u32>::new(crtc_cmd.set_connectors_ptr);
        for (i, slot) in buf.iter_mut().enumerate() {
            let elem = base.offset(i).ok_or(GfxError::Fault)?;
            *slot = elem.read().map_err(|_| GfxError::Fault)?;
        }
        buf
    } else {
        alloc::vec::Vec::new()
    };

    // Convert mode if valid
    let mode = (crtc_cmd.mode_valid != 0).then(|| modeinfo_to_drmmode(&crtc_cmd.mode));

    driver
        .set_crtc(
            file_id,
            crtc_cmd.crtc_id,
            crtc_cmd.fb_id,
            crtc_cmd.x,
            crtc_cmd.y,
            &connectors,
            mode.as_ref(),
        )
        .map(|()| 0)
}

/// Handle GFX_IOCTL_MODE_GETENCODER
fn handle_getencoder(
    driver: &dyn GfxDriver,
    ptr: UserPtr<GfxModeGetEncoder>,
) -> Result<i64, GfxError> {
    let mut enc_cmd = read_arg(ptr)?;
    let encoder = driver.get_encoder(enc_cmd.encoder_id)?;

    enc_cmd.encoder_type = encoder.encoder_type;
    enc_cmd.crtc_id = encoder.crtc_id;
    enc_cmd.possible_crtcs = encoder.possible_crtcs;
    enc_cmd.possible_clones = encoder.possible_clones;

    write_arg(ptr, &enc_cmd)?;
    Ok(0)
}

/// Handle GFX_IOCTL_MODE_GETCONNECTOR
fn handle_getconnector(
    driver: &dyn GfxDriver,
    ptr: UserPtr<GfxModeGetConnector>,
) -> Result<i64, GfxError> {
    let mut conn_cmd = read_arg(ptr)?;
    let connector = driver.get_connector(conn_cmd.connector_id)?;

    // Copy modes if buffer provided
    if conn_cmd.modes_ptr != 0 && conn_cmd.count_modes > 0 {
        let copy_count = (conn_cmd.count_modes as usize).min(connector.modes.len());
        let base = UserPtr::<GfxModeModeinfo>::new(conn_cmd.modes_ptr);
        for (i, mode) in connector.modes.iter().take(copy_count).enumerate() {
            let mode_info = GfxModeModeinfo::from(mode);
            let dst = base.offset(i).ok_or(GfxError::Fault)?;
            write_arg(dst, &mode_info)?;
        }
    }
    conn_cmd.count_modes = connector.modes.len() as u32;

    // Copy encoder IDs if buffer provided
    if conn_cmd.encoders_ptr != 0 && conn_cmd.count_encoders > 0 {
        let copy_count = (conn_cmd.count_encoders as usize).min(connector.encoder_ids.len());
        write_ids(conn_cmd.encoders_ptr, &connector.encoder_ids[..copy_count])?;
    }
    conn_cmd.count_encoders = connector.encoder_ids.len() as u32;

    conn_cmd.encoder_id = connector.encoder_id;
    conn_cmd.connector_type = connector.connector_type;
    conn_cmd.connector_type_id = connector.connector_type_id;
    conn_cmd.connection = connector.connection;
    conn_cmd.mm_width = connector.mm_width;
    conn_cmd.mm_height = connector.mm_height;
    conn_cmd.subpixel = connector.subpixel;
    conn_cmd.count_props = 0; // No properties for now

    write_arg(ptr, &conn_cmd)?;
    Ok(0)
}

/// Handle GFX_IOCTL_MODE_ADDFB
fn handle_addfb(
    driver: &dyn GfxDriver,
    file_id: u64,
    ptr: UserPtr<GfxModeFbCmd>,
) -> Result<i64, GfxError> {
    let mut fb_cmd = read_arg(ptr)?;
    let fb_id = driver.add_fb(
        file_id,
        fb_cmd.width,
        fb_cmd.height,
        fb_cmd.pitch,
        fb_cmd.bpp,
        fb_cmd.depth,
        fb_cmd.handle,
    )?;
    fb_cmd.fb_id = fb_id;

    write_arg(ptr, &fb_cmd)?;
    Ok(0)
}

/// Handle GFX_IOCTL_MODE_RMFB
fn handle_rmfb(driver: &dyn GfxDriver, file_id: u64, ptr: UserPtr<u32>) -> Result<i64, GfxError> {
    let fb_id = read_arg(ptr)?;
    driver.rm_fb(file_id, fb_id)?;
    Ok(0)
}

/// Handle GFX_IOCTL_MODE_CREATE_DUMB
fn handle_create_dumb(
    driver: &dyn GfxDriver,
    file_id: u64,
    ptr: UserPtr<GfxModeCreateDumb>,
) -> Result<i64, GfxError> {
    let mut create = read_arg(ptr)?;
    let dumb = driver.create_dumb(file_id, create.width, create.height, create.bpp)?;

    create.handle = dumb.handle;
    create.pitch = dumb.pitch;
    create.size = dumb.size;

    write_arg(ptr, &create)?;
    Ok(0)
}

/// Handle GFX_IOCTL_MODE_MAP_DUMB
fn handle_map_dumb(
    driver: &dyn GfxDriver,
    file_id: u64,
    ptr: UserPtr<GfxModeMapDumb>,
) -> Result<i64, GfxError> {
    let mut map = read_arg(ptr)?;
    map.offset = driver.map_dumb(file_id, map.handle)?;

    write_arg(ptr, &map)?;
    Ok(0)
}

/// Handle GFX_IOCTL_MODE_DESTROY_DUMB
fn handle_destroy_dumb(
    driver: &dyn GfxDriver,
    file_id: u64,
    ptr: UserPtr<GfxModeDestroyDumb>,
) -> Result<i64, GfxError> {
    let destroy = read_arg(ptr)?;
    driver.destroy_dumb(file_id, destroy.handle)?;
    Ok(0)
}

/// Linux `DRM_MODE_FB_DIRTY_ANNOTATE_COPY` (`include/uapi/drm/drm_mode.h`).
const DRM_MODE_FB_DIRTY_ANNOTATE_COPY: u32 = 0x01;

/// Handle `DRM_IOCTL_MODE_DIRTYFB` (matches Linux `drm_mode_dirtyfb_ioctl`).
fn handle_dirtyfb(
    driver: &dyn GfxDriver,
    file_id: u64,
    ptr: UserPtr<GfxModeFbDirtyCmd>,
) -> Result<i64, GfxError> {
    let cmd = read_arg(ptr)?;
    if !driver.has_fb(file_id, cmd.fb_id) {
        return Err(GfxError::NoSuchObject);
    }
    let num_clips = cmd.num_clips as usize;
    if (num_clips == 0) != (cmd.clips_ptr == 0) {
        return Err(GfxError::InvalidArg);
    }
    if (cmd.flags & DRM_MODE_FB_DIRTY_ANNOTATE_COPY) != 0 && (num_clips & 1) != 0 {
        return Err(GfxError::InvalidArg);
    }
    if num_clips == 0 {
        driver.dirty_fb(file_id, cmd.fb_id, &[])?;
        return Ok(0);
    }
    if num_clips > MAX_DIRTYFB_CLIPS {
        return Err(GfxError::InvalidArg);
    }
    let mut clips: alloc::vec::Vec<(u32, u32, u32, u32)> = alloc::vec::Vec::new();
    clips
        .try_reserve_exact(num_clips)
        .map_err(|_| GfxError::NoMemory)?;
    let base = UserPtr::<GfxClipRect>::new(cmd.clips_ptr);
    for i in 0..num_clips {
        let r = base
            .offset(i)
            .ok_or(GfxError::Fault)?
            .read()
            .map_err(|_| GfxError::Fault)?;
        clips.push((
            u32::from(r.x1),
            u32::from(r.y1),
            u32::from(r.x2),
            u32::from(r.y2),
        ));
    }
    driver.dirty_fb(file_id, cmd.fb_id, &clips)?;
    Ok(0)
}

/// Convert GfxModeModeinfo to GfxModeInfo
fn modeinfo_to_drmmode(info: &GfxModeModeinfo) -> GfxModeInfo {
    // Extract name as string
    let name_end = info.name.iter().position(|&c| c == 0).unwrap_or(32);
    let name = core::str::from_utf8(&info.name[..name_end])
        .unwrap_or("")
        .to_string();

    GfxModeInfo {
        clock: info.clock,
        hdisplay: u32::from(info.hdisplay),
        hsync_start: u32::from(info.hsync_start),
        hsync_end: u32::from(info.hsync_end),
        htotal: u32::from(info.htotal),
        vdisplay: u32::from(info.vdisplay),
        vsync_start: u32::from(info.vsync_start),
        vsync_end: u32::from(info.vsync_end),
        vtotal: u32::from(info.vtotal),
        vrefresh: info.vrefresh,
        flags: info.flags,
        type_: info.type_,
        name,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gfx::dumb::DumbBuffer;
    use crate::gfx::mode::{GfxConnector, GfxCrtc, GfxEncoder, GfxModeResources};
    use crate::uaccess::UserMem;
    use crate::util::pod::IntoBytes;

    struct StubDriver;
    impl GfxDriver for StubDriver {
        fn name(&self) -> &str {
            "stub"
        }
        fn desc(&self) -> &str {
            "stub"
        }
        fn version(&self) -> (u32, u32, u32) {
            (1, 0, 0)
        }
        fn date(&self) -> &str {
            "20260101"
        }
        fn get_cap(&self, _cap: u64) -> Result<u64, GfxError> {
            Ok(1)
        }
        fn get_resources(&self, _file_id: u64) -> GfxModeResources {
            GfxModeResources {
                connector_ids: alloc::vec![10, 20],
                crtc_ids: alloc::vec![30],
                encoder_ids: alloc::vec![40],
                fb_ids: alloc::vec![],
                min_width: 0,
                max_width: 1920,
                min_height: 0,
                max_height: 1080,
            }
        }
        fn get_connector(&self, _id: u32) -> Result<GfxConnector, GfxError> {
            Err(GfxError::NoSuchObject)
        }
        fn get_encoder(&self, _id: u32) -> Result<GfxEncoder, GfxError> {
            Err(GfxError::NoSuchObject)
        }
        fn get_crtc(&self, _id: u32) -> Result<GfxCrtc, GfxError> {
            Err(GfxError::NoSuchObject)
        }
        fn set_crtc(
            &self,
            _file_id: u64,
            _crtc_id: u32,
            _fb_id: u32,
            _x: u32,
            _y: u32,
            _connectors: &[u32],
            _mode: Option<&GfxModeInfo>,
        ) -> Result<(), GfxError> {
            Ok(())
        }
        fn add_fb(
            &self,
            _: u64,
            _: u32,
            _: u32,
            _: u32,
            _: u32,
            _: u32,
            _: u32,
        ) -> Result<u32, GfxError> {
            Ok(1)
        }
        fn rm_fb(&self, _: u64, _: u32) -> Result<(), GfxError> {
            Ok(())
        }
        fn create_dumb(&self, _: u64, _: u32, _: u32, _: u32) -> Result<DumbBuffer, GfxError> {
            Err(GfxError::NotSupported)
        }
        fn map_dumb(&self, _: u64, _: u32) -> Result<u64, GfxError> {
            Err(GfxError::NotSupported)
        }
        fn destroy_dumb(&self, _: u64, _: u32) -> Result<(), GfxError> {
            Ok(())
        }
    }

    #[test]
    fn dispatch_rejects_bad_magic_and_size() {
        let d = StubDriver;
        // Wrong magic ('T' instead of 'd') with nr=0x00 must not match VERSION
        assert_eq!(
            dispatch_ioctl(&d, 1, 0x5400, 0),
            Err(GfxError::InvalidIoctl)
        );
        assert_eq!(
            dispatch_ioctl(&d, 1, 0x0000, 0),
            Err(GfxError::InvalidIoctl)
        );
        // Wrong struct size for GFX_IOCTL_VERSION
        let bad_size = (3 << 30) | ((b'd' as u32) << 8) | (8 << 16);
        assert_eq!(
            dispatch_ioctl(&d, 1, bad_size, 0),
            Err(GfxError::InvalidIoctl)
        );
    }

    #[test]
    fn setcrtc_bounds_connectors_and_checks_pointer_overflow() {
        let d = StubDriver;
        // Oversized count_connectors must fail InvalidArg without allocating
        let mut req = GfxModeCrtc {
            count_connectors: u32::MAX,
            set_connectors_ptr: 0x1000,
            ..Default::default()
        };
        let m = UserMem::with(req.as_bytes(), 0);
        assert_eq!(
            dispatch_ioctl(&d, 1, GFX_IOCTL_MODE_SETCRTC, m.addr()),
            Err(GfxError::InvalidArg)
        );

        // Overflowing connector pointer must return Fault cleanly
        req.count_connectors = 2;
        req.set_connectors_ptr = u64::MAX - 2;
        let m2 = UserMem::with(req.as_bytes(), 0);
        assert_eq!(
            dispatch_ioctl(&d, 1, GFX_IOCTL_MODE_SETCRTC, m2.addr()),
            Err(GfxError::Fault)
        );

        // Zero-alloc write_ids in GETRESOURCES round-trips connector IDs
        let ids = UserMem::zeroed(8);
        let res = GfxModeCardRes {
            connector_id_ptr: ids.addr(),
            count_connectors: 2,
            ..Default::default()
        };
        let mr = UserMem::with(res.as_bytes(), 0);
        assert_eq!(
            dispatch_ioctl(&d, 1, GFX_IOCTL_MODE_GETRESOURCES, mr.addr()),
            Ok(0)
        );
        assert_eq!(ids.get::<u32>(0), 10);
        assert_eq!(ids.get::<u32>(4), 20);
    }
}
