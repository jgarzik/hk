//! Unit tests for DRM core (`kernel/gfx/core.rs`).

use super::*;
use crate::gfx::ioctl::{
    DRM_MODE_CONNECTOR_DisplayPort, DRM_MODE_CONNECTOR_HDMIA, DRM_MODE_ENCODER_TMDS,
};
use alloc::vec;
use core::sync::atomic::{AtomicU64, AtomicUsize};

/// An ADDFB request for a 32 bpp, depth 24 framebuffer
fn fb_cmd(width: u32, height: u32, pitch: u32, handle: u32) -> DrmModeFbCmd {
    DrmModeFbCmd {
        fb_id: 0,
        width,
        height,
        pitch,
        bpp: 32,
        depth: 24,
        handle,
    }
}

fn mode_set<'a>(
    crtc_id: u32,
    fb_id: u32,
    (x, y): (u32, u32),
    connectors: &'a [u32],
    mode: Option<&'a DrmModeInfo>,
) -> DrmModeSet<'a> {
    DrmModeSet {
        crtc_id,
        fb_id,
        x,
        y,
        connectors,
        mode,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OpEvent {
    FbCreate {
        fb_priv: u64,
        w: u32,
        h: u32,
        pitch: u32,
        fmt: PixelFormat,
        sg_len: usize,
    },
    FbDestroy {
        fb_priv: u64,
    },
    PlaneUpdate {
        crtc_idx: u32,
        fb_priv: u64,
        src: DrmRect,
        damage: DrmRect,
        fb_changed: bool,
    },
    CrtcDisable {
        crtc_idx: u32,
    },
}

struct FakeDrmOps {
    events: Mutex<Vec<OpEvent>>,
    next_priv: AtomicU64,
    drops: Arc<AtomicUsize>,
}

impl FakeDrmOps {
    fn new() -> (Arc<Self>, Arc<AtomicUsize>) {
        let drops = Arc::new(AtomicUsize::new(0));
        let fake = Arc::new(Self {
            events: Mutex::new(Vec::new()),
            next_priv: AtomicU64::new(100),
            drops: Arc::clone(&drops),
        });
        (fake, drops)
    }

    fn take_events(&self) -> Vec<OpEvent> {
        core::mem::take(&mut *self.events.lock())
    }
}

impl Drop for FakeDrmOps {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::AcqRel);
    }
}

impl DrmOps for FakeDrmOps {
    fn fb_create(&self, fb: &DrmFbInfo<'_>) -> Result<u64, KernelError> {
        let fb_priv = self.next_priv.fetch_add(1, Ordering::Relaxed);
        self.events.lock().push(OpEvent::FbCreate {
            fb_priv,
            w: fb.width,
            h: fb.height,
            pitch: fb.pitch,
            fmt: fb.format,
            sg_len: fb.sg.len(),
        });
        Ok(fb_priv)
    }

    fn fb_destroy(&self, fb_priv: u64) {
        self.events.lock().push(OpEvent::FbDestroy { fb_priv });
    }

    fn plane_update(&self, update: &DrmPlaneUpdate<'_>) -> Result<(), KernelError> {
        self.events.lock().push(OpEvent::PlaneUpdate {
            crtc_idx: update.crtc_idx,
            fb_priv: update.fb_priv,
            src: update.src,
            damage: update.damage,
            fb_changed: update.fb_changed,
        });
        Ok(())
    }

    fn crtc_disable(&self, crtc_idx: u32) -> Result<(), KernelError> {
        self.events.lock().push(OpEvent::CrtcDisable { crtc_idx });
        Ok(())
    }
}

fn dual_head_config() -> DrmConfig {
    DrmConfig {
        name: String::from("fake_dual"),
        desc: String::from("Dual-head fake DRM"),
        version: (1, 2, 3),
        date: String::from("20261222"),
        format: PixelFormat::Xrgb8888,
        heads: vec![
            DrmHeadConfig {
                width: 1920,
                height: 1080,
                refresh_hz: 60,
                connector_type: DRM_MODE_CONNECTOR_HDMIA,
                encoder_type: DRM_MODE_ENCODER_TMDS,
                extra_modes: vec![DrmModeInfo::new(1280, 720, 60)],
            },
            DrmHeadConfig {
                width: 1280,
                height: 800,
                refresh_hz: 75,
                connector_type: DRM_MODE_CONNECTOR_DisplayPort,
                encoder_type: DRM_MODE_ENCODER_TMDS,
                extra_modes: Vec::new(),
            },
        ],
        attach_fbcon: false,
    }
}

#[test]
fn multi_head_resources_and_modeset_lifecycle() {
    let (fake, drops) = FakeDrmOps::new();
    let dev = DrmCore::new(dual_head_config(), Arc::clone(&fake) as Arc<dyn DrmOps>)
        .expect("DrmCore::new");

    // Driver metadata
    assert_eq!(dev.name(), "fake_dual");
    assert_eq!(dev.desc(), "Dual-head fake DRM");
    assert_eq!(dev.version(), (1, 2, 3));
    assert_eq!(dev.date(), "20261222");
    assert_eq!(dev.get_cap(DRM_CAP_DUMB_BUFFER), Ok(1));
    assert_eq!(dev.get_cap(DRM_CAP_PRIME), Ok(0));

    // GETRESOURCES: 2 connectors, 2 encoders, 2 CRTCs, 0 FBs
    let res = dev.get_resources(1);
    assert_eq!(res.connector_ids.len(), 2);
    assert_eq!(res.encoder_ids.len(), 2);
    assert_eq!(res.crtc_ids.len(), 2);
    assert!(res.fb_ids.is_empty());

    let (conn0_id, conn1_id) = (res.connector_ids[0], res.connector_ids[1]);
    let (enc0_id, enc1_id) = (res.encoder_ids[0], res.encoder_ids[1]);
    let (crtc0_id, crtc1_id) = (res.crtc_ids[0], res.crtc_ids[1]);

    // GETCONNECTOR for both heads + invalid ID
    let conn0 = dev.get_connector(conn0_id).unwrap();
    assert_eq!(conn0.connector_type, DRM_MODE_CONNECTOR_HDMIA);
    assert_eq!(conn0.connector_type_id, 1);
    assert_eq!(conn0.encoder_id, enc0_id);
    assert_eq!(conn0.encoder_ids, vec![enc0_id]);
    assert_eq!(conn0.modes.len(), 2);
    assert_eq!(
        (conn0.modes[0].hdisplay, conn0.modes[0].vdisplay),
        (1920, 1080)
    );
    assert_eq!(
        (conn0.modes[1].hdisplay, conn0.modes[1].vdisplay),
        (1280, 720)
    );

    let conn1 = dev.get_connector(conn1_id).unwrap();
    assert_eq!(conn1.connector_type, DRM_MODE_CONNECTOR_DisplayPort);
    assert_eq!(conn1.connector_type_id, 1);
    assert_eq!(conn1.encoder_id, enc1_id);
    assert_eq!(conn1.modes.len(), 1);
    assert_eq!(
        (
            conn1.modes[0].hdisplay,
            conn1.modes[0].vdisplay,
            conn1.modes[0].vrefresh
        ),
        (1280, 800, 75)
    );
    assert_eq!(dev.get_connector(999).unwrap_err(), KernelError::NotFound);

    // GETENCODER: verify `possible_crtcs` bitmasks (bit 0 vs bit 1)
    let enc0 = dev.get_encoder(enc0_id).unwrap();
    assert_eq!(enc0.crtc_id, crtc0_id);
    assert_eq!(enc0.possible_crtcs, 1 << 0);
    let enc1 = dev.get_encoder(enc1_id).unwrap();
    assert_eq!(enc1.crtc_id, crtc1_id);
    assert_eq!(enc1.possible_crtcs, 1 << 1);
    assert_eq!(dev.get_encoder(999).unwrap_err(), KernelError::NotFound);

    // GETCRTC: verify both heads initialized
    let crtc0 = dev.get_crtc(crtc0_id).unwrap();
    assert_eq!(crtc0.fb_id, 0);
    assert!(crtc0.mode_valid);
    let crtc1 = dev.get_crtc(crtc1_id).unwrap();
    assert_eq!(crtc1.fb_id, 0);
    assert!(crtc1.mode_valid);
    assert_eq!(dev.get_crtc(999).unwrap_err(), KernelError::NotFound);

    // CREATE_DUMB + MAP_DUMB for two buffers on client file 1 (no driver callback yet)
    assert_eq!(
        dev.create_dumb(1, 64, 64, 16).unwrap_err(),
        KernelError::InvalidArgument
    );
    let d0 = dev.create_dumb(1, 640, 480, 32).unwrap();
    let d1 = dev.create_dumb(1, 320, 200, 32).unwrap();
    assert_eq!(d0.pitch, 640 * 4);
    assert_eq!(d1.pitch, 320 * 4);
    assert!(fake.take_events().is_empty());
    let off0 = dev.map_dumb(1, d0.handle).unwrap();
    let off1 = dev.map_dumb(1, d1.handle).unwrap();
    assert_ne!(off0, off1);
    // Client isolation: file 2 cannot map file 1's handle
    assert_eq!(dev.map_dumb(2, d0.handle), Err(KernelError::NotFound));

    // ADDFB for both buffers triggers `fb_create`
    let fb0 = dev
        .add_fb(1, &fb_cmd(640, 480, d0.pitch, d0.handle))
        .unwrap();
    let fb1 = dev
        .add_fb(1, &fb_cmd(320, 200, d1.pitch, d1.handle))
        .unwrap();
    assert_eq!(
        fake.take_events(),
        vec![
            OpEvent::FbCreate {
                fb_priv: 100,
                w: 640,
                h: 480,
                pitch: 640 * 4,
                fmt: PixelFormat::Xrgb8888,
                sg_len: 1,
            },
            OpEvent::FbCreate {
                fb_priv: 101,
                w: 320,
                h: 200,
                pitch: 320 * 4,
                fmt: PixelFormat::Xrgb8888,
                sg_len: 1,
            },
        ]
    );
    assert_eq!(dev.get_resources(1).fb_ids, vec![fb0, fb1]);
    assert!(dev.get_resources(2).fb_ids.is_empty());
    assert!(dev.has_fb(1, fb0));
    assert!(!dev.has_fb(2, fb0));

    // DIRTYFB on an unbound FB is a no-op
    dev.dirty_fb(1, fb0, &[]).unwrap();
    assert!(fake.take_events().is_empty());

    // Cross-wired connector/CRTC rejected with InvalidArgument
    assert_eq!(
        dev.set_crtc(1, &mode_set(crtc1_id, fb1, (0, 0), &[conn0_id], None)),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        dev.set_crtc(1, &mode_set(crtc0_id, fb0, (0, 0), &[conn1_id], None)),
        Err(KernelError::InvalidArgument)
    );

    // SETCRTC independently on head 0 (crtc_idx 0) and head 1 (crtc_idx 1)
    dev.set_crtc(
        1,
        &mode_set(crtc0_id, fb0, (0, 0), &[conn0_id], Some(&conn0.modes[0])),
    )
    .unwrap();
    dev.set_crtc(
        1,
        &mode_set(crtc1_id, fb1, (10, 20), &[conn1_id], Some(&conn1.modes[0])),
    )
    .unwrap();

    assert_eq!(dev.get_crtc(crtc0_id).unwrap().fb_id, fb0);
    assert_eq!(dev.get_crtc(crtc1_id).unwrap().fb_id, fb1);
    assert_eq!(dev.get_crtc(crtc1_id).unwrap().x, 10);
    assert_eq!(dev.get_crtc(crtc1_id).unwrap().y, 20);

    let evs = fake.take_events();
    assert_eq!(
        evs,
        vec![
            OpEvent::PlaneUpdate {
                crtc_idx: 0,
                fb_priv: 100,
                src: DrmRect::new(0, 0, 640, 480),
                damage: DrmRect::new(0, 0, 640, 480),
                fb_changed: true,
            },
            OpEvent::PlaneUpdate {
                crtc_idx: 1,
                fb_priv: 101,
                src: DrmRect::new(10, 20, 310, 180),
                damage: DrmRect::new(10, 20, 310, 180),
                fb_changed: true,
            },
        ]
    );

    // DIRTYFB with clipped rects on head 1 (intersected with src (10,20,310,180))
    // and full flush on head 0.
    dev.dirty_fb(1, fb1, &[(5, 10, 25, 40), (20, 30, 50, 60)])
        .unwrap();
    dev.dirty_fb(1, fb0, &[]).unwrap();
    assert_eq!(
        fake.take_events(),
        vec![
            OpEvent::PlaneUpdate {
                crtc_idx: 1,
                fb_priv: 101,
                src: DrmRect::new(10, 20, 310, 180),
                damage: DrmRect::new(10, 20, 40, 40),
                fb_changed: false,
            },
            OpEvent::PlaneUpdate {
                crtc_idx: 0,
                fb_priv: 100,
                src: DrmRect::new(0, 0, 640, 480),
                damage: DrmRect::new(0, 0, 640, 480),
                fb_changed: false,
            },
        ]
    );

    // Damage entirely outside crtc1's viewport is clipped away (no callback)
    dev.dirty_fb(1, fb1, &[(0, 0, 10, 20)]).unwrap();
    assert!(fake.take_events().is_empty());

    // DESTROY_DUMB on d1 while fb1 is live removes handle immediately without
    // destroying fb1's driver state until RMFB.
    dev.destroy_dumb(1, d1.handle).unwrap();
    assert_eq!(dev.map_dumb(1, d1.handle), Err(KernelError::NotFound));
    assert!(fake.take_events().is_empty());

    // RMFB on fb1 disables crtc 1 FIRST, then calls fb_destroy(101), leaving head 0 untouched
    dev.rm_fb(1, fb1).unwrap();
    assert_eq!(dev.get_crtc(crtc1_id).unwrap().fb_id, 0);
    assert_eq!(dev.get_crtc(crtc0_id).unwrap().fb_id, fb0);
    assert_eq!(
        fake.take_events(),
        vec![
            OpEvent::CrtcDisable { crtc_idx: 1 },
            OpEvent::FbDestroy { fb_priv: 101 },
        ]
    );

    // Teardown via detach() disables remaining active CRTC (head 0),
    // destroys remaining FB (fb_priv 100), and drops `FakeDrmOps`.
    let events_ref = Arc::clone(&fake);
    drop(fake);
    assert_eq!(drops.load(Ordering::Acquire), 0);
    dev.detach(0, None);
    assert_eq!(
        events_ref.take_events(),
        vec![
            OpEvent::CrtcDisable { crtc_idx: 0 },
            OpEvent::FbDestroy { fb_priv: 100 },
        ]
    );
    drop(events_ref);
    assert_eq!(drops.load(Ordering::Acquire), 1);

    // Subsequent operations after detach fail with NotFound
    assert_eq!(
        dev.create_dumb(1, 64, 64, 32).unwrap_err(),
        KernelError::NotFound
    );
    assert_eq!(
        dev.set_crtc(1, &mode_set(crtc0_id, fb0, (0, 0), &[conn0_id], None)),
        Err(KernelError::NotFound)
    );
    assert!(!dev.has_fb(1, fb0));
}

#[test]
fn dirty_fb_updates_cloned_fb_on_multiple_crtcs() {
    let (fake, _drops) = FakeDrmOps::new();
    let dev = DrmCore::new(dual_head_config(), Arc::clone(&fake) as Arc<dyn DrmOps>)
        .expect("DrmCore::new");
    let res = dev.get_resources(1);

    let d = dev.create_dumb(1, 640, 480, 32).unwrap();
    let fb = dev.add_fb(1, &fb_cmd(640, 480, d.pitch, d.handle)).unwrap();
    dev.set_crtc(
        1,
        &mode_set(res.crtc_ids[0], fb, (0, 0), &[res.connector_ids[0]], None),
    )
    .unwrap();
    dev.set_crtc(
        1,
        &mode_set(
            res.crtc_ids[1],
            fb,
            (100, 100),
            &[res.connector_ids[1]],
            None,
        ),
    )
    .unwrap();
    let _ = fake.take_events();

    // Damage rect (50..200, 50..200) intersects both CRTCs differently
    dev.dirty_fb(1, fb, &[(50, 50, 200, 200)]).unwrap();
    assert_eq!(
        fake.take_events(),
        vec![
            OpEvent::PlaneUpdate {
                crtc_idx: 0,
                fb_priv: 100,
                src: DrmRect::new(0, 0, 640, 480),
                damage: DrmRect::new(50, 50, 150, 150),
                fb_changed: false,
            },
            OpEvent::PlaneUpdate {
                crtc_idx: 1,
                fb_priv: 100,
                src: DrmRect::new(100, 100, 540, 380),
                damage: DrmRect::new(100, 100, 100, 100),
                fb_changed: false,
            },
        ]
    );
}

#[test]
fn file_close_disables_crtcs_before_destroying_fbs() {
    let (fake, _drops) = FakeDrmOps::new();
    let dev = DrmCore::new(dual_head_config(), Arc::clone(&fake) as Arc<dyn DrmOps>)
        .expect("DrmCore::new");
    let res = dev.get_resources(1);

    let d0 = dev.create_dumb(1, 128, 128, 32).unwrap();
    let fb0 = dev
        .add_fb(1, &fb_cmd(128, 128, d0.pitch, d0.handle))
        .unwrap();
    dev.set_crtc(
        1,
        &mode_set(res.crtc_ids[0], fb0, (0, 0), &[res.connector_ids[0]], None),
    )
    .unwrap();

    let d1 = dev.create_dumb(1, 128, 128, 32).unwrap();
    let fb1 = dev
        .add_fb(1, &fb_cmd(128, 128, d1.pitch, d1.handle))
        .unwrap();
    dev.set_crtc(
        1,
        &mode_set(res.crtc_ids[1], fb1, (0, 0), &[res.connector_ids[1]], None),
    )
    .unwrap();
    let _ = fake.take_events();

    dev.file_close(1);
    assert_eq!(dev.get_crtc(res.crtc_ids[0]).unwrap().fb_id, 0);
    assert_eq!(dev.get_crtc(res.crtc_ids[1]).unwrap().fb_id, 0);
    assert!(dev.get_resources(1).fb_ids.is_empty());

    let evs = fake.take_events();
    // Both CRTCs must be disabled before either FB is destroyed.
    let last_disable = evs
        .iter()
        .rposition(|e| matches!(e, OpEvent::CrtcDisable { .. }))
        .unwrap();
    let first_destroy = evs
        .iter()
        .position(|e| matches!(e, OpEvent::FbDestroy { .. }))
        .unwrap();
    assert!(last_disable < first_destroy, "events: {evs:?}");
    assert!(evs.contains(&OpEvent::CrtcDisable { crtc_idx: 0 }));
    assert!(evs.contains(&OpEvent::CrtcDisable { crtc_idx: 1 }));
    assert!(evs.contains(&OpEvent::FbDestroy { fb_priv: 100 }));
    assert!(evs.contains(&OpEvent::FbDestroy { fb_priv: 101 }));
}

#[test]
fn config_validation_rejects_empty_or_oversized_heads() {
    let (fake, drops) = FakeDrmOps::new();
    let mut cfg = dual_head_config();
    cfg.heads.clear();
    assert_eq!(
        DrmCore::new(cfg, Arc::clone(&fake) as Arc<dyn DrmOps>).err(),
        Some(KernelError::InvalidArgument)
    );

    let bad_dim = DrmConfig::single_head(
        String::from("bad"),
        String::from("bad"),
        MAX_DUMB_DIM + 1,
        480,
        PixelFormat::Xrgb8888,
        60,
        false,
    );
    assert_eq!(
        DrmCore::new(bad_dim, fake as Arc<dyn DrmOps>).err(),
        Some(KernelError::InvalidArgument)
    );
    assert_eq!(drops.load(Ordering::Acquire), 1);
}
