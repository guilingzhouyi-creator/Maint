#![allow(clippy::panic_in_result_fn)]
//! Contract tests for `os-drv-display`: declarative matching, dirty-rect clipping/coalescing,
//! RAM shadow 8x16 glyph rendering, WC blit sink, and 6-stage `DriverDomainLoop` lifecycle.

use os_abi::constants::{
    KERN_FB_BASE_VA, KERN_FB_FLAG_PAT_WC_MAPPED, UI_COLOR_BG, UI_COLOR_FG, UI_PIXEL_FMT_BGRX8888,
};
use os_abi::display_abi::{DirtyRect, DisplaySurfaceGrant};
use os_abi::driver_loop::{DriverControlCmd, DriverDomainLoop, DriverLoopState, DriverTickBudget};
use os_abi::error::KernelErrorCode;
use os_drv_display::{
    DamageCoalescer, DisplayClassManager, DisplayDamageReq, DisplayDriverHost, ScanoutBlitPort,
    ShadowFramebuffer, default_display_match_rules,
};

struct CountingBlitSink {
    rects_seen: usize,
    pixels_seen: usize,
}

impl ScanoutBlitPort for CountingBlitSink {
    fn commit_dirty_rects(
        &mut self,
        _shadow: &[u32],
        _stride: usize,
        width: usize,
        height: usize,
        rects: &[DirtyRect],
    ) -> Result<usize, KernelErrorCode> {
        for r in rects {
            assert!(r.right() <= width as u32);
            assert!(r.bottom() <= height as u32);
            self.rects_seen += 1;
            self.pixels_seen += usize::from(r.width) * usize::from(r.height);
        }
        Ok(rects.len())
    }
}

#[test]
fn display_shadow_surface_dirty_coalescing_and_driver_loop_hold() -> Result<(), KernelErrorCode> {
    let rules = default_display_match_rules(0xABCD_1234);
    assert!(rules.iter().all(|r| r.validate().is_ok()));
    let mgr: DisplayClassManager<4> = DisplayClassManager::new();
    assert_eq!(mgr.bound_count(), 0);

    let mut coalescer: DamageCoalescer<4> = DamageCoalescer::new(160, 80);
    coalescer.push(DirtyRect {
        x: 10,
        y: 10,
        width: 20,
        height: 16,
    });
    coalescer.push(DirtyRect {
        x: 25,
        y: 10,
        width: 20,
        height: 16,
    });
    assert_eq!(coalescer.len(), 1);
    assert_eq!(
        coalescer.as_slice()[0],
        DirtyRect {
            x: 10,
            y: 10,
            width: 35,
            height: 16
        }
    );

    let mut fb = vec![0u32; 160 * 64];
    let mut surface = ShadowFramebuffer::new(&mut fb, 160, 64, 160, UI_PIXEL_FMT_BGRX8888)?;
    surface.fill_rect(
        DirtyRect {
            x: 0,
            y: 0,
            width: 160,
            height: 64,
        },
        UI_COLOR_BG,
    );
    let sample_pixels = [UI_COLOR_FG; 8 * 16];
    surface.blit_pixel_rect(
        DirtyRect {
            x: 8,
            y: 8,
            width: 8,
            height: 16,
        },
        &sample_pixels,
        8,
    );
    let mut sink = CountingBlitSink {
        rects_seen: 0,
        pixels_seen: 0,
    };
    assert!(matches!(surface.flush_dirty(&mut sink), Ok(n) if n >= 1));
    assert!(sink.pixels_seen > 0);

    let grant = DisplaySurfaceGrant {
        magic: 0,
        abi_version: 0,
        pixel_format: UI_PIXEL_FMT_BGRX8888,
        owner_domain_id: 1101,
        surface_cap_slot: 3,
        surface_cap_gen: 1,
        revocation_epoch: 1,
        width: 1024,
        height: 768,
        stride_pixels: 1024,
        flags: KERN_FB_FLAG_PAT_WC_MAPPED,
        reserved0: 0,
        fb_virt_base: KERN_FB_BASE_VA,
        fb_size_bytes: 1024 * 768 * 4,
        reserved1: 0,
        crc32c: 0,
    }
    .seal();
    let mut host: DisplayDriverHost<16> = DisplayDriverHost::new(1024, 768);
    assert!(host.attach_surface_grant(grant).is_ok());
    let mut dloop = DriverDomainLoop::new(1101, 1, DriverTickBudget::default());
    assert!(dloop.arm_and_start().is_ok());
    assert!(
        host.enqueue_damage(DisplayDamageReq {
            revocation_epoch: 1,
            rect: DirtyRect {
                x: 0,
                y: 0,
                width: 128,
                height: 32,
            },
        })
        .is_ok()
    );
    let rep = dloop.step_tick(&mut host, 10)?;
    assert_eq!(rep.state, DriverLoopState::Running);
    assert_eq!(host.frames_committed(), 1);
    host.push_control(DriverControlCmd::Quiesce);
    let qrep = dloop.step_tick(&mut host, 11)?;
    assert_eq!(qrep.state, DriverLoopState::Stopped);
    Ok(())
}
