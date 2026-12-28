//! Stage P4 band-staged blitter fail-closed bounds & exact copy regression contracts.

use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;
use os_arch_x86_64::blit_dirty_rect_band_slice;

#[test]
fn band_blit_copies_exact_scanlines_and_rejects_underflow_or_overrun() {
    let stride = 64usize;
    let fb_h = 64usize;
    let band_h = 16usize;
    let mut dst = vec![0u32; stride * fb_h];
    let mut band = vec![0x0011_2233u32; stride * band_h];
    for y in 0..band_h {
        for x in 0..stride {
            band[y * stride + x] = ((y as u32) << 16) | (x as u32);
        }
    }
    let ok = blit_dirty_rect_band_slice(
        &mut dst,
        stride,
        &band,
        stride,
        stride,
        fb_h,
        32,
        DirtyRect {
            x: 8,
            y: 36,
            width: 16,
            height: 8,
        },
    );
    assert_eq!(ok, Ok(16 * 8));
    assert_eq!(dst[36 * stride + 8], (4u32 << 16) | 8);
    assert_eq!(dst[43 * stride + 23], (11u32 << 16) | 23);

    // Underflow (`rect.y < band_y_origin`) must fail closed with Overrun and write 0 pixels.
    let err_under = blit_dirty_rect_band_slice(
        &mut dst,
        stride,
        &band,
        stride,
        stride,
        fb_h,
        32,
        DirtyRect {
            x: 0,
            y: 16,
            width: 8,
            height: 4,
        },
    );
    assert_eq!(err_under, Err(KernelErrorCode::Overrun));

    // Overrun (`rect.y - band_y_origin + height > band_h`) must fail closed with Overrun.
    let err_over = blit_dirty_rect_band_slice(
        &mut dst,
        stride,
        &band,
        stride,
        stride,
        fb_h,
        32,
        DirtyRect {
            x: 0,
            y: 44,
            width: 8,
            height: 8,
        },
    );
    assert_eq!(err_over, Err(KernelErrorCode::Overrun));
}

#[test]
fn full_width_contiguous_band_fastpath_matches_exact_pixels() {
    let stride = 128usize;
    let fb_h = 64usize;
    let band_h = 16usize;
    let mut dst = vec![0u32; stride * fb_h];
    let band: Vec<u32> = (0..stride * band_h)
        .map(|i| 0x00A0_0000 | (i as u32))
        .collect();
    let full_band_rect = DirtyRect {
        x: 0,
        y: 32,
        width: stride as u16,
        height: band_h as u16,
    };
    let copied = blit_dirty_rect_band_slice(
        &mut dst,
        stride,
        &band,
        stride,
        stride,
        fb_h,
        32,
        full_band_rect,
    );
    assert_eq!(copied, Ok(stride * band_h));
    assert_eq!(&dst[32 * stride..48 * stride], band.as_slice());
    assert!(dst[..32 * stride].iter().all(|&p| p == 0));
    assert!(dst[48 * stride..].iter().all(|&p| p == 0));
}
