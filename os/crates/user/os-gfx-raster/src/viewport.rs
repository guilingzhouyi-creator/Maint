//! Viewport horizontal centering and docked status-bar row pixel layout helpers
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use os_abi::display_scale::ConsoleCellMetrics;

/// Symmetrical horizontal text-grid padding inside a framebuffer of width `fb_width`
/// using scaled cell width `cell_w`.
#[inline(always)]
#[must_use]
pub const fn viewport_pad_x_scaled(
    fb_width: u16,
    visible_cols: usize,
    cell_w: u16,
    fallback_pad_x: u16,
) -> usize {
    let text_w = visible_cols.saturating_mul(cell_w as usize);
    let fb_w = fb_width as usize;
    if text_w < fb_w {
        (fb_w - text_w) / 2
    } else {
        fallback_pad_x as usize
    }
}

/// Symmetrical horizontal text-grid padding inside a framebuffer of width `fb_width` (`8x16`).
#[inline(always)]
#[must_use]
pub const fn viewport_pad_x(fb_width: u16, visible_cols: usize, fallback_pad_x: u16) -> usize {
    viewport_pad_x_scaled(
        fb_width,
        visible_cols,
        ConsoleCellMetrics::SCALE_1X.cell_w,
        fallback_pad_x,
    )
}

/// Canonical `(y0, y1, text_y0)` pixel bounds for `vis_row` using scaled [`ConsoleCellMetrics`],
/// anchoring the status bar flush to the framebuffer bottom (`fb_height - status_bar_h .. fb_height`).
#[inline(always)]
#[must_use]
pub const fn viewport_row_y_bounds_scaled(
    vis_row: usize,
    visible_rows: usize,
    has_status_bar: bool,
    pad_y: u16,
    fb_height: u16,
    metrics: ConsoleCellMetrics,
) -> (u16, u16, u16) {
    let bar_h = metrics.status_bar_h;
    if has_status_bar && vis_row + 1 == visible_rows && fb_height >= bar_h {
        let y0 = fb_height - bar_h;
        return (y0, fb_height, y0.saturating_add(metrics.status_text_off_y));
    }
    let max_y = if has_status_bar && fb_height >= bar_h {
        fb_height - bar_h
    } else {
        fb_height
    };
    let raw_y0 = pad_y.saturating_add((vis_row as u16).saturating_mul(metrics.cell_h));
    let y0 = if raw_y0 > max_y { max_y } else { raw_y0 };
    let y1 = y0.saturating_add(metrics.cell_h);
    (y0, if y1 > max_y { max_y } else { y1 }, y0)
}

/// Canonical `(y0, y1, text_y0)` pixel bounds for `vis_row` (`8x16`, `22px` bottom dock).
#[inline(always)]
#[must_use]
pub const fn viewport_row_y_bounds(
    vis_row: usize,
    visible_rows: usize,
    has_status_bar: bool,
    pad_y: u16,
    fb_height: u16,
) -> (u16, u16, u16) {
    viewport_row_y_bounds_scaled(
        vis_row,
        visible_rows,
        has_status_bar,
        pad_y,
        fb_height,
        ConsoleCellMetrics::SCALE_1X,
    )
}
