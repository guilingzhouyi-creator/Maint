//! Zero-heap `#![no_std]` modern UI primitives (`taffy`-aligned integer flex layout solver,
//! `glyphon`-aligned shaped ASCII run metrics, and `accesskit`-aligned semantic accessibility
//! node tree) for GateOS Ring 1/Ring 2 surfaces (`#![forbid(unsafe_code)]`, `0 B` `.data`).

use os_abi::display::swapchain_abi::SharedGlyphAtlasHeader;
use os_abi::display_abi::DirtyRect;

/// Layout flow direction (`taffy` `FlexDirection` subset).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FlexAxis {
    #[default]
    Row = 0,
    Column = 1,
}

/// Cross-axis alignment (`taffy` `AlignItems` subset).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FlexAlign {
    #[default]
    Start = 0,
    Center = 1,
    End = 2,
    Stretch = 3,
}

/// Input size/grow constraint for one child item in a bounded flex container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FlexItemSpec {
    pub min_main_px: u16,
    pub pref_main_px: u16,
    pub cross_px: u16,
    pub flex_grow_q8: u16,
}

/// Deterministic zero-heap integer flex layout solver (`taffy` contract subset).
/// Distributes remaining main-axis space strictly proportionally to `flex_grow_q8` without
/// overflow or out-of-bounds rects; returns number of solved children written to `out`.
pub fn solve_flex_layout(
    container: DirtyRect,
    axis: FlexAxis,
    align: FlexAlign,
    gap_px: u16,
    items: &[FlexItemSpec],
    out: &mut [DirtyRect],
) -> usize {
    let n = items.len().min(out.len());
    if n == 0 || container.is_empty() {
        return 0;
    }
    let (main_cap, cross_cap) = match axis {
        FlexAxis::Row => (u32::from(container.width), u32::from(container.height)),
        FlexAxis::Column => (u32::from(container.height), u32::from(container.width)),
    };
    let total_gap = u32::from(gap_px).saturating_mul((n as u32).saturating_sub(1));
    let avail_main = main_cap.saturating_sub(total_gap);

    let mut base_sum = 0u32;
    let mut grow_sum = 0u32;
    let mut i = 0usize;
    while i < n {
        let base = u32::from(items[i].pref_main_px.max(items[i].min_main_px));
        base_sum = base_sum.saturating_add(base);
        grow_sum = grow_sum.saturating_add(u32::from(items[i].flex_grow_q8));
        i += 1;
    }
    let extra = avail_main.saturating_sub(base_sum);

    let mut cursor = 0u32;
    let mut j = 0usize;
    while j < n {
        let it = items[j];
        let base = u32::from(it.pref_main_px.max(it.min_main_px));
        let bonus = if grow_sum > 0 && extra > 0 {
            extra.saturating_mul(u32::from(it.flex_grow_q8)) / grow_sum
        } else {
            0
        };
        let main_len = base
            .saturating_add(bonus)
            .min(main_cap.saturating_sub(cursor));
        let raw_cross = match align {
            FlexAlign::Stretch => cross_cap,
            _ => u32::from(it.cross_px).min(cross_cap),
        };
        let cross_off = match align {
            FlexAlign::Start | FlexAlign::Stretch => 0,
            FlexAlign::Center => (cross_cap.saturating_sub(raw_cross)) / 2,
            FlexAlign::End => cross_cap.saturating_sub(raw_cross),
        };
        out[j] = match axis {
            FlexAxis::Row => DirtyRect {
                x: container.x.saturating_add(cursor as u16),
                y: container.y.saturating_add(cross_off as u16),
                width: main_len as u16,
                height: raw_cross as u16,
            },
            FlexAxis::Column => DirtyRect {
                x: container.x.saturating_add(cross_off as u16),
                y: container.y.saturating_add(cursor as u16),
                width: raw_cross as u16,
                height: main_len as u16,
            },
        };
        cursor = cursor
            .saturating_add(main_len)
            .saturating_add(u32::from(gap_px))
            .min(main_cap);
        j += 1;
    }
    n
}

/// Shaped ASCII text run metrics bound to a [`SharedGlyphAtlasHeader`] (`glyphon` subset).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GlyphRunMetrics {
    pub glyphs_visible: u16,
    pub width_px: u16,
    pub height_px: u16,
    pub truncated: bool,
}

/// Measure a single-line ASCII run against `atlas` cell geometry within `max_width_px`.
#[must_use]
pub fn measure_ascii_run(
    atlas: &SharedGlyphAtlasHeader,
    text: &[u8],
    max_width_px: u16,
) -> GlyphRunMetrics {
    let cw = u16::from(atlas.cell_w);
    let ch = u16::from(atlas.cell_h);
    if cw == 0 || ch == 0 || max_width_px < cw {
        return GlyphRunMetrics {
            glyphs_visible: 0,
            width_px: 0,
            height_px: ch,
            truncated: !text.is_empty(),
        };
    }
    let max_cols = usize::from(max_width_px / cw);
    let vis = text.len().min(max_cols);
    GlyphRunMetrics {
        glyphs_visible: vis as u16,
        width_px: (vis as u16).saturating_mul(cw),
        height_px: ch,
        truncated: text.len() > max_cols,
    }
}

/// Semantic UI accessibility role (`accesskit::Role` zero-heap subset).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum A11yRole {
    #[default]
    Unknown = 0,
    DesktopRoot = 1,
    Window = 2,
    Terminal = 3,
    Taskbar = 4,
    Button = 5,
    Menu = 6,
    MenuItem = 7,
    ModalDialog = 8,
}

pub const A11Y_STATE_FOCUSED: u16 = 1 << 0;
pub const A11Y_STATE_VISIBLE: u16 = 1 << 1;
pub const A11Y_STATE_MODAL: u16 = 1 << 2;
pub const A11Y_STATE_DISABLED: u16 = 1 << 3;
pub const A11Y_STATE_EXPANDED: u16 = 1 << 4;

/// Fixed-size zero-heap semantic accessibility node (`48 B`, no heap strings).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct A11yNode {
    pub node_id: u16,
    pub parent_id: u16,
    pub role: A11yRole,
    pub label_len: u8,
    pub state_flags: u16,
    pub bounds: DirtyRect,
    pub action_id: u16,
    pub label: [u8; 30],
}

impl A11yNode {
    pub const ZERO: Self = Self {
        node_id: 0,
        parent_id: 0,
        role: A11yRole::Unknown,
        label_len: 0,
        state_flags: 0,
        bounds: DirtyRect {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        },
        action_id: 0,
        label: [0; 30],
    };

    #[must_use]
    pub fn label_str(&self) -> &str {
        let len = usize::from(self.label_len).min(self.label.len());
        core::str::from_utf8(&self.label[..len]).unwrap_or("")
    }
}

/// Bounded zero-heap semantic UI accessibility tree (`accesskit` contract for screen readers & AI).
#[derive(Debug, Clone, Copy)]
pub struct A11yTree<const CAP: usize = 32> {
    nodes: [A11yNode; CAP],
    count: u8,
    focused_id: u16,
    epoch: u32,
}

impl<const CAP: usize> A11yTree<CAP> {
    pub const ZERO: Self = Self {
        nodes: [A11yNode::ZERO; CAP],
        count: 0,
        focused_id: 0,
        epoch: 0,
    };

    pub fn clear(&mut self) {
        self.count = 0;
        self.focused_id = 0;
        self.epoch = self.epoch.wrapping_add(1);
    }

    // ALLOW_REASON: flat zero-alloc bare-metal A11y node builder avoids intermediate struct copies.
    #[allow(clippy::too_many_arguments)]
    pub fn push_node(
        &mut self,
        node_id: u16,
        parent_id: u16,
        role: A11yRole,
        state_flags: u16,
        bounds: DirtyRect,
        action_id: u16,
        label: &str,
    ) -> bool {
        let idx = usize::from(self.count);
        if node_id == 0 || idx >= CAP || idx >= usize::from(u8::MAX) {
            return false;
        }
        // Reject duplicate node_id or cycle (`parent_id == node_id`).
        if parent_id == node_id || self.nodes[..idx].iter().any(|n| n.node_id == node_id) {
            return false;
        }
        let mut node = A11yNode {
            node_id,
            parent_id,
            role,
            label_len: 0,
            state_flags,
            bounds,
            action_id,
            label: [0; 30],
        };
        let bytes = label.as_bytes();
        let mut copy_len = bytes.len().min(node.label.len());
        while copy_len > 0 && copy_len < bytes.len() && (bytes[copy_len] & 0xC0) == 0x80 {
            copy_len -= 1;
        }
        let mut i = 0usize;
        while i < copy_len {
            node.label[i] = bytes[i];
            i += 1;
        }
        node.label_len = copy_len as u8;
        self.nodes[idx] = node;
        self.count = (idx + 1) as u8;
        if (state_flags & A11Y_STATE_FOCUSED) != 0 {
            self.focused_id = node_id;
        }
        self.epoch = self.epoch.wrapping_add(1);
        true
    }

    /// Hit-test topmost visible node containing `(px, py)` (reverse painter order).
    #[must_use]
    pub fn hit_test(&self, px: u16, py: u16) -> Option<&A11yNode> {
        let mut idx = usize::from(self.count);
        while idx > 0 {
            idx -= 1;
            let n = &self.nodes[idx];
            if (n.state_flags & A11Y_STATE_VISIBLE) == 0 || n.bounds.is_empty() {
                continue;
            }
            if u32::from(px) >= u32::from(n.bounds.x)
                && u32::from(px) < n.bounds.right()
                && u32::from(py) >= u32::from(n.bounds.y)
                && u32::from(py) < n.bounds.bottom()
            {
                return Some(n);
            }
        }
        None
    }

    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        usize::from(self.count)
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    #[inline]
    #[must_use]
    pub const fn focused_id(&self) -> u16 {
        self.focused_id
    }

    #[inline]
    #[must_use]
    pub const fn epoch(&self) -> u32 {
        self.epoch
    }
}
