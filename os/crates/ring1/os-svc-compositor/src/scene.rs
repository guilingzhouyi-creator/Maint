//! DOD 9-tier compositor scene graph enforcing strict system-layer Z-order hierarchy,
//! Ring 1 TCB non-occlusion, disjoint multi-lease export, and SSOT pointer hit-testing.

use os_abi::bitset_pool::valid_mask_u64;
use os_abi::compositor_abi::{
    CompositorZTier, SURFACE_CAP_TRUSTED_OVERLAY, SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE,
    SURFACE_LAYER_FLAG_TRUSTED_OVERLAY, SURFACE_LEASE_FLAG_ACTIVE, SURFACE_LEASE_FLAG_WINDOW_LOCAL,
    SurfaceLayerDesc, SurfaceLease,
};
use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::ProcessRealm;

use crate::clip::subtract_occluder_rect;

const EMPTY_LAYER: SurfaceLayerDesc = SurfaceLayerDesc {
    magic: 0,
    abi_version: 0,
    z_layer: 0,
    visible: 0,
    surface_id: 0,
    owner_domain_id: 0,
    clip_rect: DirtyRect::ZERO,
    shm_va_or_phys: 0,
    width: 0,
    height: 0,
    stride_pixels: 0,
    pixel_format: 0,
    flags: 0,
    generation: 0,
    sub_order: 0,
    owner_realm: 0,
    reserved0: 0,
    crc32c: 0,
};

/// Result of SSOT topmost Z-order spatial hit-testing (`LayerScene::hit_test_topmost`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayerHitResult {
    pub surface_id: u32,
    pub owner_pid: u16,
    pub owner_gen: u32,
    pub z_tier: CompositorZTier,
    pub sub_order: u8,
    pub local_x: u16,
    pub local_y: u16,
}

#[inline(always)]
const fn layer_outranks(upper: &SurfaceLayerDesc, lower: &SurfaceLayerDesc) -> bool {
    if upper.z_layer != lower.z_layer {
        upper.z_layer > lower.z_layer
    } else if upper.sub_order != lower.sub_order {
        upper.sub_order > lower.sub_order
    } else {
        upper.surface_id > lower.surface_id
    }
}

/// Fixed-capacity DOD Z-order surface scene (`LayerScene`, `1 <= LAYERS <= 16`, zero heap).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct LayerScene<const LAYERS: usize = 12> {
    occupied_mask: u16,
    visible_mask: u16,
    l0_direct_mask: u16,
    trusted_mask: u16,
    window_local_mask: u16,
    reserved_pad: [u16; 3],
    owner_pids: [u16; LAYERS],
    owner_gens: [u32; LAYERS],
    layers: [SurfaceLayerDesc; LAYERS],
}

const _: () = assert!(core::mem::align_of::<LayerScene<12>>() == 64);

impl<const LAYERS: usize> Default for LayerScene<LAYERS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const LAYERS: usize> LayerScene<LAYERS> {
    #[must_use]
    pub const fn new() -> Self {
        assert!(LAYERS > 0 && LAYERS <= 16);
        Self {
            occupied_mask: 0,
            visible_mask: 0,
            l0_direct_mask: 0,
            trusted_mask: 0,
            window_local_mask: 0,
            reserved_pad: [0; 3],
            owner_pids: [0; LAYERS],
            owner_gens: [0; LAYERS],
            layers: [EMPTY_LAYER; LAYERS],
        }
    }

    #[inline(always)]
    fn sync_slot_masks(&mut self, i: usize, desc: &SurfaceLayerDesc) {
        let bit = 1u16 << i;
        let inv = !bit;
        self.visible_mask &= inv;
        self.l0_direct_mask &= inv;
        self.trusted_mask &= inv;
        if desc.visible == 1 {
            self.visible_mask |= bit;
            if desc.z_layer == CompositorZTier::DesktopBackdrop as u8
                && (desc.flags & SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE) != 0
            {
                self.l0_direct_mask |= bit;
            }
            if desc.z_layer >= CompositorZTier::TrustedApprovalModal as u8
                && !desc.clip_rect.is_empty()
            {
                self.trusted_mask |= bit;
            }
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn layer_count(&self) -> usize {
        self.occupied_mask.count_ones() as usize
    }

    /// Insert or update a surface layer by reference with explicit `(owner_pid, owner_gen)` (avoids 64 B stack copy).
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn upsert_layer_for_pid_gen_ref(
        &mut self,
        desc: &SurfaceLayerDesc,
        owner_pid: u16,
        owner_gen: u32,
        window_local: bool,
    ) -> Result<usize, KernelErrorCode> {
        let idx = self.upsert_layer_ref(desc)?;
        self.owner_pids[idx] = owner_pid.max(1);
        self.owner_gens[idx] = owner_gen;
        if window_local {
            self.window_local_mask |= 1u16 << idx;
        } else {
            self.window_local_mask &= !(1u16 << idx);
        }
        Ok(idx)
    }

    /// Insert or update a surface layer with explicit `(owner_pid, owner_gen)` and coordinate mode.
    #[inline]
    pub fn upsert_layer_for_pid_gen(
        &mut self,
        desc: SurfaceLayerDesc,
        owner_pid: u16,
        owner_gen: u32,
        window_local: bool,
    ) -> Result<usize, KernelErrorCode> {
        self.upsert_layer_for_pid_gen_ref(&desc, owner_pid, owner_gen, window_local)
    }

    /// Insert or update a surface layer with explicit `owner_pid` (`owner_gen = 0`).
    #[inline]
    pub fn upsert_layer_for_pid(
        &mut self,
        desc: SurfaceLayerDesc,
        owner_pid: u16,
        window_local: bool,
    ) -> Result<usize, KernelErrorCode> {
        self.upsert_layer_for_pid_gen_ref(&desc, owner_pid, 0, window_local)
    }

    /// Insert or update a CRC32C-sealed surface layer with strict Z-tier realm & capability checks.
    #[inline]
    pub fn upsert_layer(&mut self, desc: SurfaceLayerDesc) -> Result<usize, KernelErrorCode> {
        self.upsert_layer_ref(&desc)
    }

    /// By-reference layer admission avoiding 64 B `SurfaceLayerDesc` pass-by-value copies on `-Oz`.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn upsert_layer_ref(&mut self, desc: &SurfaceLayerDesc) -> Result<usize, KernelErrorCode> {
        desc.validate()?;
        let tier = CompositorZTier::from_u8(desc.z_layer).ok_or(KernelErrorCode::InvalidField)?;
        const REQ_TRUSTED: u16 = SURFACE_LAYER_FLAG_TRUSTED_OVERLAY | SURFACE_CAP_TRUSTED_OVERLAY;
        let has_trusted_cap = (desc.flags & REQ_TRUSTED) == REQ_TRUSTED;
        if desc.owner_realm != 0 {
            let realm =
                ProcessRealm::from_u8(desc.owner_realm).ok_or(KernelErrorCode::PermissionDenied)?;
            if !tier.can_realm_own(realm, has_trusted_cap) {
                return Err(KernelErrorCode::PermissionDenied);
            }
        } else if tier.is_trusted_tcb_tier() && !has_trusted_cap {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let mut target = None;
        let mut m = self.occupied_mask;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.layers[i].surface_id == desc.surface_id {
                if self.layers[i].owner_domain_id != desc.owner_domain_id {
                    return Err(KernelErrorCode::OwnerMismatch);
                }
                target = Some(i);
                break;
            }
        }
        let i = match target {
            Some(i) => i,
            None => {
                let free = (!self.occupied_mask) & (valid_mask_u64(LAYERS) as u16);
                if free == 0 {
                    return Err(KernelErrorCode::BackpressureFull);
                }
                let i = free.trailing_zeros() as usize;
                self.window_local_mask &= !(1u16 << i);
                self.occupied_mask |= 1u16 << i;
                self.owner_pids[i] = 0;
                self.owner_gens[i] = 0;
                i
            }
        };
        self.layers[i] = *desc;
        if self.owner_pids[i] == 0 {
            self.owner_pids[i] = (desc.owner_domain_id as u16).max(1);
        }
        self.sync_slot_masks(i, desc);
        Ok(i)
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn clear_slot(&mut self, i: usize) {
        let inv = !(1u16 << i);
        self.occupied_mask &= inv;
        self.visible_mask &= inv;
        self.l0_direct_mask &= inv;
        self.trusted_mask &= inv;
        self.window_local_mask &= inv;
        self.owner_pids[i] = 0;
        self.owner_gens[i] = 0;
        self.layers[i] = EMPTY_LAYER;
    }

    /// Remove all layers matching `(owner_pid, owner_gen)` (`owner_gen == 0` matches any gen).
    pub fn remove_layers_by_pid_gen(
        &mut self,
        owner_pid: u16,
        owner_gen: u32,
    ) -> Option<DirtyRect> {
        if owner_pid == 0 {
            return None;
        }
        let mut exposed = DirtyRect::ZERO;
        let mut m = self.occupied_mask;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            let gen_ok =
                owner_gen == 0 || self.owner_gens[i] == 0 || self.owner_gens[i] == owner_gen;
            if self.owner_pids[i] == owner_pid && gen_ok {
                exposed = exposed.union(self.layers[i].clip_rect);
                self.clear_slot(i);
            }
        }
        (!exposed.is_empty()).then_some(exposed)
    }

    /// Atomically remove all layers owned by `owner_pid` on client close/exit.
    pub fn remove_layers_by_pid(&mut self, owner_pid: u16) -> Option<DirtyRect> {
        self.remove_layers_by_pid_gen(owner_pid, 0)
    }

    /// Remove a layer with strict owner-domain verification, returning its vacated rect if visible.
    pub fn remove_layer(
        &mut self,
        surface_id: u32,
        caller_domain_id: u32,
    ) -> Result<DirtyRect, KernelErrorCode> {
        let mut m = self.occupied_mask;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.layers[i].surface_id == surface_id {
                if self.layers[i].owner_domain_id != caller_domain_id {
                    return Err(KernelErrorCode::OwnerMismatch);
                }
                let rect = if self.layers[i].visible == 1 {
                    self.layers[i].clip_rect
                } else {
                    DirtyRect::ZERO
                };
                self.clear_slot(i);
                return Ok(rect);
            }
        }
        Err(KernelErrorCode::ResourceNotFound)
    }

    /// Return the active highest-priority trusted TCB occlusion rectangle, if visible (`O(1)`).
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub fn active_trusted_approval_rect(&self) -> Option<DirtyRect> {
        let mut m = self.trusted_mask;
        if m == 0 {
            return None;
        }
        let mut best_i = m.trailing_zeros() as usize;
        m &= m - 1;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            if layer_outranks(&self.layers[i], &self.layers[best_i]) {
                best_i = i;
            }
        }
        Some(self.layers[best_i].clip_rect)
    }

    /// True iff exactly one visible `DesktopBackdrop` direct-blit surface exists with zero overlays.
    #[inline(always)]
    #[must_use]
    pub const fn is_direct_blit_eligible(&self) -> bool {
        self.visible_mask.count_ones() == 1 && self.l0_direct_mask == self.visible_mask
    }

    /// SSOT spatial & input arbitration: return the highest-ranked visible layer containing `(px, py)`.
    #[must_use]
    pub fn hit_test_topmost(&self, px: u16, py: u16) -> Option<LayerHitResult> {
        let mut best: Option<usize> = None;
        let mut m = self.visible_mask;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            let l = &self.layers[i];
            let r = l.clip_rect;
            if r.is_empty()
                || px < r.x
                || py < r.y
                || u32::from(px) >= r.right()
                || u32::from(py) >= r.bottom()
            {
                continue;
            }
            if best.is_none_or(|b| layer_outranks(l, &self.layers[b])) {
                best = Some(i);
            }
        }
        let idx = best?;
        let l = &self.layers[idx];
        let z_tier = CompositorZTier::from_u8(l.z_layer)?;
        let (local_x, local_y) = if (self.window_local_mask & (1u16 << idx)) != 0 {
            (px - l.clip_rect.x, py - l.clip_rect.y)
        } else {
            (px, py)
        };
        Some(LayerHitResult {
            surface_id: l.surface_id,
            owner_pid: self.owner_pids[idx],
            owner_gen: self.owner_gens[idx],
            z_tier,
            sub_order: l.sub_order,
            local_x,
            local_y,
        })
    }

    /// Clip untrusted client dirty rectangles against any visible trusted TCB occluder.
    pub fn clip_client_damage(
        &self,
        fb_w: u16,
        fb_h: u16,
        input: &[DirtyRect],
        out: &mut [DirtyRect],
    ) -> usize {
        let approval_occ = self.active_trusted_approval_rect();
        let mut written = 0usize;
        for &raw in input {
            let clipped = raw.clip(fb_w, fb_h);
            if clipped.is_empty() {
                continue;
            }
            match approval_occ {
                None => {
                    if written < out.len() {
                        out[written] = clipped;
                        written += 1;
                    }
                }
                Some(occ) => {
                    let (strips, n) = subtract_occluder_rect(clipped, occ);
                    for s in strips.iter().take(n) {
                        if written < out.len() {
                            out[written] = *s;
                            written += 1;
                        }
                    }
                }
            }
        }
        written
    }

    /// Export control-plane 64 B `SurfaceLease` records for every visible non-trusted layer,
    /// attaching all strictly higher-ranked intersecting overlays as fail-closed occluders.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn export_surface_leases(&self, out: &mut [SurfaceLease]) -> usize {
        let mut written = 0usize;
        let mut vis = self.visible_mask & !self.trusted_mask;
        while vis != 0 && written < out.len() {
            let i = vis.trailing_zeros() as usize;
            vis &= vis - 1;
            let l = &self.layers[i];
            if l.z_layer >= CompositorZTier::TrustedApprovalModal as u8 || l.clip_rect.is_empty() {
                continue;
            }
            let is_win_local = (self.window_local_mask & (1u16 << i)) != 0;
            let lease = &mut out[written];
            *lease = SurfaceLease::EMPTY;
            lease.surface_id = l.surface_id;
            lease.owner_gen = self.owner_gens[i];
            lease.owner_pid = self.owner_pids[i];
            lease.z_tier = l.z_layer;
            lease.active = SURFACE_LEASE_FLAG_ACTIVE
                | if is_win_local {
                    SURFACE_LEASE_FLAG_WINDOW_LOCAL
                } else {
                    0
                };
            lease.sub_order = l.sub_order;
            lease.clip_rect = l.clip_rect;
            let mut up = self.visible_mask & !(1u16 << i);
            while up != 0 {
                let j = up.trailing_zeros() as usize;
                up &= up - 1;
                let upper = &self.layers[j];
                if layer_outranks(upper, l) && !upper.clip_rect.is_empty() {
                    let _ = lease.push_occluder(upper.clip_rect);
                }
            }
            written += 1;
        }
        written
    }
}

// ── Consolidated Submodule: `ui_primitives` ─────────────────────────────────────
/// Zero-heap `#![no_std]` modern UI primitives (`taffy`-aligned integer flex layout solver,
/// `glyphon`-aligned shaped ASCII run metrics, and `accesskit`-aligned semantic accessibility
/// node tree) for GateOS Ring 1/Ring 2 surfaces (`#![forbid(unsafe_code)]`, `0 B` `.data`).
pub mod ui_primitives {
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
}
