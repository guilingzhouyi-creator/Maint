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
