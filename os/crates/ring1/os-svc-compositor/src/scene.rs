//! DOD 3-layer compositor scene graph enforcing Layer 2 Trusted Approval non-occlusion.

use os_abi::bitset_pool::valid_mask_u64;
use os_abi::compositor_abi::{
    CompositorLayerKind, SURFACE_CAP_TRUSTED_OVERLAY, SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE,
    SURFACE_LAYER_FLAG_TRUSTED_OVERLAY, SurfaceLayerDescV2, SurfaceLeaseV2,
};
use os_abi::display_abi::DirtyRectV2;
use os_abi::error::KernelErrorCode;

use crate::clip::subtract_occluder_rect;

const EMPTY_LAYER: SurfaceLayerDescV2 = SurfaceLayerDescV2 {
    magic: 0,
    abi_version: 0,
    z_layer: 0,
    visible: 0,
    surface_id: 0,
    owner_domain_id: 0,
    clip_rect: DirtyRectV2 {
        x: 0,
        y: 0,
        width: 0,
        height: 0,
    },
    shm_va_or_phys: 0,
    width: 0,
    height: 0,
    stride_pixels: 0,
    pixel_format: 0,
    flags: 0,
    generation: 0,
    reserved0: 0,
    crc32c: 0,
};

/// Fixed-capacity DOD Z-order surface scene (`LayerScene`, `1 <= LAYERS <= 8`, zero heap).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct LayerScene<const LAYERS: usize = 8> {
    occupied_mask: u8,
    visible_mask: u8,
    l0_direct_mask: u8,
    l2_approval_mask: u8,
    layers: [SurfaceLayerDescV2; LAYERS],
}

const _: () = assert!(
    core::mem::size_of::<LayerScene<8>>() == 64 + 8 * core::mem::size_of::<SurfaceLayerDescV2>()
        || core::mem::size_of::<LayerScene<8>>()
            == ((8 + 8 * core::mem::size_of::<SurfaceLayerDescV2>() + 63) & !63)
);

impl<const LAYERS: usize> Default for LayerScene<LAYERS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const LAYERS: usize> LayerScene<LAYERS> {
    #[must_use]
    pub const fn new() -> Self {
        assert!(LAYERS > 0 && LAYERS <= 8);
        Self {
            occupied_mask: 0,
            visible_mask: 0,
            l0_direct_mask: 0,
            l2_approval_mask: 0,
            layers: [EMPTY_LAYER; LAYERS],
        }
    }

    #[inline(always)]
    fn sync_slot_masks(&mut self, i: usize, desc: &SurfaceLayerDescV2) {
        let bit = 1u8 << i;
        if desc.visible == 1 {
            self.visible_mask |= bit;
            if desc.z_layer == CompositorLayerKind::Layer0ClientFullscreen as u8
                && (desc.flags & SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE) != 0
            {
                self.l0_direct_mask |= bit;
            } else {
                self.l0_direct_mask &= !bit;
            }
            if desc.z_layer == CompositorLayerKind::Layer2TrustedApproval as u8
                && !desc.clip_rect.is_empty()
            {
                self.l2_approval_mask |= bit;
            } else {
                self.l2_approval_mask &= !bit;
            }
        } else {
            self.visible_mask &= !bit;
            self.l0_direct_mask &= !bit;
            self.l2_approval_mask &= !bit;
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn layer_count(&self) -> usize {
        self.occupied_mask.count_ones() as usize
    }

    /// Insert or update a CRC32C-sealed surface layer.
    /// Layer 2 Trusted Approval overlays require capability-bit authorization
    /// (`SURFACE_LAYER_FLAG_TRUSTED_OVERLAY | SURFACE_CAP_TRUSTED_OVERLAY`) rather than hardcoded
    /// domain IDs, so unprivileged clients fail closed while any delegated trusted overlay domain works.
    pub fn upsert_layer(&mut self, desc: SurfaceLayerDescV2) -> Result<usize, KernelErrorCode> {
        desc.validate()?;
        let kind =
            CompositorLayerKind::from_u8(desc.z_layer).ok_or(KernelErrorCode::InvalidField)?;
        if kind == CompositorLayerKind::Layer2TrustedApproval {
            const REQ: u16 = SURFACE_LAYER_FLAG_TRUSTED_OVERLAY | SURFACE_CAP_TRUSTED_OVERLAY;
            if (desc.flags & REQ) != REQ {
                return Err(KernelErrorCode::PermissionDenied);
            }
        }
        // Update existing surface if owned by the same domain.
        let mut m = self.occupied_mask;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.layers[i].surface_id == desc.surface_id {
                if self.layers[i].owner_domain_id != desc.owner_domain_id {
                    return Err(KernelErrorCode::OwnerMismatch);
                }
                self.layers[i] = desc;
                self.sync_slot_masks(i, &desc);
                return Ok(i);
            }
        }
        let free = (!self.occupied_mask) & (valid_mask_u64(LAYERS) as u8);
        if free == 0 {
            return Err(KernelErrorCode::BackpressureFull);
        }
        let i = free.trailing_zeros() as usize;
        self.layers[i] = desc;
        self.occupied_mask |= 1u8 << i;
        self.sync_slot_masks(i, &desc);
        Ok(i)
    }

    /// Remove a layer with strict owner-domain verification.
    pub fn remove_layer(
        &mut self,
        surface_id: u32,
        caller_domain_id: u32,
    ) -> Result<(), KernelErrorCode> {
        let mut m = self.occupied_mask;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.layers[i].surface_id == surface_id {
                if self.layers[i].owner_domain_id != caller_domain_id {
                    return Err(KernelErrorCode::OwnerMismatch);
                }
                let inv = !(1u8 << i);
                self.occupied_mask &= inv;
                self.visible_mask &= inv;
                self.l0_direct_mask &= inv;
                self.l2_approval_mask &= inv;
                self.layers[i] = EMPTY_LAYER;
                return Ok(());
            }
        }
        Err(KernelErrorCode::ResourceNotFound)
    }

    /// Return the active Layer 2 Trusted Approval occlusion rectangle, if visible (`O(1)` bitmask).
    #[inline(always)]
    #[must_use]
    pub const fn active_trusted_approval_rect(&self) -> Option<DirtyRectV2> {
        if self.l2_approval_mask == 0 {
            return None;
        }
        Some(self.layers[self.l2_approval_mask.trailing_zeros() as usize].clip_rect)
    }

    /// True iff exactly one visible Layer 0 direct-blit surface exists with zero overlays (`O(1)`).
    #[inline(always)]
    #[must_use]
    pub const fn is_direct_blit_eligible(&self) -> bool {
        self.visible_mask.count_ones() == 1 && self.l0_direct_mask == self.visible_mask
    }

    /// Clip all untrusted client (Layer 0 / Layer 1) dirty rectangles against any visible
    /// Layer 2 Trusted Approval occluder and framebuffer bounds `(fb_w, fb_h)`.
    pub fn clip_client_damage(
        &self,
        fb_w: u16,
        fb_h: u16,
        input: &[DirtyRectV2],
        out: &mut [DirtyRectV2],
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

    /// Export control-plane `SurfaceLeaseV2` records for every visible client surface (`z < L2`),
    /// attaching all higher-Z visible overlays (including Layer 2 Trusted Approval cards) as hardware
    /// occluders enforced in Ring 0 with 0 per-frame Ring 1 hops.
    pub fn export_surface_leases(&self, out: &mut [SurfaceLeaseV2]) -> usize {
        let mut written = 0usize;
        let mut vis = self.visible_mask & !self.l2_approval_mask;
        while vis != 0 && written < out.len() {
            let i = vis.trailing_zeros() as usize;
            vis &= vis - 1;
            let l = &self.layers[i];
            if l.z_layer >= CompositorLayerKind::Layer2TrustedApproval as u8
                || l.clip_rect.is_empty()
            {
                continue;
            }
            let mut lease = SurfaceLeaseV2 {
                surface_id: l.surface_id,
                owner_pid: (l.owner_domain_id as u16).max(1),
                occluder_count: 0,
                active: 1,
                clip_rect: l.clip_rect,
                occluders: [DirtyRectV2::default(); 4],
            };
            let mut up = self.visible_mask & !(1u8 << i);
            while up != 0 {
                let j = up.trailing_zeros() as usize;
                up &= up - 1;
                let upper = &self.layers[j];
                if upper.z_layer > l.z_layer && !upper.clip_rect.is_empty() {
                    let _ = lease.push_occluder(upper.clip_rect);
                }
            }
            out[written] = lease;
            written += 1;
        }
        written
    }
}
