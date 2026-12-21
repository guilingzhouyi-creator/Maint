//! DOD 3-layer compositor scene graph enforcing Layer 2 Trusted Approval non-occlusion.

use os_abi::compositor_abi::{
    CompositorLayerKind, SURFACE_CAP_TRUSTED_OVERLAY, SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE,
    SURFACE_LAYER_FLAG_TRUSTED_OVERLAY, SurfaceLayerDescV2, SurfaceLeaseV2,
};
use os_abi::constants::UI_PIXEL_FMT_BGRX8888;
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
    pixel_format: UI_PIXEL_FMT_BGRX8888,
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
    layers: [SurfaceLayerDescV2; LAYERS],
}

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
            layers: [EMPTY_LAYER; LAYERS],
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
        for i in 0..LAYERS {
            if (self.occupied_mask & (1u8 << i)) != 0
                && self.layers[i].surface_id == desc.surface_id
            {
                if self.layers[i].owner_domain_id != desc.owner_domain_id {
                    return Err(KernelErrorCode::OwnerMismatch);
                }
                self.layers[i] = desc;
                return Ok(i);
            }
        }
        for i in 0..LAYERS {
            if (self.occupied_mask & (1u8 << i)) == 0 {
                self.layers[i] = desc;
                self.occupied_mask |= 1u8 << i;
                return Ok(i);
            }
        }
        Err(KernelErrorCode::BackpressureFull)
    }

    /// Remove a layer with strict owner-domain verification.
    pub fn remove_layer(
        &mut self,
        surface_id: u32,
        caller_domain_id: u32,
    ) -> Result<(), KernelErrorCode> {
        for i in 0..LAYERS {
            if (self.occupied_mask & (1u8 << i)) != 0 && self.layers[i].surface_id == surface_id {
                if self.layers[i].owner_domain_id != caller_domain_id {
                    return Err(KernelErrorCode::OwnerMismatch);
                }
                self.occupied_mask &= !(1u8 << i);
                self.layers[i] = EMPTY_LAYER;
                return Ok(());
            }
        }
        Err(KernelErrorCode::ResourceNotFound)
    }

    /// Return the active Layer 2 Trusted Approval occlusion rectangle, if visible.
    #[must_use]
    pub fn active_trusted_approval_rect(&self) -> Option<DirtyRectV2> {
        for i in 0..LAYERS {
            if (self.occupied_mask & (1u8 << i)) != 0 {
                let l = &self.layers[i];
                if l.visible == 1
                    && l.z_layer == CompositorLayerKind::Layer2TrustedApproval as u8
                    && !l.clip_rect.is_empty()
                {
                    return Some(l.clip_rect);
                }
            }
        }
        None
    }

    /// True iff exactly one visible Layer 0 direct-blit surface exists with zero overlays.
    #[must_use]
    pub fn is_direct_blit_eligible(&self) -> bool {
        let mut visible_count = 0usize;
        let mut l0_direct = false;
        for i in 0..LAYERS {
            if (self.occupied_mask & (1u8 << i)) != 0 && self.layers[i].visible == 1 {
                visible_count += 1;
                if self.layers[i].z_layer == CompositorLayerKind::Layer0ClientFullscreen as u8
                    && (self.layers[i].flags & SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE) != 0
                {
                    l0_direct = true;
                }
            }
        }
        visible_count == 1 && l0_direct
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
        for i in 0..LAYERS {
            if written >= out.len() {
                break;
            }
            if (self.occupied_mask & (1u8 << i)) == 0 {
                continue;
            }
            let l = &self.layers[i];
            if l.visible == 0
                || l.z_layer >= CompositorLayerKind::Layer2TrustedApproval as u8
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
            for j in 0..LAYERS {
                if i == j || (self.occupied_mask & (1u8 << j)) == 0 {
                    continue;
                }
                let upper = &self.layers[j];
                if upper.visible == 1 && upper.z_layer > l.z_layer && !upper.clip_rect.is_empty() {
                    let _ = lease.push_occluder(upper.clip_rect);
                }
            }
            out[written] = lease;
            written += 1;
        }
        written
    }
}
