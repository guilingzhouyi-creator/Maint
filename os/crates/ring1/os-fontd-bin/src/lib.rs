//! Isolated Ring 1 CPL3 Read-Only Smooth A8 Font & Optical Icon Mask Baking Daemon
//! (`os-fontd-bin`, `\EFI\OS\FONTD.ELF`, `svc.font`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, `0` heap, `0 B` ELF `.data`:
//! - Strictly read-only asset bakery aligned with `VISUAL_ASSET_POOL.md` (zero VRAM writes, zero DMA).
//! - Bakes multi-size smooth A8 anti-aliased glyph masks via `os_gfx_raster::rasterize_glyph_a8_mask`
//!   and optical A8 icon masks via `os_gfx_raster::OpticalA8MaskCache<8>` in `.bss`.
//! - Serves `SYSD.ELF` over the 16 KiB headless `DaemonServicePortal` (`GDM1`) with single-writer
//!   generation gating (`active_write_gen`).

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

use os_abi::codec::{crc32c_update, write_bytes};
use os_abi::console_shm::KERN_USER_EXIT_PORTAL_ERR;
use os_abi::constants::{KERN_ASSET_FONT_RO_VA, KERN_DAEMON_PORTAL_PAYLOAD_BYTES};
use os_abi::daemon_portal::{
    DAEMON_OP_ACTIVATE_GEN, DAEMON_OP_FREEZE_AND_DRAIN, DAEMON_OP_PING, DAEMON_SERVICE_FONTD,
    DAEMON_STATE_ACTIVE, DAEMON_STATE_FROZEN, DaemonCallFrame, DaemonReplyFrame,
    FONTD_OP_BAKE_ASCII_ATLAS, FONTD_OP_BAKE_GLYPH_A8, FONTD_OP_BAKE_ICON_A8,
    FONTD_OP_EXPORT_SHARED_ATLAS, FONTD_OP_QUERY_DIGEST,
};
use os_abi::display::swapchain_abi::{
    FONT_SHARED_ATLAS_BYTES, FONT_SHARED_GLYPH_COUNT, FONT_SHARED_HEADER_BYTES,
    FONT_SHARED_MAX_MASK_BYTES, SharedGlyphAtlasHeader, write_shared_glyph_atlas,
};
use os_abi::error::KernelErrorCode;
use os_gfx_raster::{
    ASCII_ATLAS_COUNT, OpticalA8MaskCache, OpticalIconKind, PrebakedAsciiA8Atlas, glyph_8x16,
    rasterize_glyph_a8_mask,
};
use os_user_rt::{DaemonPortalServerView, StaticBssSlot, sys_exit_console, sys_wait_notify};

const GLYPH_CACHE_SLOTS: usize = 12;
const GLYPH_MAX_CELL_W: usize = 24;
const GLYPH_MAX_CELL_H: usize = 48;
const GLYPH_SLOT_BYTES: usize = GLYPH_MAX_CELL_W * GLYPH_MAX_CELL_H;

/// Compact 32-byte zero-heap health snapshot exported by [`FontDaemonService`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FontDaemonDigest {
    pub glyph_bakes: u32,
    pub icon_bakes: u32,
    pub cache_hits: u32,
    pub rejected_stale_gen: u32,
    pub resident_bytes: u64,
    pub service_ticks: u64,
}

const _: () = assert!(core::mem::size_of::<FontDaemonDigest>() == 32);

impl FontDaemonDigest {
    #[must_use]
    pub const fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        let _ = write_bytes(&mut out, 0, &self.glyph_bakes.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.icon_bakes.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.cache_hits.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.rejected_stale_gen.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.resident_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.service_ticks.to_le_bytes());
        out
    }
}

/// Zero-`.data`, zero-heap Ring 1 Read-Only A8 Glyph & Optical Icon Bakery hosted in `.bss`.
pub struct FontDaemonService {
    glyph_keys: [u64; GLYPH_CACHE_SLOTS],
    glyph_lens: [u16; GLYPH_CACHE_SLOTS],
    glyph_masks: [[u8; GLYPH_SLOT_BYTES]; GLYPH_CACHE_SLOTS],
    glyph_next_evict: u8,
    icon_cache: OpticalA8MaskCache<8>,
    pub active_write_gen: u32,
    pub frozen: bool,
    pub last_req_seq: u32,
    pub rejected_stale_gen: u32,
    pub glyph_bakes: u32,
    pub icon_bakes: u32,
    pub cache_hits: u32,
    pub shared_atlas_epoch: u32,
    pub service_ticks: u64,
}

impl FontDaemonService {
    pub const ZERO: Self = Self {
        glyph_keys: [0; GLYPH_CACHE_SLOTS],
        glyph_lens: [0; GLYPH_CACHE_SLOTS],
        glyph_masks: [[0; GLYPH_SLOT_BYTES]; GLYPH_CACHE_SLOTS],
        glyph_next_evict: 0,
        icon_cache: OpticalA8MaskCache::ZERO,
        active_write_gen: 0,
        frozen: false,
        last_req_seq: 0,
        rejected_stale_gen: 0,
        glyph_bakes: 0,
        icon_bakes: 0,
        cache_hits: 0,
        shared_atlas_epoch: 0,
        service_ticks: 0,
    };

    fn require_active_gen(
        &mut self,
        call_gen: u32,
        allow_frozen: bool,
    ) -> Result<(), KernelErrorCode> {
        if self.active_write_gen == 0 || call_gen != self.active_write_gen {
            self.rejected_stale_gen = self.rejected_stale_gen.saturating_add(1);
            return Err(KernelErrorCode::InvalidGeneration);
        }
        if self.frozen && !allow_frozen {
            return Err(KernelErrorCode::BackpressureFull);
        }
        Ok(())
    }

    /// Bake or retrieve a smooth A8 anti-aliased glyph mask for `(cp, cell_w, cell_h)` into `dst`.
    /// Returns `(bytes_written, solid_px, aa_edge_px, cache_hit)`.
    pub fn bake_glyph_a8(
        &mut self,
        cp: u16,
        cell_w: usize,
        cell_h: usize,
        dst: &mut [u8],
    ) -> Result<(usize, u32, u32, bool), KernelErrorCode> {
        if cell_w == 0
            || cell_h == 0
            || cell_w > GLYPH_MAX_CELL_W
            || cell_h > GLYPH_MAX_CELL_H
            || cell_w * cell_h > dst.len()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let key = (u64::from(cp) << 32) | ((cell_w as u64) << 16) | (cell_h as u64) | (1u64 << 63);
        let mut hit_idx = GLYPH_CACHE_SLOTS;
        for (i, &k) in self.glyph_keys.iter().enumerate() {
            if k == key {
                hit_idx = i;
                break;
            }
        }
        let (slot_idx, hit) = if hit_idx < GLYPH_CACHE_SLOTS {
            self.cache_hits = self.cache_hits.saturating_add(1);
            (hit_idx, true)
        } else {
            let slot = usize::from(self.glyph_next_evict) % GLYPH_CACHE_SLOTS;
            self.glyph_next_evict = self.glyph_next_evict.wrapping_add(1);
            let bits = glyph_8x16(cp);
            let n = rasterize_glyph_a8_mask(&bits, cell_w, cell_h, &mut self.glyph_masks[slot]);
            if n == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            self.glyph_keys[slot] = key;
            self.glyph_lens[slot] = n as u16;
            self.glyph_bakes = self.glyph_bakes.saturating_add(1);
            (slot, false)
        };
        let n = usize::from(self.glyph_lens[slot_idx]);
        let src = &self.glyph_masks[slot_idx][..n];
        let _ = write_bytes(dst, 0, src);
        let mut solid = 0u32;
        let mut aa_edge = 0u32;
        for &a in src {
            if a == 255 {
                solid = solid.saturating_add(1);
            } else if a > 0 {
                aa_edge = aa_edge.saturating_add(1);
            }
        }
        Ok((n, solid, aa_edge, hit))
    }

    /// Bake or retrieve a snapped optical A8 icon coverage mask into `dst`.
    pub fn bake_icon_a8(
        &mut self,
        icon_raw: u8,
        size_px: u16,
        active: bool,
        output_gen: u32,
        dst: &mut [u8],
    ) -> Result<(usize, u16, bool), KernelErrorCode> {
        let kind = match icon_raw {
            0 => OpticalIconKind::DesktopBadge,
            1 => OpticalIconKind::Terminal,
            2 => OpticalIconKind::ExitDesktop,
            3 => OpticalIconKind::PowerOff,
            _ => return Err(KernelErrorCode::InvalidField),
        };
        let (alpha, snapped, hit) =
            self.icon_cache
                .get_or_build(kind, size_px.max(16), active, output_gen.max(1));
        let copy_len = (usize::from(snapped) * usize::from(snapped)).min(alpha.len());
        if copy_len > dst.len() {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        let _ = write_bytes(dst, 0, &alpha[..copy_len]);
        if hit {
            self.cache_hits = self.cache_hits.saturating_add(1);
        } else {
            self.icon_bakes = self.icon_bakes.saturating_add(1);
        }
        Ok((copy_len, snapped, hit))
    }

    #[must_use]
    pub const fn state_flags(&self) -> u8 {
        let mut f = 0u8;
        if self.active_write_gen != 0 {
            f |= DAEMON_STATE_ACTIVE;
        }
        if self.frozen {
            f |= DAEMON_STATE_FROZEN;
        }
        f
    }

    #[must_use]
    pub fn health_digest(&self) -> FontDaemonDigest {
        let mut bytes = 0u64;
        for &l in &self.glyph_lens {
            bytes = bytes.saturating_add(u64::from(l));
        }
        FontDaemonDigest {
            glyph_bakes: self.glyph_bakes,
            icon_bakes: self.icon_bakes,
            cache_hits: self.cache_hits,
            rejected_stale_gen: self.rejected_stale_gen,
            resident_bytes: bytes,
            service_ticks: self.service_ticks,
        }
    }

    /// Dispatch one validated `DaemonCallFrame` on `FONTD`'s isolated 16 KiB `GDM1` portal.
    pub fn handle_portal_call(
        &mut self,
        call: &DaemonCallFrame,
        payload: &mut [u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES],
    ) -> DaemonReplyFrame {
        self.handle_portal_call_with_shared(call, payload, None)
    }

    pub fn handle_portal_call_with_shared(
        &mut self,
        call: &DaemonCallFrame,
        payload: &mut [u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES],
        mut shared_atlas_rw: Option<&mut [u8]>,
    ) -> DaemonReplyFrame {
        let mut rep = DaemonReplyFrame::empty();
        rep.service_kind = DAEMON_SERVICE_FONTD;
        rep.resp_seq = call.req_seq;
        if let Err(err) = call.validate(DAEMON_SERVICE_FONTD) {
            rep.status = err.as_u16();
            rep.write_gen = self.active_write_gen;
            rep.state_flags = self.state_flags();
            rep.digest = self.health_digest().to_le_bytes();
            return rep.seal();
        }
        let res: Result<(), KernelErrorCode> = match call.op_code {
            DAEMON_OP_PING => {
                rep.results = [
                    u64::from(self.glyph_bakes),
                    u64::from(self.icon_bakes),
                    u64::from(self.cache_hits),
                    u64::from(self.rejected_stale_gen),
                ];
                Ok(())
            }
            DAEMON_OP_ACTIVATE_GEN => {
                if call.write_gen == 0 || call.write_gen < self.active_write_gen {
                    self.rejected_stale_gen = self.rejected_stale_gen.saturating_add(1);
                    Err(KernelErrorCode::InvalidGeneration)
                } else {
                    self.active_write_gen = call.write_gen;
                    self.frozen = false;
                    self.last_req_seq = call.req_seq;
                    rep.results[0] = u64::from(self.active_write_gen);
                    Ok(())
                }
            }
            DAEMON_OP_FREEZE_AND_DRAIN => self.require_active_gen(call.write_gen, true).map(|()| {
                self.frozen = true;
                rep.results[0] = u64::from(self.glyph_bakes.saturating_add(self.icon_bakes));
            }),
            FONTD_OP_BAKE_GLYPH_A8 => {
                self.require_active_gen(call.write_gen, false)
                    .and_then(|()| {
                        let cp = call.args[0] as u16;
                        let cw = call.args[1] as usize;
                        let ch = call.args[2] as usize;
                        let (n, solid, aa, hit) = self.bake_glyph_a8(cp, cw, ch, payload)?;
                        self.last_req_seq = call.req_seq;
                        rep.payload_len = n as u32;
                        rep.results = [
                            n as u64,
                            u64::from(solid),
                            u64::from(aa),
                            u64::from(hit) | (u64::from(self.cache_hits) << 32),
                        ];
                        Ok(())
                    })
            }
            FONTD_OP_BAKE_ICON_A8 => {
                self.require_active_gen(call.write_gen, false)
                    .and_then(|()| {
                        let icon_raw = call.args[0] as u8;
                        let sz = call.args[1] as u16;
                        let active = call.args[2] != 0;
                        let out_gen = call.args[3] as u32;
                        let (n, snapped, hit) =
                            self.bake_icon_a8(icon_raw, sz, active, out_gen, payload)?;
                        self.last_req_seq = call.req_seq;
                        rep.payload_len = n as u32;
                        rep.results = [
                            n as u64,
                            u64::from(snapped),
                            u64::from(hit),
                            u64::from(self.cache_hits),
                        ];
                        Ok(())
                    })
            }
            FONTD_OP_BAKE_ASCII_ATLAS => {
                self.require_active_gen(call.write_gen, false)
                    .and_then(|()| {
                        let cw = call.args[0] as usize;
                        let ch = call.args[1] as usize;
                        let baked = FONTD_ASCII_ATLAS
                            .with_exclusive(|atlas| {
                                let hit = atlas.is_ready_for(cw, ch);
                                if !atlas.ensure_baked(cw, ch) {
                                    return None;
                                }
                                let active_bytes = atlas.active_bytes();
                                let mut aa_edges = 0u32;
                                if let Some(m) = atlas.glyph_mask(u16::from(b'A')) {
                                    for &a in m {
                                        if a > 0 && a < 255 {
                                            aa_edges = aa_edges.saturating_add(1);
                                        }
                                    }
                                }
                                Some((active_bytes, aa_edges, hit))
                            })
                            .flatten();
                        let Some((active_bytes, aa_edges, hit)) = baked else {
                            return Err(KernelErrorCode::InvalidField);
                        };
                        if hit {
                            self.cache_hits = self.cache_hits.saturating_add(1);
                        } else {
                            self.glyph_bakes =
                                self.glyph_bakes.saturating_add(ASCII_ATLAS_COUNT as u32);
                        }
                        self.last_req_seq = call.req_seq;
                        rep.results = [
                            active_bytes as u64,
                            ASCII_ATLAS_COUNT as u64,
                            u64::from(aa_edges),
                            (cw as u64) | ((ch as u64) << 16) | (u64::from(hit) << 32),
                        ];
                        Ok(())
                    })
            }
            FONTD_OP_EXPORT_SHARED_ATLAS => self
                .require_active_gen(call.write_gen, false)
                .and_then(|()| {
                    let cw = call.args[0] as usize;
                    let ch = call.args[1] as usize;
                    let stride = cw.checked_mul(ch).unwrap_or(0);
                    let masks_bytes = stride.checked_mul(FONT_SHARED_GLYPH_COUNT).unwrap_or(0);
                    if cw == 0
                        || ch == 0
                        || cw > 16
                        || ch > 32
                        || masks_bytes == 0
                        || masks_bytes > FONT_SHARED_MAX_MASK_BYTES
                    {
                        return Err(KernelErrorCode::InvalidField);
                    }
                    let next_epoch = self.shared_atlas_epoch.wrapping_add(1).max(1);
                    let exported = FONTD_ASCII_ATLAS
                        .with_exclusive(|atlas| {
                            let hit = atlas.is_ready_for(cw, ch);
                            if !atlas.ensure_baked(cw, ch) {
                                return None;
                            }
                            let pub_epoch = if !hit || self.shared_atlas_epoch == 0 {
                                next_epoch
                            } else {
                                self.shared_atlas_epoch
                            };
                            if let Some(dst) = shared_atlas_rw.as_deref_mut() {
                                let hdr = write_shared_glyph_atlas(
                                    dst,
                                    cw as u8,
                                    ch as u8,
                                    pub_epoch,
                                    |cp| atlas.glyph_mask(cp),
                                )?;
                                return Some((hdr.masks_crc32c, hit, pub_epoch));
                            }
                            let mut crc = 0u32;
                            let mut cp = 0x20u16;
                            while cp <= 0x7Eu16 {
                                let mask = atlas.glyph_mask(cp)?;
                                crc = crc32c_update(crc, mask);
                                cp += 1;
                            }
                            Some((crc, hit, pub_epoch))
                        })
                        .flatten();
                    let Some((masks_crc, hit, pub_epoch)) = exported else {
                        return Err(KernelErrorCode::InvalidField);
                    };
                    if hit {
                        self.cache_hits = self.cache_hits.saturating_add(1);
                    } else {
                        self.glyph_bakes =
                            self.glyph_bakes.saturating_add(ASCII_ATLAS_COUNT as u32);
                    }
                    self.shared_atlas_epoch = pub_epoch;
                    let hdr = SharedGlyphAtlasHeader::seal_for(
                        cw as u8,
                        ch as u8,
                        self.shared_atlas_epoch,
                        masks_bytes as u32,
                        masks_crc,
                    );
                    let raw_hdr = hdr.to_le_bytes();
                    let _ = write_bytes(payload, 0, &raw_hdr);
                    self.last_req_seq = call.req_seq;
                    rep.payload_len = FONT_SHARED_HEADER_BYTES as u32;
                    rep.results = [
                        FONT_SHARED_ATLAS_BYTES as u64,
                        masks_bytes as u64,
                        u64::from(masks_crc),
                        u64::from(self.shared_atlas_epoch) | (u64::from(hit) << 32),
                    ];
                    Ok(())
                }),
            FONTD_OP_QUERY_DIGEST => {
                if self.active_write_gen != 0 && call.write_gen != self.active_write_gen {
                    self.rejected_stale_gen = self.rejected_stale_gen.saturating_add(1);
                    Err(KernelErrorCode::InvalidGeneration)
                } else {
                    rep.results = [
                        u64::from(self.glyph_bakes),
                        u64::from(self.icon_bakes),
                        u64::from(self.cache_hits),
                        u64::from(self.rejected_stale_gen),
                    ];
                    Ok(())
                }
            }
            _ => Err(KernelErrorCode::Unsupported),
        };
        if let Err(err) = res {
            rep.status = err.as_u16();
        }
        rep.write_gen = self.active_write_gen;
        rep.state_flags = self.state_flags();
        rep.digest = self.health_digest().to_le_bytes();
        rep.seal()
    }
}

static FONTD_STATE: StaticBssSlot<FontDaemonService> = StaticBssSlot::new(FontDaemonService::ZERO);
static FONTD_ASCII_ATLAS: StaticBssSlot<PrebakedAsciiA8Atlas> =
    StaticBssSlot::new(PrebakedAsciiA8Atlas::ZERO);
static PORTAL_STAGE: StaticBssSlot<[u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES]> =
    StaticBssSlot::new([0; KERN_DAEMON_PORTAL_PAYLOAD_BYTES]);

/// Safe entry point executed by `_start(portal_va)` inside isolated Ring 1 CPL3 `FONTD.ELF`.
pub fn run_fontd(portal_va: u64) -> ! {
    let Ok(mut portal) = DaemonPortalServerView::from_user_va(portal_va) else {
        sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
    };
    let _ = portal.attach_shared_font_atlas_rw_if_mapped(KERN_ASSET_FONT_RO_VA);
    let _ = FONTD_STATE.with_exclusive(|svc| {
        let _ = PORTAL_STAGE.with_exclusive(|stage| {
            loop {
                let call = portal.read_call();
                portal.with_regions(|r| {
                    let rep =
                        svc.handle_portal_call_with_shared(&call, stage, r.shared_font_atlas_rw);
                    let rep_len = (rep.payload_len as usize).min(stage.len());
                    if rep_len > 0 {
                        let _ = write_bytes(r.payload, 0, &stage[..rep_len]);
                    }
                    *r.reply = rep;
                });
                svc.service_ticks = svc.service_ticks.saturating_add(1);
                let _ = sys_wait_notify(0);
            }
        });
    });
    sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
}
