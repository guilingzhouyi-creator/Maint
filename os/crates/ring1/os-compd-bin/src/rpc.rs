//! Isolated `COMPD.ELF` `DaemonServicePortal` (`GDM1`) RPC dispatch (`<= 280` lines,
//! `#![forbid(unsafe_code)]`, 0 heap, 0 large stack arrays).

use os_abi::compositor_abi::{
    CompositorZTier, SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE, SURFACE_LEASE_SYNC_MAX_SLOTS,
    SurfaceLayerDesc, SurfaceLease,
};
use os_abi::constants::{DOMAIN_CONSOLE, KERN_DAEMON_PORTAL_PAYLOAD_BYTES, UI_PIXEL_FMT_BGRX8888};
use os_abi::daemon_portal::{
    COMPD_OP_COMMIT_FRAME, COMPD_OP_HIT_TEST, COMPD_OP_MOVE_CURSOR, COMPD_OP_PROBE_OVERLAY_DENIED,
    COMPD_OP_QUERY_DAMAGE_STATS, COMPD_OP_QUERY_DIGEST, COMPD_OP_REMOVE_PID,
    COMPD_OP_SET_REFRESH_HZ, COMPD_OP_SET_SHELL_LAYER, COMPD_OP_STEP_TICK_EXPORT_LEASES,
    COMPD_OP_SUBMIT_ANIM, COMPD_OP_SYNC_MODAL_STATE, COMPD_OP_UPSERT_LAYER, DAEMON_OP_ACTIVATE_GEN,
    DAEMON_OP_FREEZE_AND_DRAIN, DAEMON_OP_PING, DAEMON_SERVICE_COMPD, DaemonCallFrame,
    DaemonReplyFrame, SURFACE_LEASE_WIRE_BYTES, encode_surface_lease_64,
};
use os_abi::diag_site::UiHitTargetKind;
use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::ProcessRealm;
use os_abi::render_partition::{AnimEasingCurve, AnimIntentKind};
use os_abi::syscall_abi::pack_dirty_rect_u64;
use os_svc_compositor::{
    CursorShape, FRAME_STAGE_FLUSH_ACKED, FRAME_STAGE_PRESENTED, FRAME_STAGE_RELEASED,
    FRAME_STAGE_SUBMITTED, FramePaceDecision,
};

use crate::CompositorDaemonService;

fn unpack_rect(raw: u64) -> DirtyRect {
    DirtyRect {
        x: raw as u16,
        y: (raw >> 16) as u16,
        width: (raw >> 32) as u16,
        height: (raw >> 48) as u16,
    }
}

fn build_client_layer(
    sid: u32,
    z: CompositorZTier,
    meta_packed: u32,
    rect: DirtyRect,
    shm_va: u64,
    gen_id: u64,
) -> SurfaceLayerDesc {
    let sub_order = meta_packed as u8;
    let owner_realm = (meta_packed >> 8) as u8;
    let direct_blit = ((meta_packed >> 16) & 1) != 0;
    SurfaceLayerDesc {
        magic: 0,
        abi_version: 0,
        z_layer: z as u8,
        visible: 1,
        surface_id: sid.max(1),
        owner_domain_id: u32::from(DOMAIN_CONSOLE),
        clip_rect: rect,
        shm_va_or_phys: shm_va.max(0x1000),
        width: u32::from(rect.width).max(1),
        height: u32::from(rect.height).max(1),
        stride_pixels: u32::from(rect.width).max(1),
        pixel_format: UI_PIXEL_FMT_BGRX8888,
        flags: u16::from(direct_blit) * SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE,
        generation: gen_id.max(1),
        sub_order,
        owner_realm,
        reserved0: 0,
        crc32c: 0,
    }
    .seal()
}

pub(crate) fn dispatch_portal_call(
    svc: &mut CompositorDaemonService,
    call: &DaemonCallFrame,
    payload: &mut [u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES],
    commit_fn: &mut dyn FnMut(u64) -> u64,
    probe_overlay_denied_fn: &mut dyn FnMut() -> bool,
    now_tick: u64,
) -> DaemonReplyFrame {
    svc.ensure_init();
    let mut rep = DaemonReplyFrame::empty();
    rep.service_kind = DAEMON_SERVICE_COMPD;
    rep.resp_seq = call.req_seq;
    if let Err(err) = call.validate(DAEMON_SERVICE_COMPD) {
        rep.status = err.as_u16();
        rep.write_gen = svc.active_write_gen;
        rep.state_flags = svc.state_flags();
        rep.digest = svc.health_digest().to_le_bytes();
        return rep.seal();
    }

    let res: Result<(), KernelErrorCode> = match call.op_code {
        // Liveness ping (allowed before activation).
        DAEMON_OP_PING => {
            rep.results = [
                u64::from(svc.engine.scene().layer_count() as u32),
                u64::from(svc.display_epoch),
                svc.frame_pacer.frames_presented(),
                u64::from(svc.rejected_stale_gen),
            ];
            Ok(())
        }

        // Single-writer generation activation and freeze controls.
        DAEMON_OP_ACTIVATE_GEN => {
            if call.write_gen == 0 || call.write_gen < svc.active_write_gen {
                svc.rejected_stale_gen = svc.rejected_stale_gen.saturating_add(1);
                Err(KernelErrorCode::InvalidGeneration)
            } else {
                svc.active_write_gen = call.write_gen;
                svc.frozen = false;
                svc.last_req_seq = call.req_seq;
                rep.results[0] = u64::from(svc.active_write_gen);
                Ok(())
            }
        }

        // Freeze intake while still permitting read-only digest queries.
        DAEMON_OP_FREEZE_AND_DRAIN => svc.require_active_gen(call.write_gen, true).map(|()| {
            svc.frozen = true;
            rep.results[0] = svc.frame_pacer.frames_presented();
        }),

        // Scene & partition layer registration (non-TCB client/shell layers only; T7/T8 rejected).
        COMPD_OP_UPSERT_LAYER => svc
            .require_active_gen(call.write_gen, false)
            .and_then(|()| {
                let sid = call.args[0] as u32;
                let z_raw = ((call.args[0] >> 32) & 0xFF) as u8;
                let sub_order = ((call.args[0] >> 40) & 0xFF) as u8;
                let owner_realm = ((call.args[0] >> 48) & 0xFF) as u8;
                let pid = call.args[1] as u16;
                let slot_idx = (call.args[1] >> 16) as u16;
                let is_windowed = ((call.args[1] >> 32) & 0xFFFF) != 0;
                let surf_pages = (call.args[1] >> 48) as u16;
                let rect = unpack_rect(call.args[2]);
                let owner_gen = call.args[4] as u32;
                let z = if z_raw == 0 && is_windowed {
                    CompositorZTier::AppNormalWindow
                } else {
                    CompositorZTier::from_u8(z_raw).ok_or(KernelErrorCode::InvalidField)?
                };
                if z.is_trusted_tcb_tier() {
                    return Err(KernelErrorCode::PermissionDenied);
                }
                let meta_packed = u32::from(sub_order)
                    | (u32::from(owner_realm) << 8)
                    | (u32::from(z == CompositorZTier::DesktopBackdrop) << 16);
                let layer = build_client_layer(
                    sid,
                    z,
                    meta_packed,
                    rect,
                    call.args[3],
                    u64::from(owner_gen.max(svc.active_write_gen)),
                );
                svc.register_client_layer_gen(
                    &layer,
                    pid,
                    owner_gen,
                    slot_idx,
                    is_windowed,
                    surf_pages,
                )?;
                if z == CompositorZTier::DesktopBackdrop && !is_windowed {
                    let _ = svc.damage_planner.omit_repair(rect);
                }
                svc.pending_damage.push_coalesced(rect);
                svc.frame_pacer.mark_surface_dirty(now_tick, false);
                svc.last_req_seq = call.req_seq;
                rep.results = [
                    u64::from(svc.engine.scene().layer_count() as u32),
                    u64::from(svc.frame_pacer.pending_commits()),
                    0,
                    0,
                ];
                Ok(())
            }),

        // Remove exited client layers & partitions by (pid, owner_gen), returning exposed DirtyRect.
        COMPD_OP_REMOVE_PID => svc.require_active_gen(call.write_gen, false).map(|()| {
            let pid = call.args[0] as u16;
            let owner_gen = (call.args[0] >> 32) as u32;
            let (exposed, pages) = svc.remove_client_by_pid_gen(pid, owner_gen);
            if let Some(r) = exposed {
                svc.pending_damage.push_coalesced(r);
                svc.frame_pacer.mark_surface_dirty(now_tick, false);
            }
            rep.results = [
                pack_dirty_rect_u64(exposed.unwrap_or(DirtyRect::ZERO)),
                u64::from(pages),
                u64::from(svc.engine.scene().layer_count() as u32),
                0,
            ];
        }),

        // Mirror SYSD's exclusive Layer 2 trusted modal state without granting overlay draw rights.
        COMPD_OP_SYNC_MODAL_STATE => svc.require_active_gen(call.write_gen, false).map(|()| {
            let active = call.args[0] != 0;
            let rect = unpack_rect(call.args[1]);
            let ep = svc.set_trusted_modal_exclusive(active, rect);
            if active && !rect.is_empty() {
                let _ = svc.damage_planner.omit_repair(rect);
                svc.pending_damage.push_coalesced(rect);
            }
            rep.results = [u64::from(ep), u64::from(active), 0, 0];
        }),

        // Submit declarative Q16.16 animation channel for a client slot.
        COMPD_OP_SUBMIT_ANIM => svc.require_active_gen(call.write_gen, false).map(|()| {
            let slot = call.args[0] as u8;
            let kind = AnimIntentKind::from_u8(call.args[1] as u8);
            let curve = AnimEasingCurve::from_u8((call.args[1] >> 8) as u8);
            let dur_us = call.args[2];
            let rect = unpack_rect(call.args[3]);
            let anim_on = call.args[4] != 0;
            let ok = svc.submit_animation(slot, kind, curve, dur_us, now_tick, rect, anim_on);
            if ok {
                svc.pending_damage.push_coalesced(rect);
            }
            rep.results = [u64::from(ok), 0, 0, 0];
        }),

        // Step active animations and export full 64 B SurfaceLease records (w/ occluders[5]) to Page 3.
        COMPD_OP_STEP_TICK_EXPORT_LEASES => {
            svc.require_active_gen(call.write_gen, false).map(|()| {
                let mask = svc.step_tick(now_tick);
                let mut leases = [SurfaceLease::EMPTY; SURFACE_LEASE_SYNC_MAX_SLOTS];
                let n = svc.export_leases(&mut leases);
                let mut pos = 0usize;
                for l in leases.iter().take(n) {
                    if pos + SURFACE_LEASE_WIRE_BYTES <= payload.len()
                        && encode_surface_lease_64(
                            l,
                            &mut payload[pos..pos + SURFACE_LEASE_WIRE_BYTES],
                        )
                    {
                        pos += SURFACE_LEASE_WIRE_BYTES;
                    }
                }
                rep.payload_len = pos as u32;
                rep.results = [
                    u64::from(mask),
                    n as u64,
                    u64::from(svc.partitions.is_trusted_modal_exclusive()),
                    u64::from(svc.display_epoch),
                ];
            })
        }

        // 5-state FramePacer commit via Ring 0 SurfaceCommitOp (retains dirty state on failure).
        COMPD_OP_COMMIT_FRAME => svc
            .require_active_gen(call.write_gen, false)
            .and_then(|()| {
                let force_due = call.args[0] != 0;
                let tick = if call.args[1] != 0 {
                    call.args[1]
                } else {
                    now_tick
                };
                if force_due && svc.frame_pacer.pending_commits() == 0 {
                    svc.frame_pacer.mark_surface_dirty(tick, false);
                }
                let eval_tick = if force_due {
                    tick.max(now_tick)
                        .saturating_add(svc.frame_pacer.frame_period_ticks())
                } else {
                    tick
                };
                match svc.frame_pacer.evaluate_tick(eval_tick) {
                    FramePaceDecision::SleepClean => {
                        rep.results = [0, u64::from(svc.display_epoch), 0, 0];
                        Ok(())
                    }
                    FramePaceDecision::DeferToDeadline { remaining_ticks } => {
                        rep.results = [1, u64::from(svc.display_epoch), remaining_ticks, 0];
                        Ok(())
                    }
                    FramePaceDecision::PresentNow { frame_seq, .. } => {
                        let saved_planner = svc.damage_planner;
                        let pending_slice = svc.pending_damage.as_slice();
                        let mut occ = [DirtyRect::ZERO; 4];
                        let occ_n = svc.collect_opaque_occluders(&mut occ);
                        let (planned, zero_write) = svc.damage_planner.plan_for_slot(
                            usize::from(svc.active_swap_slot),
                            pending_slice,
                            &occ[..occ_n],
                        );
                        if zero_write && !force_due {
                            svc.frame_pacer.clear_clean_skip();
                            svc.last_planned_damage = os_svc_compositor::DamageRectList::EMPTY;
                            rep.results = [
                                0,
                                u64::from(svc.display_epoch),
                                svc.damage_planner.zero_write_skips(),
                                0,
                            ];
                            return Ok(());
                        }
                        let _ = svc
                            .fence_tracker
                            .begin_submit(frame_seq, FRAME_STAGE_SUBMITTED);
                        let rc = commit_fn(frame_seq);
                        if rc == 0 || rc == u64::MAX {
                            svc.damage_planner = saved_planner;
                            svc.frame_pacer.record_commit_stages(FRAME_STAGE_SUBMITTED);
                            return Err(KernelErrorCode::Busy);
                        }
                        svc.display_epoch = rc as u32;
                        let all_stages = FRAME_STAGE_SUBMITTED
                            | FRAME_STAGE_FLUSH_ACKED
                            | FRAME_STAGE_PRESENTED
                            | FRAME_STAGE_RELEASED;
                        let _ = svc.fence_tracker.ack_stage(
                            frame_seq,
                            all_stages,
                            FRAME_STAGE_RELEASED,
                        );
                        svc.frame_pacer.record_commit_stages(all_stages);
                        svc.last_planned_damage = planned;
                        let mut ppos = 0usize;
                        for &r in planned.as_slice() {
                            if ppos + 8 <= payload.len() {
                                let _ = os_abi::codec::write_bytes(
                                    payload,
                                    ppos,
                                    &pack_dirty_rect_u64(r).to_le_bytes(),
                                );
                                ppos += 8;
                            }
                        }
                        rep.payload_len = ppos as u32;
                        svc.pending_damage = os_svc_compositor::DamageRectList::EMPTY;
                        svc.active_swap_slot ^= 1;
                        rep.results = [
                            2,
                            u64::from(svc.display_epoch),
                            svc.frame_pacer.frames_presented(),
                            svc.frame_pacer.buffers_released(),
                        ];
                        Ok(())
                    }
                }
            }),

        // Negative security proof: verify Ring 0 rejects TRUSTED_OVERLAY flag from COMPD.ELF.
        COMPD_OP_PROBE_OVERLAY_DENIED => {
            svc.require_active_gen(call.write_gen, false)
                .and_then(|()| {
                    let denied = probe_overlay_denied_fn();
                    if !denied {
                        return Err(KernelErrorCode::PermissionDenied);
                    }
                    svc.overlay_escalation_blocked = true;
                    rep.results = [1, u64::from(svc.display_epoch), 0, 0];
                    Ok(())
                })
        }

        // Decoupled Q16.16 cursor plane step (updates cursor bounds without full scene redraw).
        COMPD_OP_MOVE_CURSOR => svc.require_active_gen(call.write_gen, false).map(|()| {
            let dx = call.args[0] as i16;
            let dy = (call.args[0] >> 16) as i16;
            let relative = ((call.args[0] >> 32) & 1) != 0;
            let shape = CursorShape::from_u8((call.args[0] >> 40) as u8);
            let scale = (((call.args[0] >> 48) as u8) as u16).clamp(1, 3);
            let fb_w = (call.args[1] as u16).max(320);
            let fb_h = ((call.args[1] >> 16) as u16).max(200);
            let (old_r, new_r) = svc
                .cursor_plane
                .step_position(dx, dy, relative, shape, fb_w, fb_h, scale);
            let (cx, cy) = svc.cursor_plane.pixel_pos();
            let packed_pos_epoch = u64::from(cx)
                | (u64::from(cy) << 16)
                | (u64::from(svc.cursor_plane.cursor_epoch) << 32);
            rep.results = [
                pack_dirty_rect_u64(old_r),
                pack_dirty_rect_u64(new_r),
                packed_pos_epoch,
                svc.cursor_plane.total_moves,
            ];
        }),

        // Adaptive display refresh cadence update (60/120/144 Hz, 30..=240 Hz validated).
        COMPD_OP_SET_REFRESH_HZ => svc
            .require_active_gen(call.write_gen, false)
            .and_then(|()| {
                let hz = call.args[0] as u16;
                let period_us = svc.frame_pacer.set_refresh_hz(hz)?;
                rep.results = [u64::from(hz), period_us, u64::from(svc.display_epoch), 0];
                Ok(())
            }),

        // Upsert or hide a Ring 2 system shell layer (`SystemBarDock=3`, `OverlayNotification=4`, `SystemPopup=5`).
        COMPD_OP_SET_SHELL_LAYER => svc
            .require_active_gen(call.write_gen, false)
            .and_then(|()| {
                let sid = (call.args[0] as u32).max(1);
                let z = CompositorZTier::from_u8(((call.args[0] >> 32) & 0xFF) as u8)
                    .ok_or(KernelErrorCode::InvalidField)?;
                if !z.is_system_shell_tier() {
                    return Err(KernelErrorCode::PermissionDenied);
                }
                let visible = ((call.args[0] >> 40) & 0xFF) != 0;
                let sub_order = ((call.args[0] >> 48) & 0xFF) as u8;
                let pid = call.args[1] as u16;
                let slot_idx = (call.args[1] >> 16) as u16;
                let owner_gen = (call.args[1] >> 32) as u32;
                let rect = unpack_rect(call.args[2]);
                let vacated = if visible {
                    let meta_packed =
                        u32::from(sub_order) | (u32::from(ProcessRealm::UserSession as u8) << 8);
                    let layer = build_client_layer(
                        sid,
                        z,
                        meta_packed,
                        rect,
                        call.args[3],
                        u64::from(owner_gen.max(svc.active_write_gen)),
                    );
                    svc.register_client_layer_gen(&layer, pid, owner_gen, slot_idx, false, 0)?;
                    svc.pending_damage.push_coalesced(rect);
                    svc.frame_pacer.mark_surface_dirty(now_tick, false);
                    DirtyRect::ZERO
                } else {
                    let v = svc
                        .engine
                        .scene_mut()
                        .remove_layer(sid, u32::from(DOMAIN_CONSOLE))
                        .unwrap_or(DirtyRect::ZERO);
                    if !v.is_empty() {
                        svc.pending_damage.push_coalesced(v);
                        svc.frame_pacer.mark_surface_dirty(now_tick, false);
                    }
                    v
                };
                svc.last_req_seq = call.req_seq;
                rep.results = [
                    pack_dirty_rect_u64(vacated),
                    u64::from(svc.engine.scene().layer_count() as u32),
                    u64::from(visible),
                    0,
                ];
                Ok(())
            }),

        // Authoritative Z-order topmost pointer hit-test (`T7/T8` modal exclusive intercept first).
        // `results[2]` packs `z_tier:8 | (sub_order:8 << 8) | (UiHitTargetKind:8 << 16)`.
        COMPD_OP_HIT_TEST => svc.require_active_gen(call.write_gen, true).map(|()| {
            let px = call.args[0] as u16;
            let py = (call.args[0] >> 16) as u16;
            if svc.partitions.is_trusted_modal_exclusive() {
                rep.results = [
                    2,
                    0,
                    u64::from(CompositorZTier::TrustedApprovalModal as u8)
                        | (u64::from(UiHitTargetKind::TrustedModal as u8) << 16),
                    u64::from(px) | (u64::from(py) << 16),
                ];
            } else if let Some(hit) = svc.engine.scene().hit_test_topmost(px, py) {
                let target_kind = if hit.z_tier == CompositorZTier::DesktopBackdrop {
                    UiHitTargetKind::DesktopBackdrop
                } else if hit.z_tier.is_app_tier() {
                    UiHitTargetKind::AppWindow
                } else if hit.z_tier.is_trusted_tcb_tier() {
                    UiHitTargetKind::TrustedModal
                } else {
                    UiHitTargetKind::Unknown
                };
                rep.results = [
                    u64::from(hit.surface_id),
                    u64::from(hit.owner_pid) | (u64::from(hit.owner_gen) << 32),
                    u64::from(hit.z_tier as u8)
                        | (u64::from(hit.sub_order) << 8)
                        | (u64::from(target_kind as u8) << 16),
                    u64::from(hit.local_x) | (u64::from(hit.local_y) << 16),
                ];
            } else {
                rep.results = [0; 4];
            }
        }),

        // Read-only damage planner & 4-stage fence telemetry snapshot (`COMPD_OP_QUERY_DAMAGE_STATS`).
        COMPD_OP_QUERY_DAMAGE_STATS => {
            if svc.active_write_gen != 0 && call.write_gen != svc.active_write_gen {
                svc.rejected_stale_gen = svc.rejected_stale_gen.saturating_add(1);
                Err(KernelErrorCode::InvalidGeneration)
            } else {
                let packed = u64::from(svc.damage_planner.whole_flips_remaining())
                    | (u64::from(svc.active_swap_slot) << 8)
                    | (u64::from(svc.fence_tracker.late_completions_rejected()) << 16)
                    | (svc.damage_planner.rects_culled() << 48);
                rep.results = [
                    svc.damage_planner.total_frames(),
                    svc.damage_planner.zero_write_skips(),
                    svc.damage_planner.full_resets(),
                    packed,
                ];
                Ok(())
            }
        }

        // Read-only health digest query (allowed while frozen if write_gen matches).
        COMPD_OP_QUERY_DIGEST => {
            if svc.active_write_gen != 0 && call.write_gen != svc.active_write_gen {
                svc.rejected_stale_gen = svc.rejected_stale_gen.saturating_add(1);
                Err(KernelErrorCode::InvalidGeneration)
            } else {
                let d = svc.health_digest();
                rep.results = [
                    u64::from(d.active_layers),
                    d.frames_presented,
                    u64::from(svc.display_epoch),
                    u64::from(svc.rejected_stale_gen),
                ];
                Ok(())
            }
        }
        _ => Err(KernelErrorCode::Unsupported),
    };

    if let Err(err) = res {
        rep.status = err.as_u16();
    }
    rep.write_gen = svc.active_write_gen;
    rep.state_flags = svc.state_flags();
    rep.digest = svc.health_digest().to_le_bytes();
    rep.seal()
}
