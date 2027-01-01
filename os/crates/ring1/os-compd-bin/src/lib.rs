//! Isolated Ring 1 CPL3 Compositor, Partition, Animation & Frame Pacer Daemon
//! (`os-compd-bin`, `\EFI\OS\COMPD.ELF`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, `0` heap, `0 B` ELF `.data`:
//! - Owns `CompositorEngine<8>`, `CompositorPartitionTable<8>`, `AnimationScheduler<16>`,
//!   `FramePacer`, and `TrustedColorPipeline` in `.bss`.
//! - Serves `SYSD.ELF` via the 16 KiB headless `DaemonServicePortal` (`GDM1`) with single-writer
//!   generation gating (`active_write_gen`) and non-overlay `SurfaceCommitOp` epoch commits.
//! - Layer 2 T2 human-approval overlay remains permanently exclusive to `SYSD.ELF`.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

// ── Consolidated Submodule: `rpc` ─────────────────────────────────────
/// Isolated `COMPD.ELF` `DaemonServicePortal` (`GDM1`) RPC dispatch (`<= 280` lines,
/// `#![forbid(unsafe_code)]`, 0 heap, 0 large stack arrays).
mod rpc {
    use os_abi::compositor_abi::{
        CompositorZTier, SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE, SURFACE_LEASE_SYNC_MAX_SLOTS,
        SurfaceLayerDesc, SurfaceLease,
    };
    use os_abi::constants::{
        DOMAIN_CONSOLE, KERN_DAEMON_PORTAL_PAYLOAD_BYTES, UI_PIXEL_FMT_BGRX8888,
    };
    use os_abi::daemon_portal::{
        COMPD_OP_COMMIT_FRAME, COMPD_OP_HIT_TEST, COMPD_OP_MOVE_CURSOR,
        COMPD_OP_PROBE_OVERLAY_DENIED, COMPD_OP_QUERY_DAMAGE_STATS, COMPD_OP_QUERY_DIGEST,
        COMPD_OP_REMOVE_PID, COMPD_OP_SET_REFRESH_HZ, COMPD_OP_SET_SHELL_LAYER,
        COMPD_OP_STEP_TICK_EXPORT_LEASES, COMPD_OP_SUBMIT_ANIM, COMPD_OP_SYNC_MODAL_STATE,
        COMPD_OP_UPSERT_LAYER, DAEMON_OP_ACTIVATE_GEN, DAEMON_OP_FREEZE_AND_DRAIN, DAEMON_OP_PING,
        DAEMON_SERVICE_COMPD, DaemonCallFrame, DaemonReplyFrame, SURFACE_LEASE_WIRE_BYTES,
        encode_surface_lease_64,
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
            rep.write_gen = svc.intake.active_write_gen;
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
                    u64::from(svc.intake.rejected_stale_gen),
                ];
                Ok(())
            }

            // Single-writer generation activation and freeze controls.
            DAEMON_OP_ACTIVATE_GEN => svc.intake.promote(call.write_gen).map(|g| {
                svc.last_req_seq = call.req_seq;
                rep.results[0] = u64::from(g);
            }),

            // Freeze intake while still permitting read-only digest queries.
            DAEMON_OP_FREEZE_AND_DRAIN => svc.intake.freeze(call.write_gen).map(|()| {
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
                        u64::from(owner_gen.max(svc.intake.active_write_gen)),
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
            COMPD_OP_PROBE_OVERLAY_DENIED => svc
                .require_active_gen(call.write_gen, false)
                .and_then(|()| {
                    let denied = probe_overlay_denied_fn();
                    if !denied {
                        return Err(KernelErrorCode::PermissionDenied);
                    }
                    svc.overlay_escalation_blocked = true;
                    rep.results = [1, u64::from(svc.display_epoch), 0, 0];
                    Ok(())
                }),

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
            COMPD_OP_SET_REFRESH_HZ => {
                svc.require_active_gen(call.write_gen, false)
                    .and_then(|()| {
                        let hz = call.args[0] as u16;
                        let period_us = svc.frame_pacer.set_refresh_hz(hz)?;
                        rep.results = [u64::from(hz), period_us, u64::from(svc.display_epoch), 0];
                        Ok(())
                    })
            }

            // Upsert or hide a Ring 2 system shell layer (`SystemBarDock=3`, `OverlayNotification=4`, `SystemPopup=5`).
            COMPD_OP_SET_SHELL_LAYER => {
                svc.require_active_gen(call.write_gen, false)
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
                            let meta_packed = u32::from(sub_order)
                                | (u32::from(ProcessRealm::UserSession as u8) << 8);
                            let layer = build_client_layer(
                                sid,
                                z,
                                meta_packed,
                                rect,
                                call.args[3],
                                u64::from(owner_gen.max(svc.intake.active_write_gen)),
                            );
                            svc.register_client_layer_gen(
                                &layer, pid, owner_gen, slot_idx, false, 0,
                            )?;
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
                    })
            }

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
            COMPD_OP_QUERY_DAMAGE_STATS => svc.intake.require_query(call.write_gen).map(|()| {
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
            }),

            // Read-only health digest query (allowed while frozen if write_gen matches).
            COMPD_OP_QUERY_DIGEST => svc.intake.require_query(call.write_gen).map(|()| {
                let d = svc.health_digest();
                rep.results = [
                    u64::from(d.active_layers),
                    d.frames_presented,
                    u64::from(svc.display_epoch),
                    u64::from(svc.intake.rejected_stale_gen),
                ];
            }),
            _ => Err(KernelErrorCode::Unsupported),
        };

        if let Err(err) = res {
            rep.status = err.as_u16();
        }
        rep.write_gen = svc.intake.active_write_gen;
        rep.state_flags = svc.state_flags();
        rep.digest = svc.health_digest().to_le_bytes();
        rep.seal()
    }
}

use os_abi::codec::write_bytes;
use os_abi::color_abi::ConsoleThemePreset;
use os_abi::compositor_abi::{SURFACE_LEASE_SYNC_MAX_SLOTS, SurfaceLayerDesc, SurfaceLease};
use os_abi::console_shm::KERN_USER_EXIT_PORTAL_ERR;
use os_abi::constants::{FRAME_PACER_60HZ_US, KERN_DAEMON_PORTAL_PAYLOAD_BYTES};
use os_abi::daemon_portal::{DaemonCallFrame, DaemonIntakeGate, DaemonReplyFrame};
use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;
use os_abi::ports::{CompositorPartitionPort, SurfaceAppearancePort};
use os_abi::render_partition::{AnimEasingCurve, AnimIntentKind};
use os_abi::sys_config::{OSCFG_DEFAULT_RES_H, OSCFG_DEFAULT_RES_W, OsSystemConfigBlob};
use os_svc_compositor::{
    AnimationScheduler, CompositorEngine, CompositorPartitionTable, CursorPlaneState,
    DamageRectList, FenceStageTracker, FramePacer, PartitionKind, SlotDamagePlanner,
    TrustedColorPipeline,
};
use os_user_rt::{
    DaemonPortalServerView, StaticBssSlot, sys_exit_console, sys_surface_commit_batch,
    sys_wait_notify, verify_daemon_overlay_denied,
};

/// Compact 32-byte zero-heap health snapshot exported by [`CompositorDaemonService`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompositorDaemonDigest {
    pub active_layers: u16,
    pub modal_exclusive: u8,
    pub reserved0: u8,
    pub compositor_caps: u32,
    pub frames_submitted: u64,
    pub frames_presented: u64,
    pub service_ticks: u64,
}

const _: () = assert!(core::mem::size_of::<CompositorDaemonDigest>() == 32);

impl CompositorDaemonDigest {
    #[must_use]
    pub const fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        let a = self.active_layers.to_le_bytes();
        let c = self.compositor_caps.to_le_bytes();
        let s = self.frames_submitted.to_le_bytes();
        let p = self.frames_presented.to_le_bytes();
        let t = self.service_ticks.to_le_bytes();
        out[0] = a[0];
        out[1] = a[1];
        out[2] = self.modal_exclusive;
        out[3] = self.reserved0;
        let mut i = 0usize;
        while i < 4 {
            out[4 + i] = c[i];
            i += 1;
        }
        let mut j = 0usize;
        while j < 8 {
            out[8 + j] = s[j];
            out[16 + j] = p[j];
            out[24 + j] = t[j];
            j += 1;
        }
        out
    }
}

/// Zero-`.data`, zero-heap Ring 1 Compositor & Animation Daemon state hosted in `.bss`.
pub struct CompositorDaemonService {
    pub engine: CompositorEngine<12>,
    pub partitions: CompositorPartitionTable<12>,
    pub animator: AnimationScheduler<16>,
    pub frame_pacer: FramePacer,
    pub color_pipeline: TrustedColorPipeline,
    pub cursor_plane: CursorPlaneState,
    pub damage_planner: SlotDamagePlanner<2, 4, 8>,
    pub pending_damage: DamageRectList<8>,
    pub last_planned_damage: DamageRectList<8>,
    pub modal_rect: DirtyRect,
    pub fence_tracker: FenceStageTracker,
    pub active_swap_slot: u8,
    pub intake: DaemonIntakeGate,
    pub last_req_seq: u32,
    pub display_epoch: u32,
    pub overlay_escalation_blocked: bool,
    pub initialized: bool,
    pub service_ticks: u64,
}

impl CompositorDaemonService {
    /// All-zero sentinel guaranteeing `0 B` ELF `.data` (`SHT_NOBITS` `.bss`).
    pub const ZERO: Self = Self {
        engine: CompositorEngine::new(),
        partitions: CompositorPartitionTable::ZERO,
        animator: AnimationScheduler::ZERO,
        frame_pacer: FramePacer::ZERO,
        color_pipeline: TrustedColorPipeline::ZERO,
        cursor_plane: CursorPlaneState::ZERO,
        damage_planner: SlotDamagePlanner::ZERO,
        pending_damage: DamageRectList::EMPTY,
        last_planned_damage: DamageRectList::EMPTY,
        modal_rect: DirtyRect::ZERO,
        fence_tracker: FenceStageTracker::ZERO,
        active_swap_slot: 0,
        intake: DaemonIntakeGate::ZERO,
        last_req_seq: 0,
        display_epoch: 0,
        overlay_escalation_blocked: false,
        initialized: false,
        service_ticks: 0,
    };

    /// Initialize an all-zero `.bss` compositor daemon with sealed production defaults.
    pub fn init_zeroed(&mut self) {
        self.frame_pacer = FramePacer::new(FRAME_PACER_60HZ_US);
        CompositorPartitionPort::assemble_from_config(
            &mut self.partitions,
            &OsSystemConfigBlob::BUILTIN_PROD_SEALED,
        );
        self.color_pipeline
            .set_preset(ConsoleThemePreset::SlateDark);
        self.damage_planner
            .set_output_geometry(OSCFG_DEFAULT_RES_W, OSCFG_DEFAULT_RES_H);
        self.pending_damage = DamageRectList::EMPTY;
        self.last_planned_damage = DamageRectList::EMPTY;
        self.modal_rect = DirtyRect::ZERO;
        self.fence_tracker = FenceStageTracker::ZERO;
        self.active_swap_slot = 0;
        self.initialized = true;
    }

    pub(crate) fn ensure_init(&mut self) {
        if !self.initialized {
            self.init_zeroed();
        }
    }

    pub(crate) fn require_active_gen(
        &mut self,
        call_gen: u32,
        allow_frozen: bool,
    ) -> Result<(), KernelErrorCode> {
        self.intake.require_active(call_gen, allow_frozen)
    }

    /// Upsert one client surface layer with explicit `(pid, owner_gen)` and partition entry.
    pub fn register_client_layer_gen(
        &mut self,
        layer: &SurfaceLayerDesc,
        pid: u16,
        owner_gen: u32,
        slot_idx: u16,
        is_windowed: bool,
        surface_pages: u16,
    ) -> Result<(), KernelErrorCode> {
        self.engine
            .scene_mut()
            .upsert_layer_for_pid_gen_ref(layer, pid, owner_gen, is_windowed)?;
        let tier = os_abi::compositor_abi::CompositorZTier::from_u8(layer.z_layer)
            .unwrap_or(os_abi::compositor_abi::CompositorZTier::DesktopBackdrop);
        let kind = PartitionKind::from_z_tier(tier);
        let _ =
            self.partitions
                .upsert_partition(kind, pid, slot_idx, layer.clip_rect, surface_pages);
        Ok(())
    }

    /// Upsert one client surface layer (`owner_gen = 0`) and its compositor partition entry.
    pub fn register_client_layer(
        &mut self,
        layer: SurfaceLayerDesc,
        pid: u16,
        slot_idx: u16,
        is_windowed: bool,
        surface_pages: u16,
    ) -> Result<(), KernelErrorCode> {
        self.register_client_layer_gen(&layer, pid, 0, slot_idx, is_windowed, surface_pages)
    }

    /// Remove all layers & partitions belonging to `(pid, owner_gen)` and return exposed damage.
    pub fn remove_client_by_pid_gen(
        &mut self,
        pid: u16,
        owner_gen: u32,
    ) -> (Option<DirtyRect>, u16) {
        let exposed = self
            .engine
            .scene_mut()
            .remove_layers_by_pid_gen(pid, owner_gen);
        let (_, surf_pages) = self.partitions.remove_partitions_by_pid(pid);
        (exposed, surf_pages)
    }

    /// Remove all layers & partitions belonging to `pid` and return exposed dirty damage.
    pub fn remove_client_by_pid(&mut self, pid: u16) -> (Option<DirtyRect>, u16) {
        self.remove_client_by_pid_gen(pid, 0)
    }

    /// Toggle Layer 2 trusted human-approval modal exclusivity; returns updated epoch.
    pub fn set_trusted_modal_exclusive(&mut self, active: bool, rect: DirtyRect) -> u32 {
        self.modal_rect = if active { rect } else { DirtyRect::ZERO };
        CompositorPartitionPort::set_trusted_modal_exclusive(&mut self.partitions, active, rect)
    }

    /// Collect active top-down opaque occluder rectangles (Layer 2 modal when exclusive).
    #[must_use]
    pub fn collect_opaque_occluders(&self, out: &mut [DirtyRect; 4]) -> usize {
        if self.partitions.is_trusted_modal_exclusive() && !self.modal_rect.is_empty() {
            out[0] = self.modal_rect;
            1
        } else {
            0
        }
    }

    /// Submit a declarative Q16.16 animation channel for `client_slot`.
    // ALLOW_REASON: forwards scalar animation parameters without intermediate wrapper allocation.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_animation(
        &mut self,
        client_slot: u8,
        kind: AnimIntentKind,
        curve: AnimEasingCurve,
        duration_ns: u64,
        now_tick: u64,
        rect: DirtyRect,
        anim_enabled: bool,
    ) -> bool {
        self.animator.submit_or_retarget(
            client_slot,
            kind,
            curve,
            duration_ns,
            now_tick,
            rect,
            anim_enabled,
        )
    }

    /// Step all active animations in one bounded batch and advance daemon ticks.
    pub fn step_tick(&mut self, now_tick: u64) -> u32 {
        let batch = self.animator.step_batch(now_tick, &mut self.frame_pacer);
        self.service_ticks = self.service_ticks.saturating_add(1);
        batch.active_mask
    }

    /// Export active client surface leases for Ring 0 inline hardware occluder enforcement.
    pub fn export_leases(&self, out: &mut [SurfaceLease; SURFACE_LEASE_SYNC_MAX_SLOTS]) -> usize {
        self.engine.export_surface_leases(out)
    }

    #[must_use]
    pub const fn state_flags(&self) -> u8 {
        self.intake.state_flags()
    }

    /// Export a fixed 32-byte health & telemetry digest.
    #[must_use]
    pub fn health_digest(&self) -> CompositorDaemonDigest {
        CompositorDaemonDigest {
            active_layers: self.engine.scene().layer_count() as u16,
            modal_exclusive: u8::from(self.partitions.is_trusted_modal_exclusive()),
            reserved0: 0,
            compositor_caps: SurfaceAppearancePort::compositor_capabilities(&self.partitions),
            frames_submitted: self.frame_pacer.frames_submitted(),
            frames_presented: self.frame_pacer.frames_presented(),
            service_ticks: self.service_ticks,
        }
    }

    /// Process one validated `DaemonCallFrame` on `COMPD`'s isolated 16 KiB `GDM1` portal.
    pub fn handle_portal_call(
        &mut self,
        call: &DaemonCallFrame,
        payload: &mut [u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES],
        commit_fn: &mut dyn FnMut(u64) -> u64,
        probe_overlay_denied_fn: &mut dyn FnMut() -> bool,
        now_tick: u64,
    ) -> DaemonReplyFrame {
        rpc::dispatch_portal_call(
            self,
            call,
            payload,
            commit_fn,
            probe_overlay_denied_fn,
            now_tick,
        )
    }
}

static COMPD_STATE: StaticBssSlot<CompositorDaemonService> =
    StaticBssSlot::new(CompositorDaemonService::ZERO);
static PORTAL_STAGE: StaticBssSlot<[u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES]> =
    StaticBssSlot::new([0; KERN_DAEMON_PORTAL_PAYLOAD_BYTES]);

/// Safe entry point executed by `_start(portal_va)` inside isolated Ring 1 CPL3 `COMPD.ELF`.
pub fn run_compd(portal_va: u64) -> ! {
    let Ok(mut portal) = DaemonPortalServerView::from_user_va(portal_va) else {
        sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
    };
    let _ = COMPD_STATE.with_exclusive(|svc| {
        let _ = PORTAL_STAGE.with_exclusive(|stage| {
            svc.init_zeroed();
            let mut commit_fn = |frame_seq: u64| sys_surface_commit_batch(0, frame_seq);
            let mut probe_ov = verify_daemon_overlay_denied;
            loop {
                let now = portal.monotonic_us();
                let call = portal.read_call();
                let req_len = (call.payload_len as usize).min(stage.len());
                if req_len > 0 {
                    portal.with_regions(|r| {
                        let _ = write_bytes(stage, 0, &r.payload[..req_len]);
                    });
                }
                let rep = svc.handle_portal_call(&call, stage, &mut commit_fn, &mut probe_ov, now);
                let rep_len = (rep.payload_len as usize).min(stage.len());
                portal.with_regions(|r| {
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
