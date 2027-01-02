//! Ring 1 Virtual Mouse Cursor Query & Mutation Provider (`cursor.status`, `cursor.size`,
//! `cursor.config`, `cursor.conflicts` — `#![no_std]`, `#![forbid(unsafe_code)]`, `0` heap).
//!
//! Co-locates cursor configuration DAG resolution (`cursor_provider`) and session lifecycle
//! control (`session_provider`) under Ring 1 `SYSD` authority:
//! - Resolves the 7-layer `ConfigDagResolver` (`Default < System < Policy < Site < Theme < User < Runtime`)
//!   with explicit provenance and conflict reporting.
//! - Enforces GUI-only Tier 6 cursor visibility: `SESS_FULLSCREEN_CONSOLE` keeps
//!   `CURSOR_GATE_GUI_POINTER_ACTIVE = 0` and `CURSOR_GATE_CURSOR_PLANE_VISIBLE = 0`,
//!   allowing only scroll-wheel forwarding (`INPUT_GATE_BIT_VIEWPORT_SCROLL`).
//! - Coordinates `SystemSessionController` mode switches (`Desktop`, `FullscreenConsole`,
//!   `WindowedConsole`, `Expose`, `Recovery`) through `GateOsHsmCoordinator`.
//! - Persists validated `CursorConfigSpec` blobs exclusively via `STORAGED` single-writer
//!   RPC when `pending_cursor_persist` is armed; never touches hardware registers directly.
//! - Validates `IDL_MSG_FLAG_PREVIEW` dry-run semantics before committing any mutation.
//! - Rejects untrusted Ring 2 attempts to override `PolicyLocked` cursor layers.
//! - Publishes resolved `CursorConfigSpec` updates atomically to Domain 4 hardware
//!   cursor registers on the next Ring 1 watchdog or idle-tick synchronization point.
//! - Records every cursor layer override and conflict resolution in the Ring 1
//!   `OpDagRing` and `GOS1` audit plane for deterministic `os-obs` replay.
//! - Ensures `SESS_TRUSTED_WD_BANNER` and `SESS_T2_MODAL` transitions immediately
//!   revoke GUI pointer forwarding until explicit Ring 1 supervisor release.
//! - Enforces zero-panic checked integer arithmetic across all scale/hotspot bounds.

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::config_dag::ConfigLayerTier;
use os_abi::constants::{
    DOMAIN_COMPOSITOR, IDL_MSG_FLAG_PREVIEW, OP_COMPOSITOR_CURSOR_CONFIG,
    OP_COMPOSITOR_CURSOR_CONFLICTS, OP_COMPOSITOR_CURSOR_SIZE, OP_COMPOSITOR_CURSOR_STATUS,
};
use os_abi::cursor_config::{
    CURSOR_IDLE_HIDE_MAX_MS, CURSOR_IDLE_HIDE_MIN_MS, CURSOR_R0_STATUS_GUI_GATE,
    CURSOR_R0_STATUS_HW_CURSOR, CURSOR_R0_STATUS_IDLE_HIDDEN, CURSOR_R0_STATUS_VISIBLE,
    CURSOR_SIZE_PCT_MAX, CURSOR_SIZE_PCT_MIN, CursorConfigProvenance,
};
use os_abi::cursor_plane::cursor_effective_dims;
use os_abi::display_scale::DisplayScaleMetrics;
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::idl::IdlResultTable;
use os_abi::utf8::str_from_fixed;
use os_svc_bus::{HandlerContext, QueryContext, QueryProviderPort, ServiceDispatchOutcome};
use os_svc_compositor::{
    CUR_FLD_COMPONENTS, CUR_FLD_IDLE_HIDE_MS, CUR_FLD_SIZE_PCT, CURSOR_LAYER_ID_RUNTIME,
    CURSOR_LAYER_ID_USER, CursorConfigPatch, CursorThemePresetId, bgrx_to_rgb24,
    cursor_shape_label, parse_component_mask, parse_cursor_cfg_text, parse_u32_range,
    write_cursor_components, write_rgb24_hex,
};

use crate::SysdRuntimeState;
use crate::boot::services::{MsgWriter, read_arg_bool_or, read_arg_str, read_arg_u64};
use crate::providers::session_provider::msg_ok;
use crate::providers::telemetry::{
    DOM_COMP, dom1, push_kv_bool_packed, push_kv_hex32_packed, push_kv_text_packed,
    push_kv_u64_packed, reset_kv_table,
};

const CONFLICT_COLS: &[u8] = b"KIND\x12LAYER_A\x09LAYER_B\x09FLD_MASK\x0aACTION\x10";

fn fmt_components(mask: u16, dst: &mut [u8; 48]) -> &str {
    let pos = write_cursor_components(mask, dst, 0);
    str_from_fixed(dst, pos)
}

#[inline(never)]
fn fmt_rgb_hex(bgrx: u32, dst: &mut [u8; 8]) -> &str {
    dst[0] = b'#';
    let pos = write_rgb24_hex(dst, 1, bgrx_to_rgb24(bgrx));
    str_from_fixed(dst, pos)
}

#[inline(never)]
fn push_conflict_row(out: &mut IdlResultTable, kind: &str, a: u32, b: u32, mask: u32, act: &str) {
    if let Some(mut w) = out.begin_row() {
        w.str(kind)
            .u64(u64::from(a))
            .u64(u64::from(b))
            .hex32(mask)
            .str(act);
    }
}

fn fmt_dims(w: u16, h: u16, dst: &mut [u8; 16]) -> &str {
    let mut pos = write_u64_dec(dst, 0, u64::from(w));
    pos = copy_ascii_at(dst, pos, "x");
    pos = write_u64_dec(dst, pos, u64::from(h));
    str_from_fixed(dst, pos)
}

/// Read-only query provider for `cursor.status` and `cursor.conflicts` (`pidx = 8`).
pub struct CursorQueryProvider<'a> {
    pub state: &'a SysdRuntimeState,
    pub status: &'a KernelFastStatusSnapshot,
}

impl QueryProviderPort for CursorQueryProvider<'_> {
    fn domain_id(&self) -> u16 {
        DOMAIN_COMPOSITOR
    }

    #[inline(never)]
    fn query(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<bool, KernelErrorCode> {
        match ctx.operation_id {
            OP_COMPOSITOR_CURSOR_STATUS => {
                let c = &self.state.cursor_cfg;
                let base_scale = DisplayScaleMetrics::pointer_scale_for_dims(
                    self.status.fb_width,
                    self.status.fb_height,
                );
                let (ew, eh, _, _) =
                    cursor_effective_dims(base_scale, c.size_pct, c.hotspot_x_16, c.hotspot_y_16);
                let mut dim_buf = [0u8; 16];
                let mut cmp_buf = [0u8; 48];
                let mut fill_buf = [0u8; 8];
                let mut out_buf = [0u8; 8];
                let mut acc_buf = [0u8; 8];
                reset_kv_table(out, "CURSOR STATUS");
                push_kv_text_packed(
                    out,
                    dom1(DOM_COMP),
                    "effective_px|shape|preset|provenance|components|fill|outline|accent",
                    &[
                        fmt_dims(ew, eh, &mut dim_buf),
                        cursor_shape_label(c.shape),
                        CursorThemePresetId::from_u8(c.preset_id).label(),
                        CursorConfigProvenance::from_u8(c.provenance).label(),
                        fmt_components(c.component_mask, &mut cmp_buf),
                        fmt_rgb_hex(c.fill_bgrx, &mut fill_buf),
                        fmt_rgb_hex(c.outline_bgrx, &mut out_buf),
                        fmt_rgb_hex(c.accent_bgrx, &mut acc_buf),
                    ],
                );
                push_kv_u64_packed(
                    out,
                    dom1(DOM_COMP),
                    "size_pct|idle_hide_ms|wake_px|config_epoch|active_layers|conflict_count|r0_idle_hides|r0_quiesced_drops",
                    &[
                        u64::from(c.size_pct),
                        u64::from(if c.idle_hide_enabled() {
                            c.idle_hide_ms
                        } else {
                            0
                        }),
                        u64::from(c.wake_threshold_px),
                        u64::from(c.config_epoch),
                        u64::from(c.active_layers),
                        u64::from(c.conflict_count),
                        u64::from(self.state.cursor_r0_idle_hides),
                        u64::from(self.state.cursor_r0_quiesced_drops),
                    ],
                );
                let r0s = self.state.cursor_r0_status;
                push_kv_bool_packed(
                    out,
                    dom1(DOM_COMP),
                    "gui_pointer_armed|r0_visible|r0_idle_hidden|r0_hw_cursor|r0_gui_gate",
                    &[
                        self.state.hsm.is_pointer_driver_armed(),
                        (r0s & CURSOR_R0_STATUS_VISIBLE) != 0,
                        (r0s & CURSOR_R0_STATUS_IDLE_HIDDEN) != 0,
                        (r0s & CURSOR_R0_STATUS_HW_CURSOR) != 0,
                        (r0s & CURSOR_R0_STATUS_GUI_GATE) != 0,
                    ],
                );
                push_kv_hex32_packed(
                    out,
                    dom1(DOM_COMP),
                    "hsm_packed_states|conflict_field_mask",
                    &[
                        self.state.hsm.packed_states_u32(),
                        self.state.cursor_lib.last_report.conflict_field_mask,
                    ],
                );
                Ok(true)
            }
            OP_COMPOSITOR_CURSOR_CONFLICTS => {
                out.reset_with_packed_columns(b"CURSOR CONFLICTS", CONFLICT_COLS);
                let ledger = self.state.cursor_lib.conflicts();
                if ledger.slice().is_empty() {
                    let mut idx = 0usize;
                    while idx < self.state.cursor_lib.layers.len() {
                        if let Some(layer) = self.state.cursor_lib.layer_by_slot(idx) {
                            push_conflict_row(
                                out,
                                "dag-layer-ok",
                                layer.layer_id,
                                u32::from(layer.tier as u8),
                                layer.field_mask,
                                layer.tier.label(),
                            );
                        }
                        idx += 1;
                    }
                } else {
                    for rec in ledger.slice() {
                        push_conflict_row(
                            out,
                            rec.kind.label(),
                            rec.layer_a,
                            rec.layer_b,
                            rec.field_mask,
                            if rec.fallback_applied {
                                "fail-closed-fallback"
                            } else {
                                "recorded"
                            },
                        );
                    }
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

/// T1 mutation handler for `cursor.size` and `cursor.config` (`handler_idx = 8`).
pub struct CursorMutHandler<'a> {
    pub state: &'a mut SysdRuntimeState,
}

impl CursorMutHandler<'_> {
    fn editable_layer_patch(&self, persist: bool) -> CursorConfigPatch {
        let (lid, tier, name) = if persist {
            (
                CURSOR_LAYER_ID_USER,
                ConfigLayerTier::UserConfig,
                "user-cfg",
            )
        } else {
            (
                CURSOR_LAYER_ID_RUNTIME,
                ConfigLayerTier::RuntimeSession,
                "runtime",
            )
        };
        if let Some(existing) = self.state.cursor_lib.find_layer(lid) {
            *existing
        } else {
            let mut p = CursorConfigPatch::ZERO;
            (p.active, p.layer_id, p.tier) = (true, lid, tier);
            p.set_name(name);
            p
        }
    }

    fn clear_runtime_fields(&mut self, fields: u32) {
        if let Some(mut rt) = self
            .state
            .cursor_lib
            .find_layer(CURSOR_LAYER_ID_RUNTIME)
            .copied()
        {
            rt.field_mask &= !fields;
            if rt.field_mask == 0 {
                self.state.cursor_lib.remove_layer(CURSOR_LAYER_ID_RUNTIME);
            } else {
                let _ = self.state.cursor_lib.upsert_layer(rt);
            }
        }
    }

    #[inline(never)]
    fn finish_cursor_mut(&mut self, persist: bool) {
        self.state.cursor_cfg = self.state.cursor_lib.resolve();
        self.state.pending_cursor_sync = true;
        if persist {
            self.state.pending_cursor_persist = true;
        }
    }

    #[inline(never)]
    fn commit_layer_patch(
        &mut self,
        p: CursorConfigPatch,
        written: u32,
        persist: bool,
    ) -> Result<(), KernelErrorCode> {
        self.state.cursor_lib.upsert_layer(p)?;
        if persist {
            self.clear_runtime_fields(written);
        }
        Ok(())
    }

    #[inline(never)]
    pub fn handle(
        &mut self,
        ctx: &HandlerContext<'_>,
    ) -> Result<ServiceDispatchOutcome, KernelErrorCode> {
        let preview = (ctx.request_flags & IDL_MSG_FLAG_PREVIEW) != 0;
        let wa = ctx.wire_args;
        if ctx.domain_id != DOMAIN_COMPOSITOR {
            return Err(KernelErrorCode::ToolNotFound);
        }

        match ctx.operation_id {
            OP_COMPOSITOR_CURSOR_SIZE => {
                let pct_opt = read_arg_u64(wa, 1)?;
                let reset = read_arg_bool_or(wa, 2, false)?;
                let persist = read_arg_bool_or(wa, 3, false)?;
                if !reset && pct_opt.is_none() {
                    return Err(KernelErrorCode::InvalidField);
                }
                if let Some(v) = pct_opt
                    && !(u64::from(CURSOR_SIZE_PCT_MIN)..=u64::from(CURSOR_SIZE_PCT_MAX))
                        .contains(&v)
                {
                    return Err(KernelErrorCode::InvalidField);
                }
                if preview {
                    return Ok(msg_ok("PREVIEW", false));
                }
                if reset {
                    self.state.cursor_lib.remove_layer(CURSOR_LAYER_ID_RUNTIME);
                    if persist {
                        self.state.cursor_lib.remove_layer(CURSOR_LAYER_ID_USER);
                    }
                } else if let Some(v) = pct_opt {
                    let mut p = self.editable_layer_patch(persist);
                    p.size_pct = v as u16;
                    p.field_mask |= CUR_FLD_SIZE_PCT;
                    self.commit_layer_patch(p, CUR_FLD_SIZE_PCT, persist)?;
                }
                self.finish_cursor_mut(persist);
                let mut w = MsgWriter::new();
                w.su(
                    "CURSOR SIZE pct=",
                    u64::from(self.state.cursor_cfg.size_pct),
                )
                .su("% epoch=", u64::from(self.state.cursor_cfg.config_epoch));
                if persist {
                    w.s(" (persist)");
                }
                Ok(w.outcome(true))
            }
            OP_COMPOSITOR_CURSOR_CONFIG => {
                let preset_s = read_arg_str(wa, 1)?;
                let comp_s = read_arg_str(wa, 2)?;
                let idle_opt = read_arg_u64(wa, 3)?;
                let layer_spec = read_arg_str(wa, 4)?;
                let reset = read_arg_bool_or(wa, 5, false)?;
                let persist = read_arg_bool_or(wa, 6, false)?;
                if !reset
                    && preset_s.is_none()
                    && comp_s.is_none()
                    && idle_opt.is_none()
                    && layer_spec.is_none()
                {
                    return Err(KernelErrorCode::InvalidField);
                }
                if let Some(ms) = idle_opt
                    && ms != 0
                    && !(u64::from(CURSOR_IDLE_HIDE_MIN_MS)..=u64::from(CURSOR_IDLE_HIDE_MAX_MS))
                        .contains(&ms)
                {
                    return Err(KernelErrorCode::InvalidField);
                }
                if preview {
                    return Ok(msg_ok("PREVIEW", false));
                }
                if reset {
                    self.state.cursor_lib.clear_non_native();
                }
                if let Some(spec_txt) = layer_spec {
                    if let Some(rem) = spec_txt.strip_prefix("clear:") {
                        let id = parse_u32_range(rem.trim_ascii(), 0, u32::MAX)?;
                        let _ = self.state.cursor_lib.remove_layer(id);
                    } else {
                        let (lid, tier) = if persist {
                            (CURSOR_LAYER_ID_USER, ConfigLayerTier::UserConfig)
                        } else {
                            (CURSOR_LAYER_ID_RUNTIME, ConfigLayerTier::RuntimeSession)
                        };
                        let p = parse_cursor_cfg_text(spec_txt.as_bytes(), lid, tier)?;
                        self.state.cursor_lib.upsert_layer(p)?;
                    }
                }
                if preset_s.is_some() || comp_s.is_some() || idle_opt.is_some() {
                    let mut p = self.editable_layer_patch(persist);
                    if let Some(ps) = preset_s {
                        CursorThemePresetId::parse_label(ps)
                            .ok_or(KernelErrorCode::InvalidField)?
                            .apply_to_patch(&mut p);
                    }
                    if let Some(cs) = comp_s {
                        p.component_mask = parse_component_mask(cs)?;
                        p.field_mask |= CUR_FLD_COMPONENTS;
                    }
                    if let Some(ms) = idle_opt {
                        p.idle_hide_ms = ms as u32;
                        p.field_mask |= CUR_FLD_IDLE_HIDE_MS;
                    }
                    let written = p.field_mask;
                    self.commit_layer_patch(p, written, persist)?;
                }
                self.finish_cursor_mut(persist);
                let mut w = MsgWriter::new();
                w.su(
                    "CURSOR CONFIG size=",
                    u64::from(self.state.cursor_cfg.size_pct),
                )
                .su("% layers=", u64::from(self.state.cursor_cfg.active_layers))
                .su(
                    " conflicts=",
                    u64::from(self.state.cursor_cfg.conflict_count),
                );
                Ok(w.outcome(true))
            }
            _ => Err(KernelErrorCode::ToolNotFound),
        }
    }
}

// ── Consolidated Submodule: `session_provider` ─────────────────────────────────────
/// Ring 1 session supervision & desktop configuration IDL provider/handler
/// (`session.status`, `session.launch-console`, `session.close-client`, `session.leave-desktop`,
/// `session.enter-desktop`, `desktop.bar`, `desktop.config`, zero unsafe, zero heap).
pub mod session_provider {
    use os_abi::constants::{
        DOMAIN_COMPOSITOR, DOMAIN_PROCMGR, IDL_MSG_FLAG_PREVIEW, OP_COMPOSITOR_DESKTOP_BAR,
        OP_COMPOSITOR_DESKTOP_CONFIG, OP_COMPOSITOR_DESKTOP_MENU, OP_PROCMGR_SESSION_CLOSE_CLIENT,
        OP_PROCMGR_SESSION_ENTER_DESKTOP, OP_PROCMGR_SESSION_LAUNCH_CONSOLE,
        OP_PROCMGR_SESSION_LEAVE_DESKTOP, OP_PROCMGR_SESSION_STATUS,
    };
    use os_abi::error::KernelErrorCode;
    use os_abi::idl::IdlResultTable;
    use os_abi::session_mux::ConsoleLaunchMode;
    use os_svc_bus::{
        HandlerContext, QueryContext, QueryProviderPort, ServiceDispatchOutcome, ServiceHandlerPort,
    };
    use os_svc_procmgr::{ConsoleLaunchPlan, SystemSessionController};

    use crate::boot::services::{MsgWriter, read_arg_u64, read_arg_u64_or};
    use crate::providers::telemetry::{
        DOM_DESKTOP, DOM_SESSION, dom_pack, push_kv_bool_packed, push_kv_text_packed,
        push_kv_u64_packed, read_choice_arg,
    };

    /// Deferred Ring 1 post-dispatch session lifecycle command executed by `SYSD` main loop
    /// after replying to the Ring 2 caller (avoids tearing down caller's portal mid-reply).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum PendingSessionAction {
        #[default]
        None,
        LaunchConsole(ConsoleLaunchMode),
        CloseClient {
            slot_idx: u16,
            pid: u16,
            generation: u32,
        },
        LeaveDesktop,
        EnterDesktop,
        SyncDesktopConfig,
        SetQuickMenu(u8),
    }

    /// Read-only `session.status` query provider (`provider_idx = 5`).
    pub struct SessionStatusQueryProvider<'a> {
        pub session: &'a SystemSessionController,
        pub activation: &'a os_svc_procmgr::SessionActivationTable<4, 8, 4>,
    }

    impl QueryProviderPort for SessionStatusQueryProvider<'_> {
        fn domain_id(&self) -> u16 {
            DOMAIN_PROCMGR
        }

        #[cfg_attr(target_os = "none", inline(never))]
        fn query(
            &self,
            ctx: &QueryContext<'_>,
            out: &mut IdlResultTable,
        ) -> Result<bool, KernelErrorCode> {
            if ctx.operation_id != OP_PROCMGR_SESSION_STATUS {
                return Ok(false);
            }
            crate::providers::telemetry::reset_kv_table(out, "SESSION STATUS");
            let mode_lbl = crate::providers::telemetry::nth_pipe_key(
                "desktop_session|system_console|selfcheck_direct|halting",
                self.session.mode_kind() as usize,
            )
            .unwrap_or("desktop_session");
            push_kv_text_packed(
                out,
                const { dom_pack(&[DOM_SESSION, DOM_DESKTOP]) },
                "session_mode|quick_menu_key",
                &[
                    mode_lbl,
                    if self.session.config.menu_hotkey_mode == 1 {
                        "alt+x"
                    } else {
                        "super+x"
                    },
                ],
            );
            push_kv_bool_packed(
                out,
                const { dom_pack(&[DOM_SESSION, DOM_DESKTOP]) },
                "desktop_alive|bottom_bar_visible",
                &[
                    self.session.desktop_alive(),
                    self.session.config.bottom_bar_visible,
                ],
            );
            let (act_insts, act_leases) = self.activation.active_counts();
            push_kv_u64_packed(
                out,
                const { dom_pack(&[DOM_DESKTOP, DOM_SESSION]) },
                "canvas_ratio_permille|desktop_pid|active_consoles|focused_pid|spawns_total|reaps_total|pages_reclaimed|act_insts|act_leases",
                &[
                    u64::from(self.session.config.canvas_ratio_permille),
                    u64::from(if self.session.desktop.active {
                        self.session.desktop.pid
                    } else {
                        0
                    }),
                    u64::from(self.session.active_console_count()),
                    u64::from(self.session.focused_pid),
                    u64::from(self.session.spawns_total),
                    u64::from(self.session.reaps_total),
                    self.session.pages_reclaimed_total,
                    u64::from(act_insts),
                    u64::from(act_leases),
                ],
            );
            Ok(true)
        }
    }

    /// Mutating Ring 1 session & desktop shell configuration handler (`handler_idx = 5`).
    pub struct SessionAndDesktopHandler<'a> {
        pub session: &'a mut SystemSessionController,
        pub pending: &'a mut PendingSessionAction,
    }

    #[inline(never)]
    pub(crate) fn msg_ok(text: &str, committed: bool) -> ServiceDispatchOutcome {
        let mut w = MsgWriter::new();
        w.s(text).outcome(committed)
    }

    impl ServiceHandlerPort for SessionAndDesktopHandler<'_> {
        fn domain_id(&self) -> u16 {
            DOMAIN_PROCMGR
        }

        #[inline(never)]
        fn handle(
            &mut self,
            ctx: &HandlerContext<'_>,
            _out: &mut IdlResultTable,
        ) -> Result<Option<ServiceDispatchOutcome>, KernelErrorCode> {
            let preview = (ctx.request_flags & IDL_MSG_FLAG_PREVIEW) != 0;
            let alive = self.session.desktop_alive();
            let (act, msg) = match (ctx.domain_id, ctx.operation_id) {
                (DOMAIN_PROCMGR, OP_PROCMGR_SESSION_ENTER_DESKTOP) => {
                    if alive {
                        return Err(KernelErrorCode::InvalidRequest);
                    }
                    (PendingSessionAction::EnterDesktop, "entering desktop")
                }
                (DOMAIN_PROCMGR, OP_PROCMGR_SESSION_LAUNCH_CONSOLE) => {
                    let req_mode = match read_choice_arg(ctx.wire_args, 1, "replace|focus|tab")? {
                        Some(1) => ConsoleLaunchMode::FocusOrLaunch,
                        Some(2) => ConsoleLaunchMode::NewTab,
                        _ => ConsoleLaunchMode::Replace,
                    };
                    if let ConsoleLaunchPlan::Reject(err) =
                        self.session.plan_console_launch(req_mode)
                    {
                        return Err(err);
                    }
                    (
                        PendingSessionAction::LaunchConsole(req_mode),
                        "launching console",
                    )
                }
                (DOMAIN_PROCMGR, OP_PROCMGR_SESSION_CLOSE_CLIENT) => {
                    if !alive {
                        return Err(KernelErrorCode::InvalidRequest);
                    }
                    let raw_pid = read_arg_u64_or(ctx.wire_args, 1, 0)?;
                    let pid = u16::try_from(raw_pid).map_err(|_| KernelErrorCode::InvalidField)?;
                    let Some(client) = self
                        .session
                        .find_client_by_pid(pid)
                        .filter(|c| pid != 0 && !c.is_desktop)
                    else {
                        return Err(KernelErrorCode::ResourceNotFound);
                    };
                    (
                        PendingSessionAction::CloseClient {
                            slot_idx: client.slot_idx,
                            pid: client.pid,
                            generation: client.generation,
                        },
                        "closing client",
                    )
                }
                (DOMAIN_PROCMGR, OP_PROCMGR_SESSION_LEAVE_DESKTOP) => {
                    if !alive {
                        return Err(KernelErrorCode::InvalidRequest);
                    }
                    (PendingSessionAction::LeaveDesktop, "leaving desktop")
                }
                (DOMAIN_COMPOSITOR, OP_COMPOSITOR_DESKTOP_BAR) => {
                    if !alive {
                        return Err(KernelErrorCode::InvalidRequest);
                    }
                    let next_vis =
                        read_choice_arg(ctx.wire_args, 1, "on|true|show|off|false|hide")?
                            .ok_or(KernelErrorCode::InvalidField)?
                            < 3;
                    if !preview {
                        self.session.set_bottom_bar_visible(next_vis)?;
                    }
                    (
                        PendingSessionAction::SyncDesktopConfig,
                        if next_vis {
                            "desktop bottom bar: ON"
                        } else {
                            "desktop bottom bar: OFF"
                        },
                    )
                }
                (DOMAIN_COMPOSITOR, OP_COMPOSITOR_DESKTOP_CONFIG) => {
                    if !alive {
                        return Err(KernelErrorCode::InvalidRequest);
                    }
                    let ratio = match read_arg_u64(ctx.wire_args, 1)? {
                        Some(v) => {
                            Some(u16::try_from(v).map_err(|_| KernelErrorCode::InvalidField)?)
                        }
                        None => None,
                    };
                    let mk = read_choice_arg(ctx.wire_args, 2, "super+x|alt+x")?.map(|i| i as u8);
                    if !preview {
                        self.session.update_desktop_config(ratio, mk)?;
                    }
                    (
                        PendingSessionAction::SyncDesktopConfig,
                        "desktop config updated",
                    )
                }
                (DOMAIN_COMPOSITOR, OP_COMPOSITOR_DESKTOP_MENU) => {
                    if !alive {
                        return Err(KernelErrorCode::InvalidRequest);
                    }
                    let mode = read_choice_arg(ctx.wire_args, 1, "close|open|toggle")?
                        .ok_or(KernelErrorCode::InvalidField)? as u8;
                    (
                        PendingSessionAction::SetQuickMenu(mode),
                        match mode {
                            0 => "quick menu: CLOSED",
                            1 => "quick menu: OPEN",
                            _ => "quick menu: TOGGLED",
                        },
                    )
                }
                _ => return Ok(None),
            };
            if !preview {
                *self.pending = act;
            }
            Ok(Some(msg_ok(msg, !preview)))
        }
    }
}
