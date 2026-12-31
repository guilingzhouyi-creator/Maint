//! Ring 1 Virtual Mouse Cursor Query & Mutation Provider (`cursor.status`, `cursor.size`,
//! `cursor.config`, `cursor.conflicts` — `#![no_std]`, `#![forbid(unsafe_code)]`, `0` heap).

use os_abi::ascii_fmt::{copy_ascii_at, write_hex_byte_upper, write_u64_dec};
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
    cursor_shape_label, parse_component_mask, parse_cursor_cfg_text, write_cursor_components,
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

fn fmt_rgb_hex(bgrx: u32, dst: &mut [u8; 8]) -> &str {
    let rgb = bgrx_to_rgb24(bgrx);
    dst[0] = b'#';
    let mut pos = 1usize;
    pos = write_hex_byte_upper(dst, pos, ((rgb >> 16) & 0xFF) as u8);
    pos = write_hex_byte_upper(dst, pos, ((rgb >> 8) & 0xFF) as u8);
    pos = write_hex_byte_upper(dst, pos, (rgb & 0xFF) as u8);
    str_from_fixed(dst, pos)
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
                let base_scale =
                    DisplayScaleMetrics::new(self.status.fb_width, self.status.fb_height)
                        .pointer_scale_px();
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
                        if let Some(layer) = self.state.cursor_lib.layer_by_slot(idx)
                            && let Some(mut w) = out.begin_row()
                        {
                            w.str("dag-layer-ok")
                                .u64(u64::from(layer.layer_id))
                                .u64(u64::from(layer.tier as u8))
                                .hex32(layer.field_mask)
                                .str(layer.tier.label());
                        }
                        idx += 1;
                    }
                } else {
                    for rec in ledger.slice() {
                        if let Some(mut w) = out.begin_row() {
                            w.str(rec.kind.label())
                                .u64(u64::from(rec.layer_a))
                                .u64(u64::from(rec.layer_b))
                                .hex32(rec.field_mask)
                                .str(if rec.fallback_applied {
                                    "fail-closed-fallback"
                                } else {
                                    "recorded"
                                });
                        }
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
    pub fn handle(
        &mut self,
        ctx: &HandlerContext<'_>,
    ) -> Result<ServiceDispatchOutcome, KernelErrorCode> {
        let preview = (ctx.request_flags & IDL_MSG_FLAG_PREVIEW) != 0;
        match (ctx.domain_id, ctx.operation_id) {
            (DOMAIN_COMPOSITOR, OP_COMPOSITOR_CURSOR_SIZE) => {
                let pct_opt = read_arg_u64(ctx.wire_args, 1)?;
                let reset = read_arg_bool_or(ctx.wire_args, 2, false)?;
                let persist = read_arg_bool_or(ctx.wire_args, 3, false)?;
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
                    self.state.cursor_lib.upsert_layer(p)?;
                    if persist {
                        self.clear_runtime_fields(CUR_FLD_SIZE_PCT);
                    }
                }
                self.state.cursor_cfg = self.state.cursor_lib.resolve();
                self.state.pending_cursor_sync = true;
                if persist {
                    self.state.pending_cursor_persist = true;
                }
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
            (DOMAIN_COMPOSITOR, OP_COMPOSITOR_CURSOR_CONFIG) => {
                let preset_s = read_arg_str(ctx.wire_args, 1)?;
                let comp_s = read_arg_str(ctx.wire_args, 2)?;
                let idle_opt = read_arg_u64(ctx.wire_args, 3)?;
                let layer_spec = read_arg_str(ctx.wire_args, 4)?;
                let reset = read_arg_bool_or(ctx.wire_args, 5, false)?;
                let persist = read_arg_bool_or(ctx.wire_args, 6, false)?;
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
                        let mut id = 0u32;
                        let rb = rem.trim_ascii().as_bytes();
                        if rb.is_empty() || rb.len() > 10 {
                            return Err(KernelErrorCode::InvalidField);
                        }
                        for &ch in rb {
                            let d = ch.wrapping_sub(b'0');
                            if d > 9 {
                                return Err(KernelErrorCode::InvalidField);
                            }
                            id = id
                                .checked_mul(10)
                                .and_then(|v| v.checked_add(u32::from(d)))
                                .ok_or(KernelErrorCode::InvalidField)?;
                        }
                        let _ = self.state.cursor_lib.remove_layer(id);
                    } else {
                        let p = parse_cursor_cfg_text(
                            spec_txt.as_bytes(),
                            if persist {
                                CURSOR_LAYER_ID_USER
                            } else {
                                CURSOR_LAYER_ID_RUNTIME
                            },
                            if persist {
                                ConfigLayerTier::UserConfig
                            } else {
                                ConfigLayerTier::RuntimeSession
                            },
                        )?;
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
                    self.state.cursor_lib.upsert_layer(p)?;
                    if persist {
                        self.clear_runtime_fields(written);
                    }
                }
                self.state.cursor_cfg = self.state.cursor_lib.resolve();
                self.state.pending_cursor_sync = true;
                if persist {
                    self.state.pending_cursor_persist = true;
                }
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
