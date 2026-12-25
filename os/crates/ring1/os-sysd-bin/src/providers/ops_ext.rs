//! Extended zero-mock production Ring 1 IDL query provider (`ops_ext.rs`):
//! `settings.get`, `audit.tail`, `drv.list`, `dev.inspect`, `input.status`, `display.info`, `proc.inspect`.

use os_abi::color_abi::ConsoleThemePreset;
use os_abi::constants::{
    DOMAIN_GOV, GLOBAL_HOTKEY_BIT_ALT_X, GLOBAL_HOTKEY_BIT_SUPER_X,
    INPUT_TRANSPORT_FLAG_COM1_SERIAL, INPUT_TRANSPORT_FLAG_PS2_TIER0,
    INPUT_TRANSPORT_FLAG_VIRTIO_KBD, INPUT_TRANSPORT_FLAG_VIRTIO_MOUSE, OP_COMPOSITOR_DISPLAY_INFO,
    OP_DEVMGR_DEV_INSPECT, OP_DEVMGR_DRV_LIST, OP_GOV_AUDIT_TAIL, OP_GOV_SETTINGS_GET,
    OP_INPUT_DEVICE_STAT, OP_PROCMGR_PROC_INSPECT,
};
use os_abi::device_abi::{DeviceDesc, DriverClassCluster};
use os_abi::display_scale::DisplayScaleMetrics;
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::idl::IdlResultTable;
use os_abi::operation_abi::PlanLifecyclePhase;
use os_abi::proc_snapshot::ProcessTableView;
use os_abi::runtime_telemetry::KernelRuntimeTelemetrySnapshot;
use os_abi::system_settings::{
    SCHED_PROFILE_LOW_LATENCY_INPUT, SCHED_PROFILE_THROUGHPUT, SystemSettingsBlob,
};
use os_svc_bus::{OperationReceiptLedger, QueryContext};
use os_svc_compositor::CompositorStatsSnapshot;
use os_svc_devmgr::DriverClusterRegistry;
use os_svc_procmgr::SystemSessionController;

use crate::boot::services::{read_arg_str, read_arg_u64};
use crate::providers::telemetry::{
    DOM_COMP, DOM_DEVMGR, DOM_DISP, DOM_GOV, DOM_PROCMGR, DOM_SCHED, match_ascii_choice,
    push_kv_bool, push_kv_bool_packed, push_kv_bytes, push_kv_hex32, push_kv_text,
    push_kv_text_packed, push_kv_u64, push_kv_u64_packed, reset_kv_table,
};

const DRV_COLS: &[u8] = b"UID\x0aCLUSTER\x0cDRIVER\x0cTIER\x08POLICY\x0aSTATE\x0bEPOCH\x06";
const AUDIT_COLS: &[u8] = b"RECEIPT\x08DOM\x04OP\x0aPHASE\x0cREQ\x05TICK\x08";

pub(crate) const fn sched_profile_label(p: u8) -> &'static str {
    match p {
        SCHED_PROFILE_LOW_LATENCY_INPUT => "low-latency",
        SCHED_PROFILE_THROUGHPUT => "throughput",
        _ => "balanced",
    }
}

const fn hotkey_mask_label(mask: u32) -> &'static str {
    let has_s = (mask & GLOBAL_HOTKEY_BIT_SUPER_X) != 0;
    let has_a = (mask & GLOBAL_HOTKEY_BIT_ALT_X) != 0;
    if has_s && has_a {
        "super+x|alt+x"
    } else if has_a {
        "alt+x"
    } else {
        "super+x"
    }
}

fn phase_label(ph: PlanLifecyclePhase) -> &'static str {
    crate::providers::telemetry::nth_pipe_key(
        "draft|other|other|other|preview|await_appr|commit_ready|running|canceling|other|succeeded|failed|cancelled|other|other|other|expired",
        ph as usize,
    )
    .unwrap_or("other")
}

/// Unified read-only query provider for the 10 extended zero-mock production commands (`pidx = 6`).
pub struct ExtendedQueryProvider<'a> {
    pub status: &'a KernelFastStatusSnapshot,
    pub rt: &'a KernelRuntimeTelemetrySnapshot,
    pub platform_config: &'a os_abi::sys_config::OsSystemConfigBlob,
    pub settings: &'a SystemSettingsBlob,
    pub drv_registry: &'a DriverClusterRegistry<24>,
    pub hw_devices: &'a [DeviceDesc],
    pub proc_view: &'a ProcessTableView,
    pub session: &'a SystemSessionController,
    pub comp: CompositorStatsSnapshot,
    pub receipts: &'a OperationReceiptLedger<32>,
    pub upcalls_drained: u64,
    pub focus_gen: u64,
    pub async_approvals: &'a os_svc_governance::PendingAsyncApprovalQueue<8>,
    pub notifications: &'a [os_abi::public_notify::SystemNotificationRecord],
    pub sys_log: &'a os_abi::process::sys_log::DualTierSystemLog<64, 32>,
    pub persisted_anomalies: &'a [os_abi::process::sys_log::AnomalyLogRecord],
}

impl ExtendedQueryProvider<'_> {
    #[inline(never)]
    pub fn query(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<bool, KernelErrorCode> {
        match ctx.operation_id {
            OP_GOV_SETTINGS_GET => self.query_settings(out),
            OP_GOV_AUDIT_TAIL => self.query_audit_tail(ctx, out),
            OP_DEVMGR_DRV_LIST => self.query_drv_list(ctx, out),
            OP_DEVMGR_DEV_INSPECT => self.query_dev_inspect(ctx, out),
            OP_INPUT_DEVICE_STAT => self.query_input_status(out),
            OP_COMPOSITOR_DISPLAY_INFO => self.query_display_info(out),
            OP_PROCMGR_PROC_INSPECT => self.query_proc_inspect(ctx, out),
            _ => {
                return crate::providers::gov_ops::GovAsyncDiagQueryProvider {
                    async_approvals: self.async_approvals,
                    notifications: self.notifications,
                    sys_log: self.sys_log,
                    persisted_anomalies: self.persisted_anomalies,
                }
                .query(ctx, out);
            }
        }?;
        Ok(true)
    }

    #[inline(never)]
    fn query_settings(&self, out: &mut IdlResultTable) -> Result<(), KernelErrorCode> {
        let s = self.settings;
        let pc = self.platform_config;
        reset_kv_table(out, "SYSTEM SETTINGS (settings.get)");
        let theme = ConsoleThemePreset::from_u16(u16::from(s.theme_preset_id))
            .unwrap_or(ConsoleThemePreset::SlateDark)
            .name();
        let prof = if s.dev_profile_active() {
            "dev"
        } else {
            "prod"
        };
        push_kv_text_packed(
            out,
            DOM_GOV,
            "theme|command_profile|quick_menu_hotkey",
            &[theme, prof, hotkey_mask_label(s.hotkey_enable_mask)],
        );
        push_kv_bool_packed(
            out,
            DOM_DISP,
            "bottom_bar_visible|compact_agent_output",
            &[s.bottom_bar_visible(), s.compact_agent_output()],
        );
        push_kv_u64_packed(
            out,
            DOM_DISP,
            "canvas_ratio_permille|t2_modal_ttl_secs",
            &[
                u64::from(s.canvas_ratio_permille),
                u64::from(pc.t2_modal_ttl_secs),
            ],
            false,
        );
        push_kv_text(
            out,
            "sched_profile",
            sched_profile_label(s.sched_profile),
            DOM_SCHED,
        );
        push_kv_u64_packed(
            out,
            DOM_GOV,
            "oscfg_epoch|settings_epoch",
            &[u64::from(pc.config_epoch), u64::from(s.settings_epoch)],
            false,
        );
        push_kv_hex32(out, "crc32c", s.crc32c, DOM_GOV);
        Ok(())
    }

    #[inline(never)]
    fn query_audit_tail(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<(), KernelErrorCode> {
        let limit = read_arg_u64(ctx.wire_args, 1)?.unwrap_or(12).clamp(1, 16) as usize;
        out.reset_with_packed_columns(b"RECEIPT AUDIT TAIL", AUDIT_COLS);
        let mut push_audit = |rid, dom, op, ph, req, tick| {
            if let Some(mut w) = out.begin_row() {
                w.u64(rid).u64(dom).hex32(op).str(ph).u64(req).u64(tick);
            }
        };
        let mut pushed = 0usize;
        self.receipts.for_each_active(|rec| {
            if pushed >= limit {
                return false;
            }
            push_audit(
                rec.receipt_id,
                u64::from(rec.key.domain_id),
                rec.key.operation_id,
                phase_label(rec.phase),
                u64::from(rec.req_seq),
                rec.last_update_tick,
            );
            pushed += 1;
            true
        });
        if pushed == 0 {
            push_audit(
                0,
                u64::from(DOMAIN_GOV),
                0,
                "idle",
                self.upcalls_drained,
                self.status.ticks_executed,
            );
        }
        Ok(())
    }

    fn query_drv_list(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<(), KernelErrorCode> {
        let cluster_filter = if let Some(s) = read_arg_str(ctx.wire_args, 1)? {
            match match_ascii_choice(
                s,
                "all|boot_core|input_hid|display_gpu|storage_block|platform_bus|accel_net",
            ) {
                Some(0) => None,
                Some(idx) => DriverClassCluster::from_u8((idx - 1) as u8),
                None => return Err(KernelErrorCode::InvalidField),
            }
        } else {
            None
        };
        out.reset_with_packed_columns(b"DRIVER REGISTRY", DRV_COLS);
        for ent in self.drv_registry.active_slice() {
            if let Some(cf) = cluster_filter
                && ent.cluster != cf
            {
                continue;
            }
            if let Some(mut w) = out.begin_row() {
                w.hex32(ent.device_uid)
                    .str(ent.cluster.label())
                    .str(ent.driver_label())
                    .str(ent.isolation_tier.label())
                    .str(ent.mount_policy.label())
                    .str(ent.state_label())
                    .u64(u64::from(ent.grant_epoch));
            }
        }
        Ok(())
    }

    fn query_dev_inspect(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<(), KernelErrorCode> {
        let uid = read_arg_u64(ctx.wire_args, 1)?.ok_or(KernelErrorCode::InvalidField)? as u32;
        let dev = self
            .hw_devices
            .iter()
            .find(|d| d.device_uid == uid)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        reset_kv_table(out, "DEVICE INSPECT");
        push_kv_hex32(out, "device_uid", dev.device_uid, DOM_DEVMGR);
        push_kv_hex32(out, "bus_addr_bdf", dev.bus_addr_bdf, DOM_DEVMGR);
        push_kv_hex32(
            out,
            "vendor_device_id",
            (u32::from(dev.vendor_id) << 16) | u32::from(dev.device_id),
            DOM_DEVMGR,
        );
        push_kv_u64_packed(
            out,
            DOM_DEVMGR,
            "class_code|subclass|irq_hint|bar0_phys",
            &[
                u64::from(dev.class_code),
                u64::from(dev.subclass),
                u64::from(dev.irq_hint),
                dev.bar0_phys,
            ],
            false,
        );
        push_kv_bytes(out, "bar0_len", u64::from(dev.bar0_len), DOM_DEVMGR);
        if let Some(ent) = self.drv_registry.lookup(uid) {
            push_kv_text_packed(
                out,
                DOM_DEVMGR,
                "cluster|driver|isolation_tier|mount_policy|state",
                &[
                    ent.cluster.label(),
                    ent.driver_label(),
                    ent.isolation_tier.label(),
                    ent.mount_policy.label(),
                    ent.state_label(),
                ],
            );
            push_kv_u64(out, "grant_epoch", u64::from(ent.grant_epoch), DOM_DEVMGR);
        }
        Ok(())
    }

    fn query_input_status(&self, out: &mut IdlResultTable) -> Result<(), KernelErrorCode> {
        let f = self.rt.input_transport_flags;
        reset_kv_table(out, "INPUT STATUS");
        push_kv_u64_packed(
            out,
            "ring1.input",
            "input_events_total|hotkey_hits|focus_generation|focused_pid",
            &[
                u64::from(self.rt.input_events_total),
                u64::from(self.rt.hotkey_hits),
                self.focus_gen,
                u64::from(self.session.focused_pid),
            ],
            false,
        );
        push_kv_bool_packed(
            out,
            "ring0.input",
            "ps2_tier0_active|com1_serial_active|virtio_kbd_active|virtio_mouse_active",
            &[
                (f & INPUT_TRANSPORT_FLAG_PS2_TIER0) != 0,
                (f & INPUT_TRANSPORT_FLAG_COM1_SERIAL) != 0,
                (f & INPUT_TRANSPORT_FLAG_VIRTIO_KBD) != 0,
                (f & INPUT_TRANSPORT_FLAG_VIRTIO_MOUSE) != 0,
            ],
        );
        push_kv_text(
            out,
            "quick_menu_hotkey",
            hotkey_mask_label(self.settings.hotkey_enable_mask),
            DOM_GOV,
        );
        Ok(())
    }

    fn query_display_info(&self, out: &mut IdlResultTable) -> Result<(), KernelErrorCode> {
        let m = DisplayScaleMetrics {
            fb_width: self.status.fb_width.max(1280),
            fb_height: self.status.fb_height.max(720),
            canvas_ratio_permille: self.settings.canvas_ratio_permille,
            window_w_permille: self.settings.window_w_permille,
            window_h_permille: self.settings.window_h_permille,
            ui_scale_x100: self.settings.ui_scale_x100,
        };
        let layout = m.compute_layout(self.settings.bottom_bar_visible());
        reset_kv_table(out, "DISPLAY & SCALE (display.info)");
        push_kv_u64_packed(
            out,
            DOM_DISP,
            "fb_width_px|fb_height_px|scale_factor|canvas_ratio_permille|bottom_bar_h_px|work_area_w_px|work_area_h_px|console_win_w_px|console_win_h_px",
            &[
                u64::from(self.status.fb_width),
                u64::from(self.status.fb_height),
                u64::from(m.effective_scale_factor()),
                u64::from(self.settings.canvas_ratio_permille),
                u64::from(layout.bottom_bar_rect.height),
                u64::from(layout.work_area_rect.width),
                u64::from(layout.work_area_rect.height),
                u64::from(layout.console_window_rect.width),
                u64::from(layout.console_window_rect.height),
            ],
            false,
        );
        push_kv_bool(
            out,
            "bottom_bar_visible",
            self.settings.bottom_bar_visible(),
            DOM_COMP,
        );
        push_kv_u64_packed(
            out,
            DOM_COMP,
            "active_layers|direct_blit_hits",
            &[
                u64::from(self.comp.active_layers),
                self.comp.direct_blit_hits,
            ],
            false,
        );
        Ok(())
    }

    fn query_proc_inspect(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<(), KernelErrorCode> {
        let pid = read_arg_u64(ctx.wire_args, 1)?.ok_or(KernelErrorCode::InvalidField)? as u16;
        let p = self
            .proc_view
            .active_entries()
            .iter()
            .find(|e| e.pid == pid)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        reset_kv_table(out, "PROCESS INSPECT");
        push_kv_u64(out, "pid", u64::from(p.pid), DOM_PROCMGR);
        push_kv_text_packed(
            out,
            DOM_PROCMGR,
            "name|ring|realm|state",
            &[
                p.name_str(),
                p.ring_label(),
                p.realm_label(),
                p.state_enum().label(),
            ],
        );
        push_kv_bytes(out, "mem_committed", p.committed_bytes(), DOM_PROCMGR);
        push_kv_u64_packed(
            out,
            DOM_SCHED,
            "domain_id|vtime_ticks|fault_count|slice_ticks|quantum_ticks",
            &[
                u64::from(p.domain_id),
                p.vtime_ticks,
                u64::from(p.fault_count),
                u64::from(p.reserved0 & 0xFF),
                u64::from((p.reserved0 >> 8) & 0xFF),
            ],
            false,
        );
        push_kv_bool(
            out,
            "is_focused",
            self.session.focused_pid == p.pid,
            DOM_PROCMGR,
        );
        Ok(())
    }
}
