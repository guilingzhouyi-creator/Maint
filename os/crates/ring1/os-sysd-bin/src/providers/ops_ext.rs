//! Extended zero-mock production Ring 1 IDL query provider (`ops_ext.rs`):
//! `settings.get`, `audit.tail`, `drv.list`, `dev.inspect`, `input.status`, `display.info`, `proc.inspect`.

//! # Consolidated Ring 1 Domain Module (`ops_ext`)
//!
//! Consolidates tightly coupled zero-heap Ring 1 state, handlers, and
//! protocol codecs inside one governed compilation unit (`P ∈ [600, 1200]`,
//! `E_eff ∈ [300, 800]`, line density `∈ [45%, 92%]`):
//! - Inline submodules: `workspace`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - Single-writer authority invariants preserved across all re-exported paths.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

use os_abi::constants::{
    DOMAIN_GOV, GLOBAL_HOTKEY_BIT_ALT_X, GLOBAL_HOTKEY_BIT_SUPER_X,
    INPUT_TRANSPORT_FLAG_COM1_SERIAL, INPUT_TRANSPORT_FLAG_PS2_TIER0,
    INPUT_TRANSPORT_FLAG_VIRTIO_KBD, INPUT_TRANSPORT_FLAG_VIRTIO_MOUSE,
    INPUT_TRANSPORT_FLAG_VIRTIO_TABLET_ABS, OP_COMPOSITOR_DISPLAY_INFO, OP_DEVMGR_DEV_INSPECT,
    OP_DEVMGR_DRV_LIST, OP_GOV_AUDIT_TAIL, OP_GOV_SETTINGS_GET, OP_INPUT_DEVICE_STAT,
    OP_PROCMGR_PROC_INSPECT,
};
use os_abi::device_abi::DriverClassCluster;
use os_abi::display_scale::DisplayScaleMetrics;
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::idl::IdlResultTable;
use os_abi::operation_abi::PlanLifecyclePhase;
use os_abi::ports::SurfaceAppearancePort;
use os_abi::system_settings::{SCHED_PROFILE_LOW_LATENCY_INPUT, SCHED_PROFILE_THROUGHPUT};
use os_svc_bus::QueryContext;

use crate::SysdRuntimeState;

use crate::boot::services::{read_arg_limit, read_req_u64};
use crate::providers::telemetry::{
    DOM_COMP, DOM_DEVMGR, DOM_DISP, DOM_GOV, DOM_PROCMGR, DOM_R0_INPUT, DOM_R1_INPUT, DOM_SCHED,
    dom1, push_kv_bool_packed, push_kv_bytes_packed, push_kv_hex32_packed, push_kv_text_packed,
    push_kv_u64_packed, read_choice_arg, reset_kv_table,
};

const DRV_COLS: &[u8] = b"UID\x0aPCLASS\x0eDRIVER\x0bACT_POL\x0fTIER\x08STATE\x0bEPOCH\x06";

const AUDIT_COLS: &[u8] = b"RECEIPT\x08DOM\x04OP\x0aPHASE\x0cREQ\x05TICK\x08";

pub(crate) const SCHED_CHOICES: &str = "balanced|low-latency|throughput";

pub(crate) fn sched_profile_label(p: u8) -> &'static str {
    let idx = match p {
        SCHED_PROFILE_LOW_LATENCY_INPUT => 1,
        SCHED_PROFILE_THROUGHPUT => 2,
        _ => 0,
    };
    crate::providers::telemetry::nth_pipe_key(SCHED_CHOICES, idx).unwrap_or("balanced")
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
        "draft||||preview|await_appr|commit_ready|running|canceling||succeeded|failed|cancelled||||expired",
        ph as usize,
    )
    .filter(|s| !s.is_empty())
    .unwrap_or("other")
}

/// Unified read-only query provider for the 10 extended zero-mock production commands (`pidx = 6`).
pub struct ExtendedQueryProvider<'a> {
    pub state: &'a SysdRuntimeState,
    pub status: &'a KernelFastStatusSnapshot,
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
                return crate::providers::gov_ops::GovAsyncDiagQueryProvider { state: self.state }
                    .query(ctx, out);
            }
        }?;
        Ok(true)
    }

    fn query_settings(&self, out: &mut IdlResultTable) -> Result<(), KernelErrorCode> {
        let s = &self.state.config.settings;
        let pc = &self.state.config.platform;
        reset_kv_table(out, "SYSTEM SETTINGS");
        let w = s.appearance_word();
        let cur_smooth = ((w >> 36) & 1) != 0;
        let pad_tb = ((w >> 17) & 0x3F) as u8;

        const PROV_IDX: [u8; 4] = [11, 23, 24, 25];
        let prov_i = PROV_IDX[self
            .state
            .config
            .provenance(self.state.partitions.is_trusted_modal_exclusive())
            as usize];
        let idxs: [u8; 7] = [
            ((w >> 10) & 3) as u8,
            (4 + (((w >> 34) & 3) as u8).min(2) + u8::from(cur_smooth) * 3),
            10 + u8::from(pad_tb >= 8) + u8::from(pad_tb >= 12),
            13 + (((w >> 37) & 3) as u8).min(2),
            16 + (((w >> 39) & 3) as u8).min(2),
            19 + ((w >> 41) & 3) as u8,
            prov_i,
        ];
        let mut vals = [""; 11];
        vals[0] = self.state.config.active_theme_preset().name();
        vals[1] = if s.dev_profile_active() {
            "dev"
        } else {
            "prod"
        };
        vals[2] = hotkey_mask_label(s.hotkey_enable_mask);
        vals[3] = sched_profile_label(s.sched_profile);
        for (i, &idx) in idxs.iter().enumerate() {
            vals[4 + i] = crate::providers::telemetry::nth_pipe_key(
                crate::providers::ops_ext_mut::APPEARANCE_CHOICES,
                usize::from(idx),
            )
            .unwrap_or("");
        }
        // Emit active settings text, boolean toggles, numeric parameters, and CRC32C seals.
        push_kv_text_packed(
            out,
            dom1(DOM_GOV),
            "theme|command_profile|quick_menu_hotkey|sched_profile|material|cursor|padding|scrollbar|units|motion|provenance",
            &vals,
        );

        push_kv_bool_packed(
            out,
            dom1(DOM_DISP),
            "bottom_bar_visible|compact_agent_output|cursor_smooth",
            &[s.bottom_bar_visible(), s.compact_agent_output(), cur_smooth],
        );

        push_kv_u64_packed(
            out,
            dom1(DOM_DISP),
            "canvas_ratio_permille|t2_modal_ttl_secs|opacity|blur|corner_radius|line_height|oscfg_epoch|settings_epoch",
            &[
                u64::from(s.canvas_ratio_permille),
                u64::from(pc.t2_modal_ttl_secs),
                500 + (w & 0x3FF),
                (w >> 12) & 7,
                ((w >> 15) & 3) * 4,
                1000 + ((w >> 29) & 0x1F) * 25,
                u64::from(pc.config_epoch),
                u64::from(s.settings_epoch),
            ],
        );

        push_kv_hex32_packed(
            out,
            dom1(DOM_GOV),
            "comp_caps|crc32c",
            &[self.state.partitions.compositor_capabilities(), s.crc32c],
        );
        Ok(())
    }

    /// Return recent operation receipt lifecycle entries (or an idle heartbeat row when empty).
    fn query_audit_tail(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<(), KernelErrorCode> {
        let limit = read_arg_limit(ctx.wire_args, 1, 12, 16)?;
        out.reset_with_packed_columns(b"RECEIPT AUDIT TAIL", AUDIT_COLS);

        #[cfg_attr(target_os = "none", inline(never))]
        fn push_audit(
            out: &mut IdlResultTable,
            rid: u64,
            dom: u64,
            op: u32,
            ph: &str,
            req: u64,
            tick: u64,
        ) {
            if let Some(mut w) = out.begin_row() {
                w.u64(rid).u64(dom).hex32(op).str(ph).u64(req).u64(tick);
            }
        }

        let mut pushed = 0usize;
        self.state.receipts.for_each_active(|rec| {
            if pushed >= limit {
                return false;
            }
            push_audit(
                out,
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
                out,
                0,
                u64::from(DOMAIN_GOV),
                0,
                "idle",
                self.state.hot.upcalls_drained,
                self.status.ticks_executed,
            );
        }
        Ok(())
    }

    /// List registered driver cluster entries with optional cluster filtering.
    fn query_drv_list(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<(), KernelErrorCode> {
        let cluster_filter = match read_choice_arg(
            ctx.wire_args,
            1,
            "all|boot_core|input_hid|display_gpu|storage_block|platform_bus|accel_net",
        )? {
            None | Some(0) => None,
            Some(idx) => DriverClassCluster::from_u8((idx - 1) as u8),
        };

        out.reset_with_packed_columns(b"DRIVER REGISTRY", DRV_COLS);
        for ent in self.state.drv_registry.active_slice() {
            if let Some(cf) = cluster_filter
                && ent.cluster != cf
            {
                continue;
            }
            if let Some(mut w) = out.begin_row() {
                w.hex32(ent.device_uid)
                    .str(ent.peripheral_class.label())
                    .str(ent.driver_label())
                    .str(ent.activation_policy.label())
                    .str(ent.isolation_tier.label())
                    .str(ent.state_label())
                    .u64(u64::from(ent.grant_epoch));
            }
        }
        Ok(())
    }

    /// Inspect a single live hardware inventory record by `device_uid`.
    fn query_dev_inspect(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<(), KernelErrorCode> {
        let uid = read_req_u64(ctx.wire_args, 1)? as u32;
        let hw_n = usize::from(self.state.hw_device_count).min(self.state.hw_devices.len());
        let dev = self.state.hw_devices[..hw_n]
            .iter()
            .find(|d| d.device_uid == uid)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        reset_kv_table(out, "DEVICE INSPECT");
        push_kv_hex32_packed(
            out,
            dom1(DOM_DEVMGR),
            "device_uid|bus_addr_bdf|vendor_device_id",
            &[
                dev.device_uid,
                dev.bus_addr_bdf,
                (u32::from(dev.vendor_id) << 16) | u32::from(dev.device_id),
            ],
        );
        push_kv_u64_packed(
            out,
            dom1(DOM_DEVMGR),
            "class_code|subclass|irq_hint|bar0_phys",
            &[
                u64::from(dev.class_code),
                u64::from(dev.subclass),
                u64::from(dev.irq_hint),
                dev.bar0_phys,
            ],
        );
        push_kv_bytes_packed(
            out,
            dom1(DOM_DEVMGR),
            "bar0_len",
            &[u64::from(dev.bar0_len)],
        );
        if let Some(ent) = self.state.drv_registry.lookup(uid) {
            push_kv_text_packed(
                out,
                dom1(DOM_DEVMGR),
                "cluster|peripheral_class|activation_policy|driver|isolation_tier|mount_policy|state",
                &[
                    ent.cluster.label(),
                    ent.peripheral_class.label(),
                    ent.activation_policy.label(),
                    ent.driver_label(),
                    ent.isolation_tier.label(),
                    ent.mount_policy.label(),
                    ent.state_label(),
                ],
            );
            push_kv_u64_packed(
                out,
                dom1(DOM_DEVMGR),
                "grant_epoch",
                &[u64::from(ent.grant_epoch)],
            );
        }
        Ok(())
    }

    fn query_input_status(&self, out: &mut IdlResultTable) -> Result<(), KernelErrorCode> {
        let st = self.state;
        let f = st.runtime_telem.input_transport_flags;
        reset_kv_table(out, "INPUT STATUS");
        push_kv_u64_packed(
            out,
            dom1(DOM_R1_INPUT),
            "input_events_total|hotkey_hits|focus_generation|focused_pid",
            &[
                u64::from(st.runtime_telem.input_events_total),
                u64::from(st.runtime_telem.hotkey_hits),
                st.focus_gen,
                u64::from(st.session.focused_pid),
            ],
        );
        push_kv_bool_packed(
            out,
            dom1(DOM_R0_INPUT),
            "ps2_tier0_active|com1_serial_active|virtio_kbd_active|virtio_mouse_active|virtio_tablet_active|gui_pointer_armed",
            &[
                (f & INPUT_TRANSPORT_FLAG_PS2_TIER0) != 0,
                (f & INPUT_TRANSPORT_FLAG_COM1_SERIAL) != 0,
                (f & INPUT_TRANSPORT_FLAG_VIRTIO_KBD) != 0,
                (f & INPUT_TRANSPORT_FLAG_VIRTIO_MOUSE) != 0,
                (f & INPUT_TRANSPORT_FLAG_VIRTIO_TABLET_ABS) != 0,
                st.hsm.is_pointer_driver_armed(),
            ],
        );
        push_kv_u64_packed(
            out,
            dom1(DOM_R0_INPUT),
            "pointer_quiesced_drops|cursor_idle_hides",
            &[
                u64::from(st.cursor_r0_quiesced_drops),
                u64::from(st.cursor_r0_idle_hides),
            ],
        );
        push_kv_text_packed(
            out,
            dom1(DOM_GOV),
            "quick_menu_hotkey",
            &[hotkey_mask_label(st.config.settings.hotkey_enable_mask)],
        );
        Ok(())
    }

    fn query_display_info(&self, out: &mut IdlResultTable) -> Result<(), KernelErrorCode> {
        let st = self.state;
        let s = &st.config.settings;
        let comp = st.compositor.snapshot_stats();
        let m = DisplayScaleMetrics {
            fb_width: self.status.fb_width.max(1280),
            fb_height: self.status.fb_height.max(720),
            canvas_ratio_permille: s.canvas_ratio_permille,
            window_w_permille: s.window_w_permille,
            window_h_permille: s.window_h_permille,
            ui_scale_x100: s.ui_scale_x100,
        };
        let layout = SysdRuntimeState::compute_display_layout(m, s.bottom_bar_visible());
        reset_kv_table(out, "DISPLAY & SCALE");
        push_kv_u64_packed(
            out,
            dom1(DOM_DISP),
            "fb_width_px|fb_height_px|scale_factor|canvas_ratio_permille|bottom_bar_h_px|work_area_w_px|work_area_h_px|console_win_w_px|console_win_h_px|active_layers|direct_blit_hits",
            &[
                u64::from(self.status.fb_width),
                u64::from(self.status.fb_height),
                u64::from(layout.scale_factor),
                u64::from(s.canvas_ratio_permille),
                u64::from(layout.bottom_bar_rect.height),
                u64::from(layout.work_area_rect.width),
                u64::from(layout.work_area_rect.height),
                u64::from(layout.console_window_rect.width),
                u64::from(layout.console_window_rect.height),
                u64::from(comp.active_layers),
                comp.direct_blit_hits,
            ],
        );
        push_kv_bool_packed(
            out,
            dom1(DOM_COMP),
            "bottom_bar_visible",
            &[s.bottom_bar_visible()],
        );
        push_kv_hex32_packed(
            out,
            dom1(DOM_COMP),
            "comp_caps",
            &[os_abi::ports::SurfaceAppearancePort::compositor_capabilities(&st.partitions)],
        );
        Ok(())
    }

    fn query_proc_inspect(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<(), KernelErrorCode> {
        let pid = read_req_u64(ctx.wire_args, 1)? as u16;
        let p = self
            .state
            .proc_snapshot
            .active_entries()
            .iter()
            .find(|e| e.pid == pid)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        reset_kv_table(out, "PROCESS INSPECT");
        let unit = p.unit_id();
        push_kv_text_packed(
            out,
            dom1(DOM_PROCMGR),
            "unit|cluster|image|ring|realm|state",
            &[
                p.name_str(),
                p.cluster().label(),
                unit.boot_image_name(),
                p.ring_label(),
                p.realm_label(),
                p.state_enum().label(),
            ],
        );
        push_kv_bytes_packed(
            out,
            dom1(DOM_PROCMGR),
            "mem_committed",
            &[p.committed_bytes()],
        );
        push_kv_u64_packed(
            out,
            dom1(DOM_SCHED),
            "pid|instance_gen|parent_pid|domain_id|vtime_ticks|fault_count|slice_ticks|quantum_ticks",
            &[
                u64::from(p.pid),
                u64::from(p.instance_gen()),
                u64::from(p.parent_pid()),
                u64::from(p.domain_id),
                p.vtime_ticks,
                u64::from(p.fault_count),
                u64::from(p.reserved0 & 0xFF),
                u64::from((p.reserved0 >> 8) & 0xFF),
            ],
        );
        push_kv_bool_packed(
            out,
            dom1(DOM_PROCMGR),
            "is_focused",
            &[self.state.session.focused_pid == p.pid],
        );
        Ok(())
    }
}

// ── Consolidated Submodule: `workspace` ─────────────────────────────────────
/// Namespace workspace activation handler and post-approval T2 power-halt executor (`<= 450` lines).
pub mod workspace {
    use os_abi::constants::{
        DOMAIN_CONSOLE, DOMAIN_NS, OP_CONSOLE_POWER_HALT, OP_NS_WORKSPACE_ACTIVATE,
    };
    use os_abi::error::KernelErrorCode;
    use os_abi::fast_status::KernelFastStatusSnapshot;
    use os_abi::idl::IdlResultTable;
    use os_abi::operation_abi::{DependencyNodeState, ResourceKind};
    use os_svc_bus::{
        ApprovedActionBinding, HandlerContext, ServiceDispatchOutcome, ServiceHandlerPort,
        T2ActionExecutorPort, WorkspaceDepSpec, WorkspaceManifest,
    };
    use os_svc_governance::Ring1ApprovalChannel;
    use os_svc_storage::MemoryVolumeTable;

    use crate::SysdRuntimeState;
    use crate::boot::services::{MsgWriter, read_req_str, verify_t2_binding};

    /// Namespace domain T1 handler resolving declarative `WorkspaceManifest` profiles via live
    /// Ring 1 probes (`MemoryVolumeTable`, `IdlSchemaRegistry`, `DevMgrLoop`, `Ring1ApprovalChannel`).
    pub struct WorkspaceActivateHandler<'a> {
        pub manifests: &'a [WorkspaceManifest<'a>],
        pub state: &'a SysdRuntimeState,
        pub status: &'a KernelFastStatusSnapshot,
    }

    impl WorkspaceActivateHandler<'_> {
        fn probe_live_dep(&self, dep: &WorkspaceDepSpec, session_id: u32) -> DependencyNodeState {
            let st = self.state;
            if st
                .approvals
                .has_pending_for(session_id, 0, dep.resource_id as u32)
            {
                return DependencyNodeState::ApprovalRequired;
            }

            match dep.kind {
                ResourceKind::Volume => match st.volumes.inspect_volume_by_id(dep.resource_id) {
                    None => DependencyNodeState::Missing,
                    Some(v) if !v.online => DependencyNodeState::Pending,
                    Some(v) if dep.generation != 0 && v.generation != dep.generation => {
                        DependencyNodeState::Stale
                    }
                    Some(_) => DependencyNodeState::Ready,
                },
                ResourceKind::Mount => {
                    if st.volumes.has_active_mount(dep.resource_id) {
                        DependencyNodeState::Ready
                    } else {
                        DependencyNodeState::Missing
                    }
                }
                ResourceKind::Service => {
                    let hi = (dep.resource_id >> 32) as u16;
                    let dom = if hi != 0 { hi } else { dep.resource_id as u16 };
                    let op = dep.resource_id as u32;
                    if let Some(c) = st.registry.lookup_by_id(dom, op) {
                        if dep.required_interface_ver != 0
                            && c.contract_version < dep.required_interface_ver
                        {
                            DependencyNodeState::Incompatible
                        } else {
                            DependencyNodeState::Ready
                        }
                    } else if dep.resource_id <= 31
                        && (self.status.attached_domains_mask & (1u32 << (dep.resource_id as u32)))
                            != 0
                    {
                        DependencyNodeState::Ready
                    } else {
                        DependencyNodeState::Missing
                    }
                }
                ResourceKind::Device
                    if self.status.devices_online == 0 && self.status.devices_discovered > 0 =>
                {
                    DependencyNodeState::Pending
                }
                ResourceKind::Device
                    if self.status.devices_online > 0
                        && (u64::from(self.status.devices_online) >= dep.resource_id
                            || st.dev_loop.ticks_executed() > 0) =>
                {
                    DependencyNodeState::Ready
                }
                ResourceKind::Namespace
                    if dep.generation == 0 || st.volumes.namespace_version() >= dep.generation =>
                {
                    DependencyNodeState::Ready
                }
                ResourceKind::Namespace => DependencyNodeState::Stale,
                ResourceKind::Surface if self.status.fb_width > 0 && self.status.fb_height > 0 => {
                    DependencyNodeState::Ready
                }
                _ => DependencyNodeState::Missing,
            }
        }
    }

    fn dep_state_tag(st: DependencyNodeState) -> &'static str {
        crate::providers::telemetry::nth_pipe_key(
            "ready|missing|incompatible|pending|unknown|approval-required|denied|conflict|stale",
            st as usize,
        )
        .unwrap_or("unknown")
    }

    impl ServiceHandlerPort for WorkspaceActivateHandler<'_> {
        fn domain_id(&self) -> u16 {
            DOMAIN_NS
        }

        #[inline(never)]
        fn handle(
            &mut self,
            ctx: &HandlerContext<'_>,
            _out_table: &mut IdlResultTable,
        ) -> Result<Option<ServiceDispatchOutcome>, KernelErrorCode> {
            if ctx.operation_id != OP_NS_WORKSPACE_ACTIVATE {
                return Ok(None);
            }
            let name = read_req_str(ctx.wire_args, 1)?;
            let manifest = self
                .manifests
                .iter()
                .find(|m| m.name == name)
                .ok_or(KernelErrorCode::ResourceNotFound)?;
            let mut blocker_count = 0usize;
            let mut first_blocker = DependencyNodeState::Ready;
            for dep in manifest.deps {
                let st = self.probe_live_dep(dep, ctx.peer.session_id);
                if st.is_blocking() && !dep.optional {
                    if blocker_count == 0 {
                        first_blocker = st;
                    }
                    blocker_count += 1;
                }
            }
            let runnable = blocker_count == 0;
            let mut w = MsgWriter::new();
            w.ss(
                "workspace.activate ",
                if ctx.is_preview() { "PREVIEW " } else { "" },
            )
            .ss(
                if runnable { "READY: " } else { "BLOCKED: " },
                manifest.name,
            )
            .su(" (blockers=", blocker_count as u64);
            if blocker_count > 0 {
                w.ss(" first=", dep_state_tag(first_blocker));
            }
            w.s(")");
            Ok(Some(w.outcome(!ctx.is_preview() && runnable)))
        }
    }

    /// Post-approval T2 executor for orderly power halt (verified via generic `verify_permit_binding`).
    pub struct PowerHaltT2Executor<'a, F> {
        pub volumes: &'a mut MemoryVolumeTable<8, 16>,
        pub approvals: &'a mut Ring1ApprovalChannel<8>,
        pub on_halt: F,
    }

    impl<F: FnMut(u64)> T2ActionExecutorPort for PowerHaltT2Executor<'_, F> {
        fn domain_id(&self) -> u16 {
            DOMAIN_CONSOLE
        }

        fn operation_id(&self) -> u32 {
            OP_CONSOLE_POWER_HALT
        }

        fn execute_approved(
            &mut self,
            binding: &ApprovedActionBinding<'_>,
        ) -> Result<ServiceDispatchOutcome, KernelErrorCode> {
            verify_t2_binding(binding, DOMAIN_CONSOLE, OP_CONSOLE_POWER_HALT)?;
            let _ = self.volumes.teardown_session_mounts(binding.session_id);
            let _ = self.approvals.expire_for_session(binding.session_id);
            (self.on_halt)(binding.approval_id);
            Ok(ServiceDispatchOutcome::message(
                "RING1 T2 POWER HALT DISPATCHED",
            ))
        }
    }
}
