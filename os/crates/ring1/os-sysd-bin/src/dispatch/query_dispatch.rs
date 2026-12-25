//! Direct devirtualized Ring 1 query provider dispatch helper split from `dispatcher.rs`
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero vtable bloat).

use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::idl::IdlResultTable;
use os_svc_bus::{QueryContext, QueryProviderPort};

use crate::SysdRuntimeState;
use crate::boot::services::{IdlCatalogQueryProvider, LiveTelemetryQueryProvider};
use crate::providers::hw_fw_provider::HwAndFirmwareQueryProvider;
use crate::providers::ops_ext::ExtendedQueryProvider;
use crate::providers::proc_provider::ProcAndRescueQueryProvider;
use crate::providers::session_provider::SessionStatusQueryProvider;
use crate::providers::storage_query::StorageQueryProvider;

impl SysdRuntimeState {
    #[inline(never)]
    pub(crate) fn sync_drv_registry_if_needed(&mut self) -> usize {
        let hw_n = usize::from(self.hw_device_count).min(self.hw_devices.len());
        if usize::from(self.drv_registry.count) != hw_n
            || self.drv_registry.last_epoch != self.hw_topology_epoch
        {
            self.drv_registry.sync_from_inventory(
                &self.hw_devices[..hw_n],
                self.hw_topology_epoch,
                &self.runtime_telem,
                u16::from(self.storage.device_count),
            );
        }
        hw_n
    }

    #[inline(never)]
    pub(crate) fn dispatch_query_provider(
        &mut self,
        pidx: usize,
        status: &KernelFastStatusSnapshot,
        qctx: &QueryContext<'_>,
        table: &mut IdlResultTable,
    ) -> Result<bool, KernelErrorCode> {
        match pidx {
            0 => {
                let wd_lbl = match self.watchdog.state() {
                    os_abi::stream_abi::RenderWatchdogState::Healthy => "healthy",
                    os_abi::stream_abi::RenderWatchdogState::L1Throttled => "l1_throttle",
                    os_abi::stream_abi::RenderWatchdogState::L2RerenderForced => "l2_rerender",
                    os_abi::stream_abi::RenderWatchdogState::L3RestartRequired => "l3_restart",
                };
                let mem_n = usize::from(self.mem_sample_count).min(self.mem_samples.len());
                LiveTelemetryQueryProvider {
                    status,
                    rt: &self.runtime_telem,
                    proc_view: &self.proc_snapshot,
                    mem_samples: &self.mem_samples[..mem_n],
                    mem_summary: &self.mem_summary,
                    gc_stats: os_abi::ports::RenderBufferGcPort::gc_stats(&self.partitions),
                    comp: self.compositor.snapshot_stats(),
                    active_theme_id: self.active_theme_id,
                    storage_epoch: self.storage.blk_store.gen_epoch(),
                    approvals_pending: self.approvals.pending_count() as u64,
                    receipts_active: self.receipts.count() as u64,
                    upcalls_drained: self.upcalls_drained,
                    watchdog_state: wd_lbl,
                }
                .query(qctx, table)
            }
            1 => IdlCatalogQueryProvider {
                registry: &self.registry,
            }
            .query(qctx, table),
            2 => StorageQueryProvider {
                storage: &self.storage,
                volumes: &self.volumes,
            }
            .query(qctx, table),
            3 => {
                let diag_n = usize::from(self.rescue_diag_count).min(self.rescue_diags.len());
                ProcAndRescueQueryProvider {
                    proc_view: &self.proc_snapshot,
                    rescue_diags: &self.rescue_diags[..diag_n],
                }
                .query(qctx, table)
            }
            4 => {
                let hw_n = self.sync_drv_registry_if_needed();
                let fw_n = usize::from(self.fw_node_count).min(self.fw_nodes.len());
                HwAndFirmwareQueryProvider {
                    hw_devices: &self.hw_devices[..hw_n],
                    hw_epoch: self.hw_topology_epoch,
                    drv_registry: &self.drv_registry,
                    fw_nodes: &self.fw_nodes[..fw_n],
                    runtime_telem: &self.runtime_telem,
                }
                .query(qctx, table)
            }
            5 => SessionStatusQueryProvider {
                session: &self.session,
            }
            .query(qctx, table),
            6 => {
                let hw_n = self.sync_drv_registry_if_needed();
                let n_cnt = usize::from(self.notify_snapshot_count).min(self.notify_snapshot.len());
                let p_cnt = usize::from(self.persisted_diag_count).min(self.persisted_diags.len());
                ExtendedQueryProvider {
                    status,
                    rt: &self.runtime_telem,
                    platform_config: &self.platform_config,
                    settings: &self.settings,
                    drv_registry: &self.drv_registry,
                    hw_devices: &self.hw_devices[..hw_n],
                    proc_view: &self.proc_snapshot,
                    session: &self.session,
                    comp: self.compositor.snapshot_stats(),
                    receipts: &self.receipts,
                    upcalls_drained: self.upcalls_drained,
                    focus_gen: self.focus_gen,
                    async_approvals: &self.async_approvals,
                    notifications: &self.notify_snapshot[..n_cnt],
                    sys_log: &self.sys_log,
                    persisted_anomalies: &self.persisted_diags[..p_cnt],
                }
                .query(qctx, table)
            }
            _ => Ok(false),
        }
    }
}
