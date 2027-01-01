//! Direct devirtualized Ring 1 query provider dispatch helper split from `dispatcher.rs`
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero vtable bloat).

use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::idl::IdlResultTable;
use os_svc_bus::{QueryContext, QueryProviderPort};

use crate::SysdRuntimeState;
use crate::boot::services::{IdlCatalogQueryProvider, LiveTelemetryQueryProvider};
use crate::providers::cursor_provider::CursorQueryProvider;
use crate::providers::hw_fw_provider::HwAndFirmwareQueryProvider;
use crate::providers::ops_ext::ExtendedQueryProvider;
use crate::providers::proc_provider::ProcAndRescueQueryProvider;
use crate::providers::session_provider::SessionStatusQueryProvider;
use crate::providers::storage_query::StorageQueryProvider;
use crate::providers::time_provider::TimeQueryProvider;

impl SysdRuntimeState {
    #[inline(never)]
    pub(crate) fn sync_drv_registry_if_needed(&mut self) -> usize {
        let hw_n = usize::from(self.hw_device_count).min(self.hw_devices.len());
        if !self.devmgrd_cutover.can_old_writer_commit() {
            let _ = self.pull_devmgrd_projection();
            return hw_n;
        }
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
            0 => LiveTelemetryQueryProvider {
                state: self,
                status,
            }
            .query(qctx, table),
            1 => IdlCatalogQueryProvider {
                registry: &self.registry,
            }
            .query(qctx, table),
            2 => StorageQueryProvider { state: self }.query(qctx, table),
            3 => ProcAndRescueQueryProvider { state: self }.query(qctx, table),
            4 | 6 => {
                let _ = self.sync_drv_registry_if_needed();
                if pidx == 4 {
                    HwAndFirmwareQueryProvider { state: self }.query(qctx, table)
                } else {
                    ExtendedQueryProvider {
                        state: self,
                        status,
                    }
                    .query(qctx, table)
                }
            }
            5 => SessionStatusQueryProvider {
                session: &self.session,
                activation: &self.activation,
            }
            .query(qctx, table),
            7 => TimeQueryProvider { state: self }.query(qctx, table),
            8 => CursorQueryProvider {
                state: self,
                status,
            }
            .query(qctx, table),
            _ => Ok(false),
        }
    }
}
