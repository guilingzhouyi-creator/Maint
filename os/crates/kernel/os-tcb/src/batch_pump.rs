//! Zero-copy vectorized `BatchPump` bridging `MpscBatchRing` directly into
//! `PreAuthLaneTable::execute_preauth_batch` (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::arch_port::ArchPort;
use os_abi::batch_ipc::{BatchCqe, BatchSqe};
use os_abi::error::KernelErrorCode;
use os_abi::mpsc_ring::MpscBatchRing;

use crate::objects::FixedBufTable;
use crate::preauth::{HotPreAuthLane, PreAuthHandle, PreAuthLaneTable};
use crate::state::KernelState;

/// Maximum batch size drained per single `BatchPump::pump_once` invocation.
pub const BATCH_PUMP_MAX_SLICE: usize = 64;

/// Summary of one zero-alloc `BatchPump` drain-and-execute pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BatchPumpReport {
    pub drained: usize,
    pub executed: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub audit_seq_last: u64,
}

/// Stateless zero-copy pump draining an `MpscBatchRing` straight into a pre-authorized lane.
#[derive(Debug, Clone, Copy, Default)]
pub struct BatchPump;

impl BatchPump {
    /// Drain up to `max_items.min(BATCH_PUMP_MAX_SLICE).min(cqes_out.len())` SQEs from `ring`
    /// and execute them against `lane_handle` inside `lanes` with a single amortized audit entry.
    // ALLOW_REASON: zero-copy kernel pump bridging MPSC ring, preauth lane, and fixed buffers.
    #[allow(clippy::too_many_arguments)]
    pub fn pump_once<
        P: ArchPort,
        const CAPS: usize,
        const AUDIT: usize,
        const APPROVALS: usize,
        const LANES: usize,
        const BUFS: usize,
        const RING_CAP: usize,
        F,
    >(
        state: &mut KernelState<P, CAPS, AUDIT, APPROVALS>,
        ring: &MpscBatchRing<RING_CAP>,
        lanes: &mut PreAuthLaneTable<LANES>,
        fixed_bufs: Option<&FixedBufTable<BUFS>>,
        lane_handle: PreAuthHandle,
        max_items: usize,
        cqes_out: &mut [BatchCqe],
        exec_fn: F,
    ) -> Result<BatchPumpReport, KernelErrorCode>
    where
        F: FnMut(&HotPreAuthLane, &BatchSqe, Option<u64>) -> Result<[u64; 2], KernelErrorCode>,
    {
        let limit = max_items.min(BATCH_PUMP_MAX_SLICE).min(cqes_out.len());
        if limit == 0 {
            return Ok(BatchPumpReport::default());
        }
        let mut sqes = [BatchSqe::default(); BATCH_PUMP_MAX_SLICE];
        let drained = ring.drain_batch(&mut sqes[..limit]);
        if drained == 0 {
            return Ok(BatchPumpReport::default());
        }
        let summary = lanes.execute_preauth_batch(
            state,
            lane_handle,
            &sqes[..drained],
            fixed_bufs,
            &mut cqes_out[..drained],
            exec_fn,
        )?;
        Ok(BatchPumpReport {
            drained,
            executed: summary.total_submitted,
            succeeded: summary.succeeded,
            failed: summary.failed,
            audit_seq_last: summary.audit_seq,
        })
    }
}
