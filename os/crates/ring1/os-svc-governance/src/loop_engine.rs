//! Standardized 5-stage Ring 1 Governance & Audit Sealer Loop (`GovAuditLoop`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, bounded per-tick admission & Merkle sealing quanta).

use os_abi::arch_port::ArchPort;
use os_abi::audit::MacAuditEntry;
use os_abi::constants::SVC_MAX_GOV_ADMISSIONS;
use os_abi::device_abi::DeviceAdmissionPort;
use os_abi::error::KernelErrorCode;
use os_abi::procmgr_abi::{DeviceAdmissionReq, DeviceAdmissionVerdict};
use os_abi::service_channel::DigestAccelPort;

use crate::audit_seal::AuditBatchSealer;
use crate::dev_policy::DevicePolicyAdmission;

/// Structured report emitted by one bounded 5-stage `GovAuditLoop` tick (`G0..=G4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GovAuditTickReport {
    pub ticks_executed: u64,
    pub admissions_processed: usize,
    pub admitted: usize,
    pub denied: usize,
    pub audit_entries_sealed: usize,
    pub acked_last_seq: u64,
    pub merkle_root: [u8; 32],
    pub should_park: bool,
}

/// Ring 1 Governance Policy Admission & Hardware-Accelerated Audit Sealing Loop (`G0..=G4`).
#[derive(Debug, Clone, Copy, Default)]
pub struct GovAuditLoop {
    ticks_executed: u64,
}

impl GovAuditLoop {
    #[must_use]
    pub const fn new() -> Self {
        Self { ticks_executed: 0 }
    }

    #[must_use]
    pub const fn ticks_executed(&self) -> u64 {
        self.ticks_executed
    }

    /// Record one live Ring 1 watchdog supervisor heartbeat tick.
    pub fn record_watchdog_tick(&mut self) {
        self.ticks_executed = self.ticks_executed.saturating_add(1);
    }

    /// Execute Stages `G0..=G4`: evaluate bounded device admissions, seal borrowed Ring 0 MAC
    /// entries into RFC 6962 `FlatMerkleTree`, extend PCR via `ArchPort`, and report ACK sequence.
    // ALLOW_REASON: zero-copy governance loop borrows policy, sealer, arch, accel, and I/O slices.
    #[allow(clippy::too_many_arguments)]
    pub fn step_tick<const RULES: usize, P: ArchPort, D: DigestAccelPort>(
        &mut self,
        policy: &mut DevicePolicyAdmission<RULES>,
        sealer: &mut AuditBatchSealer,
        arch: &mut P,
        accel: &D,
        pending_reqs: &[DeviceAdmissionReq],
        verdicts_out: &mut [DeviceAdmissionVerdict],
        borrowed_audit: &[MacAuditEntry],
    ) -> Result<GovAuditTickReport, KernelErrorCode> {
        self.ticks_executed = self.ticks_executed.saturating_add(1);
        let mut report = GovAuditTickReport {
            ticks_executed: self.ticks_executed,
            merkle_root: sealer.merkle_root(),
            ..GovAuditTickReport::default()
        };

        // G0..G1: Evaluate bounded device admission requests against declarative policy.
        let req_limit = pending_reqs
            .len()
            .min(verdicts_out.len())
            .min(SVC_MAX_GOV_ADMISSIONS);
        let mut i = 0usize;
        while i < req_limit {
            let verdict = policy.evaluate_device_admission(&pending_reqs[i])?;
            verdicts_out[i] = verdict;
            report.admissions_processed += 1;
            if verdict.is_admitted() {
                report.admitted += 1;
            } else {
                report.denied += 1;
            }
            i += 1;
        }

        // G2..G4: Seal Ring 0 SipHash MAC audit batch into RFC 6962 Merkle frontier + extend PCR.
        if !borrowed_audit.is_empty() {
            let summary = sealer.seal_batch_with_accel(borrowed_audit, Some(arch), accel)?;
            report.audit_entries_sealed = summary.sealed_count as usize;
            report.acked_last_seq = summary.last_seq;
            report.merkle_root = summary.merkle_root;
        }

        report.should_park = report.admissions_processed == 0 && report.audit_entries_sealed == 0;
        Ok(report)
    }
}
