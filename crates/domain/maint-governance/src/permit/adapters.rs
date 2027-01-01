//! Host adapters bridging [`maint_core`] PAL/policy/rolling-ledger into `maint-governance-core` ports.

use crate::ledger_io::{GovernanceDecisionReceipt, record_decision_receipt_with_policy};
use maint_core::config::GovernanceRuntimeCfg;
use maint_core::error::MaintError;
use maint_governance_core::GovernanceErrorCode;
use maint_primitives::{GovernancePolicyDenial, GovernancePolicyPort, strings};
use std::borrow::Cow;
use std::path::Path;

pub(super) fn kernel_error_to_maint_error(
    err: maint_governance_core::KernelGovernanceError,
) -> MaintError {
    let code = err.error_code();
    match err {
        maint_governance_core::KernelGovernanceError::ApprovalRequired { action } => {
            MaintError::ApprovalRequired { op: action }
        }
        maint_governance_core::KernelGovernanceError::PolicyDenied(
            maint_governance_core::KernelPolicyDenial::ProtectedTarget { uri },
        ) => MaintError::ProtectedPath { path: uri },
        other => MaintError::GovernanceDenied {
            code_num: code.as_u16(),
            error_code: match code {
                GovernanceErrorCode::SafelistMissing => strings::ERROR_CODE_PROTECTED_PATH,
                GovernanceErrorCode::InvalidPolicy => strings::ERROR_CODE_INVALID_CONFIG,
                GovernanceErrorCode::LedgerFailClosed => strings::ERROR_CODE_IO,
                _ => strings::ERROR_CODE_GOVERNANCE_DENIED,
            },
            exit_code: code.canonical_exit_code(),
            retryable: code.is_retryable(),
            detail: other.to_string(),
        },
    }
}

pub(super) struct HostPolicyKernelAdapter<'a> {
    pub(super) inner: &'a dyn GovernancePolicyPort,
    pub(super) policy_epoch: u64,
    pub(super) compiled: Option<maint_governance_core::CompiledGovernancePolicy>,
    pub(super) compiled_materialized: bool,
    pub(super) allow_config_overlay_under_protected: bool,
}

fn is_control_plane_config_file(path: &Path) -> bool {
    let is_json = path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.to_ascii_lowercase().ends_with(".json"));
    let in_config_dir = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("config"));
    is_json && in_config_dir
}

impl maint_governance_core::KernelPolicyPort for HostPolicyKernelAdapter<'_> {
    fn policy_fingerprint(&self) -> String {
        self.inner.policy_fingerprint()
    }

    fn policy_fingerprint_cow(&self) -> Cow<'_, str> {
        self.inner.policy_fingerprint_cow()
    }

    fn policy_epoch(&self) -> u64 {
        self.policy_epoch
    }

    fn require_mutation_safelist(
        &self,
    ) -> std::result::Result<(), maint_governance_core::KernelPolicyDenial> {
        self.inner
            .require_mutation_safelist()
            .map_err(|d| match d {
                GovernancePolicyDenial::SafelistMissing(m) => {
                    maint_governance_core::KernelPolicyDenial::SafelistMissing(m)
                }
                GovernancePolicyDenial::ProtectedPath { path } => {
                    maint_governance_core::KernelPolicyDenial::ProtectedTarget { uri: path }
                }
                GovernancePolicyDenial::InvalidPolicy(m) => {
                    maint_governance_core::KernelPolicyDenial::InvalidPolicy(m)
                }
            })?;
        if let Some(ref compiled) = self.compiled {
            compiled.require_mutation_safelist()?;
        }
        Ok(())
    }

    fn check_target_allowed(
        &self,
        target_uri: &str,
        destructive: bool,
    ) -> std::result::Result<(), maint_governance_core::KernelPolicyDenial> {
        if let Some(ref compiled) = self.compiled {
            match compiled.evaluate_uri(target_uri) {
                maint_primitives::KleeneVerdict::Deny => {
                    return Err(maint_governance_core::KernelPolicyDenial::ProtectedTarget {
                        uri: target_uri.to_owned(),
                    });
                }
                maint_primitives::KleeneVerdict::Unmatched
                    if self.compiled_materialized
                        && destructive
                        && (target_uri.starts_with("kern.")
                            || target_uri.starts_with("maint://")) =>
                {
                    compiled.check_target_allowed(target_uri, true)?;
                }
                _ => {}
            }
        }
        let target_path = Path::new(target_uri);
        if self.allow_config_overlay_under_protected
            && !destructive
            && is_control_plane_config_file(target_path)
        {
            return Ok(());
        }
        let check_result = if destructive {
            self.inner.check_safe_to_delete_tree(target_path)
        } else {
            self.inner.check_unprotected(target_path)
        };
        check_result.map_err(|denial| match denial {
            GovernancePolicyDenial::SafelistMissing(message) => {
                maint_governance_core::KernelPolicyDenial::SafelistMissing(message)
            }
            GovernancePolicyDenial::ProtectedPath { path } => {
                maint_governance_core::KernelPolicyDenial::ProtectedTarget { uri: path }
            }
            GovernancePolicyDenial::InvalidPolicy(message) => {
                maint_governance_core::KernelPolicyDenial::InvalidPolicy(message)
            }
        })
    }
}

pub(super) struct PalClockAdapter;

impl maint_governance_core::MonotonicClockPort for PalClockAdapter {
    fn now_epoch_secs(&self) -> i64 {
        maint_core::platform_ports().clock.now_utc().timestamp()
    }
}

pub(super) struct HostRollingLedgerAdapter<'a> {
    pub(super) ledger_path: Option<&'a Path>,
    pub(super) ts_utc: &'a str,
    pub(super) runtime_cfg: &'a GovernanceRuntimeCfg,
    pub(super) force_sync: bool,
}

impl maint_governance_core::GovernanceLedgerPort for HostRollingLedgerAdapter<'_> {
    fn append_receipt(
        &mut self,
        mut receipt: maint_governance_core::KernelDecisionReceipt,
    ) -> std::result::Result<
        maint_governance_core::KernelDecisionReceipt,
        maint_governance_core::KernelGovernanceError,
    > {
        let host_receipt = GovernanceDecisionReceipt {
            schema: receipt.schema,
            decision_id: receipt.decision_id.clone(),
            epoch_secs: receipt.epoch_secs,
            ts_utc: self.ts_utc.to_owned(),
            op_id: receipt.op_id.clone(),
            trace_id: receipt.trace_id.clone(),
            principal_id: receipt.principal_id.clone(),
            policy_epoch: receipt.policy_epoch,
            domain_id: receipt.domain_id,
            manifest_id: receipt.manifest_id,
            dry_run: receipt.dry_run,
            action: receipt.action.clone(),
            tier: receipt.tier.clone(),
            outcome: receipt.outcome.clone(),
            reason: receipt.reason.clone(),
            policy_sha256: receipt.policy_sha256.clone(),
            target_count: receipt.target_count,
            prev_hash: String::new(),
            receipt_hash: String::new(),
        };
        let persisted = record_decision_receipt_with_policy(
            self.ledger_path,
            host_receipt,
            self.runtime_cfg,
            self.force_sync,
        )
        .map_err(|e| {
            maint_governance_core::KernelGovernanceError::LedgerWriteFailed(e.to_string())
        })?;
        receipt.prev_hash = persisted.prev_hash;
        receipt.receipt_hash = persisted.receipt_hash;
        Ok(receipt)
    }
}
