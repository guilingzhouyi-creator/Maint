//! Compile-time sealed capability token (`GovernancePermit`) wrapping bare-metal [`KernelPermit`].

mod adapters;
mod kernel;

use adapters::{PalClockAdapter, kernel_error_to_maint_error};
pub use kernel::GovernanceKernel;

use maint_core::error::{MaintError, Result};
use maint_core::{AccessTier, now_iso_utc};
pub use maint_governance_core::{
    ApprovalFlags, BlastRadiusBudget, GENESIS_HASH, GovernanceErrorCode, KernelPermit,
    MAX_DELEGATION_DEPTH, PrincipalContext, PrincipalKind, canonical_args_sha256,
    check_precondition_etag_matches,
};
use maint_primitives::{PathStyle, strings};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Optional OCap authorization metadata bound cryptographically into [`GovernancePermit`].
#[derive(Debug, Clone, Default)]
pub struct OcapAuthorizationMeta<'a> {
    pub principal: PrincipalContext,
    pub budget: BlastRadiusBudget,
    pub args_sha256: Option<&'a str>,
    pub target_uris: &'a [String],
    pub precondition_etag: Option<&'a str>,
    pub actual_etag: Option<&'a str>,
    pub idempotency_key: Option<&'a str>,
    pub estimated_bytes: u64,
    pub requested_subprocesses: u32,
    pub cap_binding: Option<maint_governance_core::CapBinding>,
    pub policy_epoch: u64,
    pub domain_id: u32,
    pub manifest_id: u64,
}

/// Process-wide count of linear [`GovernancePermit`] tokens dropped without consumption (leak monitor).
#[must_use]
pub fn unconsumed_dropped_count() -> u64 {
    maint_governance_core::unconsumed_dropped_count()
}

fn paths_match_normalized(left_path: &Path, right_path: &Path) -> bool {
    let left_raw = left_path.to_string_lossy();
    let right_raw = right_path.to_string_lossy();
    let style = if PathStyle::for_separator(std::path::MAIN_SEPARATOR).case_sensitive {
        let ls = PathStyle::for_path_hint(&left_raw, std::path::MAIN_SEPARATOR);
        let rs = PathStyle::for_path_hint(&right_raw, std::path::MAIN_SEPARATOR);
        if ls == PathStyle::WINDOWS || rs == PathStyle::WINDOWS {
            PathStyle::WINDOWS
        } else {
            PathStyle::POSIX
        }
    } else {
        PathStyle::WINDOWS
    };
    if !style.case_sensitive {
        path_to_kernel_uri(left_path) == path_to_kernel_uri(right_path)
    } else {
        left_path.as_os_str().as_encoded_bytes() == right_path.as_os_str().as_encoded_bytes()
    }
}

pub(crate) fn path_to_kernel_uri(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let style = PathStyle::for_path_hint(&raw, std::path::MAIN_SEPARATOR);
    let trimmed = raw.trim();
    let stripped = if style.sep == '\\' {
        trimmed
            .strip_prefix(r"\\?\")
            .or_else(|| trimmed.strip_prefix("//?/"))
            .unwrap_or(trimmed)
    } else {
        trimmed
    };
    let mut out = String::with_capacity(stripped.len());
    for ch in stripped.chars() {
        let mapped = if style.alt_sep == Some(ch) {
            '/'
        } else if !style.case_sensitive {
            ch.to_ascii_lowercase()
        } else {
            ch
        };
        out.push(mapped);
    }
    while out.len() > 1 && out.ends_with('/') {
        if style.sep == '\\' && out.len() == 3 && out.as_bytes()[1] == b':' {
            break;
        }
        out.pop();
    }
    out
}

/// Sealed linear (non-`Clone`) capability token wrapping [`KernelPermit`] directly so
/// `Drop` leak tracking (`unconsumed_dropped_count()`), `dry_run`, `policy_epoch`, `domain_id`,
/// and `manifest_id` invariants are never bypassed.
#[derive(Debug)]
#[must_use = "GovernancePermit MUST be consumed via consume_once(), consume_for_execution(), or consume_for_dry_run()"]
pub struct GovernancePermit {
    pub(super) inner: KernelPermit,
    pub(super) issued_utc: String,
    pub(super) authorized_targets: Vec<PathBuf>,
    pub(super) target_uris: Vec<String>,
    pub(super) precondition_etag: Option<String>,
    pub(super) idempotency_key: Option<String>,
}

/// Receipt proving a [`GovernancePermit`] was consumed once for its authorized action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsumedPermitReceipt {
    pub decision_id: String,
    pub op_id: String,
    pub action_name: String,
    pub consumed_utc: String,
}

impl ConsumedPermitReceipt {
    /// Convert a host consumed receipt into a bare-metal [`maint_governance_core::KernelConsumedReceipt`]
    /// for shared [`maint_governance_core::IdempotencyLedger`] tracking.
    #[must_use]
    pub fn to_kernel_receipt(
        &self,
        principal_id: &str,
        consumed_epoch_secs: i64,
    ) -> maint_governance_core::KernelConsumedReceipt {
        maint_governance_core::KernelConsumedReceipt {
            decision_id: self.decision_id.clone(),
            op_id: self.op_id.clone(),
            action_name: self.action_name.clone(),
            principal_id: principal_id.to_owned(),
            consumed_epoch_secs,
        }
    }
}

impl GovernancePermit {
    #[must_use]
    pub fn decision_id(&self) -> &str {
        self.inner.decision_id()
    }

    #[must_use]
    pub fn op_id(&self) -> &str {
        self.inner.op_id()
    }

    #[must_use]
    pub fn trace_id(&self) -> &str {
        self.inner.trace_id()
    }

    #[must_use]
    pub fn action_name(&self) -> &str {
        self.inner.action_name()
    }

    #[must_use]
    pub const fn tier(&self) -> AccessTier {
        self.inner.tier()
    }

    #[must_use]
    pub fn policy_sha256(&self) -> &str {
        self.inner.policy_sha256()
    }

    #[must_use]
    pub const fn policy_epoch(&self) -> u64 {
        self.inner.policy_epoch()
    }

    #[must_use]
    pub const fn domain_id(&self) -> u32 {
        self.inner.domain_id()
    }

    #[must_use]
    pub const fn manifest_id(&self) -> u64 {
        self.inner.manifest_id()
    }

    #[must_use]
    pub const fn is_dry_run(&self) -> bool {
        self.inner.is_dry_run()
    }

    #[must_use]
    pub fn issued_utc(&self) -> &str {
        &self.issued_utc
    }

    #[must_use]
    pub const fn expires_at_epoch_sec(&self) -> i64 {
        self.inner.expires_at_epoch_secs()
    }

    #[must_use]
    pub const fn is_expired_at(&self, now_epoch_sec: i64) -> bool {
        self.inner.is_expired_at(now_epoch_sec)
    }

    #[must_use]
    pub fn authorized_targets(&self) -> &[PathBuf] {
        &self.authorized_targets
    }

    #[must_use]
    pub fn target_uris(&self) -> &[String] {
        &self.target_uris
    }

    #[must_use]
    pub fn principal(&self) -> &PrincipalContext {
        self.inner.principal()
    }

    #[must_use]
    pub const fn budget(&self) -> BlastRadiusBudget {
        self.inner.budget()
    }

    #[must_use]
    pub fn args_sha256(&self) -> Option<&str> {
        self.inner.args_sha256()
    }

    #[must_use]
    pub fn precondition_etag(&self) -> Option<&str> {
        self.precondition_etag.as_deref()
    }

    #[must_use]
    pub fn idempotency_key(&self) -> Option<&str> {
        self.idempotency_key.as_deref()
    }

    /// Monotonically attenuate this linear permit for a delegated sub-agent or narrower scope.
    pub fn attenuate(
        self,
        narrow_targets: &[PathBuf],
        narrow_budget: BlastRadiusBudget,
        max_ttl_sec: i64,
        delegate_to: &str,
    ) -> Result<Self> {
        let narrow_uris: Vec<String> = narrow_targets
            .iter()
            .map(|p| path_to_kernel_uri(p))
            .collect();
        let next_inner = self
            .inner
            .attenuate(
                &narrow_uris,
                narrow_budget,
                max_ttl_sec,
                delegate_to,
                &PalClockAdapter,
            )
            .map_err(kernel_error_to_maint_error)?;
        Ok(Self {
            inner: next_inner,
            issued_utc: self.issued_utc,
            authorized_targets: narrow_targets.to_vec(),
            target_uris: self.target_uris,
            precondition_etag: self.precondition_etag,
            idempotency_key: self.idempotency_key,
        })
    }

    /// Validate an individual target inside a batch-scoped linear permit without consuming `self`.
    pub fn verify_target_item(&self, expected_action: &str, target: &Path) -> Result<()> {
        if self.inner.is_dry_run() {
            return Err(MaintError::GovernanceDenied {
                code_num: GovernanceErrorCode::DryRunNotExecutable.as_u16(),
                error_code: strings::ERROR_CODE_GOVERNANCE_DENIED,
                exit_code: GovernanceErrorCode::DryRunNotExecutable.canonical_exit_code(),
                retryable: false,
                detail: format!(
                    "governance permit `{}` is dry-run only and cannot authorize execution on `{}`",
                    self.inner.decision_id(),
                    target.display()
                ),
            });
        }
        if self.inner.action_name() != expected_action {
            return Err(MaintError::GovernanceDenied {
                code_num: GovernanceErrorCode::PermitActionMismatch.as_u16(),
                error_code: strings::ERROR_CODE_GOVERNANCE_DENIED,
                exit_code: GovernanceErrorCode::PermitActionMismatch.canonical_exit_code(),
                retryable: false,
                detail: format!(
                    "governance permit action mismatch: issued for `{}`, attempted `{expected_action}`",
                    self.inner.action_name()
                ),
            });
        }
        if !self.authorized_targets.is_empty()
            && !self
                .authorized_targets
                .iter()
                .any(|allowed| paths_match_normalized(allowed, target))
        {
            return Err(MaintError::GovernanceDenied {
                code_num: GovernanceErrorCode::PermitTargetOutOfScope.as_u16(),
                error_code: strings::ERROR_CODE_GOVERNANCE_DENIED,
                exit_code: GovernanceErrorCode::PermitTargetOutOfScope.canonical_exit_code(),
                retryable: false,
                detail: format!(
                    "governance permit `{}` target `{}` not in authorized_targets",
                    self.inner.decision_id(),
                    target.display()
                ),
            });
        }
        let now = maint_core::platform_ports().clock.now_utc().timestamp();
        if self.inner.is_expired_at(now) {
            return Err(MaintError::GovernanceDenied {
                code_num: GovernanceErrorCode::PermitExpired.as_u16(),
                error_code: strings::ERROR_CODE_GOVERNANCE_DENIED,
                exit_code: GovernanceErrorCode::PermitExpired.canonical_exit_code(),
                retryable: false,
                detail: format!("governance permit `{}` expired", self.inner.decision_id()),
            });
        }
        Ok(())
    }

    /// Consume this linear capability token by value with explicit expected `policy_epoch` and
    /// `domain_id` checks (eliminating self-fed epoch/domain tautologies).
    pub fn consume_for_execution_bound(
        self,
        expected_action: &str,
        expected_args_sha256: Option<&str>,
        expected_target: Option<&Path>,
        expected_policy_epoch: u64,
        expected_domain_id: u32,
    ) -> Result<ConsumedPermitReceipt> {
        let expected_uri = expected_target.map(path_to_kernel_uri);
        let receipt = self
            .inner
            .consume_for_execution_checked(
                expected_action,
                expected_args_sha256,
                expected_uri.as_deref(),
                &PalClockAdapter,
                None,
                expected_policy_epoch,
                expected_domain_id,
            )
            .map_err(kernel_error_to_maint_error)?;
        Ok(ConsumedPermitReceipt {
            decision_id: receipt.decision_id,
            op_id: receipt.op_id,
            action_name: receipt.action_name,
            consumed_utc: now_iso_utc(),
        })
    }

    /// Consume this linear capability token by value with full kernel TOCTOU, dry-run,
    /// target-URI scope, and expiry enforcement.
    pub fn consume_for_execution(
        self,
        expected_action: &str,
        expected_args_sha256: Option<&str>,
        expected_target: Option<&Path>,
    ) -> Result<ConsumedPermitReceipt> {
        let policy_epoch = self.inner.policy_epoch();
        let domain_id = self.inner.domain_id();
        self.consume_for_execution_bound(
            expected_action,
            expected_args_sha256,
            expected_target,
            policy_epoch,
            domain_id,
        )
    }

    /// Consume a `dry_run` plan-only permit without executing side effects.
    pub fn consume_for_dry_run(self, expected_action: &str) -> Result<ConsumedPermitReceipt> {
        let receipt = self
            .inner
            .consume_for_dry_run(expected_action, &PalClockAdapter)
            .map_err(kernel_error_to_maint_error)?;
        Ok(ConsumedPermitReceipt {
            decision_id: receipt.decision_id,
            op_id: receipt.op_id,
            action_name: receipt.action_name,
            consumed_utc: now_iso_utc(),
        })
    }

    /// Consume this linear capability token by value for `expected_action`, rejecting dry-run,
    /// action mismatch, TOCTOU hash mismatch, or expiry.
    pub fn consume_once(self, expected_action: &str) -> Result<ConsumedPermitReceipt> {
        let policy_epoch = self.inner.policy_epoch();
        let domain_id = self.inner.domain_id();
        let first_uri = self.inner.authorized_uris().first().cloned();
        let receipt = self
            .inner
            .consume_for_execution_checked(
                expected_action,
                None,
                first_uri.as_deref(),
                &PalClockAdapter,
                None,
                policy_epoch,
                domain_id,
            )
            .map_err(kernel_error_to_maint_error)?;
        Ok(ConsumedPermitReceipt {
            decision_id: receipt.decision_id,
            op_id: receipt.op_id,
            action_name: receipt.action_name,
            consumed_utc: now_iso_utc(),
        })
    }
}

/// Input authorization request submitted to [`GovernanceKernel`].
#[derive(Debug, Clone)]
pub struct GovernanceRequest<'a> {
    pub op_id: &'a str,
    pub action_name: &'a str,
    pub required_tier: AccessTier,
    pub dry_run: bool,
    pub approve: bool,
    pub target_paths: &'a [PathBuf],
    pub requires_safelist: bool,
    pub requires_delete_tree_guard: bool,
}

/// Pure fail-closed approval predicate delegated directly to [`maint_governance_core::check_mutation_approval_gate`].
#[doc(hidden)]
#[inline]
#[must_use]
pub const fn check_mutation_approval_gate(
    required_tier: AccessTier,
    request_flags: ApprovalFlags,
    session_flags: ApprovalFlags,
) -> bool {
    maint_governance_core::check_mutation_approval_gate(required_tier, request_flags, session_flags)
}
