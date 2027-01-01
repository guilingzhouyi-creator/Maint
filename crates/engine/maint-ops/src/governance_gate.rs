//! Centralized GovernanceKernel PEP/PDP enforcement gate for all mutating `maint-ops` control-plane actions.
//!
//! Ensures every config write, deployment, UAC batch, task schedule mutation, companion action,
//! network stack write, and MCP overlay update mints AND consumes a linear `GovernancePermit`
//! (recording a tamper-evident SHA-256 + RFC 6962 receipt in `governance-decisions.jsonl`).

use maint_core::config::Policy;
use maint_core::error::Result;
use maint_core::{AccessTier, ExecutionContext, ExposurePolicy, resolve_out_dir_from_home};
use maint_governance::{ConsumedPermitReceipt, GovernanceKernel, GovernanceRequest};
use std::path::{Path, PathBuf};

/// Explicit parameter bundle for [`authorize_ops_mutation_req`] and [`authorize_ops_mutation_with_policy_req`].
pub struct OpsMutationGateReq<'a, 'b> {
    pub ctx: Option<&'a ExecutionContext<'b>>,
    pub action_name: &'a str,
    pub required_tier: AccessTier,
    pub approve: bool,
    pub target_paths: &'a [PathBuf],
    pub requires_safelist: bool,
}

/// Authorize and consume a linear governance permit using the host's live [`Policy`].
pub fn authorize_ops_mutation_req(
    main_dir: &Path,
    out_dir_opt: Option<&Path>,
    req: OpsMutationGateReq<'_, '_>,
) -> Result<ConsumedPermitReceipt> {
    let policy = maint_core::pool::global_policy_pool()
        .snapshot_for(main_dir)
        .map(|snapshot| snapshot.policy)
        .unwrap_or_else(|_| std::sync::Arc::new(Policy::default()));
    let resolved_out = out_dir_opt
        .map(Path::to_path_buf)
        .unwrap_or_else(|| resolve_out_dir_from_home(main_dir, None));
    authorize_ops_mutation_with_policy_req(&policy, Some(&resolved_out), req)
}

/// Authorize and consume a linear governance permit against an explicit [`Policy`] instance.
pub fn authorize_ops_mutation_with_policy_req(
    policy: &Policy,
    out_dir: Option<&Path>,
    req: OpsMutationGateReq<'_, '_>,
) -> Result<ConsumedPermitReceipt> {
    let op_id = maint_core::new_op_id(maint_core::strings::OP_PREFIX_OPS);
    let target_uris: Vec<String> = req
        .target_paths
        .iter()
        .map(|target_path| {
            format!(
                "{}{}",
                maint_core::strings::GOV_URI_SCHEME_PATH,
                target_path.display()
            )
        })
        .collect();
    let principal_kind = if req.ctx.is_some() {
        maint_governance::PrincipalKind::AiAgentMcp
    } else {
        maint_governance::PrincipalKind::HumanCli
    };
    let ocap_meta = maint_governance::OcapAuthorizationMeta {
        principal: maint_governance::PrincipalContext {
            principal_id: maint_core::strings::PRINCIPAL_MAINT_OPS.to_owned(),
            kind: principal_kind,
            ..Default::default()
        },
        target_uris: &target_uris,
        ..Default::default()
    };
    let gov_request = GovernanceRequest {
        op_id: &op_id,
        action_name: req.action_name,
        required_tier: req.required_tier,
        dry_run: false,
        approve: req.approve,
        target_paths: req.target_paths,
        requires_safelist: req.requires_safelist,
        requires_delete_tree_guard: false,
    };
    let fallback_out = if out_dir.is_none() {
        let resolved = policy.resolved_output_dir();
        (!resolved.as_os_str().is_empty()).then_some(resolved)
    } else {
        None
    };
    let ledger_path = out_dir
        .or(fallback_out.as_deref())
        .map(maint_governance::governance_decisions_path);
    let permit = if let Some(exec_ctx) = req.ctx {
        GovernanceKernel::authorize_with_runtime(
            exec_ctx,
            policy,
            ledger_path.as_deref(),
            &gov_request,
            &ocap_meta,
            &policy.governance_runtime,
        )?
    } else {
        let trace_ctx = maint_core::current_trace_context();
        let entered = ExecutionContext::enter(
            trace_ctx.trace_id.as_deref(),
            Some(op_id.as_str()),
            None,
            ExposurePolicy {
                tier: req.required_tier,
                dry_run: false,
                approve: req.approve,
                ..Default::default()
            },
            None,
        );
        GovernanceKernel::authorize_with_runtime(
            &entered,
            policy,
            ledger_path.as_deref(),
            &gov_request,
            &ocap_meta,
            &policy.governance_runtime,
        )?
    };
    permit.consume_once(req.action_name)
}
