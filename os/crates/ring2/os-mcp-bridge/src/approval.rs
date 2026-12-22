//! D7 bridge approval coordinator: kernel approval events -> supervisor channel -> kernel
//! approval endpoint (never auto-approves; disconnected channel fails closed).

use os_abi::Ring0ClientPort;
use os_abi::bus_payload::ElicitationRespondPayload;
use os_abi::constants::{
    BUS_FLAG_APPROVAL_CHANNEL, BUS_OP_ELICITATION_RESPOND, SVC_APPROVAL_DECISION_APPROVE,
    SVC_APPROVAL_DECISION_DENY,
};
use os_abi::error::KernelErrorCode;
use os_abi::native_bus::approval_action_sha256;
use os_wire_proto::{
    ApprovalDecision, ApprovalDecisionKind, ApprovalRequest, ApprovalTransport, McpBusRequestMeta,
    ProtoError, encode_mcp_bus_request, invoke_mcp_bus,
};

/// Kernel-side approval channel sink (separate credential path from the agent bus).
pub trait KernelApprovalSink {
    /// Poll the next pending kernel approval id (`None` when no approval event is queued).
    fn poll_pending_approval(&mut self) -> Result<Option<u64>, ProtoError>;
    /// Forward a supervisor decision bound to its full kernel approval template (`184 B` ABI).
    fn submit_approval_decision(
        &mut self,
        template: &ApprovalTemplate,
        decision: &ApprovalDecision,
    ) -> Result<(), ProtoError>;
}

/// Adapter implementing [`KernelApprovalSink`] over a dedicated `Ring0ClientPort`.
pub struct PortApprovalSink<P: Ring0ClientPort> {
    port: P,
    approval_session_badge: u64,
}

impl<P: Ring0ClientPort> PortApprovalSink<P> {
    #[must_use]
    pub const fn new(port: P, approval_session_badge: u64) -> Self {
        Self {
            port,
            approval_session_badge,
        }
    }

    #[must_use]
    pub const fn port(&self) -> &P {
        &self.port
    }

    pub fn port_mut(&mut self) -> &mut P {
        &mut self.port
    }
}

/// Decode a kernel approval event frame (`[kind=1, _pad=0, ..., approval_id_u64]`).
#[must_use]
pub fn decode_pending_approval_id(frame: &[u8]) -> Option<u64> {
    if frame.len() >= 16 && frame[0] == 1 && frame[1] == 0 {
        let mut bufs = [0u8; 8];
        bufs.copy_from_slice(&frame[8..16]);
        let approval_id = u64::from_le_bytes(bufs);
        if approval_id != 0 {
            return Some(approval_id);
        }
    }
    None
}

/// Poll a dedicated approver channel closure until an approval request id or empty queue appears.
pub fn poll_approver_channel(
    mut poll_fn: impl FnMut(&mut [u8]) -> Result<Option<usize>, KernelErrorCode>,
) -> Result<Option<u64>, ProtoError> {
    let mut frame = [0u8; 128];
    loop {
        match poll_fn(&mut frame) {
            Ok(None) | Err(KernelErrorCode::ResourceNotFound) => return Ok(None),
            Ok(Some(len)) => {
                if let Some(slice) = frame.get(..len)
                    && let Some(approval_id) = decode_pending_approval_id(slice)
                {
                    return Ok(Some(approval_id));
                }
            }
            Err(err) => return Err(ProtoError::Transport(err)),
        }
    }
}

impl<P: Ring0ClientPort> KernelApprovalSink for PortApprovalSink<P> {
    fn poll_pending_approval(&mut self) -> Result<Option<u64>, ProtoError> {
        if self.approval_session_badge == 0 {
            return Err(ProtoError::NotInitialized);
        }
        poll_approver_channel(|frame| self.port.poll_event(frame))
    }

    fn submit_approval_decision(
        &mut self,
        template: &ApprovalTemplate,
        decision: &ApprovalDecision,
    ) -> Result<(), ProtoError> {
        decision.validate()?;
        if self.approval_session_badge == 0 {
            return Err(ProtoError::NotInitialized);
        }
        let decision_byte = match decision.decision {
            ApprovalDecisionKind::Deny => SVC_APPROVAL_DECISION_DENY,
            ApprovalDecisionKind::Approve => SVC_APPROVAL_DECISION_APPROVE,
            ApprovalDecisionKind::Cancel => {
                return Err(ProtoError::InvalidParams(
                    "cancel must use dedicated cancellation path, not elicitation respond",
                ));
            }
        };
        let elicit = ElicitationRespondPayload {
            approval_id: decision.approval_id,
            policy_epoch: template.policy_epoch,
            session_badge: template.session_badge,
            decision: decision_byte,
            reserved0: [0; 7],
            bound_action_sha256: approval_action_sha256(
                template.domain_id,
                u32::from(template.manifest_id),
            ),
            bound_uri_sha256: template.uri_sha256,
            bound_args_sha256: template.args_sha256,
            bound_profile_sha256: template.profile_sha256,
            nonce: template.nonce,
            crc32c: 0,
            reserved1: 0,
        };
        let payload = elicit.to_le_bytes();
        let meta = McpBusRequestMeta {
            opcode: BUS_OP_ELICITATION_RESPOND,
            flags: BUS_FLAG_APPROVAL_CHANNEL,
            schema_id: 0,
            domain_id: template.domain_id.max(1),
            session_badge: self.approval_session_badge,
            request_id: decision.approval_id,
            policy_epoch: template.policy_epoch,
            budget_epoch: 0,
        };
        let frame = encode_mcp_bus_request(&meta, &payload, &[])?;
        let reply = invoke_mcp_bus(&mut self.port, &frame)?;
        if reply.is_ok() {
            Ok(())
        } else {
            Err(ProtoError::Kernel(reply.kernel_error()))
        }
    }
}

/// Template used to describe a pending approval to the supervisor channel.
#[derive(Debug, Clone)]
pub struct ApprovalTemplate {
    pub approval_id: u64,
    pub session_badge: u64,
    pub domain_id: u16,
    pub manifest_id: u16,
    pub tool_name: String,
    pub target_uri: String,
    pub principal_id_hash: [u8; 32],
    pub args_sha256: [u8; 32],
    pub uri_sha256: [u8; 32],
    pub profile_sha256: [u8; 32],
    pub policy_epoch: u64,
    pub budget_ctx_id: u32,
    pub budget_ctx_gen: u32,
    pub issued_tick: u64,
    pub expires_tick: u64,
    pub nonce: [u8; 16],
}

impl ApprovalTemplate {
    #[must_use]
    pub fn to_request(&self) -> ApprovalRequest {
        ApprovalRequest {
            approval_id: self.approval_id,
            session_badge: self.session_badge,
            domain_id: self.domain_id,
            manifest_id: self.manifest_id,
            tool_name: self.tool_name.clone(),
            target_uri: self.target_uri.clone(),
            principal_id_hash: self.principal_id_hash,
            args_sha256: self.args_sha256,
            uri_sha256: self.uri_sha256,
            policy_epoch: self.policy_epoch,
            budget_ctx_id: self.budget_ctx_id,
            budget_ctx_gen: self.budget_ctx_gen,
            issued_tick: self.issued_tick,
            expires_tick: self.expires_tick,
            nonce: self.nonce,
        }
    }
}

/// Forward one pending approval to the supervisor and route a decision back to the kernel.
/// Returns `Ok(true)` when a decision was forwarded, `Ok(false)` when supervisor has not
/// decided yet, and fails closed when the approval channel is disconnected.
pub fn forward_one_approval<S: KernelApprovalSink, A: ApprovalTransport>(
    sink: &mut S,
    supervisor: &mut A,
    template: &ApprovalTemplate,
) -> Result<bool, ProtoError> {
    if !supervisor.is_connected() {
        return Err(ProtoError::NotInitialized);
    }
    // Ensure the kernel actually has a pending approval before asking the human.
    let Some(pending_id) = sink.poll_pending_approval()? else {
        return Ok(false);
    };
    if pending_id != template.approval_id {
        return Err(ProtoError::ApprovalMalformed("approval id mismatch"));
    }
    let request = template.to_request();
    supervisor.send_request(&request)?;
    match supervisor.poll_decision()? {
        Some(decision) => {
            if decision.approval_id != template.approval_id {
                return Err(ProtoError::ApprovalMalformed("decision id mismatch"));
            }
            sink.submit_approval_decision(template, &decision)?;
            Ok(true)
        }
        None => Ok(false),
    }
}
