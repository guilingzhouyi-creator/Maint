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

// ── Consolidated Submodule: `session` ─────────────────────────────────────
/// Strict MCP session state machine and capability negotiation (no unsupported capability lies).
pub mod session {
    use os_wire_proto::{
        ClientCapabilities, InitializeParams, JsonValue, MCP_SERVER_NAME, ProtoError,
        negotiate_protocol_version, parse_initialize_params,
    };

    pub const BRIDGE_VERSION: &str = "1.0.0";

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SessionState {
        Uninitialized,
        Initializing,
        Ready,
        ShuttingDown,
    }

    /// MCP session lifecycle and negotiated capabilities.
    #[derive(Debug, Clone)]
    pub struct McpSession {
        state: SessionState,
        protocol_version: Option<String>,
        client_capabilities: Option<ClientCapabilities>,
        client_info: Option<(String, String)>,
        approval_channel_connected: bool,
        elicitation_advertised: bool,
        log_level: &'static str,
    }

    impl Default for McpSession {
        fn default() -> Self {
            Self::new()
        }
    }

    impl McpSession {
        #[must_use]
        pub fn new() -> Self {
            Self {
                state: SessionState::Uninitialized,
                protocol_version: None,
                client_capabilities: None,
                client_info: None,
                approval_channel_connected: false,
                elicitation_advertised: false,
                log_level: "info",
            }
        }

        #[must_use]
        pub const fn state(&self) -> SessionState {
            self.state
        }

        #[must_use]
        pub fn protocol_version(&self) -> Option<&str> {
            self.protocol_version.as_deref()
        }

        #[must_use]
        pub fn client_capabilities(&self) -> Option<&ClientCapabilities> {
            self.client_capabilities.as_ref()
        }

        #[must_use]
        pub const fn elicitation_advertised(&self) -> bool {
            self.elicitation_advertised
        }

        #[must_use]
        pub const fn log_level(&self) -> &'static str {
            self.log_level
        }

        pub fn set_log_level(&mut self, level: &'static str) {
            self.log_level = level;
        }

        #[must_use]
        pub const fn approval_channel_connected(&self) -> bool {
            self.approval_channel_connected
        }

        /// Handle `initialize`: only valid once from `Uninitialized`; negotiates protocol and
        /// advertises `elicitation` ONLY when a real approval channel is connected AND the
        /// client declared elicitation support.
        pub fn handle_initialize(
            &mut self,
            params: Option<&JsonValue>,
            approval_channel_connected: bool,
        ) -> Result<JsonValue, ProtoError> {
            if self.state != SessionState::Uninitialized {
                return Err(ProtoError::InvalidJsonRpc(
                    "already initialized or shutting down",
                ));
            }
            let parsed: InitializeParams = parse_initialize_params(params)?;
            let negotiated = negotiate_protocol_version(&parsed.protocol_version)?;
            let advertise_elicitation =
                approval_channel_connected && parsed.capabilities.elicitation;
            self.state = SessionState::Initializing;
            self.protocol_version = Some(negotiated.to_owned());
            self.approval_channel_connected = approval_channel_connected;
            self.elicitation_advertised = advertise_elicitation;
            self.client_info = Some((parsed.client_name, parsed.client_version));
            self.client_capabilities = Some(parsed.capabilities);

            let mut caps_entries: Vec<(&str, JsonValue)> = vec![
                ("tools", JsonValue::object(Vec::new())),
                ("resources", JsonValue::object(Vec::new())),
                ("logging", JsonValue::object(Vec::new())),
            ];
            if advertise_elicitation {
                caps_entries.push(("elicitation", JsonValue::object(Vec::new())));
            }
            Ok(JsonValue::object(vec![
                ("protocolVersion", JsonValue::string(negotiated)),
                (
                    "capabilities",
                    JsonValue::Object(
                        caps_entries
                            .into_iter()
                            .map(|(k, v)| (k.to_owned(), v))
                            .collect(),
                    ),
                ),
                (
                    "serverInfo",
                    JsonValue::object(vec![
                        ("name", JsonValue::string(MCP_SERVER_NAME)),
                        ("version", JsonValue::string(BRIDGE_VERSION)),
                    ]),
                ),
            ]))
        }

        /// Handle `notifications/initialized`: completes handshake.
        pub fn handle_initialized(&mut self) -> Result<(), ProtoError> {
            if self.state == SessionState::Initializing {
                self.state = SessionState::Ready;
                Ok(())
            } else if self.state == SessionState::Ready {
                Ok(())
            } else {
                Err(ProtoError::NotInitialized)
            }
        }

        pub fn require_ready(&self) -> Result<(), ProtoError> {
            if self.state == SessionState::Ready {
                Ok(())
            } else {
                Err(ProtoError::NotInitialized)
            }
        }

        pub fn require_pingable(&self) -> Result<(), ProtoError> {
            if self.state == SessionState::Uninitialized || self.state == SessionState::ShuttingDown
            {
                Err(ProtoError::NotInitialized)
            } else {
                Ok(())
            }
        }

        pub fn shutdown(&mut self) {
            self.state = SessionState::ShuttingDown;
        }

        /// Refresh whether the approval channel is actually connected before advertising elicitation.
        pub fn sync_approval_connection(&mut self, connected: bool) {
            self.approval_channel_connected = connected;
            let client_supports = self
                .client_capabilities
                .as_ref()
                .map(|c| c.elicitation)
                .unwrap_or(false);
            self.elicitation_advertised = connected && client_supports;
        }
    }
}

// ── Consolidated Submodule: `provider` ─────────────────────────────────────
/// Domain provider registry: conflict rejection, reserved-domain hijack protection.
pub mod provider {
    use std::collections::BTreeMap;

    use os_wire_proto::{JsonValue, ProtoError};

    /// Reserved kernel domain names that untrusted providers may never register.
    pub const RESERVED_DOMAINS: [&str; 5] =
        ["kern", "kern.gov", "kern.ns", "kern.vfs", "kern.plumber"];

    /// One tool exposed by a domain provider.
    #[derive(Debug, Clone, PartialEq)]
    pub struct ToolSpec {
        pub name: String,
        pub description: String,
        pub input_schema: JsonValue,
    }

    /// Tool invocation outcome translated into MCP `CallToolResult` content.
    #[derive(Debug, Clone, PartialEq)]
    pub struct ToolCallOutcome {
        pub content: Vec<JsonValue>,
        pub is_error: bool,
    }

    impl ToolCallOutcome {
        #[must_use]
        pub fn text(text: impl Into<String>) -> Self {
            Self {
                content: vec![JsonValue::object(vec![
                    ("type", JsonValue::string("text")),
                    ("text", JsonValue::string(text)),
                ])],
                is_error: false,
            }
        }
    }

    /// Domain provider contract implemented by adapters / plugins.
    pub trait DomainProvider: Send {
        fn domain_name(&self) -> &str;
        fn is_reserved(&self) -> bool {
            false
        }
        fn list_tools(&self) -> Vec<ToolSpec>;
        fn call_tool(
            &mut self,
            name: &str,
            arguments: &JsonValue,
        ) -> Result<ToolCallOutcome, ProtoError>;
        fn read_resource(&mut self, _uri: &str) -> Result<JsonValue, ProtoError> {
            Err(ProtoError::InvalidParams("resource not found"))
        }
    }

    /// Deterministic provider registry (no duplicate domains, reserved protection).
    #[derive(Default)]
    pub struct ProviderRegistry {
        providers: BTreeMap<String, Box<dyn DomainProvider>>,
    }

    impl ProviderRegistry {
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        /// Register an ordinary provider: duplicate domain or reserved-domain claim fails closed.
        pub fn register(&mut self, provider: Box<dyn DomainProvider>) -> Result<(), ProtoError> {
            let domain = provider.domain_name();
            if domain.is_empty() || domain.len() > 64 || RESERVED_DOMAINS.contains(&domain) {
                return Err(ProtoError::InvalidParams(
                    "reserved or invalid provider domain",
                ));
            }
            if provider.is_reserved() {
                return Err(ProtoError::InvalidParams(
                    "reserved provider requires trusted path",
                ));
            }
            if self.providers.contains_key(domain) {
                return Err(ProtoError::InvalidParams("duplicate provider domain"));
            }
            self.providers.insert(domain.to_owned(), provider);
            Ok(())
        }

        /// Register a kernel-trusted adapter provider for a reserved domain (dedup enforced).
        pub fn register_trusted(
            &mut self,
            provider: Box<dyn DomainProvider>,
        ) -> Result<(), ProtoError> {
            let domain = provider.domain_name();
            if domain.is_empty() || domain.len() > 64 {
                return Err(ProtoError::InvalidParams("invalid provider domain"));
            }
            if !provider.is_reserved() && !RESERVED_DOMAINS.contains(&domain) {
                return Err(ProtoError::InvalidParams(
                    "trusted registration must be kernel domain",
                ));
            }
            if self.providers.contains_key(domain) {
                return Err(ProtoError::InvalidParams("duplicate provider domain"));
            }
            self.providers.insert(domain.to_owned(), provider);
            Ok(())
        }

        #[must_use]
        pub fn contains(&self, domain: &str) -> bool {
            self.providers.contains_key(domain)
        }

        #[must_use]
        pub fn domains(&self) -> Vec<&str> {
            self.providers.keys().map(String::as_str).collect()
        }

        /// Enumerate all tools with canonical `domain.tool` names.
        #[must_use]
        pub fn list_tools_all(&self) -> Vec<(String, ToolSpec)> {
            let mut out = Vec::new();
            for (domain, provider) in &self.providers {
                for tool in provider.list_tools() {
                    let full = format!("{domain}.{}", tool.name);
                    out.push((full, tool));
                }
            }
            out
        }

        /// Route `domain.tool` to the registered provider (missing domain -> `UnknownOpcode`).
        pub fn route_tool(
            &mut self,
            full_name: &str,
            arguments: &JsonValue,
        ) -> Result<ToolCallOutcome, ProtoError> {
            let (domain, tool) = split_tool_name(full_name)
                .ok_or(ProtoError::InvalidParams("tool name must be domain.tool"))?;
            if RESERVED_DOMAINS.contains(&domain) {
                return Err(ProtoError::InvalidParams(
                    "reserved domain routed via kernel path",
                ));
            }
            let Some(provider) = self.providers.get_mut(domain) else {
                return Err(ProtoError::Kernel(
                    os_abi::error::KernelErrorCode::UnknownOpcode,
                ));
            };
            provider.call_tool(tool, arguments)
        }

        /// Route a resource read to the provider owning the leading domain label.
        pub fn route_resource_read(&mut self, uri: &str) -> Result<JsonValue, ProtoError> {
            let scheme_host = uri
                .split("://")
                .nth(1)
                .unwrap_or(uri)
                .split('/')
                .next()
                .unwrap_or("");
            let domain = scheme_host.split('.').next().unwrap_or(scheme_host);
            let Some(provider) = self.providers.get_mut(domain) else {
                return Err(ProtoError::InvalidParams("unknown resource domain"));
            };
            provider.read_resource(uri)
        }
    }

    /// Split canonical `domain.tool` names (first `.` separator only).
    pub fn split_tool_name(full_name: &str) -> Option<(&str, &str)> {
        let (domain, tool) = full_name.split_once('.')?;
        if domain.is_empty() || tool.is_empty() || domain.len() > 64 || tool.len() > 128 {
            return None;
        }
        Some((domain, tool))
    }
}

// ── Consolidated Submodule: `supervisor_channel` ─────────────────────────────────────
/// Host supervisor channel + isolated in-memory approval transport (D7 agent separation).
pub mod supervisor_channel {
    use std::collections::VecDeque;

    use os_wire_proto::{ApprovalDecision, ApprovalRequest, ApprovalTransport, ProtoError};

    /// Supervisor-side approval channel. Requests submitted by the bridge land in
    /// `pending_for_supervisor`; supervisor decisions arrive via `submit_decision` and are
    /// returned to the bridge by [`ApprovalTransport::poll_decision`].
    ///
    /// This channel is deliberately distinct from the agent transport and can only be created
    /// with an explicit approval endpoint badge; the agent router never holds it.
    #[derive(Debug, Default)]
    pub struct HostSupervisorChannel {
        connected: bool,
        approval_endpoint_badge: u64,
        pending_for_supervisor: VecDeque<ApprovalRequest>,
        supervisor_decisions: VecDeque<ApprovalDecision>,
        outbound_decisions: VecDeque<ApprovalDecision>,
        max_queue: usize,
    }

    impl HostSupervisorChannel {
        /// Construct a channel bound to a dedicated non-zero approval endpoint badge.
        #[must_use]
        pub fn new(approval_endpoint_badge: u64) -> Self {
            Self {
                connected: approval_endpoint_badge != 0,
                approval_endpoint_badge,
                pending_for_supervisor: VecDeque::new(),
                supervisor_decisions: VecDeque::new(),
                outbound_decisions: VecDeque::new(),
                max_queue: 64,
            }
        }

        /// Simulate link loss (elicitation must no longer be advertised / decisions refused).
        pub fn set_connected(&mut self, connected: bool) {
            self.connected = connected;
        }

        #[must_use]
        pub const fn approval_endpoint_badge(&self) -> u64 {
            self.approval_endpoint_badge
        }

        /// Supervisor UI consumes the next pending approval request.
        pub fn next_pending_request(&mut self) -> Option<ApprovalRequest> {
            self.pending_for_supervisor.pop_front()
        }

        /// Supervisor UI submits a decision on the approval channel (requires live channel +
        /// matching approver badge; agent callers cannot reach this method).
        pub fn submit_decision(&mut self, decision: ApprovalDecision) -> Result<(), ProtoError> {
            decision.validate()?;
            if !self.connected || self.approval_endpoint_badge == 0 {
                return Err(ProtoError::NotInitialized);
            }
            if decision.approver_badge != self.approval_endpoint_badge {
                return Err(ProtoError::ApprovalMalformed("approver badge mismatch"));
            }
            if self.supervisor_decisions.len() >= self.max_queue {
                return Err(ProtoError::NotInitialized);
            }
            self.supervisor_decisions.push_back(decision);
            Ok(())
        }

        /// Drain decisions forwarded by the bridge to the kernel approval endpoint.
        pub fn take_outbound_decisions(&mut self) -> Vec<ApprovalDecision> {
            self.outbound_decisions.drain(..).collect()
        }

        #[must_use]
        pub fn pending_request_count(&self) -> usize {
            self.pending_for_supervisor.len()
        }
    }

    impl ApprovalTransport for HostSupervisorChannel {
        fn is_connected(&self) -> bool {
            self.connected && self.approval_endpoint_badge != 0
        }

        fn send_request(&mut self, request: &ApprovalRequest) -> Result<(), ProtoError> {
            request.validate()?;
            if !self.is_connected() {
                return Err(ProtoError::NotInitialized);
            }
            if self.pending_for_supervisor.len() >= self.max_queue {
                return Err(ProtoError::NotInitialized);
            }
            self.pending_for_supervisor.push_back(request.clone());
            Ok(())
        }

        fn poll_decision(&mut self) -> Result<Option<ApprovalDecision>, ProtoError> {
            Ok(self.supervisor_decisions.pop_front())
        }

        fn send_decision(&mut self, decision: &ApprovalDecision) -> Result<(), ProtoError> {
            decision.validate()?;
            if !self.is_connected() {
                return Err(ProtoError::NotInitialized);
            }
            if self.outbound_decisions.len() >= self.max_queue {
                return Err(ProtoError::NotInitialized);
            }
            self.outbound_decisions.push_back(decision.clone());
            Ok(())
        }
    }
}
