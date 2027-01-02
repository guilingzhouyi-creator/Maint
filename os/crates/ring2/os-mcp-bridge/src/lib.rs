//! `os-mcp-bridge`: hosted Ring1 MCP bridge with zero authoritative policy/capability
//! state, strict session/negotiation, isolated approval channel, and kernel-port adapters.

#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod adapters;
pub mod approval;
pub use approval::provider;
pub mod router;
pub use approval::session;
pub use approval::supervisor_channel;
pub mod transport;

pub use approval::{ApprovalTemplate, KernelApprovalSink, PortApprovalSink, forward_one_approval};
pub use provider::{
    DomainProvider, ProviderRegistry, RESERVED_DOMAINS, ToolCallOutcome, ToolSpec, split_tool_name,
};
pub use router::KernelMcpBridge;
pub use session::{BRIDGE_VERSION, McpSession, SessionState};
pub use supervisor_channel::HostSupervisorChannel;
pub use transport::{AgentTransport, pump_once};
