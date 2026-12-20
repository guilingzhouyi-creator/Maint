//! Tool-call routing: kernel reserved-domain adapters vs provider registry (no local
//! capability/policy authority; Ring0 validates every bus request).

use os_abi::Ring0ClientPort;
use os_wire_proto::{JsonValue, ProtoError};

use crate::adapters;
use crate::provider::{ProviderRegistry, ToolCallOutcome, ToolSpec};

#[derive(Clone, Copy)]
enum ReservedDomain {
    Vfs,
    Ns,
    Gov,
    Plumber,
}

#[derive(Clone, Copy)]
struct ReservedAdapterEntry {
    tool_prefix: &'static str,
    resource_authority: &'static str,
    read_tool: &'static str,
    domain: ReservedDomain,
}

const RESERVED_ADAPTERS: &[ReservedAdapterEntry] = &[
    ReservedAdapterEntry {
        tool_prefix: "kern.vfs.",
        resource_authority: "vfs",
        read_tool: "kern.vfs.read",
        domain: ReservedDomain::Vfs,
    },
    ReservedAdapterEntry {
        tool_prefix: "kern.ns.",
        resource_authority: "ns",
        read_tool: "kern.ns.lookup",
        domain: ReservedDomain::Ns,
    },
    ReservedAdapterEntry {
        tool_prefix: "kern.gov.",
        resource_authority: "gov",
        read_tool: "kern.gov.policy_inspect",
        domain: ReservedDomain::Gov,
    },
    ReservedAdapterEntry {
        tool_prefix: "kern.plumber.",
        resource_authority: "plumber",
        read_tool: "kern.plumber.stats",
        domain: ReservedDomain::Plumber,
    },
];

impl ReservedDomain {
    fn tool_specs(self) -> Vec<ToolSpec> {
        match self {
            Self::Vfs => adapters::vfs::tool_specs(),
            Self::Ns => adapters::kern_ns::tool_specs(),
            Self::Gov => adapters::gov_domain::tool_specs(),
            Self::Plumber => adapters::plumber::tool_specs(),
        }
    }

    fn call<P: Ring0ClientPort>(
        self,
        port: &mut P,
        session_badge: u64,
        request_id: u64,
        tool_name: &str,
        arguments: &JsonValue,
    ) -> Result<ToolCallOutcome, ProtoError> {
        match self {
            Self::Vfs => adapters::vfs::call(port, session_badge, request_id, tool_name, arguments),
            Self::Ns => {
                adapters::kern_ns::call(port, session_badge, request_id, tool_name, arguments)
            }
            Self::Gov => {
                adapters::gov_domain::call(port, session_badge, request_id, tool_name, arguments)
            }
            Self::Plumber => {
                adapters::plumber::call(port, session_badge, request_id, tool_name, arguments)
            }
        }
    }
}

/// Route a full `domain.tool` call: reserved `kern.*` domains go to kernel-port adapters,
/// all other domains go to the provider registry with reserved-hijack rejection.
pub fn route_tool_call<P: Ring0ClientPort>(
    registry: &mut ProviderRegistry,
    port: &mut P,
    session_badge: u64,
    request_id: u64,
    full_name: &str,
    arguments: &JsonValue,
) -> Result<ToolCallOutcome, ProtoError> {
    if let Some(entry) = RESERVED_ADAPTERS
        .iter()
        .find(|e| full_name.starts_with(e.tool_prefix))
    {
        return entry
            .domain
            .call(port, session_badge, request_id, full_name, arguments);
    }
    if full_name.starts_with("kern.") {
        return Err(ProtoError::Kernel(
            os_abi::error::KernelErrorCode::UnknownOpcode,
        ));
    }
    registry.route_tool(full_name, arguments)
}

/// All reserved kernel adapter tools with canonical full names.
#[must_use]
pub fn reserved_tools() -> Vec<(String, ToolSpec)> {
    let mut out = Vec::new();
    for entry in RESERVED_ADAPTERS {
        for spec in entry.domain.tool_specs() {
            out.push((spec.name.clone(), spec));
        }
    }
    out
}

/// Resource read routing: reserved `kern.*` resources are forwarded to the kernel bus,
/// ordinary resources go to the provider registry.
pub fn route_resource_read<P: Ring0ClientPort>(
    registry: &mut ProviderRegistry,
    port: &mut P,
    session_badge: u64,
    request_id: u64,
    uri: &str,
) -> Result<JsonValue, ProtoError> {
    if uri.starts_with("kern.") {
        let args = JsonValue::object(vec![("uri", JsonValue::string(uri))]);
        let rest = uri.split("://").nth(1).unwrap_or("");
        let Some(entry) = RESERVED_ADAPTERS
            .iter()
            .find(|e| rest.starts_with(e.resource_authority))
        else {
            return Err(ProtoError::Kernel(
                os_abi::error::KernelErrorCode::UnknownOpcode,
            ));
        };
        let outcome = entry
            .domain
            .call(port, session_badge, request_id, entry.read_tool, &args)?;
        return Ok(JsonValue::object(vec![
            ("uri", JsonValue::string(uri)),
            ("mimeType", JsonValue::string("application/json")),
            ("content", JsonValue::Array(outcome.content)),
        ]));
    }
    registry.route_resource_read(uri)
}
