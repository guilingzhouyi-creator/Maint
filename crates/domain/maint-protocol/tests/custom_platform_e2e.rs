//! End-to-end simulation proving a brand-new custom Rust OS (non-Windows, non-macOS, non-iOS,
//! non-Android, non-Linux) can drive Maint's full OS-agnostic stateless MCP `2026-07-28` stack
//! using ONLY custom `sys://` paths and an in-memory `chan://mcp` [`AgentMessageChannel`]
//! with ZERO sockets, ZERO pipes, ZERO stdio, and ZERO edits to OS-agnostic crates.

use maint_core::pal::{
    DaemonControlPort, EntropyPort, HostPathsPort, PalBackendKind, PlatformIdentity, PlatformPorts,
    default_std_platform_ports, register_platform_ports, validate_open_ipc_endpoint,
};
use maint_core::rules::is_shallow_system_root;
use maint_core::{PathStyle, PathTrieArena};
use maint_protocol::transport::{MemoryAgentChannel, serve_channel_sync};
use maint_protocol::{
    McpBackendEngine, McpToolCallResult, SUPPORTED_MCP_VERSIONS, build_discover_result,
};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

const SIM_CUSTOM_PLATFORM_IDENTITY: PlatformIdentity = PlatformIdentity {
    id: "sim-custom-microkernel",
    family: "custom-platform",
    is_native: true,
    path_style: PathStyle::custom_scheme('/', true),
    exe_suffix: "",
};

struct SimCustomPlatformEntropy;
impl EntropyPort for SimCustomPlatformEntropy {
    fn fill_csprng_bytes(&self, out: &mut [u8]) -> bool {
        for (i, b) in out.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(0x5A);
        }
        true
    }
}

struct SimCustomPlatformPaths;
impl HostPathsPort for SimCustomPlatformPaths {
    fn default_data_dir(&self) -> PathBuf {
        PathBuf::from("sys://state/maint")
    }

    fn protected_system_roots(&self) -> &'static [&'static str] {
        &["sys://kernel", "cap://boot"]
    }
}

struct SimCustomPlatformDaemon;
impl DaemonControlPort for SimCustomPlatformDaemon {
    fn build_daemon_status_payload(&self, main_dir: &Path, out_dir: &Path) -> Value {
        json!({
            "ok": true,
            "platform": SIM_CUSTOM_PLATFORM_IDENTITY.id,
            "mainDir": main_dir.display().to_string(),
            "outDir": out_dir.display().to_string(),
            "daemons": [{ "name": "maint-cap-daemon", "alive": true }]
        })
    }
}

struct SimCustomPlatformMcpBackend;
impl McpBackendEngine for SimCustomPlatformMcpBackend {
    fn discover_result(&mut self) -> Value {
        build_discover_result(
            "Maint-SimCustomPlatform",
            env!("CARGO_PKG_VERSION"),
            json!({
                "tools": { "listChanged": false },
                "resources": { "subscribe": false }
            }),
        )
    }

    fn list_tools(&mut self) -> Value {
        json!([{
            "name": "maint_observe",
            "inputSchema": { "type": "object", "properties": {} },
            "annotations": { "readOnlyHint": true }
        }])
    }

    fn call_tool(&mut self, name: &str, _args: &Value) -> McpToolCallResult {
        Ok((
            json!({
                "tool": name,
                "platform": maint_core::platform_ports().identity.id,
                "family": maint_core::platform_ports().identity.family,
                "daemonStatus": maint_core::platform_ports().daemon_control.build_daemon_status_payload(
                    Path::new("sys://config/maint"),
                    Path::new("sys://state/maint")
                )
            }),
            None,
        ))
    }

    fn list_resources(&mut self) -> Value {
        json!([{ "uri": "maint://runtime/daemons", "name": "daemons", "mimeType": "application/json" }])
    }

    fn list_resource_templates(&mut self) -> Value {
        json!([])
    }

    fn read_resource(&mut self, uri: &str) -> Result<(String, String), (i64, String)> {
        if uri == "maint://runtime/daemons" {
            let v = maint_core::platform_ports()
                .daemon_control
                .build_daemon_status_payload(
                    Path::new("sys://config/maint"),
                    Path::new("sys://state/maint"),
                );
            return Ok(("application/json".to_owned(), v.to_string()));
        }
        Err((-32002, format!("not found: {uri}")))
    }

    fn list_prompts(&mut self) -> Value {
        json!([])
    }

    fn get_prompt(&mut self, name: &str, _args: &Value) -> Result<Value, (i64, String)> {
        Err((-32602, format!("unknown prompt: {name}")))
    }
}

static SIM_ENTROPY: SimCustomPlatformEntropy = SimCustomPlatformEntropy;
static SIM_PATHS: SimCustomPlatformPaths = SimCustomPlatformPaths;
static SIM_DAEMON: SimCustomPlatformDaemon = SimCustomPlatformDaemon;

#[test]
fn custom_non_win_non_posix_rust_os_runs_full_mcp_and_path_guards() {
    let mut ports: PlatformPorts = default_std_platform_ports();
    ports.backend = PalBackendKind::Native(SIM_CUSTOM_PLATFORM_IDENTITY.id);
    ports.identity = SIM_CUSTOM_PLATFORM_IDENTITY;
    ports.entropy = &SIM_ENTROPY;
    ports.host_paths = &SIM_PATHS;
    ports.daemon_control = &SIM_DAEMON;
    register_platform_ports(ports);

    assert!(maint_core::is_native_pal_initialized());
    assert_eq!(
        maint_core::platform_ports().identity.family,
        "custom-platform"
    );

    assert!(is_shallow_system_root(Path::new("sys://kernel")));
    assert!(is_shallow_system_root(Path::new("sys://")));
    assert!(is_shallow_system_root(Path::new("/etc")));
    assert!(!is_shallow_system_root(Path::new("sys://state/maint/logs")));
    assert!(validate_open_ipc_endpoint("chan://maint/telemetry").is_ok());
    assert!(validate_open_ipc_endpoint("ring://maint/bus0").is_ok());
    assert!(validate_open_ipc_endpoint("unix:///run/user/1000/maint.sock").is_ok());
    assert!(validate_open_ipc_endpoint(r"\\.\pipe\MaintTelemetryV1").is_ok());
    assert!(validate_open_ipc_endpoint("evil/unnamespaced").is_err());

    let mut arena = PathTrieArena::with_capacity(4);
    let node = arena.push_path_str(None, "sys://state/maint/governance.jsonl");
    let mut mat = String::new();
    let mut scratch = Vec::new();
    arena.materialize_into_with_style(
        node,
        SIM_CUSTOM_PLATFORM_IDENTITY.path_style,
        &mut mat,
        &mut scratch,
    );
    assert_eq!(mat, "sys://state/maint/governance.jsonl");

    // Drive full stateless MCP 2026-07-28 exchange over zero-socket in-memory `chan://mcp`
    let mut channel = MemoryAgentChannel::new(
        "chan",
        vec![
            json!({"jsonrpc":"2.0","id":1,"method":"server/discover"}),
            json!({"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion": SUPPORTED_MCP_VERSIONS[0]}}),
            json!({
                "jsonrpc":"2.0",
                "id":3,
                "method":"tools/call",
                "params":{
                    "name":"maint_observe",
                    "arguments":{},
                    "_meta":{"io.modelcontextprotocol/protocolVersion": SUPPORTED_MCP_VERSIONS[0]}
                }
            }),
            json!({"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"maint://runtime/daemons"}}),
        ],
    );
    let mut backend = SimCustomPlatformMcpBackend;
    let stop = Arc::new(AtomicBool::new(false));
    let count = serve_channel_sync(&mut channel, &mut backend, &stop).unwrap_or(0);
    assert_eq!(count, 4);

    let responses = channel.into_outbound_payloads();
    assert_eq!(responses.len(), 4);
    assert_eq!(
        responses[0]
            .pointer("/result/supportedVersions/0")
            .and_then(Value::as_str),
        Some("2026-07-28")
    );
    assert_eq!(
        responses[0]
            .pointer("/result/cacheScope")
            .and_then(Value::as_str),
        Some("public")
    );
    assert_eq!(
        responses[0]
            .pointer("/result/platform/id")
            .and_then(Value::as_str),
        Some("sim-custom-microkernel")
    );
    assert_eq!(
        responses[0]
            .pointer("/result/platform/family")
            .and_then(Value::as_str),
        Some("custom-platform")
    );
    assert_eq!(
        responses[0]
            .pointer("/result/platform/schemeAwarePaths")
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        responses[0]
            .pointer("/result/platform/domains/fsOptimization")
            .and_then(Value::as_bool),
        Some(false)
    );
    assert!(matches!(
        maint_core::platform_ports().fs_volume.query_fixed_volumes(),
        maint_core::PortOutcome::Unsupported(_)
    ));
    assert!(matches!(
        maint_core::platform_ports()
            .host_telemetry
            .query_os_memory_quick(),
        maint_core::PortOutcome::Unsupported(_)
    ));
    assert!(matches!(
        maint_core::platform_ports()
            .network_probe
            .query_tcp_listeners(),
        maint_core::PortOutcome::Unsupported(_)
    ));
    // Stateful `initialize` must be rejected with -32601 in stateless MCP 2026-07-28
    assert_eq!(
        responses[1].pointer("/error/code").and_then(Value::as_i64),
        Some(-32601)
    );
    assert_eq!(
        responses[2]
            .pointer("/result/structuredContent/ok")
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        responses[2]
            .pointer("/result/resultType")
            .and_then(Value::as_str),
        Some("complete")
    );
    assert_eq!(
        responses[2]
            .pointer("/result/structuredContent/family")
            .and_then(Value::as_str),
        Some("custom-platform")
    );
    assert!(
        responses[3]
            .pointer("/result/contents/0/text")
            .and_then(Value::as_str)
            .is_some_and(|t| t.contains("maint-cap-daemon"))
    );
}
