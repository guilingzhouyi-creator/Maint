use maint_core::{
    ExecutionContext, HostTelemetryPort, PortOutcome,
    config::TelemetryDigestCfg,
    probes::{PhysicalMemory, Probe},
};
use serde_json::json;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
static CALLS: AtomicUsize = AtomicUsize::new(0);
struct Fixture;
impl HostTelemetryPort for Fixture {
    fn physical_memory(&self) -> PortOutcome<PhysicalMemory> {
        CALLS.fetch_add(1, Ordering::SeqCst);
        PortOutcome::Ok(PhysicalMemory {
            total_bytes: 9_007_199_254_740_993,
            available_bytes: 0,
        })
    }
    fn query_uptime_secs(&self) -> PortOutcome<u64> {
        PortOutcome::Err(std::io::Error::other("private host detail").into())
    }
}
#[test]
fn bus_honors_preflight_cancellation_and_exact_values() {
    let temp = tempfile::tempdir();
    assert!(temp.is_ok());
    let Ok(d) = temp else { return };
    let mut ports = maint_core::pal::default_std_platform_ports();
    ports.host_telemetry = &Fixture;
    maint_core::pal::register_platform_ports(ports);
    let cfg = TelemetryDigestCfg {
        enabled: true,
        ..Default::default()
    };
    let http = |method: &str, mut params: serde_json::Value| {
        params["_meta"] = json!({"io.modelcontextprotocol/protocolVersion":"2026-07-28"});
        let req = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
        maint_bus::dispatch_open_bus_mcp_in_dirs(
            d.path().into(),
            d.path().into(),
            &cfg,
            &req,
            Arc::new(AtomicBool::new(false)),
        )
        .1
    };
    let capabilities = http(
        "tools/call",
        json!({"name":"maint_observe","arguments":{"action":"capabilities"}}),
    );
    let active = &capabilities["result"]["structuredContent"];
    assert_eq!(active["transport"], "http", "{capabilities}");
    assert_eq!(active["samplingConfig"], false);
    assert_eq!(active["workflow"], false);
    assert_eq!(active["tasks"], false);
    assert!(active.get("sampling").is_none());
    let denied = http(
        "tools/list",
        json!({"cluster":"observe","action":"workflow"}),
    );
    assert_eq!(denied["error"]["code"], -32602);
    let rejected = http(
        "tools/call",
        json!({"name":"maint_observe","arguments":{"action":"workflow","steps":[{"op":"capabilities"}]}}),
    );
    assert_eq!(rejected["error"]["code"], -32602);
    let schema = http(
        "tools/list",
        json!({"cluster":"observe","action":"collect"}),
    );
    assert_eq!(
        schema["result"]["tools"][0]["inputSchema"]["properties"]["action"]["const"], "collect",
        "{schema}"
    );
    let tool = &schema["result"]["tools"][0];
    assert_eq!(tool["_meta"]["minProfile"], "standard");
    assert!(tool.get("execution").is_none());
    let args =
        |probes| json!({"name":"maint_observe","arguments":{"action":"collect","probes":probes}});
    assert_eq!(
        http("tools/call", args(json!(["memory", "config.patch"])))["error"]["code"],
        -32602
    );
    let mut ctx = ExecutionContext::batch_readonly(None, None);
    ctx.cancel.store(true, Ordering::Release);
    let collect = maint_observe::facade::collect::collect;
    assert!(collect(&[Probe::Memory], d.path(), d.path(), &ctx, true).is_err());
    assert_eq!(CALLS.load(Ordering::SeqCst), 0);
    let reply = http("tools/call", args(json!(["memory", "uptime"])));
    let data = &reply["result"]["structuredContent"];
    assert_eq!(
        data["results"][0]["data"]["totalBytes"], "9007199254740993",
        "{reply}"
    );
    assert_eq!(data["results"][0]["data"]["availableBytes"], "0");
    assert_eq!(data["results"][1]["status"], "unavailable");
    assert!(!reply.to_string().contains("private host detail"));
    assert_eq!(CALLS.load(Ordering::SeqCst), 1);
    ctx.cancel.store(false, Ordering::Release);
    ctx.exposure.telemetry_enabled = false;
    let disabled = collect(&[Probe::Digest], d.path(), d.path(), &ctx, true).unwrap_or_default();
    assert_eq!(disabled["results"][0]["status"], "disabled");
}
