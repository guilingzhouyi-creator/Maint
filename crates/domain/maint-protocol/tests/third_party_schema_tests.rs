//! Contract tests for `third_party_extensions` Draft 2020-12 JSON Schema (`Issue #109`).

use maint_protocol::config_schema::third_party_extensions_json_schema;

#[test]
fn third_party_extensions_schema_exposes_companion_supervisor_fields() {
    let schema = third_party_extensions_json_schema();
    assert_eq!(
        schema.get("$schema").and_then(|v| v.as_str()),
        Some("https://json-schema.org/draft/2020-12/schema")
    );
    let comp = &schema["properties"]["third_party_companions"]["items"];
    assert!(
        comp.get("anyOf").is_some(),
        "expected depends_on/network_stack_id anyOf"
    );
    let props = comp.get("properties").and_then(|v| v.as_object());
    assert!(props.is_some());
    if let Some(p) = props {
        for key in [
            "id",
            "enabled",
            "probe_mode",
            "spawn_mode",
            "readiness_ports",
            "readiness_checks",
            "depends_on",
            "network_stack_id",
            "start_command",
            "liveness_checks",
            "isolation",
            "circuit_breaker",
            "watch_reload",
            "startup_grace_sec",
        ] {
            assert!(
                p.contains_key(key),
                "missing companion schema property `{key}`"
            );
        }
        assert_eq!(
            p["probe_mode"]["enum"],
            serde_json::json!(["auto", "listen_socket", "tcp_connect"])
        );
    }
}
