//! Migrated external unit/contract tests for `maint-protocol` (zero `#[cfg(test)]` in `src/`).

mod governance_ir {
    use maint_protocol::governance_ir::*;

    #[test]
    fn declarative_rule_binding_validates_known_and_rejects_unknown_op_id() {
        let good = DeclarativeConstraintRule {
            id: "audit.quarantine.size".to_owned(),
            metric_key: "quarantine.total_mb".to_owned(),
            op: CompareOp::Lte,
            warn_threshold: Some(1024.0),
            fail_threshold: 2048.0,
            severity: "medium".to_owned(),
            action_tier: "reversible_local".to_owned(),
            remediation_op_id: Some("remediate.purge_quarantine".to_owned()),
            description: "Keep quarantine footprint bounded".to_owned(),
        };
        assert!(validate_declarative_rule_bindings(std::slice::from_ref(&good)).is_empty());

        let mut bad = good;
        bad.remediation_op_id = Some("remediate.does_not_exist".to_owned());
        let errs = validate_declarative_rule_bindings(&[bad]);
        assert_eq!(errs.len(), 1);
        assert!(errs[0].contains("does_not_exist"));
    }
}

mod tests {
    use maint_protocol::*;

    #[test]
    fn fuzz_seed_regression_smoke() {
        let seeds = [
            "",
            "maint://reports/audit-latest.json",
            "maint://../../../etc/passwd",
            "2026-07-28",
            "invalid-version\0\r\n",
            r#"{"action":"audit","scope":"Quick"}"#,
            r#"{"action":"plan","target":"clean","dryRun":true}"#,
            r#"[1,2,3,4,5]"#,
        ];
        for seed in seeds {
            let _ = parse_maint_resource_uri(seed);
            let _ = negotiate_mcp_protocol_version(seed);
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(seed) {
                let act = val
                    .get("action")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let _ = validate_clustered_action_args("maint_observe", act, &val);
                let _ = validate_clustered_action_args("maint_remediate", act, &val);
                let _ = paginate_mcp_array(val, Some(seed), 16);
            }
        }
    }
}

mod mcp_contract_dispatch {
    use maint_protocol::mcp_contract::*;
    use serde_json::{Value, json};

    #[test]
    fn mcp_catalog_covers_all_6_cluster_tools() {
        assert_eq!(MCP_TOOL_CATALOG.len(), 6);
        let mut seen = std::collections::BTreeSet::new();
        for c in ALL_MCP_CLUSTERS {
            assert_eq!(
                MCP_TOOL_CATALOG.iter().filter(|e| e.cluster == c).count(),
                1,
                "cluster `{}` must map to 1 canonical tool",
                c.as_str()
            );
        }
        for e in MCP_TOOL_CATALOG {
            assert!(seen.insert(e.name), "duplicate tool in SSOT: {}", e.name);
            let schema = canonical_tool_output_schema(e.name);
            assert!(
                schema
                    .get("properties")
                    .and_then(Value::as_object)
                    .is_some_and(|p| p.contains_key("ok")),
                "tool `{}` outputSchema missing ok",
                e.name
            );
        }
    }

    #[test]
    fn reports_validation_accepts_known_and_rejects_bad_sections() {
        assert!(validate_reports_kind_section("digest", "openmetrics").is_ok());
        assert!(validate_reports_kind_section("logs", "trace").is_ok());
        assert!(validate_reports_kind_section("memory_file_cache", "curves").is_ok());
        assert!(validate_reports_kind_section("storage_reclaim", "daily").is_ok());
        assert!(validate_reports_kind_section("logs", "openmetrics").is_err());
        assert!(validate_reports_kind_section("digest", "snapshot").is_err());
        assert!(validate_reports_kind_section("bogus", "summary").is_err());
    }

    #[test]
    fn action_validation_guards_missing_required_fields() {
        assert!(
            validate_clustered_action_args("maint_control_plane", "config.set", &json!({}))
                .is_err()
        );
        assert!(
            validate_clustered_action_args(
                "maint_control_plane",
                "config.set",
                &json!({"target":"policy","pointer":"/a","value":1})
            )
            .is_ok()
        );
        assert!(validate_clustered_action_args("maint_storage_policy", "list", &json!({})).is_ok());
        assert!(
            validate_clustered_action_args("maint_storage_policy", "unregister_rule", &json!({}))
                .is_err()
        );
        assert!(validate_clustered_action_args("maint_observe", "inspect", &json!({})).is_err());
        assert!(
            validate_clustered_action_args("maint_extensions", "upsert_companion", &json!({}))
                .is_err()
        );
        assert!(
            validate_clustered_action_args(
                "maint_extensions",
                "remove_adapter_rule",
                &json!({"adapterId":"a"})
            )
            .is_err()
        );
    }

    #[test]
    fn payload_bounding_truncates_oversized_arrays_gracefully() {
        let big: Vec<String> = (0..2000).map(|i| format!("entry-{i:04}-padding")).collect();
        let val = json!({ "ok": true, "rows": big });
        let (bounded, was_trunc) =
            bound_mcp_response_payload(val, 4096, Some("maint://reports/logs"));
        assert!(was_trunc);
        assert_eq!(
            bounded.get("truncated").and_then(Value::as_bool),
            Some(true)
        );
        let serialized = serde_json::to_string(&bounded).unwrap_or_default();
        assert!(serialized.len() <= 4096);
    }

    #[test]
    fn filter_mcp_tools_supports_cluster_and_compact_disclosure() {
        let tools = json!([
            {
                "name": "maint_observe",
                "_meta": { "cluster": "observe" },
                "inputSchema": { "type": "object" },
                "outputSchema": { "type": "object" }
            },
            {
                "name": "maint_telemetry",
                "_meta": { "cluster": "telemetry" },
                "inputSchema": { "type": "object" },
                "outputSchema": { "type": "object" }
            }
        ]);
        let obs = filter_mcp_tools(tools.clone(), Some("observe"), true).unwrap_or(Value::Null);
        let arr = obs.as_array().map_or(&[][..], Vec::as_slice);
        assert_eq!(arr.len(), 1);
        assert_eq!(
            arr[0].get("name").and_then(Value::as_str),
            Some("maint_observe")
        );
        assert_eq!(
            arr[0].get("inputSchema"),
            Some(&json!({ "type": "object" }))
        );
        assert_eq!(
            arr[0]
                .pointer("/_meta/compactSchema")
                .and_then(Value::as_bool),
            Some(true)
        );
        assert!(arr[0].get("outputSchema").is_none());
        assert!(filter_mcp_tools(tools, Some("nonexistent"), false).is_err());
    }
}

mod open_bus_contract {
    use maint_protocol::open_bus_contract::*;
    use std::collections::BTreeSet;

    #[test]
    fn open_bus_routes_and_cloud_events_are_unique() {
        let keys: BTreeSet<&str> = OPEN_BUS_ROUTES.iter().map(|r| r.key).collect();
        let method_paths: BTreeSet<(&str, &str)> =
            OPEN_BUS_ROUTES.iter().map(|r| (r.method, r.path)).collect();
        assert_eq!(keys.len(), OPEN_BUS_ROUTES.len());
        assert_eq!(method_paths.len(), OPEN_BUS_ROUTES.len());
        assert!(OPEN_BUS_CLOUD_EVENT_TYPES.contains(&"dev.maint.telemetry.overrun.v1"));
        assert!(!OPEN_BUS_PROTOCOLS.contains(&"mcp/2025-11-25"));
        assert!(OPEN_BUS_PROTOCOLS.contains(&"mcp/2026-07-28"));
        assert_eq!(
            OPEN_BUS_DISCOVERY_MCP_RESOURCES.as_slice(),
            maint_protocol::canonical_open_bus_resource_uris().as_slice()
        );
        assert!(OPEN_BUS_DISCOVERY_MCP_RESOURCES.contains(&"maint://telemetry/push-stream"));
    }
}

mod operation_ir {
    use maint_protocol::operation_ir::*;
    use std::collections::BTreeSet;

    #[test]
    fn operation_registry_ids_and_mcp_targets_are_unique() {
        let mut ids = BTreeSet::new();
        let mut cli_keys = BTreeSet::new();
        let mut mcp_triples = BTreeSet::new();
        for op in OPERATION_REGISTRY {
            assert!(ids.insert(op.id), "duplicate op id {}", op.id);
            if let Some(cmd) = op.cli_command {
                assert!(
                    cli_keys.insert((cmd, op.cli_subcommand)),
                    "duplicate cli key ({}, {:?})",
                    cmd,
                    op.cli_subcommand
                );
            }
            if let (Some(t), Some(a), Some(tgt)) = (op.mcp_tool, op.mcp_action, op.mcp_target) {
                assert!(
                    mcp_triples.insert((t, a, tgt)),
                    "duplicate mcp triple ({t}, {a}, {tgt})"
                );
            }
            assert_ne!(
                op.mcp_target,
                Some("snapshot"),
                "invalid digest section on {}",
                op.id
            );
        }
        assert_eq!(
            lookup_mcp_operation_with_target("maint_observe", Some("inspect"), Some("tz_probe"))
                .map(|o| o.id),
            Some("observe.tz_probe")
        );
        assert_eq!(
            lookup_http_operation("/v1/runtime/capabilities").map(|o| o.id),
            Some("observe.capabilities")
        );
        assert_eq!(
            lookup_cli_operation("config", Some("validate")).map(|o| o.id),
            Some("control.config.validate")
        );
        assert_eq!(
            lookup_cli_operation("config", Some("migrate")).map(|o| o.id),
            Some("control.config")
        );
    }
}

mod parse_error_redaction {
    use maint_protocol::build_parse_error_envelope;

    #[test]
    fn parse_error_envelope_redacts_embedded_secrets() {
        let env =
            build_parse_error_envelope("invalid argument --token=sk-1234567890abcdefghijklmnop\n");
        assert_eq!(env.exit_code, 30);
        assert_eq!(env.error_code, "E_INVALID_ARGS");
        assert!(!env.message.contains("1234567890abcdefghijklmnop"));
        assert!(env.message.contains("***"));

        let env2 = build_parse_error_envelope("unexpected sk-1234567890abcdefghijklmnop");
        assert!(!env2.message.contains("1234567890abcdefghijklmnop"));
        assert!(env2.message.contains("sk-***"));
    }
}

#[test]
fn retired_config_migration_opcode_stays_unassigned() {
    use maint_protocol::operation_ir::{OperationId, lookup_operation_by_id};
    assert!(lookup_operation_by_id(OperationId(0x042C)).is_none());
    assert_eq!(
        lookup_operation_by_id(OperationId(0x042D)).map(|op| op.id),
        Some("control.config.sampling")
    );
}
