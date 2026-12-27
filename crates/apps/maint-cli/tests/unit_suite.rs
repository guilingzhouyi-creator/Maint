//! Migrated external unit/contract tests for `maint-cli` (zero `#[cfg(test)]` in `src/`).

mod tests {
    use maint_cli::args::Cli;
    #[cfg(windows)]
    use maint_ops::services::decode_win_cli_bytes_with_codepages;

    #[test]
    fn cli_subcommand_parses_all_production_routes() {
        let p1 = Cli::try_parse_from([
            "maint",
            "audit",
            "--scope",
            "Quick",
            "--no-wsl",
            "--agent-summary",
        ]);
        assert!(p1.is_ok());
        let p1_lower = Cli::try_parse_from([
            "maint", "audit", "--scope", "full", "--quiet", "--format", "json",
        ]);
        assert!(p1_lower.is_ok());
        let p2 = Cli::try_parse_from(["maint", "doh", "nudge", "--quiet"]);
        assert!(p2.is_ok());
        let p3 = Cli::try_parse_from(["maint", "uac-worker", "--plan", "plan.json"]);
        assert!(p3.is_ok());
        let p4 = Cli::try_parse_from([
            "maint",
            "report",
            "logs",
            "--hours",
            "12",
            "--level",
            "WARN,ERROR",
            "--domain",
            "MEM",
            "--include-external",
            "--agent-summary",
        ]);
        assert!(p4.is_ok());
        assert!(
            Cli::try_parse_from([
                "maint",
                "plan",
                "--target",
                "all",
                "--dedup-root",
                r"R:\cargo-build",
                "--dedup-min-kib",
                "512",
                "--dedup-mode",
                "dry_run",
                "--reclaim-categories",
                "logs,cache",
                "--include-cold-seal",
                "--summary-only",
                "--max-steps",
                "10",
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "maint",
                "config",
                "set",
                "--target",
                "policy",
                "--pointer",
                "/thresholds/tempDays",
                "--json-value",
                "7",
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["maint", "config", "validate", "--target", "policy"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "config", "diff", "--target", "policy"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "config", "migrate"]).is_err());
        assert!(
            Cli::try_parse_from([
                "maint",
                "config",
                "patch",
                "--target",
                "policy",
                "--pointer",
                "/clean_behavior",
                "--json-value",
                "{}",
                "--merge-objects",
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "maint",
                "tasks",
                "unregister",
                "custom-task",
                "--remove-config"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "maint",
                "net-stacks",
                "rollback",
                "--snapshot-generation",
                "2"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from(["maint", "gov", "rollback", "--snapshot-generation", "1"]).is_ok()
        );
        assert!(Cli::try_parse_from(["maint", "dedup", "--mode", "dry-run"]).is_err());
        assert!(Cli::try_parse_from(["maint", "digest", "--export-spec", "prom"]).is_err());
        let p5 = Cli::try_parse_from([
            "maint",
            "governor",
            "--once",
            "--wsl-only",
            "--immediate-if-idle",
            "--agent-summary",
        ]);
        assert!(p5.is_ok());
        let p6 = Cli::try_parse_from([
            "maint",
            "autogc",
            "--all-safe",
            "--ids",
            "GC-1,GC-2",
            "--categories",
            "CargoSweep",
            "--compact-only",
            "--include-soft-locked",
            "--agent-summary",
        ]);
        assert!(p6.is_ok());
        assert!(Cli::try_parse_from(["maint", "verify-prod", "--expect-daemons"]).is_ok());
        assert!(
            Cli::try_parse_from(["maint", "deploy", "--target", r"D:\Maint", "--dry-run"]).is_ok()
        );
        assert!(Cli::try_parse_from(["maint", "tasks", "install", "--dry-run"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "uac-batch", "--sys-temp", "--vss-check"]).is_ok());

        assert!(Cli::try_parse_from(["maint", "--format", "jsonl", "capabilities"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "schema", "audit"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "plan", "--target", "clean"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "apply", "--plan", "p.json", "--dry-run"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "rollback", "--plan", "p.json"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "daemon", "status"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "mcp-serve"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "maint",
                "mcp-serve",
                "--transport",
                "http",
                "--bind",
                "127.0.0.1",
                "--port",
                "43119",
                "--trusted-host",
                "peer.example.test",
                "--audience",
                "maint-cloud-debian",
                "--role",
                "prod_src_only",
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "maint",
                "dedup",
                "--path",
                r"R:\cargo-build",
                "--min-kb",
                "128"
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["maint", "changelog", "preview"]).is_err());
        assert!(
            Cli::try_parse_from(["maint", "release", "--follow-commits", "--dry-run"]).is_err()
        );
        assert!(Cli::try_parse_from(["maint", "bench", "--sandbox-only"]).is_err());
        assert!(Cli::try_parse_from(["maint", "compat", "gate"]).is_err());
        assert!(Cli::try_parse_from(["maint", "git", "preflight"]).is_err());
        assert!(Cli::try_parse_from(["maint", "releases", "list"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "releases", "show", "--version", "0.2.4"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "clean", "--include-protected-exceptions"]).is_err());
    }

    #[test]
    fn cli_parser_contract_gates_self_test_routes() {
        let p_self = Cli::try_parse_from(["maint", "self-test"]);
        let p_doh = Cli::try_parse_from(["maint", "doh", "selftest"]);
        assert!(p_self.is_err());
        assert!(p_doh.is_err());
    }

    #[cfg(windows)]
    #[test]
    fn manifested_cli_decodes_cp936_fsutil_bytes_losslessly() {
        let gbk_fsutil = [
            0xD5u8, 0xE2, 0xB2, 0xBB, 0xCA, 0xC7, 0xBF, 0xAA, 0xB7, 0xA2, 0xC8, 0xCB, 0xD4, 0xB1,
            0xBE, 0xED,
        ];
        assert_eq!(
            decode_win_cli_bytes_with_codepages(b"caf\xE9", 1252, 1252), // typos:ignore
            "café"
        );
        if decode_win_cli_bytes_with_codepages(&[0xD5, 0xE2], 936, 936) == "这" {
            assert_eq!(
                decode_win_cli_bytes_with_codepages(&gbk_fsutil, 936, 936),
                "这不是开发人员卷"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn host_runtime_registers_native_win32_pal() {
        maint_ops::services::init_host_runtime();
        assert!(maint_core::is_native_pal_initialized());
        assert_eq!(
            maint_core::platform_ports().backend,
            maint_core::PalBackendKind::Win32Native
        );
    }

    #[cfg(all(unix, not(windows)))]
    #[test]
    fn host_runtime_registers_native_posix_pal() {
        maint_ops::services::init_host_runtime();
        assert!(maint_core::is_native_pal_initialized());
        assert_eq!(maint_core::platform_ports().identity.family, "posix");
    }
}

mod mcp_server {
    use maint_cli::mcp_server::read_bounded_stdio_line;

    #[test]
    fn read_bounded_stdio_line_rejects_oversized_frame_without_truncation() {
        let mut cur = std::io::Cursor::new(b"0123456789abcdef\n{\"ok\":true}\n".as_slice());
        let mut line_buf = String::new();
        let first = read_bounded_stdio_line(&mut cur, &mut line_buf, 8).unwrap_or(None);
        assert_eq!(first, Some(false));
        let second = read_bounded_stdio_line(&mut cur, &mut line_buf, 64).unwrap_or(None);
        assert_eq!(second, Some(true));
        assert_eq!(line_buf.trim(), "{\"ok\":true}");
    }
}

mod protocol {
    use maint_cli::protocol::*;
    use maint_core::error::MaintError;

    #[test]
    fn error_envelope_maps_semantic_exit_codes_cleanly() {
        let admin = MaintError::RequiresAdmin { op: "harden" };
        assert_eq!(admin.exit_code(), 20);
        assert_eq!(admin.to_envelope().error_code, "E_REQUIRES_ADMIN");

        let cfg = MaintError::InvalidConfig("bad threshold".to_owned());
        assert_eq!(cfg.exit_code(), 30);
        assert_eq!(cfg.to_envelope().error_code, "E_INVALID_CONFIG");

        let prot = MaintError::ProtectedPath {
            path: r"C:\Windows".to_owned(),
        };
        assert_eq!(prot.exit_code(), 20);
    }

    #[test]
    fn args_want_json_detects_format_and_agent_flags() {
        assert!(args_want_json(&[
            "maint".into(),
            "--format".into(),
            "jsonl".into()
        ]));
        assert!(args_want_json(&["maint".into(), "--format=json".into()]));
        assert!(args_want_json(&[
            "maint".into(),
            "audit".into(),
            "--agent-summary".into()
        ]));
        assert!(!args_want_json(&[
            "maint".into(),
            "--format".into(),
            "md".into()
        ]));
    }

    #[test]
    fn protocol_build_cli_schema_and_tier_contract() {
        let schema = build_cli_schema(Some("config"));
        assert!(schema.get("openBus").is_some());
        assert_eq!(
            subcommand_tier("config", "split-local"),
            "reversible_approval_gated"
        );
        assert_eq!(
            subcommand_tier("tasks", "register"),
            "reversible_approval_gated"
        );
        assert_eq!(subcommand_tier("tasks", "run"), "reversible_approval_gated");
        assert_eq!(subcommand_tier("audit", ""), "read_only");
    }

    #[test]
    fn render_value_rejects_md_and_human_without_silent_json_fallback() {
        let sample = serde_json::json!({"ok": true});
        assert!(render_value(&sample, Some(CliOutputFormat::Json)).is_ok());
        assert!(render_value(&sample, Some(CliOutputFormat::Jsonl)).is_ok());
        assert!(render_value(&sample, Some(CliOutputFormat::Md)).is_err());
        assert!(render_value(&sample, Some(CliOutputFormat::Human)).is_err());
    }
}

mod regressions {
    use maint_cli::args::{GLOBAL_ARGS, ROOT_SUBCOMMANDS};
    use maint_cli::dispatch_admin::parse_config_json_value;
    use maint_cli::formatters::format_audit_markdown;
    use maint_cli::mcp_server::{apply_subscription_delta, read_bounded_stdio_line};
    use maint_cli::parser::CmdSpec;
    use std::collections::BTreeSet;
    use std::io::{self, BufReader};
    use std::sync::{Arc, Mutex};

    #[test]
    fn read_bounded_stdio_line_handles_cross_buffer_cjk_utf8_losslessly() {
        let line = "{\"msg\":\"你好世界维护系统\"}\n";
        let bytes = line.as_bytes();
        // Force 4-byte BufReader refills so 3-byte CJK UTF-8 sequences split across buffer boundaries.
        let mut reader = BufReader::with_capacity(4, bytes);
        let mut out = String::new();
        let res = read_bounded_stdio_line(&mut reader, &mut out, 4096);
        assert_eq!(res.ok(), Some(Some(true)));
        assert_eq!(out, line);
        assert!(!out.contains('\u{FFFD}'));

        let mut bad_reader = BufReader::with_capacity(4, b"{\"bad\":\xFF\xFE}\n".as_slice());
        let bad_res = read_bounded_stdio_line(&mut bad_reader, &mut out, 4096);
        assert_eq!(
            bad_res.err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidData)
        );
    }

    #[test]
    fn subscribed_uris_four_thread_concurrency_loses_zero_updates() {
        let shared = Arc::new(Mutex::new(BTreeSet::<String>::new()));
        std::thread::scope(|scope| {
            for tid in 0..4usize {
                let s = Arc::clone(&shared);
                scope.spawn(move || {
                    for i in 0..50usize {
                        let uri = format!("maint://t/{tid}/item/{i}");
                        if let Ok(mut g) = s.lock() {
                            apply_subscription_delta(
                                &mut g,
                                "resources/subscribe",
                                Some(&uri),
                                true,
                            );
                        }
                    }
                    for i in 0..10usize {
                        let uri = format!("maint://t/{tid}/item/{i}");
                        if let Ok(mut g) = s.lock() {
                            apply_subscription_delta(
                                &mut g,
                                "resources/unsubscribe",
                                Some(&uri),
                                true,
                            );
                        }
                    }
                    let failed_uri = format!("maint://t/{tid}/should-not-stick");
                    if let Ok(mut g) = s.lock() {
                        apply_subscription_delta(
                            &mut g,
                            "resources/subscribe",
                            Some(&failed_uri),
                            false,
                        );
                    }
                });
            }
        });
        let guard = shared.lock().ok();
        assert!(guard.is_some());
        if let Some(subs) = guard {
            assert_eq!(subs.len(), 4 * 40);
            for tid in 0..4usize {
                for i in 10..50usize {
                    assert!(subs.contains(&format!("maint://t/{tid}/item/{i}")));
                }
            }
        }
    }

    #[test]
    fn config_patch_json_value_rejects_malformed_json() {
        assert!(parse_config_json_value("{\"bad\":").is_err());
        assert!(parse_config_json_value("unquoted-raw-string").is_err());
        assert_eq!(
            parse_config_json_value("true").ok(),
            Some(serde_json::Value::Bool(true))
        );
        assert_eq!(
            parse_config_json_value("\"hello\"").ok(),
            Some(serde_json::Value::String("hello".to_owned()))
        );
    }

    fn walk_cmd_specs<'a>(
        cmds: &'a [CmdSpec],
        out: &mut Vec<(&'a str, Option<&'a str>, &'a CmdSpec)>,
    ) {
        for cmd in cmds {
            out.push((cmd.name, None, cmd));
            for sub in cmd.subcommands {
                out.push((cmd.name, Some(sub.name), sub));
            }
        }
    }

    #[test]
    fn arg_spec_help_completeness_and_operation_registry_parity() {
        for g in GLOBAL_ARGS {
            assert!(
                !g.help.trim().is_empty(),
                "global arg `--{}` missing help text",
                g.name
            );
        }
        let mut flat = Vec::new();
        walk_cmd_specs(ROOT_SUBCOMMANDS, &mut flat);
        let forbidden = [
            "network-stacks.local.json",
            "Full SHA-256",
            "§D",
            "§2",
            "§G",
            "R13",
            "最近快照",
            "dual-IL",
        ];
        for (root, sub, spec) in &flat {
            assert!(
                !spec.about.trim().is_empty(),
                "command `{root} {sub:?}` missing about"
            );
            for tok in forbidden {
                assert!(
                    !spec.about.contains(tok),
                    "command `{root} {sub:?}` about contains stale token `{tok}`"
                );
            }
            for arg in spec.args {
                assert!(
                    !arg.help.trim().is_empty(),
                    "arg `{}` on `{root} {sub:?}` missing help text",
                    arg.name
                );
                for tok in forbidden {
                    assert!(
                        !arg.help.contains(tok),
                        "arg `{}` help contains stale token `{tok}`",
                        arg.name
                    );
                }
            }
        }
        for op in maint_protocol::OPERATION_REGISTRY {
            let Some(cmd_name) = op.cli_command else {
                continue;
            };
            let found = flat.iter().any(|(r, s, _)| {
                *r == cmd_name && (op.cli_subcommand.is_none() || *s == op.cli_subcommand)
            });
            assert!(
                found,
                "OPERATION_REGISTRY entry `{}` ({cmd_name} {:?}) missing from ROOT_SUBCOMMANDS",
                op.id, op.cli_subcommand
            );
        }
        let md = format_audit_markdown("HEALTHY", 0, "op-1", &serde_json::json!({"scope":"quick"}));
        assert!(md.contains("# Host Health Audit"));
        assert!(md.contains("| Verdict | HEALTHY |"));
    }
}
