#[allow(dead_code)]
#[path = "../../maint-core/benches/support/common.rs"]
mod common;

use common::BenchRunner;
use maint_core::config::WorkspaceAliasCfg;
use maint_sessions::core::{
    compact_dialogue_turns, infer_workspace_from_text_slices_with, normalize_to_repo_root_with,
    read_distilled_gz, strip_media_bloat, write_distilled_gz, CompactTurn, DistilledDigest,
    DistilledTokens, RawTurn, ToolCallSummary, WorkspaceNormCfg,
};
use std::collections::BTreeMap;

fn main() {
    let mut runner = BenchRunner::new("maint-sessions");

    let norm_cfg = WorkspaceNormCfg {
        aliases: vec![WorkspaceAliasCfg {
            from: r"D:\work\legacy-repo".to_owned(),
            to: "pc-maintenance-rs".to_owned(),
        }],
        code_roots: vec![r"R:\CODE".to_owned(), r"C:\CODE_dev".to_owned()],
        extra_roots: vec![r"C:\Maintenance".to_owned()],
        ..Default::default()
    };
    runner.run_batched("sessions_normalize_repo_root", 10, 50, 200, || {
        let a = normalize_to_repo_root_with(
            r"file:///R%3A/CODE/pc-maintenance-rs/crates/maint-core/src/store.rs",
            &norm_cfg,
        );
        let b = normalize_to_repo_root_with(
            r"d:\work\legacy-repo\crates\maint-win32\src\usn_journal.rs",
            &norm_cfg,
        );
        (a.len(), b.len())
    });

    let mut raw_turns = Vec::with_capacity(32);
    for idx in 0..32usize {
        let is_dup_preamble = idx == 2 || idx == 6 || idx == 10;
        let text = if is_dup_preamble {
            format!(
                "System environment preamble: please carefully verify all repository constraints, clippy lints, compatibility gates, and Rust MSRV 1.89 compliance before modifying any source file in crates/maint-win32 or crates/maint-sessions. Duplicate marker segment repeated for prefix hashing test turn={idx}."
            )
        } else {
            format!(
                "Step {idx}: inspected crates/maint-sessions/src/core/digest.rs and benchmarked sqlite WAL cache behavior; secret token sk-test-1234567890abcdef123456 redacted cleanly."
            )
        };
        raw_turns.push(RawTurn {
            role: if idx % 2 == 0 {
                "user".to_owned()
            } else {
                "assistant".to_owned()
            },
            ts: format!("2026-12-10T01:{:02}:00Z", idx % 60),
            model: "gemini-pro".to_owned(),
            text,
            tools: vec![ToolCallSummary {
                tool: "read_file".to_owned(),
                target: Some("crates/maint-sessions/src/core/digest.rs".to_owned()),
                status: Some("ok".to_owned()),
                err: None,
            }],
            has_error: idx == 15,
        });
    }
    runner.run("sessions_compact_dialogue_32turns", 5, 30, || {
        compact_dialogue_turns(&raw_turns, 16, 12_000).len()
    });

    let Ok(tmp) = tempfile::tempdir() else {
        return;
    };
    let gz_path = tmp.path().join("bench-digest.json.gz");
    let compact = compact_dialogue_turns(&raw_turns, 16, 12_000);
    let mut top_tools = BTreeMap::new();
    top_tools.insert("read_file".to_owned(), 18);
    top_tools.insert("edit_file".to_owned(), 7);
    let digest = DistilledDigest {
        schema: 2,
        agent: "antigravity".to_owned(),
        id: "bench-session-001".to_owned(),
        title: "Perf & Contracts Audit".to_owned(),
        role: "main".to_owned(),
        workspace: "pc-maintenance-rs".to_owned(),
        last_modified_ts: 1_765_320_000.0,
        step_count: 32,
        transcript_lines: 640,
        requests: 16,
        models: vec!["gemini-pro".to_owned()],
        tokens: DistilledTokens {
            in_tok: 48_000,
            out_tok: 9_600,
            cache: 22_000,
        },
        top_tools,
        headings: vec!["Architecture".to_owned(), "Verification".to_owned()],
        file_paths: vec![
            "crates/maint-core/src/store.rs".to_owned(),
            "crates/maint-sessions/src/core/digest.rs".to_owned(),
        ],
        symbols: vec![
            "write_distilled_gz".to_owned(),
            "compact_dialogue_turns".to_owned(),
        ],
        commands: vec!["just contracts".to_owned()],
        kind_hint: "architecture".to_owned(),
        signal_score: 88,
        user_head: vec!["Run full optimization".to_owned()],
        conclusions: vec!["All contracts verified".to_owned()],
        dialogue: compact.into_iter().take(12).collect::<Vec<CompactTurn>>(),
        errors_count: 1,
        errors_sample: vec!["sample minor warning".to_owned()],
        ..Default::default()
    };
    runner.run("sessions_distilled_gz_roundtrip", 3, 25, || {
        if write_distilled_gz(&digest, &gz_path).is_ok() {
            read_distilled_gz(&gz_path)
                .map(|d| d.dialogue.len())
                .unwrap_or(0)
        } else {
            0
        }
    });

    let clean_media_sample =
        "Verified crates/maint-core/src/store.rs RollingStore tail read and zero-alloc loop.";
    let bloat_media_sample = "Attached snapshot <img src=\"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==\"/> and follow-up text.";
    runner.run_batched("sessions_strip_media_fast_vs_bloat", 5, 30, 50, || {
        strip_media_bloat(clean_media_sample).len() + strip_media_bloat(bloat_media_sample).len()
    });

    let u_msgs = vec![
        r"Inspect R:\CODE\pc-maintenance-rs\crates\maint-ops\src\mcp\mod.rs".to_owned(),
        "Please validate contract rules".to_owned(),
    ];
    let a_msgs = vec![r"Checked R:\CODE\pc-maintenance-rs\Cargo.toml and b.rs".to_owned()];
    let cmds = vec![r"cargo test --manifest-path R:\CODE\pc-maintenance-rs\Cargo.toml".to_owned()];
    runner.run_batched("sessions_infer_ws_text_slices", 5, 30, 20, || {
        let (ws, _) = infer_workspace_from_text_slices_with(
            &[u_msgs.as_slice(), a_msgs.as_slice(), cmds.as_slice()],
            &[],
            &norm_cfg,
        );
        ws.len()
    });

    #[cfg(feature = "sqlite-sessions")]
    {
        if let Ok(con) = maint_sessions::catalog::open_sessions_catalog(tmp.path()) {
            let mut batch = Vec::with_capacity(200);
            for i in 0..200usize {
                let mut d = digest.clone();
                d.id = format!("bench-fts-{i:04}");
                d.title = format!("Audit RollingStore and OpenMetrics gate #{i}");
                batch.push(d);
            }
            let mut con_mut = con;
            let _ = maint_sessions::catalog::upsert_digests_fts_batch(&mut con_mut, &batch);
            runner.run("usage_ledger_fts_search_1k", 3, 20, || {
                maint_sessions::catalog::search_sessions_fts(
                    &con_mut,
                    "RollingStore OpenMetrics",
                    None,
                    20,
                )
                .map(|rows| rows.len())
                .unwrap_or(0)
            });
        }
    }
}
