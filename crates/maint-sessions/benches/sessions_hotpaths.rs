#[allow(dead_code)]
#[path = "../../maint-core/benches/support/common.rs"]
mod common;

use common::BenchRunner;
use maint_core::config::WorkspaceAliasCfg;
use maint_sessions::sessions_core::{
    compact_dialogue_turns, normalize_to_repo_root_with, read_distilled_gz, write_distilled_gz,
    CompactTurn, DistilledDigest, DistilledTokens, RawTurn, ToolCallSummary, WorkspaceNormCfg,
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
                "Step {idx}: inspected crates/maint-sessions/src/sessions_core/digest.rs and benchmarked sqlite WAL cache behavior; secret token sk-test-1234567890abcdef123456 redacted cleanly."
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
                target: Some("crates/maint-sessions/src/sessions_core/digest.rs".to_owned()),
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
            "crates/maint-sessions/src/sessions_core/digest.rs".to_owned(),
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
}
