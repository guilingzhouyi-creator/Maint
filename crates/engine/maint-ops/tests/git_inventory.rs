//! Production MCP dispatcher against disposable repositories only.
use maint_core::{
    ExecutionContext,
    config::policy::{
        git_probe::{GitProbe, select_base},
        resource_gc::ResourceGc,
    },
    probes::PhysicalMemory,
};
use maint_ops::mcp::{McpExposureProfile, handle_jsonrpc_value_with_ctx};
use serde_json::{Value, json};
use std::{fs, path::Path, process::Command};

fn call(home: &Path, args: Value) -> Value {
    handle_jsonrpc_value_with_ctx(
        &json!({
            "jsonrpc":"2.0","id":1,"method":"tools/call","params":{
                "_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"},
                "name":"maint_observe","arguments":args
            }
        }),
        home,
        home,
        Some(McpExposureProfile::Standard),
        None,
        &mut ExecutionContext::batch_readonly(None, None),
    )
    .unwrap_or_default()
}

#[test]
fn budget_and_watermark_edges() {
    let gc = ResourceGc::default();
    let low = |total_bytes, available_bytes| {
        gc.memory_low(&PhysicalMemory {
            total_bytes,
            available_bytes,
        })
    };
    assert!(!low(0, 0) && !low(100, 11) && low(100, 10) && low(u64::MAX, u64::MAX / 10));
    assert!(gc.projects_low(56.0, 50.0, 12.0));
    for (free, rate) in [
        (56.01, 12.0),
        (51.0, 11.0),
        (0.0, 13.0),
        (51.0, f64::INFINITY),
        (f64::NAN, 12.0),
    ] {
        assert!(!gc.projects_low(free, 50.0, rate));
    }
    assert!(
        ResourceGc {
            memory_low_pct: 0,
            ..gc
        }
        .validate()
        .is_err()
    );
    assert!(serde_json::from_value::<ResourceGc>(json!({"force":true})).is_err());
    assert!(GitProbe::default().validate(1).is_err());
    assert_eq!(
        select_base(
            None,
            ["refs/remotes/a/dev", "refs/remotes/b/main"].into_iter()
        ),
        None
    );
}

#[test]
fn oversized_snapshot_cannot_be_reused() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let root = dir.join("work");
    fs::create_dir(&root)?;
    fs::create_dir(dir.join("config"))?;
    for i in 0..420 {
        fs::create_dir(root.join(format!("{i:0120}")))?;
    }
    let policy = json!({"code_roots":[root],"resource_gc":{"snapshot_budget_kib":64},"project_cache_probe":{"rules":[{"id":"x","markers":["marker"],"artifact_dir":"art","evidence_files":["tag"],"idle_days":1}]}});
    fs::write(dir.join("config/policy.json"), policy.to_string())?;
    let out = call(
        dir,
        json!({"action":"inspect","target":"project_caches","cacheMode":"fresh"}),
    );
    let page = &out["result"]["structuredContent"];
    anyhow::ensure!(page["stoppedBy"] == "snapshotBudget", "{out}");
    anyhow::ensure!(page.get("snapshotId").is_none());
    Ok(())
}

#[test]
fn classify_real_history_and_reject_stale_pages() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let repo = dir.join("work");
    fs::create_dir(&repo)?;
    fs::create_dir(dir.join("config"))?;
    let binary = if cfg!(windows) { "git.exe" } else { "git" };
    let git = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|d| d.join(binary))
        .find(|p| p.is_absolute() && p.is_file())
        .ok_or_else(|| std::io::Error::other("Git is required for repository fixtures"))?;
    let run = |args: &[&str]| -> anyhow::Result<String> {
        let mut cmd = Command::new(&git);
        for (k, _) in std::env::vars_os() {
            if k.to_string_lossy().to_ascii_uppercase().starts_with("GIT_") {
                cmd.env_remove(k);
            }
        }
        let out = cmd
            .current_dir(&repo)
            .args([
                "-c",
                "user.name=fixture",
                "-c",
                "user.email=test@example.org",
                "-c",
                "core.hooksPath=",
            ])
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "")
            .env("GIT_COMMITTER_DATE", "2020-01-01T00:00:00Z")
            .args(args)
            .output()?;
        anyhow::ensure!(
            out.status.success(),
            "{:?}",
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(String::from_utf8_lossy(&out.stdout).trim().into())
    };
    run(&["init", "-b", "trunk"])?;
    run(&["commit", "--allow-empty", "-m", "base"])?;
    run(&["branch", "old"])?;
    run(&["branch", "fresh"])?;
    run(&["commit", "--allow-empty", "-m", "next"])?;
    run(&["update-ref", "refs/remotes/test/trunk", "HEAD"])?;
    run(&[
        "symbolic-ref",
        "refs/remotes/test/HEAD",
        "refs/remotes/test/trunk",
    ])?;
    let tree = run(&["rev-parse", "HEAD^{tree}"])?;
    let separate = run(&["commit-tree", &tree, "-m", "separate"])?;
    run(&["branch", "separate", &separate])?;
    fs::File::options()
        .write(true)
        .open(repo.join(".git/logs/refs/heads/old"))?
        .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000))?;
    let policy = json!({"code_roots":[repo],"git_probe":{"executable":git,"root_indices":[0],"timeout_ms":30000}});
    fs::write(dir.join("config/policy.json"), policy.to_string())?;
    let inspect = |mut args: Value| {
        args["action"] = "inspect".into();
        args["target"] = "git_repositories".into();
        call(dir, args)
    };
    let result = inspect(json!({}));
    let data = &result["result"]["structuredContent"];
    anyhow::ensure!(data["complete"] == true, "{result}");
    let rows = &data["items"];
    anyhow::ensure!(rows[0]["review"] == "hold");
    anyhow::ensure!(rows[1]["review"] == "branch");
    anyhow::ensure!(rows[2]["kind"] == "orphanHistory");
    anyhow::ensure!(rows[3]["kind"] == "trunk");
    for bad in [
        json!({"chunkSize":0}),
        json!({"rootIndex":1}),
        json!({"cacheMode":"fresh"}),
        json!({"approve":true}),
    ] {
        anyhow::ensure!(inspect(bad)["error"]["code"] == -32602);
    }
    let first = inspect(json!({"columnar":true,"limit":1}));
    let cursor = &first["result"]["structuredContent"]["nextCursor"];
    anyhow::ensure!(cursor.is_string());
    run(&["branch", "changed"])?;
    anyhow::ensure!(inspect(json!({"pageCursor":cursor}))["error"]["code"] == -32602);
    // Relative `gitdir:` linked worktree and Windows case-insensitive root must resolve cleanly.
    let wt_rel = dir.join("wt-rel");
    let wt_rel_str = wt_rel.to_string_lossy().into_owned();
    run(&["worktree", "add", "-b", "rel-branch", &wt_rel_str])?;
    let rel_ptr = "gitdir: ../work/.git/worktrees/wt-rel\n";
    fs::write(wt_rel.join(".git"), rel_ptr)?;
    let root_for_policy = if cfg!(windows) {
        dir.display().to_string().to_ascii_lowercase()
    } else {
        dir.display().to_string()
    };
    let wt_policy = json!({
        "code_roots": [root_for_policy],
        "git_probe": {"executable": git, "root_indices": [0], "timeout_ms": 30000}
    });
    fs::write(dir.join("config/policy.json"), wt_policy.to_string())?;
    let wt_res = inspect(json!({}));
    let wt_items = wt_res["result"]["structuredContent"]["items"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("missing items array"))?;
    let rel_row = wt_items
        .iter()
        .find(|r| r["name"] == "rel-branch")
        .ok_or_else(|| std::io::Error::other("missing rel-branch row"))?;
    anyhow::ensure!(
        rel_row["state"] == "clean" && rel_row["worktree"] == "wt-rel",
        "expected clean relative worktree, got {rel_row}"
    );
    // Async task replay must NOT double-nest `maint.stream.v1` inside `frames[].payload`.
    let created = handle_jsonrpc_value_with_ctx(
        &json!({
            "jsonrpc":"2.0","id":2,"method":"tools/call","params":{
                "_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"},
                "task":{"ttl":30000},
                "name":"maint_observe",
                "arguments":{"action":"inspect","target":"git_repositories","chunkSize":2}
            }
        }),
        dir,
        dir,
        Some(McpExposureProfile::Standard),
        None,
        &mut ExecutionContext::batch_readonly(None, None),
    )
    .unwrap_or_default();
    let tid = created["result"]["task"]["taskId"]
        .as_str()
        .ok_or_else(|| std::io::Error::other(format!("missing taskId: {created}")))?;
    for _ in 0..250 {
        let r = handle_jsonrpc_value_with_ctx(
            &json!({
                "jsonrpc":"2.0","id":3,"method":"tasks/result","params":{
                    "_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"},
                    "taskId": tid
                }
            }),
            dir,
            dir,
            Some(McpExposureProfile::Standard),
            None,
            &mut ExecutionContext::batch_readonly(None, None),
        )
        .unwrap_or_default();
        if r["error"]["code"] == -32002 {
            std::thread::sleep(std::time::Duration::from_millis(10));
            continue;
        }
        anyhow::ensure!(r["result"]["structuredContent"]["complete"] == true, "{r}");
        break;
    }
    let replay = handle_jsonrpc_value_with_ctx(
        &json!({
            "jsonrpc":"2.0","id":4,"method":"tasks/get","params":{
                "_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"},
                "taskId": tid, "afterSeq": 0, "limit": 6
            }
        }),
        dir,
        dir,
        Some(McpExposureProfile::Standard),
        None,
        &mut ExecutionContext::batch_readonly(None, None),
    )
    .unwrap_or_default();
    let frames = replay["result"]["_meta"]["maint.stream.v1"]["frames"]
        .as_array()
        .ok_or_else(|| std::io::Error::other(format!("missing replay frames: {replay}")))?;
    anyhow::ensure!(!frames.is_empty());
    for f in frames {
        anyhow::ensure!(
            f["payload"]["kind"].is_string() && f["payload"].get("maint.stream.v1").is_none(),
            "unexpected nested stream frame: {f}"
        );
    }
    fs::write(dir.join("config/policy.json"), policy.to_string())?;
    run(&["config", "filter.fake.clean", "ignored"])?;
    let skipped = inspect(json!({}));
    anyhow::ensure!(skipped["result"]["structuredContent"]["stoppedBy"] == "unsafeConfig");
    Ok(())
}
