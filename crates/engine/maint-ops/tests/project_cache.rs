use maint_core::ExecutionContext;
use maint_ops::mcp::{McpExposureProfile, handle_jsonrpc_value_with_ctx};
use serde_json::{Value, json};
use std::path::Path;

// Scope tests intentionally retain cursors across calls. Do not let another
// fixture evict their snapshots from the process-wide eight-slot store.
static SNAPSHOTS: std::sync::Mutex<()> = std::sync::Mutex::new(());
fn rpc(dir: &Path, method: &str, mut params: Value) -> Value {
    params["_meta"] = json!({"io.modelcontextprotocol/protocolVersion":"2026-07-28"});
    handle_jsonrpc_value_with_ctx(
        &json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}),
        dir,
        dir,
        Some(McpExposureProfile::Standard),
        None,
        &mut ExecutionContext::batch_readonly(None, None),
    )
    .unwrap_or_default()
}
fn call(dir: &Path, mut args: Value) -> Value {
    args["action"] = json!("inspect");
    args["target"] = json!("project_caches");
    rpc(
        dir,
        "tools/call",
        json!({"name":"maint_observe","arguments":args}),
    )
}
#[test]
fn portable_cache_probe_is_discoverable_and_bounded() {
    let temp = tempfile::tempdir();
    assert!(temp.is_ok());
    let Ok(tmp) = temp else { return };
    let root = tmp.path().join("work");
    let cfg = tmp.path().join("config");
    assert!(std::fs::create_dir_all(root.join("output")).is_ok());
    assert!(std::fs::create_dir_all(&cfg).is_ok());
    assert!(std::fs::write(root.join("project.info"), "").is_ok());
    assert!(std::fs::write(root.join("output/cache.info"), "").is_ok());
    assert!(std::fs::write(root.join("output/product"), "bytes").is_ok());
    let policy = json!({"code_roots":[root],"project_cache_probe":{"rules":[{"id":"compiler","markers":["project.info"],"artifact_dir":"output","evidence_files":["cache.info"],"idle_days":7}]}});
    assert!(std::fs::write(cfg.join("policy.json"), policy.to_string()).is_ok());
    let result = call(tmp.path(), json!({"rootIndex":0,"limit":1}));
    let report = &result["result"]["structuredContent"];
    assert_eq!(report["skipped"]["recent"], 1, "{result}");
    assert_eq!(report["readOnly"], true);
    assert!(
        !result
            .to_string()
            .contains(&tmp.path().display().to_string())
    );
    let tools = rpc(tmp.path(), "tools/list", json!({}));
    assert!(
        tools["result"]["tools"]
            .to_string()
            .contains("project_caches")
    );
    for invalid in [
        json!({"path":"/"}),
        json!({"rootIndex":-1}),
        json!({"limit":0}),
        json!({"rootIndex":1}),
        json!({"approve":true}),
    ] {
        let err = call(tmp.path(), invalid);
        assert_eq!(err["error"]["code"], -32602, "{err}");
    }
    assert!(root.join("output/product").exists());
}

#[test]
fn snapshots_are_bounded_to_profile_root_and_workspace() {
    let _serial = SNAPSHOTS.lock().unwrap_or_else(|e| e.into_inner());
    let temp = tempfile::tempdir();
    assert!(temp.is_ok());
    let Ok(tmp) = temp else { return };
    let root = tmp.path().join("work");
    assert!(std::fs::create_dir(&root).is_ok());
    let a = tmp.path().join("a");
    let b = tmp.path().join("b");
    for dir in [&a, &b] {
        assert!(std::fs::create_dir_all(dir.join("config")).is_ok());
        let policy = json!({"code_roots":[root],"project_cache_probe":{"rules":[{"id":"x","markers":["marker"],"artifact_dir":"art","evidence_files":["tag"],"idle_days":1}]}});
        assert!(std::fs::write(dir.join("config/policy.json"), policy.to_string()).is_ok());
    }
    let first = call(&a, json!({"cacheMode":"fresh","columnar":true}));
    let snapshot = &first["result"]["structuredContent"]["snapshotId"];
    assert!(snapshot.is_string(), "{first}");
    let delta = call(&a, json!({"afterSnapshot":snapshot}));
    assert_eq!(
        delta["result"]["structuredContent"]["changeCount"], 0,
        "{delta}"
    );
    for bad in [
        json!({"rootIndices":[0,0]}),
        json!({"rootIndices":[]}),
        json!({"rootIndices":[0],"rootIndex":0}),
        json!({"cacheMode":"always"}),
        json!({"pageCursor":"malformed"}),
        json!({"afterSnapshot":snapshot,"pageCursor":"junk"}),
        json!({"columnar":1}),
        json!({"rootIndices":[0,1]}),
        json!({"rootIndices":[0,1,2,3,4]}),
    ] {
        assert_eq!(call(&a, bad)["error"]["code"], -32602);
    }
    assert_eq!(
        call(&b, json!({"afterSnapshot":snapshot}))["error"]["code"],
        -32602
    );
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{
        fs,
        time::{Duration, SystemTime},
    };

    pub(super) fn age(path: &Path) {
        let result = fs::File::open(path)
            .and_then(|f| f.set_modified(SystemTime::now() - Duration::from_secs(45 * 86400)));
        assert!(result.is_ok(), "{result:?}");
    }

    pub(super) fn configure(home: &Path, options: Value) {
        maint_posix::init_posix_pal_ports();
        let cfg = home.join("config");
        let project = home.join("work");
        assert!(fs::create_dir_all(&cfg).is_ok());
        for i in 0..8 {
            let dir = project.join(format!("out/parts/{i}"));
            assert!(fs::create_dir_all(&dir).is_ok());
            assert!(fs::write(dir.join("blob"), vec![1; 20 + i]).is_ok());
            age(&dir.join("blob"));
            age(&dir);
        }
        for name in ["marker", "input", "out/proof"] {
            assert!(fs::write(project.join(name), []).is_ok());
            age(&project.join(name));
        }
        let mut probe = options;
        probe["rules"] = json!([{"id":"builder","markers":["marker"],"artifact_dir":"out","evidence_files":["proof"],"partition_dir":"parts","dependency_files":["input"],"idle_days":30}]);
        let policy =
            json!({"code_roots":[project,home.join("config")],"project_cache_probe":probe});
        assert!(fs::write(cfg.join("policy.json"), policy.to_string()).is_ok());
    }

    pub(super) fn read(home: &Path, options: Value) -> Value {
        let value = call(home, options);
        assert_eq!(value["result"]["isError"], false, "{value}");
        value["result"]["structuredContent"].clone()
    }

    #[test]
    fn wide_directory_matches_serial_evidence_caps_and_denials() {
        let _serial = SNAPSHOTS.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir();
        assert!(tmp.is_ok());
        let Ok(tmp) = tmp else { return };
        let home = tmp.path();
        configure(home, json!({}));
        let dir = home.join("work/out/parts/0");
        for i in 0..1611 {
            let f = dir.join(format!("x{i}"));
            assert!(fs::write(&f, b"x").is_ok());
            age(&f);
        }
        let nested = dir.join("nested");
        assert!(fs::create_dir(&nested).is_ok());
        assert!(fs::write(nested.join("leaf"), b"xx").is_ok());
        age(&nested.join("leaf"));
        age(&nested);
        age(&dir);
        let policy = fs::read(home.join("config/policy.json"));
        assert!(policy.is_ok());
        let base: Result<maint_core::Policy, _> =
            maint_core::from_json_bytes(&policy.unwrap_or_default());
        assert!(base.is_ok());
        let Ok(mut p) = base else { return };
        let run = |p: &maint_core::Policy| {
            let ctx = ExecutionContext::batch_readonly(None, None);
            let result = maint_observe::project_cache::inspect(p, 0, 8, &ctx);
            assert!(result.is_ok());
            result.ok()
        };
        p.hardware_guard.max_scan_threads = 1;
        let Some(serial) = run(&p) else { return };
        assert!(serial.complete && serial.eligible_count == 8);
        assert_eq!(serial.items[0].logical_bytes, 1633);
        p.hardware_guard.max_scan_threads = 4;
        let Some(batch) = run(&p) else { return };
        assert!(batch.complete && batch.items == serial.items);
        assert_eq!(batch.entries_visited, serial.entries_visited);
        let Some(probe) = p.project_cache_probe.as_mut() else {
            return;
        };
        probe.max_entries = 1350;
        let Some(capped) = run(&p) else { return };
        assert_eq!(capped.stopped_by, Some("maxEntries"));
        assert_eq!(capped.entries_visited, 1350);
        assert!(capped.items.is_empty());
        let Some(probe) = p.project_cache_probe.as_mut() else {
            return;
        };
        probe.max_entries = 50000;
        probe.memory_budget_kib = 64;
        assert!(run(&p).is_some_and(|x| x.complete && x.items == serial.items));
        let Some(probe) = p.project_cache_probe.as_mut() else {
            return;
        };
        probe.memory_budget_kib = 4096;
        assert!(std::os::unix::fs::symlink(dir.join("blob"), dir.join("link")).is_ok());
        age(&dir);
        assert!(run(&p).is_some_and(|x| x.skipped.links == 1 && x.eligible_count == 7));
    }

    #[test]
    fn events_refresh_one_unit_and_keep_the_old_page_stable() {
        let _serial = SNAPSHOTS.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir();
        assert!(tmp.is_ok());
        let Ok(tmp) = tmp else { return };
        let home = tmp.path();
        configure(home, json!({"watch_ttl_ms":30000,"check_links":true}));
        let start = read(home, json!({"cacheMode":"reuse","limit":1}));
        let id = &start["snapshotId"];
        let hit = read(home, json!({"cacheMode":"reuse","columnar":true}));
        assert_eq!(hit["source"], "watch");
        assert_eq!(hit["entriesVisited"], 0);
        assert_eq!(hit["items"][0][1], "out/parts/7");
        let unit = home.join("work/out/parts/6");
        assert!(fs::write(unit.join("blob"), [3]).is_ok());
        let diff = read(home, json!({"cacheMode":"reuse","afterSnapshot":id}));
        assert_eq!(diff["source"], "refresh", "{diff}");
        assert_eq!(diff["directoriesRead"], 1);
        assert_eq!(diff["changeCount"], 1);
        assert_eq!(diff["items"][0]["op"], "remove");
        let page = read(home, json!({"pageCursor":start["nextCursor"],"limit":1}));
        assert_eq!(page["items"][0]["logicalBytes"], 26);
        assert_eq!(page["snapshotId"], *id);
        assert_eq!(
            call(
                home,
                json!({"rootIndex":1,"pageCursor":start["nextCursor"]})
            )["error"]["code"],
            -32602
        );
        assert!(fs::write(home.join("work/input"), [1]).is_ok());
        let next = read(home, json!({"cacheMode":"reuse"}));
        assert_eq!(next["source"], "scan");
        assert_eq!(next["skipped"]["dependency"], 1);
        assert_eq!(next["eligibleCount"], 0);
    }

    #[test]
    fn active_shared_and_internal_links_are_distinct() {
        let _serial = SNAPSHOTS.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir();
        assert!(tmp.is_ok());
        let Ok(tmp) = tmp else { return };
        let home = tmp.path();
        configure(home, json!({"check_active":true,"watch_ttl_ms":30000}));
        let parts = home.join("work/out/parts");
        assert!(fs::hard_link(parts.join("7/blob"), parts.join("7/duplicate")).is_ok());
        age(&parts.join("7"));
        assert!(fs::hard_link(parts.join("6/blob"), home.join("external")).is_ok());
        let busy = fs::File::open(parts.join("5/blob"));
        assert!(busy.is_ok());
        let first = read(home, json!({"cacheMode":"reuse"}));
        assert_eq!(first["skipped"]["active"], 1, "{first}");
        assert_eq!(first["skipped"]["shared"], 1);
        assert_eq!(first["items"][0]["logicalBytes"], 54);
        assert_eq!(first["items"][0]["uniqueBytes"], 27);
        drop(busy);
        let second = read(home, json!({"cacheMode":"reuse"}));
        assert_eq!(second["source"], "scan");
        assert_eq!(second["eligibleCount"], 7);
    }

    #[test]
    fn allocation_stop_watch_fallback_and_no_partial_delta() {
        let _serial = SNAPSHOTS.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir();
        assert!(tmp.is_ok());
        let Ok(tmp) = tmp else { return };
        let home = tmp.path();
        configure(
            home,
            json!({"watch_ttl_ms":30000,"max_watch_dirs":1,"memory_budget_kib":64,"snapshot_rows":2}),
        );
        for _ in 0..2 {
            let page = read(home, json!({"cacheMode":"reuse"}));
            assert_eq!(page["source"], "scan");
            assert_eq!(page["windowTruncated"], true);
            assert_eq!(
                call(home, json!({"afterSnapshot":page["snapshotId"]}))["error"]["code"],
                -32602
            );
        }
        for i in 0..512 {
            assert!(fs::create_dir(home.join(format!("work/{i:096}"))).is_ok());
        }
        let incomplete = read(home, json!({"cacheMode":"reuse"}));
        assert_eq!(incomplete["complete"], false);
        assert_eq!(incomplete["stoppedBy"], "memoryBudget");
        assert!(incomplete.get("snapshotId").is_none());
        assert!(incomplete.get("nextCursor").is_none());
    }

    #[test]
    fn async_batch_streams_pages_in_requested_order() {
        let _serial = SNAPSHOTS.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir();
        assert!(tmp.is_ok());
        let Ok(tmp) = tmp else { return };
        let home = tmp.path();
        configure(home, json!({}));
        let created = rpc(
            home,
            "tools/call",
            json!({"task":{"ttl":30000},"name":"maint_observe","arguments":{"action":"inspect","target":"project_caches","rootIndices":[1,0],"columnar":true,"limit":3}}),
        );
        let id = &created["result"]["task"]["taskId"];
        assert!(id.is_string(), "{created}");
        let mut completed = false;
        for _ in 0..250 {
            let r = rpc(home, "tasks/result", json!({"taskId":id}));
            if r["error"]["code"] == -32002 {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
            let rows = &r["result"]["structuredContent"]["results"];
            assert_eq!(rows[0]["rootIndex"], 1, "{r}");
            assert_eq!(rows[1]["items"][0][1], "out/parts/7");
            completed = true;
            break;
        }
        assert!(completed);
        let replay = rpc(
            home,
            "tasks/get",
            json!({"taskId":id,"afterSeq":0,"limit":6}),
        );
        let data = &replay["result"]["_meta"]["maint.stream.v1"];
        assert_eq!(data["gap"], true, "{replay}");
        assert_eq!(data["nextSeq"], 7);
        assert_eq!(data["frames"][5]["frame"], "summary");
    }
}

#[test]
fn selected_inventory_scopes_history_and_reclaims_old_slots() {
    let _serial = SNAPSHOTS.lock().unwrap_or_else(|e| e.into_inner());
    let temp = tempfile::tempdir();
    assert!(temp.is_ok());
    let Ok(home) = temp else { return };
    let dir = home.path();
    let root = dir.join("work");
    let cfg = dir.join("config");
    assert!(std::fs::create_dir_all(root.join("other/out")).is_ok());
    assert!(std::fs::write(root.join("other/project"), "").is_ok());
    assert!(std::fs::create_dir(&cfg).is_ok());
    let rule = |id: &str| json!({"id":id,"artifact_dir":id,"markers":["project"],"evidence_files":["tag"],"idle_days":1});
    let policy = json!({"code_roots":[root],"resource_gc":{"snapshot_slots":1},"project_cache_probe":{"rules":[rule("out"),rule("other")]}});
    assert!(std::fs::write(cfg.join("policy.json"), policy.to_string()).is_ok());
    let fetch = |args| call(dir, args)["result"]["structuredContent"].take();
    let subset = json!(["out"]);
    let first = fetch(json!({"ruleIds":subset}));
    let id = &first["snapshotId"];
    assert!(id.is_string(), "{first}");
    assert_eq!(first["directoriesRead"], 1);
    assert_eq!(first["skipped"]["excluded"], 1);
    for bad in [
        json!({"ruleIds":[]}),
        json!({"ruleIds":["out","out"]}),
        json!({"ruleIds":["absent"]}),
        json!({"cacheMode":"stateless","afterSnapshot":id}),
        json!({"cacheMode":"rules","rootIndex":0}),
        json!({"afterSnapshot":id}),
        json!({"ruleIds":["other"],"afterSnapshot":id}),
    ] {
        let result = call(dir, bad);
        assert_eq!(result["error"]["code"], -32602, "{result}");
    }
    let rules = fetch(json!({"cacheMode":"rules","ruleIds":subset}));
    assert_eq!(rules["rowCount"], 1);
    let page = fetch(json!({"cacheMode":"stateless","ruleIds":subset}));
    assert!(page.get("snapshotId").is_none() && page["digest"].is_string());
    assert_eq!(
        fetch(json!({"afterSnapshot":id,"ruleIds":subset}))["changeCount"],
        0
    );
    assert_eq!(
        call(dir, json!({"afterSnapshot":id,"ruleIds":subset}))["error"]["code"],
        -32602
    );
}

#[test]
fn global_eviction_preserves_single_snapshot_of_other_home() {
    let _serial = SNAPSHOTS.lock().unwrap_or_else(|e| e.into_inner());
    let temp = tempfile::tempdir();
    assert!(temp.is_ok());
    let Ok(tmp) = temp else { return };
    let root = tmp.path().join("work");
    assert!(std::fs::create_dir(&root).is_ok());
    let home_a = tmp.path().join("home-a");
    let home_b = tmp.path().join("home-b");
    for home in [&home_a, &home_b] {
        assert!(std::fs::create_dir_all(home.join("config")).is_ok());
        let policy = json!({
            "code_roots": [root],
            "project_cache_probe": {
                "rules": [{"id":"x","markers":["marker"],"artifact_dir":"art","evidence_files":["tag"],"idle_days":1}]
            }
        });
        assert!(std::fs::write(home.join("config/policy.json"), policy.to_string()).is_ok());
    }
    let id_a =
        call(&home_a, json!({"cacheMode":"fresh"}))["result"]["structuredContent"]["snapshotId"]
            .clone();
    assert!(id_a.is_string());
    let first_b =
        call(&home_b, json!({"cacheMode":"fresh"}))["result"]["structuredContent"]["snapshotId"]
            .clone();
    assert!(first_b.is_string());
    for _ in 0..7 {
        let next = call(&home_b, json!({"cacheMode":"fresh"}));
        assert!(next["result"]["structuredContent"]["snapshotId"].is_string());
    }
    // `home_b` filled the remaining global slots and pushed one more: its own oldest entry must be evicted first.
    let delta_a = call(&home_a, json!({"afterSnapshot":id_a}));
    assert_eq!(
        delta_a["result"]["structuredContent"]["changeCount"], 0,
        "{delta_a}"
    );
    assert_eq!(
        call(&home_b, json!({"afterSnapshot":first_b}))["error"]["code"],
        -32602
    );
}

#[cfg(target_os = "linux")]
#[path = "project_cache/refresh.rs"]
mod refresh;

#[cfg(target_os = "linux")]
#[path = "project_cache/wide.rs"]
mod wide;

#[cfg(windows)]
mod win_watch {
    use super::*;
    use std::{
        fs,
        time::{Duration, SystemTime},
    };

    fn age(path: &Path) {
        maint_win32::os_env::set_dir_modified(
            path,
            SystemTime::now() - Duration::from_secs(45 * 86_400),
        )
        .ok();
        if let Ok(f) = fs::OpenOptions::new().write(true).open(path) {
            let _ = f.set_modified(SystemTime::now() - Duration::from_secs(45 * 86_400));
        }
    }

    fn setup(home: &Path, watch_alias_policy: &str) {
        maint_win32::init_win32_pal_ports();
        let cfg = home.join("config");
        let parts = home.join("work/out/parts");
        assert!(fs::create_dir_all(&cfg).is_ok());
        for i in 0..8 {
            let d = parts.join(format!("{i:04}"));
            assert!(fs::create_dir_all(&d).is_ok());
            let f = d.join("blob");
            assert!(fs::write(&f, vec![1u8; 32 + i]).is_ok());
            age(&f);
            age(&d);
        }
        for rel in ["work/marker", "work/out/proof"] {
            let p = home.join(rel);
            assert!(fs::write(&p, b"").is_ok());
            age(&p);
        }
        let policy = json!({
            "code_roots": [home.join("work")],
            "project_cache_probe": {
                "watch_ttl_ms": 30000,
                "check_links": false,
                "watch_alias_policy": watch_alias_policy,
                "rules": [{
                    "id": "builder",
                    "markers": ["marker"],
                    "artifact_dir": "out",
                    "evidence_files": ["proof"],
                    "partition_dir": "parts",
                    "idle_days": 30
                }]
            }
        });
        assert!(fs::write(cfg.join("policy.json"), policy.to_string()).is_ok());
        std::thread::sleep(Duration::from_millis(50));
    }

    #[test]
    fn windows_watch_alias_policy_supports_conservative_and_verify_dirty_unit() {
        let _serial = SNAPSHOTS.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(tmp_a) = tempfile::tempdir() else {
            return;
        };
        setup(tmp_a.path(), "reset_on_change");
        let s1 = call(tmp_a.path(), json!({"cacheMode":"reuse"}));
        let sc1 = &s1["result"]["structuredContent"];
        assert_eq!(sc1["complete"], true, "{s1}");
        assert_eq!(sc1["source"], "scan");
        let q1 = call(tmp_a.path(), json!({"cacheMode":"reuse"}));
        assert_eq!(q1["result"]["structuredContent"]["source"], "watch", "{q1}");
        assert_eq!(q1["result"]["structuredContent"]["entriesVisited"], 0);
        let target_a = tmp_a.path().join("work/out/parts/0002/blob");
        assert!(fs::write(&target_a, vec![2u8; 32]).is_ok());
        age(&target_a);
        std::thread::sleep(Duration::from_millis(50));
        let r1 = call(tmp_a.path(), json!({"cacheMode":"reuse"}));
        assert_eq!(
            r1["result"]["structuredContent"]["source"], "scan",
            "reset_on_change must fall back to full scan when check_links=false: {r1}"
        );

        let Ok(tmp_b) = tempfile::tempdir() else {
            return;
        };
        setup(tmp_b.path(), "verify_dirty_unit");
        let s2 = call(tmp_b.path(), json!({"cacheMode":"reuse"}));
        assert_eq!(s2["result"]["structuredContent"]["complete"], true, "{s2}");
        let q2 = call(tmp_b.path(), json!({"cacheMode":"reuse"}));
        assert_eq!(q2["result"]["structuredContent"]["source"], "watch", "{q2}");
        let target_b = tmp_b.path().join("work/out/parts/0002/blob");
        for _ in 0..20 {
            let _ = fs::write(&target_b, vec![3u8; 34]);
        }
        age(&target_b);
        std::thread::sleep(Duration::from_millis(50));
        let r2 = call(tmp_b.path(), json!({"cacheMode":"reuse"}));
        assert_eq!(
            r2["result"]["structuredContent"]["source"], "refresh",
            "verify_dirty_unit must incrementally refresh single clean unit: {r2}"
        );
        assert_eq!(r2["result"]["structuredContent"]["directoriesRead"], 1);

        // External hardlink added after snapshot must revoke incremental refresh.
        let ext = tmp_b.path().join("external_alias");
        if fs::hard_link(&target_b, &ext).is_ok() {
            let _ = fs::write(&target_b, vec![4u8; 34]);
            age(&target_b);
            std::thread::sleep(Duration::from_millis(50));
            let r3 = call(tmp_b.path(), json!({"cacheMode":"reuse"}));
            assert_eq!(
                r3["result"]["structuredContent"]["source"], "scan",
                "verify_dirty_unit must detect new external hardlink and rescan: {r3}"
            );
        }
    }
}
