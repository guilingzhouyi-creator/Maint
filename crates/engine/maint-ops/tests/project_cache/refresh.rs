use super::linux::{age, configure, read};
use super::*;
use std::fs;

fn check(value: &Value, key: &str, expected: impl Into<Value>) -> std::io::Result<()> {
    let expected = expected.into();
    if value[key] != expected {
        return Err(std::io::Error::other(format!(
            "expected {key}={expected}, received {value}"
        )));
    }
    Ok(())
}

#[test]
fn alias_added_between_scans_revokes_incremental_watch() -> std::io::Result<()> {
    let _serial = SNAPSHOTS.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir()?;
    let home = tmp.path();
    configure(home, json!({"watch_ttl_ms":30000,"check_links":false}));
    let reuse = || read(home, json!({"cacheMode":"reuse"}));
    check(&reuse(), "source", "scan")?;
    let blob = home.join("work/out/parts/7/blob");
    let external = home.join("external");
    fs::hard_link(&blob, &external)?;
    // Generate an event on the watched name even if link creation was silent.
    age(&blob);
    check(&reuse(), "source", "scan")?;
    fs::write(external, [9])?;
    check(&reuse(), "eligibleCount", 7)?;
    Ok(())
}

#[test]
fn burst_in_one_unit_coalesces_but_topology_still_invalidates() -> std::io::Result<()> {
    let _serial = SNAPSHOTS.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir()?;
    let home = tmp.path();
    configure(home, json!({"watch_ttl_ms":30000}));
    let reuse = || read(home, json!({"cacheMode":"reuse"}));
    check(&reuse(), "source", "scan")?;
    let unit = home.join("work/out/parts/2");
    for _ in 0..160 {
        fs::write(unit.join("blob"), [9])?;
    }
    age(&unit.join("blob"));
    let delta = reuse();
    check(&delta, "source", "refresh")?;
    check(&delta, "directoriesRead", 1)?;
    fs::write(unit.join("blob"), [1])?;
    fs::write(unit.join("new"), [1])?;
    check(&reuse(), "source", "scan")?;
    Ok(())
}

#[test]
fn partition_batches_match_serial_at_caps_and_after_skips() -> std::io::Result<()> {
    let _serial = SNAPSHOTS.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir()?;
    let home = tmp.path();
    configure(home, json!({}));
    let parts = home.join("work/out/parts");
    for i in 8..340 {
        let unit = parts.join(format!("{i:04}"));
        fs::create_dir(&unit)?;
        let file = unit.join("blob");
        fs::write(&file, vec![9; i])?;
        if i % 13 != 0 {
            age(&file);
        }
        if i % 23 == 0 {
            std::os::unix::fs::symlink(&file, unit.join("alias"))?;
        }
        // The first retry can leave too little global budget even for a
        // previously complete sibling. A later batch has a second large unit.
        let extras = match i {
            8 => 574,
            9 => 4,
            90 => 100,
            // A dense run forces narrower batches, then small units widen them.
            136..=184 => 65,
            _ => 0,
        };
        for n in 0..extras {
            let extra = unit.join(n.to_string());
            fs::write(&extra, [1])?;
            age(&extra);
        }
        // Exercise a reused worker across nested, empty and rejected units.
        // The 340 partitions also leave a partial batch at the end.
        if i % 17 == 0 {
            let nested = unit.join("nested");
            fs::create_dir(&nested)?;
            fs::write(nested.join("leaf"), [1; 4])?;
            age(&nested.join("leaf"));
            age(&nested);
        } else if i % 19 == 0 {
            fs::remove_file(&file)?;
        }
        age(&unit);
    }
    let mut policy: maint_core::Policy =
        serde_json::from_slice(&fs::read(home.join("config/policy.json"))?)?;
    for (cap, max_file_bytes) in [
        (500, None),
        (920, None),
        (922, None),
        (926, None),
        (1100, None),
        (50000, None),
        (50000, Some(300)),
    ] {
        if let Some(cfg) = policy.project_cache_probe.as_mut() {
            cfg.max_entries = cap;
            cfg.rules[0].max_file_bytes = max_file_bytes;
        }
        let mut scan = |threads| -> std::io::Result<(usize, Value)> {
            policy.hardware_guard.max_scan_threads = threads;
            let ctx = ExecutionContext::batch_readonly(None, None);
            let report = maint_observe::project_cache::inspect(&policy, 0, 8, &ctx)
                .map_err(std::io::Error::other)?;
            let budget = report.budget_bytes;
            let mut output = serde_json::to_value(report)?;
            output["elapsedMicros"] = Value::Null;
            output["budgetBytes"] = Value::Null;
            Ok((budget, output))
        };
        let (serial_budget, serial) = scan(1)?;
        check(&serial, "complete", cap == 50000)?;
        if cap != 50000 {
            check(&serial, "entriesVisited", cap)?;
            check(&serial, "stoppedBy", "maxEntries")?;
        } else {
            let oversized = max_file_bytes.map(|_| "oversized");
            for key in ["links", "recent", "belowMinimum"]
                .into_iter()
                .chain(oversized)
            {
                if serial["skipped"][key].as_u64().unwrap_or_default() == 0 {
                    return Err(std::io::Error::other(format!(
                        "missing skip coverage for {key}"
                    )));
                }
            }
        }
        let (batch_budget, batch) = scan(4)?;
        // A single CPU or unavailable pool may use the serial path.
        if !matches!(batch_budget.checked_sub(serial_budget), Some(0..=8192)) {
            return Err(std::io::Error::other(format!(
                "invalid partition scratch budget: serial={serial_budget} batch={batch_budget}"
            )));
        }
        if batch != serial {
            return Err(std::io::Error::other(format!(
                "cap={cap} serial={serial} batch={batch}"
            )));
        }
    }
    Ok(())
}

#[test]
fn alternating_writes_refresh_only_two_partitions_and_reorder_rows() -> std::io::Result<()> {
    let _serial = SNAPSHOTS.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir()?;
    let home = tmp.path();
    configure(home, json!({"watch_ttl_ms":30000}));
    let reuse = || read(home, json!({"cacheMode":"reuse"}));
    check(&reuse(), "source", "scan")?;
    let parts = home.join("work/out/parts");
    let a = parts.join("1/blob");
    let b = parts.join("7/blob");
    for _ in 0..140 {
        fs::write(&b, [1])?;
        fs::write(&a, [2; 55])?;
    }
    age(&a);
    age(&b);
    let delta = reuse();
    check(&delta, "source", "refresh")?;
    check(&delta, "directoriesRead", 2)?;
    check(&delta, "entriesVisited", 2)?;
    check(&delta["items"][0], "path", "out/parts/1")?;
    check(&delta["items"][7], "path", "out/parts/7")?;
    check(&reuse(), "source", "watch")?;
    fs::write(&a, [3; 54])?;
    age(&a);
    let stable = reuse();
    check(&stable, "source", "refresh")?;
    check(&stable["items"][0], "logicalBytes", 54)?;
    let fresh = read(home, json!({"cacheMode":"fresh"}));
    check(&fresh, "items", stable["items"].clone())
}
