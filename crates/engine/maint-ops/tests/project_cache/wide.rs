use super::linux::{age, configure};
use super::*;
use std::{fs, io};

#[test]
fn rejected_batch_does_not_leak_rows_into_short_or_partial_units() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path();
    configure(home, json!({}));
    let parts = home.join("work/out/parts");
    // The existing blob is also a regular file. Exercise a partial final
    // slice, an exact batch and a one-row tail in successive units.
    for (unit, files) in [(0, 1536), (1, 1152), (2, 1280), (3, 1281)] {
        let dir = parts.join(unit.to_string());
        for index in 1..files {
            let path = dir.join(index.to_string());
            fs::write(&path, [1])?;
            age(&path);
        }
        age(&dir);
    }
    let mut policy: maint_core::Policy =
        serde_json::from_slice(&fs::read(home.join("config/policy.json"))?)?;
    let probe = policy
        .project_cache_probe
        .as_mut()
        .ok_or_else(|| io::Error::other("missing probe"))?;
    probe
        .rules
        .first_mut()
        .ok_or_else(|| io::Error::other("missing rule"))?
        .max_file_bytes = Some(32);
    let scan = |threads| {
        let mut policy = policy.clone();
        policy.hardware_guard.max_scan_threads = threads;
        let ctx = ExecutionContext::batch_readonly(None, None);
        maint_observe::project_cache::inspect(&policy, 0, 8, &ctx).map_err(io::Error::other)
    };
    // Change an existing file in place to avoid relying on lexical readdir order.
    let entries = fs::read_dir(parts.join("0"))?.collect::<io::Result<Vec<_>>>()?;
    for index in [1024usize, 1151, 1152, 1278] {
        let bad = entries
            .get(index)
            .ok_or_else(|| io::Error::other("short directory"))?
            .path();
        fs::write(&bad, [9; 33])?;
        age(&bad);
        let serial = scan(1)?;
        let batch = scan(4)?;
        if !batch.complete || batch.skipped.oversized != 1 || batch.eligible_count != 7 {
            return Err(io::Error::other(format!(
                "unexpected rejection at index {index}"
            )));
        }
        // Only execution cost and scratch allocation can differ.
        let mut expected = serde_json::to_value(serial)?;
        expected["elapsedMicros"] = batch.elapsed_micros.into();
        expected["budgetBytes"] = batch.budget_bytes.into();
        let actual = serde_json::to_value(batch)?;
        if actual != expected {
            return Err(io::Error::other(format!(
                "index {index}: {actual} != {expected}"
            )));
        }
        fs::write(&bad, [1])?;
        age(&bad);
    }
    Ok(())
}
