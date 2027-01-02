#![cfg(windows)]

use maint_core::pal::cache::{Changes, DirectoryWatch};
use maint_win32::cache_watch::Win32CacheWatcher;
use std::fs;
use std::thread;
use std::time::Duration;

fn wait_for_changes(w: &mut Win32CacheWatcher) -> Changes {
    for _ in 0..40 {
        match w.changes() {
            Changes::Quiet => thread::sleep(Duration::from_millis(10)),
            other => return other,
        }
    }
    Changes::Quiet
}

#[test]
fn win32_cache_watch_coalesces_modified_and_resets_on_topology_or_conservative_mode() {
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let root = td.path();
    let p1 = root.join("out").join("parts").join("0001");
    let p2 = root.join("out").join("parts").join("0002");
    assert!(fs::create_dir_all(&p1).is_ok());
    assert!(fs::create_dir_all(&p2).is_ok());
    let f1 = p1.join("blob");
    let f2 = p2.join("blob");
    assert!(fs::write(&f1, b"init1").is_ok());
    assert!(fs::write(&f2, b"init2").is_ok());

    let Some(mut w) = Win32CacheWatcher::start(root, true) else {
        return;
    };
    assert!(w.include(root, None));
    assert!(w.include(&p1, Some(1)));
    assert!(w.include(&p2, Some(2)));
    assert!(matches!(w.changes(), Changes::Quiet));

    // Coalesce burst writes across two alternating units into distinct sorted IDs.
    for _ in 0..40 {
        let _ = fs::write(&f1, b"a");
        let _ = fs::write(&f2, b"b");
    }
    let first_change = wait_for_changes(&mut w);
    assert!(
        matches!(first_change, Changes::Units(ref ids) if ids == &[1, 2]),
        "expected coalesced Units([1, 2]) after writes"
    );

    // Creating a new file must fail closed with Reset.
    let Some(mut w2) = Win32CacheWatcher::start(root, true) else {
        return;
    };
    assert!(w2.include(root, None));
    assert!(w2.include(&p1, Some(1)));
    assert!(fs::write(p1.join("created.tmp"), b"new").is_ok());
    assert!(matches!(wait_for_changes(&mut w2), Changes::Reset));

    // Conservative mode (`allow_incremental = false`): quiet stays quiet, any write resets.
    let Some(mut wc) = Win32CacheWatcher::start(root, false) else {
        return;
    };
    assert!(wc.include(root, None));
    assert!(wc.include(&p2, Some(2)));
    assert!(matches!(wc.changes(), Changes::Quiet));
    assert!(fs::write(&f2, b"updated").is_ok());
    assert!(matches!(wait_for_changes(&mut wc), Changes::Reset));
}

#[test]
fn win32_cache_watch_100_cycles_start_poll_drop_cleanly() {
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    for _ in 0..100 {
        let Some(mut w) = Win32CacheWatcher::start(td.path(), true) else {
            return;
        };
        assert!(w.include(td.path(), None));
        assert!(w.unchanged());
        drop(w);
    }
}
