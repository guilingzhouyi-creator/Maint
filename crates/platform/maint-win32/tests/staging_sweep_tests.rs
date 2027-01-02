#![cfg(windows)]

use maint_core::sync::sweep_stale_sync_artifacts_in;
use std::fs;
use std::time::{Duration, SystemTime};

#[test]
fn win32_handle_relative_sweep_filters_names_age_readonly_wof_and_links() {
    maint_win32::init_win32_pal_ports();
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let root = td.path().join("root");
    let dir = root.join("stage");
    assert!(fs::create_dir_all(&dir).is_ok());

    let wait = Duration::from_secs(3600);
    let live = dir.join("live.tmp-sync");
    assert!(fs::write(&live, b"keep").is_ok());

    let old = dir.join("expired.TmP-SyNc");
    assert!(fs::write(&old, b"old").is_ok());
    if let Ok(f) = fs::OpenOptions::new().write(true).open(&old) {
        assert!(
            f.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(10))
                .is_ok(),
            "failed to backdate expired.TmP-SyNc"
        );
    }

    let future = dir.join("next.tmp-sync");
    assert!(fs::write(&future, b"future").is_ok());
    if let Ok(f) = fs::OpenOptions::new().write(true).open(&future) {
        let _ = f.set_modified(SystemTime::now() + wait);
    }

    let ro_old = dir.join("readonly.OLD-sync");
    assert!(fs::write(&ro_old, b"ro").is_ok());
    if let Ok(meta) = fs::metadata(&ro_old) {
        let mut perms = meta.permissions();
        perms.set_readonly(true);
        let _ = fs::set_permissions(&ro_old, perms);
    }

    let wof_old = dir.join("wof.old-sync");
    assert!(fs::write(&wof_old, vec![b'W'; 64 * 1024]).is_ok());
    let _ =
        maint_win32::wof::compress_file_wof(&wof_old, maint_win32::wof::WofAlgorithm::Lzx, None);

    assert!(fs::create_dir(dir.join("child.old-sync")).is_ok());
    assert!(fs::write(dir.join("near.old-sync!"), b"keep").is_ok());
    assert!(fs::write(dir.join("非ascii.old-sync"), b"non-ascii-check").is_ok());

    // Symlink/junction checks are skipped silently if unprivileged Developer Mode is off.
    let sym_file = dir.join("redirect.old-sync");
    let has_sym = std::os::windows::fs::symlink_file(&live, &sym_file).is_ok();
    let alias_root = td.path().join("alias_root");
    if std::os::windows::fs::symlink_dir(&root, &alias_root).is_ok() {
        assert_eq!(
            sweep_stale_sync_artifacts_in(&alias_root.join("stage"), Duration::ZERO),
            0,
            "must refuse sweeping through ancestor directory link"
        );
    }

    // Missing directory returns 0 cleanly without error or fallback.
    assert_eq!(
        sweep_stale_sync_artifacts_in(&td.path().join("missing"), Duration::ZERO),
        0
    );

    let removed = sweep_stale_sync_artifacts_in(&dir, wait);
    // old + ro_old + wof_old + 非ascii.old-sync (last 9 u16 units are ASCII ".old-sync")
    assert_eq!(
        removed,
        4,
        "unexpected removed count (old={} ro={} wof={} non_ascii={})",
        old.exists(),
        ro_old.exists(),
        wof_old.exists(),
        dir.join("非ascii.old-sync").exists(),
    );
    assert!(!old.exists());
    assert!(!ro_old.exists());
    assert!(!wof_old.exists());
    assert!(!dir.join("非ascii.old-sync").exists());
    assert_eq!(fs::read(&live).unwrap_or_default(), b"keep");
    assert!(future.is_file());
    assert!(dir.join("near.old-sync!").is_file());
    assert!(dir.join("child.old-sync").is_dir());
    if has_sym {
        assert!(sym_file.is_symlink());
    }
    assert_eq!(sweep_stale_sync_artifacts_in(&dir, wait), 0);
}

#[test]
fn win32_sweep_skips_exclusively_locked_file() {
    use std::os::windows::fs::OpenOptionsExt;
    maint_win32::init_win32_pal_ports();
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let locked = td.path().join("busy.old-sync");
    assert!(fs::write(&locked, b"busy").is_ok());
    let Ok(guard) = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&locked)
    else {
        return;
    };
    assert_eq!(sweep_stale_sync_artifacts_in(td.path(), Duration::ZERO), 0);
    assert!(locked.is_file());
    drop(guard);
    assert_eq!(sweep_stale_sync_artifacts_in(td.path(), Duration::ZERO), 1);
    assert!(!locked.exists());
}
