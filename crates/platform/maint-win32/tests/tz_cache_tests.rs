//! Regression tests verifying `(len, mtime)` cache invalidation in `read_env_tz_baseline`.

use maint_win32::tz_lookup::{EnvTzBaseline, read_env_tz_baseline, write_env_tz_baseline};

#[test]
fn env_tz_baseline_cache_returns_updated_content_after_write() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let path = dir.path().join("env-tz-baseline.json");
    let first = EnvTzBaseline {
        schema: 1,
        override_active: true,
        original_win_tz: "China Standard Time".to_owned(),
        managed_exit_iana: Some("America/Los_Angeles".to_owned()),
        ..Default::default()
    };
    assert!(write_env_tz_baseline(&path, &first).is_ok());
    let loaded1 = read_env_tz_baseline(&path);
    assert_eq!(
        loaded1
            .as_ref()
            .and_then(|b| b.managed_exit_iana.as_deref()),
        Some("America/Los_Angeles")
    );
    // Cached warm read returns identical content.
    let loaded2 = read_env_tz_baseline(&path);
    assert_eq!(
        loaded2
            .as_ref()
            .and_then(|b| b.managed_exit_iana.as_deref()),
        Some("America/Los_Angeles")
    );

    // Ensure distinct size + mtime on coarse filesystems.
    std::thread::sleep(std::time::Duration::from_millis(20));
    let second = EnvTzBaseline {
        schema: 1,
        override_active: false,
        original_win_tz: "China Standard Time".to_owned(),
        managed_exit_iana: Some("Asia/Tokyo".to_owned()),
        ..Default::default()
    };
    assert!(write_env_tz_baseline(&path, &second).is_ok());
    let loaded3 = read_env_tz_baseline(&path);
    assert_eq!(
        loaded3
            .as_ref()
            .and_then(|b| b.managed_exit_iana.as_deref()),
        Some("Asia/Tokyo")
    );
    assert_eq!(loaded3.as_ref().map(|b| b.override_active), Some(false));
}
