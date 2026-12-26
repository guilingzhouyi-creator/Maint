use maint_core::{FileStamp, SignatureAuditPolicy, SignatureAuditResult, SignatureState};
use maint_observe::signature_cache::SignatureCacheStore;

fn sample(state: SignatureState, ts: i64) -> SignatureAuditResult {
    SignatureAuditResult {
        state,
        signer_cn: None,
        stamp: FileStamp {
            size: 100,
            last_write_100ns: 10,
            change_time_100ns: 20,
        },
        checked_unix_ms: ts,
    }
}

#[test]
fn cache_enforces_determinism_era_and_eviction() {
    let policy = SignatureAuditPolicy {
        cache_max_entries: 2,
        ..SignatureAuditPolicy::default()
    };
    let mut store = SignatureCacheStore::new(policy);
    let era0 = store.era();
    let now = 1_800_000_000_000i64;

    assert!(!store.insert(era0, "C:\\a.exe", sample(SignatureState::Unknown, now)));
    assert!(!store.insert(era0, "C:\\a.exe", sample(SignatureState::Expired, now)));
    assert!(store.insert(
        era0,
        "C:\\a.exe",
        sample(SignatureState::Embedded, now - 10)
    ));
    assert!(store.insert(era0, "C:\\b.exe", sample(SignatureState::Unsigned, now - 5)));
    assert!(store.insert(era0, "C:\\c.exe", sample(SignatureState::Catalog, now)));
    assert_eq!(store.len(), 2);
    assert!(
        store
            .lookup(
                "c:\\a.exe",
                sample(SignatureState::Embedded, now).stamp,
                now
            )
            .is_none()
    );
    assert!(
        store
            .lookup("c:\\c.exe", sample(SignatureState::Catalog, now).stamp, now)
            .is_some()
    );

    store.forget();
    assert!(!store.insert(era0, "C:\\late.exe", sample(SignatureState::Embedded, now)));
    assert!(store.is_empty());
}

#[test]
fn cache_persists_and_reloads_atomically() {
    let dir_res = tempfile::tempdir();
    assert!(dir_res.is_ok());
    let Ok(dir) = dir_res else { return };
    let path = dir.path().join("signatures.json");
    let policy = SignatureAuditPolicy::default();
    let now = 1_800_000_000_000i64;

    let mut store = SignatureCacheStore::new(policy);
    assert!(store.insert(
        store.era(),
        "C:\\tool.exe",
        sample(SignatureState::Embedded, now)
    ));
    assert!(store.save_to_path(&path).is_ok());

    let loaded = SignatureCacheStore::load_from_path(&path, policy, now);
    assert_eq!(loaded.len(), 1);
    assert!(
        loaded
            .lookup(
                "C:\\TOOL.EXE",
                sample(SignatureState::Embedded, now).stamp,
                now
            )
            .is_some()
    );
}
