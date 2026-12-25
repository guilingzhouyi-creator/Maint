//! Zero-heap Ring 1 package transaction & 72h growth ledger contracts (`os-svc-rescue`).

use os_abi::error::KernelErrorCode;
use os_svc_rescue::{StaticGrowthSample, StaticPkgSpec, ZeroAllocGrowthLedger, ZeroAllocPkgStore};

#[test]
fn zero_alloc_pkg_store_enforces_shared_blob_refcounts_and_dep_guards() {
    let mut store = ZeroAllocPkgStore::<8, 16>::new_zero();
    let shared_blob = [0xAA; 32];
    let v1_blob = [0x11; 32];
    let v2_blob = [0x22; 32];

    let g1 = store.install_version(
        &StaticPkgSpec {
            pkg_name: "gate-shell",
            version: "1.0.0",
            content_digest: [1; 32],
            blob_hashes: &[(shared_blob, 4096), (v1_blob, 8192)],
            runtime_deps: &[],
        },
        true,
    );
    assert_eq!(g1, Ok(1));

    // Active version cannot be uninstalled.
    assert_eq!(
        store.uninstall_version("gate-shell", "1.0.0"),
        Err(KernelErrorCode::PermissionDenied)
    );

    // Install v2 sharing `shared_blob`, activating v2.
    assert!(
        store
            .install_version(
                &StaticPkgSpec {
                    pkg_name: "gate-shell",
                    version: "2.0.0",
                    content_digest: [2; 32],
                    blob_hashes: &[(shared_blob, 4096), (v2_blob, 16384)],
                    runtime_deps: &[],
                },
                true,
            )
            .is_ok()
    );

    // Dependent plugin pins v1.0.0.
    assert!(
        store
            .install_version(
                &StaticPkgSpec {
                    pkg_name: "gate-ext",
                    version: "1.0.0",
                    content_digest: [3; 32],
                    blob_hashes: &[([0x33; 32], 1024)],
                    runtime_deps: &[("gate-shell", "1.0.0")],
                },
                false,
            )
            .is_ok()
    );
    assert_eq!(
        store.uninstall_version("gate-shell", "1.0.0"),
        Err(KernelErrorCode::ProviderConflict)
    );

    // Uninstall dependent, then uninstall v1 -> reclaims v1_blob only, retains shared_blob!
    assert!(store.uninstall_version("gate-ext", "1.0.0").is_ok());
    let rep_res = store.uninstall_version("gate-shell", "1.0.0");
    assert!(rep_res.is_ok());
    if let Ok(rep) = rep_res {
        assert_eq!(rep.reclaimed_blobs, 1);
        assert_eq!(rep.reclaimed_physical_bytes, 8192);
        assert_eq!(rep.retained_shared_blobs, 1);
    }
}

#[test]
fn zero_alloc_growth_ledger_ranks_72h_window_deterministically() {
    let mut ledger = ZeroAllocGrowthLedger::<16>::new_zero();
    let now = 500_000u64;
    // Expired sample (> 72h old) must be ignored.
    ledger.record(StaticGrowthSample {
        epoch_secs: now - ZeroAllocGrowthLedger::<16>::WINDOW_72H_SECS - 10,
        domain_id: 9,
        delta_bytes: 999_999,
    });
    ledger.record(StaticGrowthSample {
        epoch_secs: now - 100,
        domain_id: 2,
        delta_bytes: 4096,
    });
    ledger.record(StaticGrowthSample {
        epoch_secs: now - 50,
        domain_id: 3,
        delta_bytes: 8192,
    });
    ledger.record(StaticGrowthSample {
        epoch_secs: now - 10,
        domain_id: 2,
        delta_bytes: 8192,
    });
    let mut out = [(0u16, 0i64); 8];
    let n = ledger.top_growers_72h(now, &mut out);
    assert_eq!(n, 2);
    assert_eq!(out[0], (2, 12288));
    assert_eq!(out[1], (3, 8192));
}
