//! Compare owned and borrowed lookups on the same ledger in a release build.
//! Warm up once and alternate measurement order to reduce drift.
use maint_governance_core::{
    IdempotencyLedger, IdempotencyLookup, IdempotencyLookupRef, KernelConsumedReceipt,
};
use std::hint::black_box;
use std::time::Instant;

const SLOTS: usize = 1024;
const PASSES: usize = 512;
const SAMPLES: usize = 9;

fn measure(keys: &[String], mut probe: impl FnMut(&str)) -> f64 {
    let start = Instant::now();
    for _ in 0..PASSES {
        for key in keys {
            probe(black_box(key));
        }
    }
    start.elapsed().as_secs_f64() * 1e9 / (PASSES * keys.len()) as f64
}

fn main() {
    let mut ledger = IdempotencyLedger::with_quotas(SLOTS, SLOTS);
    let keys: Vec<_> = (0..SLOTS).map(|i| format!("operation-{i:04}")).collect();
    let absent: Vec<_> = keys.iter().map(|key| format!("{key}-absent")).collect();
    let hash = "a".repeat(64);
    let other = "b".repeat(64);
    for key in &keys {
        let receipt = KernelConsumedReceipt {
            decision_id: key.clone(),
            op_id: "maintenance".into(),
            action_name: "inspect".into(),
            principal_id: "agent".into(),
            consumed_epoch_secs: 1,
        };
        assert!(ledger.record(key.clone(), hash.clone(), receipt).is_ok());
    }
    for (case, inputs, digest) in [
        ("replay", &keys, &hash),
        ("conflict", &keys, &other),
        ("miss", &absent, &hash),
    ] {
        for key in inputs {
            let owned = ledger.lookup(key, digest);
            let view = ledger.lookup_ref(key, digest);
            assert_eq!(owned, IdempotencyLookup::from(view));
            match view {
                IdempotencyLookupRef::Fresh => assert_eq!(case, "miss"),
                IdempotencyLookupRef::Replay(r) => {
                    assert_eq!(case, "replay");
                    assert_eq!(&r.decision_id, key);
                }
                IdempotencyLookupRef::Conflict {
                    key: k,
                    prior_args_sha256,
                } => {
                    assert_eq!(case, "conflict");
                    assert_eq!(k, key);
                    assert_eq!(prior_args_sha256, hash);
                }
            }
        }
        let mut samples = [[0.0; SAMPLES]; 2];
        for n in 0..=SAMPLES {
            for i in [n % 2, 1 - n % 2] {
                let ns = if i == 0 {
                    measure(inputs, |key| {
                        black_box(ledger.lookup(key, black_box(digest)));
                    })
                } else {
                    measure(inputs, |key| {
                        black_box(ledger.lookup_ref(key, black_box(digest)));
                    })
                };
                if n > 0 {
                    samples[i][n - 1] = ns;
                }
            }
        }
        for (api, row) in ["owned", "borrowed"].iter().zip(samples.iter_mut()) {
            row.sort_by(f64::total_cmp);
            println!(
                "{case} {api} ns/op min={:.2} median={:.2} max={:.2}",
                row[0],
                row[SAMPLES / 2],
                row[SAMPLES - 1]
            );
        }
    }
}
