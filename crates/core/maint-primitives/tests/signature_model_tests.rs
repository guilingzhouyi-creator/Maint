use maint_primitives::{SignatureAuditPolicy, SignatureState};

#[test]
fn deterministic_cacheability_excludes_trust_and_clock_states() {
    assert!(SignatureState::Embedded.is_deterministic_cacheable());
    assert!(SignatureState::Catalog.is_deterministic_cacheable());
    assert!(SignatureState::Unsigned.is_deterministic_cacheable());
    assert!(SignatureState::Modified.is_deterministic_cacheable());

    assert!(!SignatureState::Package.is_deterministic_cacheable());
    assert!(!SignatureState::Untrusted.is_deterministic_cacheable());
    assert!(!SignatureState::Expired.is_deterministic_cacheable());
    assert!(!SignatureState::Invalid.is_deterministic_cacheable());
    assert!(!SignatureState::Unconfirmed.is_deterministic_cacheable());
    assert!(!SignatureState::Unknown.is_deterministic_cacheable());
}

#[test]
fn freshness_rejects_future_and_expired_timestamps() {
    let policy = SignatureAuditPolicy::default();
    let now = 1_800_000_000_000i64;
    assert!(policy.is_fresh(now, now));
    assert!(policy.is_fresh(now - 1_000, now));
    assert!(!policy.is_fresh(now + 1, now));
    assert!(!policy.is_fresh(now - policy.cache_ttl_ms(), now));
}
