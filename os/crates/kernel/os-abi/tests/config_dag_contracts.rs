//! Contract tests for `ConfigDagResolver` multi-layer tier precedence, explicit DAG edges,
//! cycle/missing-dep pruning, PolicyLock enforcement, and field-level sibling conflict fallback.

use os_abi::config_dag::{
    ConfigConflictKind, ConfigDagEdgeKind, ConfigDagResolver, ConfigLayerMeta, ConfigLayerTier,
};

const F0: u32 = 1 << 0;
const F1: u32 = 1 << 1;
const F2: u32 = 1 << 2;
const F3: u32 = 1 << 3;

#[test]
fn higher_tier_overrides_lower_tier_without_conflict() {
    let mut r = ConfigDagResolver::<8, 16>::ZERO;
    assert!(
        r.add_layer(ConfigLayerMeta {
            layer_id: 1,
            tier: ConfigLayerTier::SystemNative,
            field_mask: F0 | F1 | F2,
            lock_mask: 0,
            ..ConfigLayerMeta::ZERO
        })
        .is_ok()
    );
    assert!(
        r.add_layer(ConfigLayerMeta {
            layer_id: 20,
            tier: ConfigLayerTier::ThemePack,
            field_mask: F0 | F1,
            lock_mask: 0,
            ..ConfigLayerMeta::ZERO
        })
        .is_ok()
    );
    assert!(
        r.add_layer(ConfigLayerMeta {
            layer_id: 40,
            tier: ConfigLayerTier::UserConfig,
            field_mask: F1,
            lock_mask: 0,
            ..ConfigLayerMeta::ZERO
        })
        .is_ok()
    );
    let rep = r.resolve::<8>();
    assert_eq!(rep.conflicts.total_conflicts(), 0);
    assert_eq!(rep.apply_slice(), &[0, 1, 2]);
    assert_eq!(rep.effective_field_owner[0], 1); // ThemePack
    assert_eq!(rep.effective_field_owner[1], 2); // UserConfig
    assert_eq!(rep.effective_field_owner[2], 0); // SystemNative
}

#[test]
fn unordered_same_tier_siblings_fail_closed_per_field_while_non_colliding_fields_merge() {
    let mut r = ConfigDagResolver::<8, 16>::ZERO;
    assert!(
        r.add_layer(ConfigLayerMeta {
            layer_id: 1,
            tier: ConfigLayerTier::SystemNative,
            field_mask: F0 | F1 | F2,
            ..ConfigLayerMeta::ZERO
        })
        .is_ok()
    );
    assert!(
        r.add_layer(ConfigLayerMeta {
            layer_id: 21,
            tier: ConfigLayerTier::ThemePack,
            field_mask: F0 | F1,
            ..ConfigLayerMeta::ZERO
        })
        .is_ok()
    );
    assert!(
        r.add_layer(ConfigLayerMeta {
            layer_id: 22,
            tier: ConfigLayerTier::ThemePack,
            field_mask: F1 | F2,
            ..ConfigLayerMeta::ZERO
        })
        .is_ok()
    );
    let rep = r.resolve::<8>();
    assert_eq!(rep.conflict_field_mask, F1);
    assert_eq!(rep.conflicts.total_conflicts(), 1);
    assert_eq!(
        rep.conflicts.slice()[0].kind,
        ConfigConflictKind::UnorderedSiblingFieldCollision
    );
    assert_eq!(rep.conflicts.slice()[0].field_mask, F1);
    // Non-colliding fields F0 and F2 merge cleanly; colliding F1 falls back to native layer 0!
    assert_eq!(rep.effective_field_owner[0], 1);
    assert_eq!(rep.effective_field_owner[1], 0);
    assert_eq!(rep.effective_field_owner[2], 2);
}

#[test]
fn explicit_dag_edge_orders_same_tier_siblings_with_zero_conflict() {
    let mut r = ConfigDagResolver::<8, 16>::ZERO;
    assert!(
        r.add_layer(ConfigLayerMeta {
            layer_id: 1,
            tier: ConfigLayerTier::SystemNative,
            field_mask: F0 | F1,
            ..ConfigLayerMeta::ZERO
        })
        .is_ok()
    );
    assert!(
        r.add_layer(ConfigLayerMeta {
            layer_id: 21,
            tier: ConfigLayerTier::ThemePack,
            field_mask: F0 | F1,
            ..ConfigLayerMeta::ZERO
        })
        .is_ok()
    );
    assert!(
        r.add_layer(ConfigLayerMeta {
            layer_id: 22,
            tier: ConfigLayerTier::ThemePack,
            field_mask: F1,
            ..ConfigLayerMeta::ZERO
        })
        .is_ok()
    );
    // Layer 22 depends_on Layer 21 -> 21 applies first, then 22 cleanly overrides F1.
    assert!(r.add_edge(22, 21, ConfigDagEdgeKind::DependsOn).is_ok());
    let rep = r.resolve::<8>();
    assert_eq!(rep.conflicts.total_conflicts(), 0);
    assert_eq!(rep.conflict_field_mask, 0);
    assert_eq!(rep.effective_field_owner[0], 1);
    assert_eq!(rep.effective_field_owner[1], 2);
}

#[test]
fn cycle_missing_dep_mutual_exclusion_and_policy_lock_are_enforced_fail_closed() {
    let mut r = ConfigDagResolver::<8, 16>::ZERO;
    assert!(
        r.add_layer(ConfigLayerMeta {
            layer_id: 1,
            tier: ConfigLayerTier::SystemNative,
            field_mask: F0 | F1 | F2 | F3,
            ..ConfigLayerMeta::ZERO
        })
        .is_ok()
    );
    // Cycle pair 10 <-> 11
    assert!(
        r.add_layer(ConfigLayerMeta {
            layer_id: 10,
            tier: ConfigLayerTier::ThemePack,
            field_mask: F0,
            ..ConfigLayerMeta::ZERO
        })
        .is_ok()
    );
    assert!(
        r.add_layer(ConfigLayerMeta {
            layer_id: 11,
            tier: ConfigLayerTier::ThemePack,
            field_mask: F0,
            ..ConfigLayerMeta::ZERO
        })
        .is_ok()
    );
    assert!(r.add_edge(10, 11, ConfigDagEdgeKind::DependsOn).is_ok());
    assert!(r.add_edge(11, 10, ConfigDagEdgeKind::DependsOn).is_ok());
    // Missing hard dependency 12 -> 999
    assert!(
        r.add_layer(ConfigLayerMeta {
            layer_id: 12,
            tier: ConfigLayerTier::SiteOverlay,
            field_mask: F1,
            ..ConfigLayerMeta::ZERO
        })
        .is_ok()
    );
    assert!(r.add_edge(12, 999, ConfigDagEdgeKind::DependsOn).is_ok());
    // User tries to override F2 which PolicyLock locks!
    assert!(
        r.add_layer(ConfigLayerMeta {
            layer_id: 40,
            tier: ConfigLayerTier::UserConfig,
            field_mask: F2 | F3,
            ..ConfigLayerMeta::ZERO
        })
        .is_ok()
    );
    assert!(
        r.add_layer(ConfigLayerMeta {
            layer_id: 60,
            tier: ConfigLayerTier::PolicyLock,
            field_mask: F2,
            lock_mask: F2,
            ..ConfigLayerMeta::ZERO
        })
        .is_ok()
    );

    let rep = r.resolve::<16>();
    assert_eq!(rep.effective_field_owner[0], 0); // cycle pruned -> native
    assert_eq!(rep.effective_field_owner[1], 0); // missing dep pruned -> native
    assert_eq!(rep.effective_field_owner[2], 5); // PolicyLock owns F2
    assert_eq!(rep.effective_field_owner[3], 4); // UserConfig still owns unlocked F3
    assert!(
        rep.conflicts
            .slice()
            .iter()
            .any(|c| c.kind == ConfigConflictKind::DependencyCycle)
    );
    assert!(
        rep.conflicts
            .slice()
            .iter()
            .any(|c| c.kind == ConfigConflictKind::MissingHardDependency)
    );
    assert!(
        rep.conflicts
            .slice()
            .iter()
            .any(|c| c.kind == ConfigConflictKind::PolicyLockViolation)
    );
}

#[test]
fn after_optional_survives_cycled_target_and_conflicts_with_is_order_independent() {
    let mut r = ConfigDagResolver::<8, 16>::ZERO;
    assert!(
        r.add_layer(ConfigLayerMeta {
            layer_id: 1,
            tier: ConfigLayerTier::SystemNative,
            field_mask: F0 | F1 | F2,
            ..ConfigLayerMeta::ZERO
        })
        .is_ok()
    );
    // Cycle 10 <-> 11
    assert!(
        r.add_layer(ConfigLayerMeta {
            layer_id: 10,
            tier: ConfigLayerTier::ThemePack,
            field_mask: F0,
            ..ConfigLayerMeta::ZERO
        })
        .is_ok()
    );
    assert!(
        r.add_layer(ConfigLayerMeta {
            layer_id: 11,
            tier: ConfigLayerTier::ThemePack,
            field_mask: F0,
            ..ConfigLayerMeta::ZERO
        })
        .is_ok()
    );
    // Acyclic layer 20 has soft AfterOptional(10) -> must SURVIVE even though 10 is cycled!
    assert!(
        r.add_layer(ConfigLayerMeta {
            layer_id: 20,
            tier: ConfigLayerTier::SiteOverlay,
            field_mask: F1,
            ..ConfigLayerMeta::ZERO
        })
        .is_ok()
    );
    // Broken UserConfig 30 declares ConflictsWith(20) FIRST, then DependsOn(missing 999) ->
    // 30 must be pruned for MissingHardDependency BEFORE its ConflictsWith can kill valid 20!
    assert!(
        r.add_layer(ConfigLayerMeta {
            layer_id: 30,
            tier: ConfigLayerTier::UserConfig,
            field_mask: F2,
            ..ConfigLayerMeta::ZERO
        })
        .is_ok()
    );
    assert!(r.add_edge(10, 11, ConfigDagEdgeKind::DependsOn).is_ok());
    assert!(r.add_edge(11, 10, ConfigDagEdgeKind::DependsOn).is_ok());
    assert!(r.add_edge(20, 10, ConfigDagEdgeKind::AfterOptional).is_ok());
    assert!(r.add_edge(30, 20, ConfigDagEdgeKind::ConflictsWith).is_ok());
    assert!(r.add_edge(30, 999, ConfigDagEdgeKind::DependsOn).is_ok());

    let rep = r.resolve::<16>();
    assert_eq!(rep.effective_field_owner[0], 0); // cycled 10/11 pruned -> native
    assert_eq!(rep.effective_field_owner[1], 3); // layer 20 survived soft AfterOptional & dead conflictor!
    assert_eq!(rep.effective_field_owner[2], 0); // broken layer 30 pruned -> native
}
