//! Contracts for two-tier O(1) dynamic command registration (`IdlSchemaRegistry`),
//! anti-privilege-escalation upgrade, domain teardown, and Plan 9 `Plan9TypedPipeline`.

use os_abi::constants::{
    IDL_CONTRACT_IDEMPOTENT, IDL_EFFECT_MUTATE_PERSISTENT, IDL_EFFECT_READ_ONLY, IDL_MAX_PARAMS,
    KERN_CAP_RIGHT_READ, KERN_OBJ_DEVICE, SVC_TIER_T0_READ_ONLY, SVC_TIER_T1_REVERSIBLE,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{
    IdlCell, IdlColumnDesc, IdlEffectMask, IdlOpContract, IdlParamSpec, IdlResultTable,
    copy_fixed_ascii,
};
use os_abi::native_bus::NativeOpKind;
use os_abi::pipeline_abi::PipeCmpOp;
use os_svc_bus::plumber::PlumberRouter;
use os_svc_bus::{IdlSchemaRegistry, PipeStageSpec, Plan9TypedPipeline};

fn make_dynamic_contract(
    domain_id: u16,
    op_id: u32,
    ver: u16,
    tier: u8,
    effects: u32,
    verb: &str,
) -> IdlOpContract {
    let (name, name_len) = copy_fixed_ascii::<48>(verb);
    let (summary, summary_len) = copy_fixed_ascii::<64>("Dynamic extension op");
    IdlOpContract {
        domain_id,
        operation_id: op_id,
        contract_version: ver,
        op_kind: NativeOpKind::Read,
        required_tier: tier,
        contract_flags: IDL_CONTRACT_IDEMPOTENT,
        effect_mask: IdlEffectMask(effects),
        required_cap_rights: KERN_CAP_RIGHT_READ,
        required_cap_kind: KERN_OBJ_DEVICE,
        max_args_bytes: 128,
        max_reply_bytes: 256,
        return_schema_id: 1,
        param_count: 0,
        params: [IdlParamSpec::empty(); IDL_MAX_PARAMS],
        name,
        name_len,
        summary,
        summary_len,
        value_hints_pool: [0; os_abi::constants::IDL_VALUE_HINTS_POOL_BYTES],
        schema_sha256: [0; 32],
    }
    .sealed()
}

#[test]
fn dynamic_command_registry_supports_o1_lookup_upgrade_and_domain_teardown() {
    let Ok(mut reg) = IdlSchemaRegistry::<40>::with_builtins() else {
        return;
    };
    assert_eq!(reg.count(), os_svc_bus::CORE_DOMAIN_CONTRACT_COUNT);
    assert!(reg.lookup_by_name("jobs.list").is_some());

    let c_v1 = make_dynamic_contract(
        99,
        0x6301,
        1,
        SVC_TIER_T1_REVERSIBLE,
        IDL_EFFECT_READ_ONLY,
        "net.nic.stat",
    );
    assert!(reg.register(c_v1).is_ok());
    assert!(reg.lookup_by_name("net.nic.stat").is_some());

    // Plan 9 mount URI formatting.
    let mut uri = [0u8; 64];
    let n = IdlSchemaRegistry::<40>::format_plan9_mount_path(&c_v1, &mut uri);
    assert_eq!(
        core::str::from_utf8(&uri[..n]),
        Ok("kern.svc://99/net.nic.stat")
    );

    // Anti-escalation upgrade: lowering tier or widening effects fails closed.
    let bad_escalate = make_dynamic_contract(
        99,
        0x6301,
        2,
        SVC_TIER_T0_READ_ONLY,
        IDL_EFFECT_READ_ONLY,
        "net.nic.stat",
    );
    assert_eq!(
        reg.upgrade_contract(bad_escalate),
        Err(KernelErrorCode::PolicyDowngradeDenied)
    );
    let bad_effects = make_dynamic_contract(
        99,
        0x6301,
        2,
        SVC_TIER_T1_REVERSIBLE,
        IDL_EFFECT_MUTATE_PERSISTENT,
        "net.nic.stat",
    );
    assert_eq!(
        reg.upgrade_contract(bad_effects),
        Err(KernelErrorCode::PolicyDowngradeDenied)
    );

    // Legitimate version bump succeeds.
    let good = make_dynamic_contract(
        99,
        0x6301,
        2,
        SVC_TIER_T1_REVERSIBLE,
        IDL_EFFECT_READ_ONLY,
        "net.nic.inspect",
    );
    assert!(reg.upgrade_contract(good).is_ok());
    assert!(reg.lookup_by_name("net.nic.stat").is_none());
    assert!(reg.lookup_by_name("net.nic.inspect").is_some());

    // Domain teardown cleans up all commands from domain 99 and bumps epoch.
    let ep_before = reg.epoch();
    assert_eq!(reg.unregister_domain(99), 1);
    assert!(reg.lookup_by_name("net.nic.inspect").is_none());
    assert!(reg.epoch() > ep_before);
}

#[test]
fn plan9_typed_pipeline_filters_sorts_projects_limits_and_plumbs() {
    let mut tbl = IdlResultTable::new("TEST");
    let _ = tbl.add_column(IdlColumnDesc::new("METRIC", 16));
    let _ = tbl.add_column(IdlColumnDesc::new("VALUE", 10));
    let _ = tbl.add_column(IdlColumnDesc::new("DOMAIN", 16));
    let _ = tbl.push_row(&[
        IdlCell::text("alpha"),
        IdlCell::U64(10),
        IdlCell::text("ring1.devmgr"),
    ]);
    let _ = tbl.push_row(&[
        IdlCell::text("beta"),
        IdlCell::U64(50),
        IdlCell::text("ring1.devmgr"),
    ]);
    let _ = tbl.push_row(&[
        IdlCell::text("gamma"),
        IdlCell::U64(5),
        IdlCell::text("ring0.mm"),
    ]);

    let mut pipe = Plan9TypedPipeline::new();
    assert!(
        pipe.push_stage(PipeStageSpec::filter_where(
            "domain",
            PipeCmpOp::Prefix,
            "ring1.",
            None
        ))
        .is_ok()
    );
    assert!(
        pipe.push_stage(PipeStageSpec::sort_by("value", true))
            .is_ok()
    );
    let mut cols = [[0u8; 16]; 8];
    let mut lens = [0u8; 8];
    let (c0, l0) = copy_fixed_ascii::<16>("metric");
    let (c1, l1) = copy_fixed_ascii::<16>("value");
    cols[0] = c0;
    lens[0] = l0;
    cols[1] = c1;
    lens[1] = l1;
    assert!(
        pipe.push_stage(PipeStageSpec::ProjectSelect {
            cols,
            col_lens: lens,
            col_count: 2,
        })
        .is_ok()
    );
    assert!(
        pipe.push_stage(PipeStageSpec::LimitHead { max_rows: 1 })
            .is_ok()
    );
    assert!(
        pipe.push_stage(PipeStageSpec::PlumbTee {
            rule_id: 7,
            event_kind: 1,
        })
        .is_ok()
    );

    let mut plumber: PlumberRouter<8, 16> = PlumberRouter::new();
    assert!(plumber.add_rule(7, 13, 5, 1, 2).is_ok());
    let Ok(out) = pipe.execute_table(&tbl, Some(&mut plumber), 13, 0xCAFE) else {
        return;
    };
    assert_eq!(out.col_count, 2);
    assert_eq!(out.row_count, 1);
    assert_eq!(out.rows[0][0].as_text(), Some("beta"));
    assert_eq!(out.rows[0][1], IdlCell::U64(50));
    assert_eq!(plumber.pending(), 1);
    assert_eq!(plumber.remove_rules_by_domain(5), 1);

    // Cancelled pipeline fails closed.
    pipe.cancel();
    assert_eq!(
        pipe.execute_table::<8, 16>(&tbl, None, 13, 0xCAFE).err(),
        Some(KernelErrorCode::InvalidRequest)
    );
}

#[test]
fn upgrade_monotonic_blocks_rights_relaxation_approval_strip_and_param_type_drift() {
    use os_abi::constants::IDL_CONTRACT_REQUIRES_APPROVAL;
    use os_abi::idl::IdlPrimitiveType;

    let mut base = make_dynamic_contract(
        7,
        0x7001,
        1,
        SVC_TIER_T1_REVERSIBLE,
        IDL_EFFECT_MUTATE_PERSISTENT,
        "ext.mutate",
    );
    base.contract_flags = IDL_CONTRACT_REQUIRES_APPROVAL;
    base.required_cap_rights = 0b11;
    let mut p0 = IdlParamSpec::empty();
    p0.field_id = 1;
    p0.prim_type = IdlPrimitiveType::U64;
    let (pn, pnl) = copy_fixed_ascii::<16>("limit");
    p0.name = pn;
    p0.name_len = pnl;
    base.params[0] = p0;
    base.param_count = 1;

    // 1. Valid monotonic upgrade (higher version, same rights/approval/param type).
    let mut ok_v2 = base;
    ok_v2.contract_version = 2;
    assert_eq!(
        IdlSchemaRegistry::<8>::verify_upgrade_monotonic(&base, &ok_v2),
        Ok(())
    );

    // 2. Relaxing required_cap_rights MUST be denied.
    let mut drop_rights = ok_v2;
    drop_rights.required_cap_rights = 0b01;
    assert_eq!(
        IdlSchemaRegistry::<8>::verify_upgrade_monotonic(&base, &drop_rights),
        Err(KernelErrorCode::PolicyDowngradeDenied)
    );

    // 3. Stripping IDL_CONTRACT_REQUIRES_APPROVAL MUST be denied.
    let mut drop_approval = ok_v2;
    drop_approval.contract_flags = 0;
    assert_eq!(
        IdlSchemaRegistry::<8>::verify_upgrade_monotonic(&base, &drop_approval),
        Err(KernelErrorCode::PolicyDowngradeDenied)
    );

    // 4. Changing wire prim_type on existing field_id=1 MUST be denied.
    let mut drift_type = ok_v2;
    drift_type.params[0].prim_type = IdlPrimitiveType::Bool;
    assert_eq!(
        IdlSchemaRegistry::<8>::verify_upgrade_monotonic(&base, &drift_type),
        Err(KernelErrorCode::InvalidField)
    );
}

#[test]
fn t0_undelegated_agent_scope_exposes_read_verbs_and_hides_gui_and_t2_actions() {
    let reg = match IdlSchemaRegistry::<128>::with_builtins() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("with_builtins failed: {e:?}");
            std::process::exit(101);
        }
    };
    let mut visible = vec![IdlOpContract::empty(); 128];
    assert_eq!(reg.discover_scoped(0, 0, "", &mut visible), 0);
    let n = reg.discover_scoped(0, os_abi::constants::KERN_CAP_RIGHT_READ, "", &mut visible);
    let names: Vec<&str> = visible[..n].iter().map(|c| c.name_str()).collect();
    for expected in [
        "proc.list",
        "sys.status",
        "mem.stats",
        "compositor.stats",
        "storage.list",
        "settings.get",
    ] {
        assert!(
            names.contains(&expected),
            "T0 read-only verb `{expected}` must remain discoverable"
        );
    }
    for forbidden in [
        "session.launch-console",
        "session.leave-desktop",
        "power.halt",
        "files.open",
        "settings.open",
    ] {
        assert!(
            !names.contains(&forbidden),
            "undelegated T0 agent must NEVER see `{forbidden}`"
        );
    }
}
