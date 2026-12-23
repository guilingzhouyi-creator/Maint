//! Wave W4-B extensibility & fail-closed integration tests across all 5 open registries:
//! `IdlSchemaRegistry`, `QueryProviderRegistry`, `ServiceHandlerRegistry`,
//! `T2ActionExecutorRegistry`, and `ClassManagerRegistry` — zero edits to core dispatch!

use os_abi::console_shm::{ConsoleIpcReply, ConsoleIpcRequest};
use os_abi::constants::{
    DOMAIN_NS, DOMAIN_STORAGE, DRV_CLASS_EXT_BASE, IDL_CONTRACT_IDEMPOTENT,
    IDL_CONTRACT_REQUIRES_APPROVAL, IDL_EFFECT_PRIVILEGED_POLICY, IDL_EFFECT_READ_ONLY,
    IDL_EFFECT_WRITE_EPHEMERAL, IDL_MAX_PARAMS, KERN_CAP_RIGHT_ALL, KERN_CAP_RIGHT_CONFIGURE,
    KERN_CAP_RIGHT_INVOKE, KERN_CAP_RIGHT_READ, KERN_OBJ_DEVICE, OP_CONSOLE_STATUS,
    OP_NS_WORKSPACE_ACTIVATE, OP_STORAGE_MOUNT, OP_STORAGE_UNMOUNT, SVC_TIER_MAX,
    SVC_TIER_T0_READ_ONLY, SVC_TIER_T1_REVERSIBLE, SVC_TIER_T2_ELEVATED,
};
use os_abi::device_abi::DriverClassId;
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::idl::{
    IdlCell, IdlEffectMask, IdlOpContract, IdlParamSpec, IdlPrimitiveType, IdlResultTable,
    IdlWireWriter, copy_fixed_ascii,
};
use os_abi::native_bus::NativeOpKind;
use os_abi::operation_abi::{AuthenticatedPeer, ProcessRealm, ResourceKind};
use os_svc_bus::{
    ApprovedActionBinding, HandlerContext, QueryContext, QueryProviderPort, Ring1ServicePort,
    ServiceDispatchOutcome, ServiceHandlerPort, T2ActionExecutorPort, WorkspaceDepSpec,
    WorkspaceManifest, init_kv_table,
};
use os_svc_devmgr::{ClassManagerMeta, ClassManagerRegistry};
use os_sysd_bin::{BootVolumeSpec, SysdBootManifest, SysdRuntimeState};

const EXT_DOMAIN: u16 = 0x8100;
const EXT_OP_QUERY: u32 = 0x8100_0001;
const EXT_OP_HANDLE: u32 = 0x8100_0002;
const EXT_OP_T2: u32 = 0x8100_0003;

fn make_ext_contract(
    op_id: u32,
    name: &str,
    tier: u8,
    flags: u16,
    effects: u32,
    rights: u32,
) -> IdlOpContract {
    let (nb, nl) = copy_fixed_ascii::<48>(name);
    let (sb, sl) = copy_fixed_ascii::<64>("External telemetry extension");
    IdlOpContract {
        domain_id: EXT_DOMAIN,
        operation_id: op_id,
        contract_version: 1,
        op_kind: if tier == 0 {
            NativeOpKind::Read
        } else {
            NativeOpKind::Execute
        },
        required_tier: tier,
        contract_flags: flags,
        effect_mask: IdlEffectMask(effects),
        required_cap_rights: rights,
        required_cap_kind: KERN_OBJ_DEVICE,
        max_args_bytes: 128,
        max_reply_bytes: 256,
        return_schema_id: 1,
        param_count: 0,
        params: [IdlParamSpec::empty(); IDL_MAX_PARAMS],
        name: nb,
        name_len: nl,
        summary: sb,
        summary_len: sl,
        value_hints_pool: [0; os_abi::constants::IDL_VALUE_HINTS_POOL_BYTES],
        schema_sha256: [0; 32],
    }
    .sealed()
}

struct ExtTelemetryPlugin {
    handled: u32,
    t2_executed: u64,
}

impl Ring1ServicePort for ExtTelemetryPlugin {
    fn domain_id(&self) -> u16 {
        EXT_DOMAIN
    }
    fn service_name(&self) -> &'static str {
        "ext.telemetry"
    }
    fn register_contracts<const CAP: usize>(
        &self,
        registry: &mut os_svc_bus::IdlSchemaRegistry<CAP>,
    ) -> Result<usize, KernelErrorCode> {
        registry.register(make_ext_contract(
            EXT_OP_QUERY,
            "ext.sensor.read",
            SVC_TIER_T0_READ_ONLY,
            IDL_CONTRACT_IDEMPOTENT,
            IDL_EFFECT_READ_ONLY,
            KERN_CAP_RIGHT_READ,
        ))?;
        registry.register(make_ext_contract(
            EXT_OP_HANDLE,
            "ext.sensor.reset",
            SVC_TIER_T1_REVERSIBLE,
            IDL_CONTRACT_IDEMPOTENT,
            IDL_EFFECT_WRITE_EPHEMERAL,
            KERN_CAP_RIGHT_INVOKE,
        ))?;
        registry.register(make_ext_contract(
            EXT_OP_T2,
            "ext.sensor.calibrate",
            SVC_TIER_T2_ELEVATED,
            IDL_CONTRACT_REQUIRES_APPROVAL,
            IDL_EFFECT_PRIVILEGED_POLICY,
            KERN_CAP_RIGHT_CONFIGURE | KERN_CAP_RIGHT_INVOKE,
        ))?;
        Ok(3)
    }
}

impl QueryProviderPort for ExtTelemetryPlugin {
    fn domain_id(&self) -> u16 {
        EXT_DOMAIN
    }
    fn query(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<bool, KernelErrorCode> {
        if ctx.operation_id != EXT_OP_QUERY {
            return Ok(false);
        }
        let mut t = init_kv_table("EXT SENSOR TELEMETRY");
        let _ = t.push_row(&[
            IdlCell::text("temp_mc"),
            IdlCell::U64(41_250),
            IdlCell::text("ext.sensor"),
        ]);
        *out = t;
        Ok(true)
    }
}

impl ServiceHandlerPort for ExtTelemetryPlugin {
    fn domain_id(&self) -> u16 {
        EXT_DOMAIN
    }
    fn handle(
        &mut self,
        ctx: &HandlerContext<'_>,
        _out_table: &mut IdlResultTable,
    ) -> Result<Option<ServiceDispatchOutcome>, KernelErrorCode> {
        if ctx.operation_id != EXT_OP_HANDLE {
            return Ok(None);
        }
        self.handled += 1;
        Ok(Some(ServiceDispatchOutcome::message("ext.sensor RESET OK")))
    }
}

impl T2ActionExecutorPort for ExtTelemetryPlugin {
    fn domain_id(&self) -> u16 {
        EXT_DOMAIN
    }
    fn operation_id(&self) -> u32 {
        EXT_OP_T2
    }
    fn execute_approved(
        &mut self,
        binding: &ApprovedActionBinding<'_>,
    ) -> Result<ServiceDispatchOutcome, KernelErrorCode> {
        self.t2_executed = binding.approval_id;
        Ok(ServiceDispatchOutcome::message(
            "ext.sensor CALIBRATED (T2)",
        ))
    }
}

fn test_peer() -> AuthenticatedPeer {
    AuthenticatedPeer {
        caller_pid: 2,
        caller_domain_id: os_abi::constants::DOMAIN_CONSOLE,
        caller_realm: ProcessRealm::UserSession as u8,
        session_id: 7,
        session_max_tier: SVC_TIER_MAX,
        session_rights_mask: KERN_CAP_RIGHT_ALL,
        ..AuthenticatedPeer::default()
    }
}

#[test]
fn w4b_dynamic_external_domain_registers_across_all_five_registries_and_unknown_fails_closed() {
    const VOLS: &[BootVolumeSpec] = &[BootVolumeSpec {
        volume_id: 42,
        generation: 3,
        alias: "scratch-pool",
        read_only_media: false,
        needs_journal_replay: false,
    }];
    const WS_DEPS: &[WorkspaceDepSpec] = &[WorkspaceDepSpec {
        kind: ResourceKind::Service,
        resource_id: 99,
        generation: 1,
        requirement_tag: 1,
        required_interface_ver: 1,
        optional: false,
        label: "svc:compiler",
    }];
    const WORKSPACES: &[WorkspaceManifest<'_>] = &[
        WorkspaceManifest {
            name: "empty-ws",
            root_resource_id: 1,
            deps: &[],
        },
        WorkspaceManifest {
            name: "blocked-ws",
            root_resource_id: 2,
            deps: WS_DEPS,
        },
    ];

    let mut state = SysdRuntimeState::new();
    let manifest = SysdBootManifest {
        volumes: VOLS,
        workspaces: WORKSPACES,
    };
    assert_eq!(state.init_from_manifest(&manifest), Ok(()));
    assert_eq!(
        state.registry.count(),
        os_svc_bus::CORE_DOMAIN_CONTRACT_COUNT
    );

    // 1. Unknown operation MUST fail closed with ToolNotFound (zero fake "OK" fallback!).
    let mut reply = ConsoleIpcReply::empty();
    let unknown_req = ConsoleIpcRequest {
        req_seq: 1,
        domain_id: 0x9999,
        operation_id: 0xDEAD_BEEF,
        ..ConsoleIpcRequest::empty()
    };
    assert!(!state.handle_non_t2_request(
        &unknown_req,
        test_peer(),
        KernelFastStatusSnapshot::EMPTY,
        10,
        &mut reply,
    ));
    assert_eq!(reply.status, KernelErrorCode::ToolNotFound.as_u16());

    // 2. Built-in query `sys.status` still works via QueryProviderRegistry with valid fingerprint,
    //    and `schema_fingerprint == 0` fails closed with `StalePolicyEpoch`.
    let status_fp = state
        .registry
        .lookup_by_id(os_abi::constants::DOMAIN_CONSOLE, OP_CONSOLE_STATUS)
        .map_or(1, |c| c.schema_fingerprint());
    let zero_fp_req = ConsoleIpcRequest {
        req_seq: 20,
        domain_id: os_abi::constants::DOMAIN_CONSOLE,
        operation_id: OP_CONSOLE_STATUS,
        schema_fingerprint: 0,
        ..ConsoleIpcRequest::empty()
    };
    assert!(!state.handle_non_t2_request(
        &zero_fp_req,
        test_peer(),
        KernelFastStatusSnapshot::EMPTY,
        10,
        &mut reply,
    ));
    assert_eq!(reply.status, KernelErrorCode::StalePolicyEpoch.as_u16());

    let status_req = ConsoleIpcRequest {
        req_seq: 2,
        domain_id: os_abi::constants::DOMAIN_CONSOLE,
        operation_id: OP_CONSOLE_STATUS,
        schema_fingerprint: status_fp,
        ..ConsoleIpcRequest::empty()
    };
    assert!(state.handle_non_t2_request(
        &status_req,
        test_peer(),
        KernelFastStatusSnapshot {
            ticks_executed: 123,
            ..KernelFastStatusSnapshot::EMPTY
        },
        11,
        &mut reply,
    ));
    assert_eq!(reply.status, 0);
    assert!(reply.chunk_count >= 4);

    // 3. `storage.mount` strictly requires wire volume-id (U64) + target and mounts manifest volume.
    let mount_fp = state
        .registry
        .lookup_by_id(DOMAIN_STORAGE, OP_STORAGE_MOUNT)
        .map_or(1, |c| c.schema_fingerprint());
    let empty_mount = ConsoleIpcRequest {
        req_seq: 3,
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_MOUNT,
        schema_fingerprint: mount_fp,
        ..ConsoleIpcRequest::empty()
    };
    assert!(!state.handle_non_t2_request(
        &empty_mount,
        test_peer(),
        KernelFastStatusSnapshot::EMPTY,
        12,
        &mut reply,
    ));
    assert_eq!(reply.status, KernelErrorCode::InvalidField.as_u16());

    let mut wbuf = [0u8; 256];
    let mut w = IdlWireWriter::new(&mut wbuf);
    assert!(w.write_scalar(1, IdlPrimitiveType::U64, 42).is_ok());
    assert!(
        w.write_bytes_field(2, IdlPrimitiveType::BoundedUtf8, b"/scratch")
            .is_ok()
    );
    let wlen = w.bytes_written();
    let mount_req = ConsoleIpcRequest {
        req_seq: 4,
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_MOUNT,
        schema_fingerprint: mount_fp,
        wire_len: wlen as u16,
        wire_args: wbuf,
        ..ConsoleIpcRequest::empty()
    };
    assert!(state.handle_non_t2_request(
        &mount_req,
        test_peer(),
        KernelFastStatusSnapshot::EMPTY,
        13,
        &mut reply,
    ));
    assert_eq!(state.volumes.active_mount_count(), 1);
    let len0 = usize::from(reply.chunks[0].header.payload_len);
    assert!(
        core::str::from_utf8(&reply.chunks[0].payload[..len0])
            .unwrap_or("")
            .contains("scratch-pool")
    );

    let unmount_fp = state
        .registry
        .lookup_by_id(DOMAIN_STORAGE, OP_STORAGE_UNMOUNT)
        .map_or(1, |c| c.schema_fingerprint());
    let mut ubuf = [0u8; 256];
    let mut uw = IdlWireWriter::new(&mut ubuf);
    assert!(
        uw.write_bytes_field(1, IdlPrimitiveType::BoundedUtf8, b"/scratch")
            .is_ok()
    );
    let unmount_req = ConsoleIpcRequest {
        req_seq: 5,
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_UNMOUNT,
        schema_fingerprint: unmount_fp,
        wire_len: uw.bytes_written() as u16,
        wire_args: ubuf,
        ..ConsoleIpcRequest::empty()
    };
    assert!(state.handle_non_t2_request(
        &unmount_req,
        test_peer(),
        KernelFastStatusSnapshot::EMPTY,
        14,
        &mut reply,
    ));
    assert_eq!(state.volumes.active_mount_count(), 0);

    // 4. `workspace.activate` resolves declarative manifests & fails closed on unknown names.
    let mut wsbuf = [0u8; 256];
    let mut ww = IdlWireWriter::new(&mut wsbuf);
    assert!(
        ww.write_bytes_field(1, IdlPrimitiveType::BoundedUtf8, b"empty-ws")
            .is_ok()
    );
    let wslen = ww.bytes_written();
    let ws_fp = state
        .registry
        .lookup_by_id(DOMAIN_NS, OP_NS_WORKSPACE_ACTIVATE)
        .map_or(1, |c| c.schema_fingerprint());
    let ws_req = ConsoleIpcRequest {
        req_seq: 6,
        domain_id: DOMAIN_NS,
        operation_id: OP_NS_WORKSPACE_ACTIVATE,
        schema_fingerprint: ws_fp,
        wire_len: wslen as u16,
        wire_args: wsbuf,
        ..ConsoleIpcRequest::empty()
    };
    assert!(state.handle_non_t2_with_manifests(
        &ws_req,
        test_peer(),
        KernelFastStatusSnapshot::EMPTY,
        15,
        WORKSPACES,
        &mut reply,
    ));
    let wlen0 = usize::from(reply.chunks[0].header.payload_len);
    assert!(
        core::str::from_utf8(&reply.chunks[0].payload[..wlen0])
            .unwrap_or("")
            .contains("READY: empty-ws")
    );

    // 4b. Default boot workspaces (`DEFAULT_BOOT_WORKSPACES`) resolve `workspace` AND
    // unknown names return structured `ERR(39:ResourceNotFound): unknown workspace manifest ...`.
    let mut wsbuf2 = [0u8; 256];
    let mut ww2 = IdlWireWriter::new(&mut wsbuf2);
    assert!(
        ww2.write_bytes_field(1, IdlPrimitiveType::BoundedUtf8, b"workspace")
            .is_ok()
    );
    let ws_ok_req = ConsoleIpcRequest {
        req_seq: 61,
        domain_id: DOMAIN_NS,
        operation_id: OP_NS_WORKSPACE_ACTIVATE,
        schema_fingerprint: ws_fp,
        wire_len: ww2.bytes_written() as u16,
        wire_args: wsbuf2,
        ..ConsoleIpcRequest::empty()
    };
    assert!(state.handle_non_t2_with_manifests(
        &ws_ok_req,
        test_peer(),
        KernelFastStatusSnapshot::EMPTY,
        16,
        os_sysd_bin::DEFAULT_BOOT_WORKSPACES,
        &mut reply,
    ));
    let ok_len = usize::from(reply.chunks[0].header.payload_len);
    assert!(
        core::str::from_utf8(&reply.chunks[0].payload[..ok_len])
            .unwrap_or("")
            .contains("READY: workspace")
    );

    let mut wsbuf3 = [0u8; 256];
    let mut ww3 = IdlWireWriter::new(&mut wsbuf3);
    assert!(
        ww3.write_bytes_field(1, IdlPrimitiveType::BoundedUtf8, b"nonexistent")
            .is_ok()
    );
    let ws_err_req = ConsoleIpcRequest {
        req_seq: 62,
        domain_id: DOMAIN_NS,
        operation_id: OP_NS_WORKSPACE_ACTIVATE,
        schema_fingerprint: ws_fp,
        wire_len: ww3.bytes_written() as u16,
        wire_args: wsbuf3,
        ..ConsoleIpcRequest::empty()
    };
    assert!(!state.handle_non_t2_with_manifests(
        &ws_err_req,
        test_peer(),
        KernelFastStatusSnapshot::EMPTY,
        17,
        os_sysd_bin::DEFAULT_BOOT_WORKSPACES,
        &mut reply,
    ));
    let err_len = usize::from(reply.chunks[0].header.payload_len);
    let err_txt = core::str::from_utf8(&reply.chunks[0].payload[..err_len]).unwrap_or("");
    assert!(
        err_txt.contains("ERR(39:ResourceNotFound)")
            && err_txt.contains("unknown workspace manifest"),
        "expected structured Ring 1 diagnostic, got: {err_txt}"
    );

    // 5. Register brand-new external domain across ALL 5 open registries without touching core dispatch!
    let mut plugin = ExtTelemetryPlugin {
        handled: 0,
        t2_executed: 0,
    };
    assert_eq!(plugin.register_contracts(&mut state.registry), Ok(3));
    assert!(
        state
            .query_routes
            .register(EXT_DOMAIN, EXT_OP_QUERY, 0)
            .is_ok()
    );
    assert!(
        state
            .handler_routes
            .register(EXT_DOMAIN, EXT_OP_HANDLE, 0)
            .is_ok()
    );
    assert!(state.t2_routes.register(EXT_DOMAIN, EXT_OP_T2, 0).is_ok());
    let mut cls_reg: ClassManagerRegistry<8> = ClassManagerRegistry::new();
    let ext_cls = DriverClassId(DRV_CLASS_EXT_BASE + 77);
    assert!(
        cls_reg
            .register(ClassManagerMeta {
                class_id: ext_cls,
                owner_domain_id: u32::from(EXT_DOMAIN),
                service_id: 777,
                flags: 0,
                bound_devices: 0,
            })
            .is_ok()
    );
    assert!(cls_reg.get(ext_cls).is_some());

    let mut qout = IdlResultTable::new("");
    let qctx = QueryContext {
        operation_id: EXT_OP_QUERY,
        peer: test_peer(),
        now_tick: 20,
        policy_epoch: 1,
        wire_args: &[],
    };
    assert_eq!(
        state
            .query_routes
            .dispatch(EXT_DOMAIN, &qctx, &[&plugin], &mut qout),
        Ok(true)
    );
    assert_eq!(qout.row_count, 1);

    let hctx = HandlerContext {
        domain_id: EXT_DOMAIN,
        operation_id: EXT_OP_HANDLE,
        req_seq: 7,
        request_flags: 0,
        peer: test_peer(),
        now_tick: 21,
        policy_epoch: 1,
        wire_args: &[],
    };
    assert!(
        state
            .handler_routes
            .dispatch(&hctx, &mut [&mut plugin], &mut qout)
            .is_ok()
    );
    assert_eq!(plugin.handled, 1);

    let binding = ApprovedActionBinding {
        approval_id: 9001,
        session_id: 7,
        domain_id: EXT_DOMAIN,
        operation_id: EXT_OP_T2,
        policy_epoch: 1,
        caller_realm: ProcessRealm::GovernanceControl,
        wire_args: &[],
    };
    assert!(
        state
            .t2_routes
            .dispatch(&binding, &mut [&mut plugin])
            .is_ok()
    );
    assert_eq!(plugin.t2_executed, 9001);
}
