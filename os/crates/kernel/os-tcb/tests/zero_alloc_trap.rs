//! TrapAlloc zero-allocation verification for TCB hot paths (cspace, namespace, audit ring,
//! approval queue, governance gate, and MCP bus dispatch).

// ALLOW_REASON: const thread_local initializers are already used; clippy fires on macro expansion
#![allow(clippy::missing_const_for_thread_local)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use os_abi::Ring0ClientPort;
use os_abi::arch_port::{ArchPort, AsidPoolId, FrameId, IommuDomainId, PagePerms, VSpaceId};
use os_abi::boot_info::KernelBootInfo;
use os_abi::bus_frame::{BusFrameHeader, OperationManifest};
use os_abi::bus_payload::{ActionPayloadView, ElicitationRespondPayload};
use os_abi::codec::crc32c_abi;
use os_abi::constants::{
    ABI_BOOT_MAGIC, ABI_BUS_FRAME_MAGIC, ABI_PAGE_SHIFT_4K, ABI_VERSION, BUS_OP_TOOLS_CALL,
    KERN_ARCH_X86_64, KERN_BOOT_FLAG_STRICT_ABI, KERN_BOOT_FLAG_ZERO_PTY, KERN_CAP_FLAG_LIVE,
    KERN_OBJ_UNTYPED, SVC_APPROVAL_DECISION_APPROVE, SVC_MANIFEST_READ_ONLY,
    SVC_PRINCIPAL_AI_AGENT, SVC_TIER_MAX, SVC_TIER_T0_READ_ONLY,
};
use os_abi::error::KernelErrorCode;
use os_abi::native_bus::approval_action_sha256;
use os_abi::native_bus::{ApprovalAuthority, FrontendKind, NativePrincipalRole};
use os_abi::policy::{PrincipalCeiling, StaticNamespaceBinding, StaticUriPrefix};
use os_abi::policy_desc::StaticPolicyDesc;
use os_abi::uri::CanonicalUri;
use os_abi::{BootRingTable, MemoryMapEntry};
use os_tcb::KernelState;
use os_tcb::cspace::{CapEntry, CapSpace, EpochBitmap, NO_CAP};
use os_tcb::endpoint_ctx::{EndpointRole, RegisteredEndpoint};
use os_tcb::governance::AuditRing;
use os_tcb::governance::gate::{ChargeVector, GateRequest};
use os_tcb::ipc::ReplyTable;
use os_tcb::namespace::{NS_PERM_CONFIGURE, NS_PERM_READ, NS_PERM_WRITE, NamespaceTable};
use os_tcb::objects::BudgetContext;

thread_local! {
    static TRAP_ACTIVE: Cell<bool> = const { Cell::new(false) };
    static TRAP_COUNT: Cell<usize> = const { Cell::new(0) };
}

struct TrapAlloc;

// SAFETY: `TrapAlloc` forwards every allocation operation to `System` unchanged; the trap
// hook only increments a const-initialized thread-local counter and never allocates or panics.
unsafe impl GlobalAlloc for TrapAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = TRAP_ACTIVE.try_with(|a| {
            if a.get() {
                let _ = TRAP_COUNT.try_with(|c| c.set(c.get().saturating_add(1)));
            }
        });
        // SAFETY: forwarding the same layout to the system allocator is valid.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let _ = TRAP_ACTIVE.try_with(|a| {
            if a.get() {
                let _ = TRAP_COUNT.try_with(|c| c.set(c.get().saturating_add(1)));
            }
        });
        // SAFETY: `ptr` was allocated by `System` with the same `layout`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let _ = TRAP_ACTIVE.try_with(|a| {
            if a.get() {
                let _ = TRAP_COUNT.try_with(|c| c.set(c.get().saturating_add(1)));
            }
        });
        // SAFETY: `ptr`/`layout` came from `System` and `new_size` is a valid new layout size.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: TrapAlloc = TrapAlloc;

fn measure_zero_alloc<R>(f: impl FnOnce() -> R) -> R {
    TRAP_COUNT.with(|c| c.set(0));
    TRAP_ACTIVE.with(|a| a.set(true));
    let out = f();
    TRAP_ACTIVE.with(|a| a.set(false));
    let count = TRAP_COUNT.with(|c| c.get());
    assert_eq!(
        count, 0,
        "TCB hot path performed {count} heap allocation(s)"
    );
    out
}

#[derive(Debug, Default)]
struct NullArch;

impl ArchPort for NullArch {
    type Error = KernelErrorCode;
    fn zero_frame(&mut self, _frame: FrameId) -> Result<(), Self::Error> {
        Ok(())
    }
    fn map_frame(
        &mut self,
        _vspace: VSpaceId,
        _vaddr: u64,
        _frame: FrameId,
        _page_shift: u8,
        _perms: PagePerms,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn unmap_range(
        &mut self,
        _vspace: VSpaceId,
        _vaddr: u64,
        _len: u64,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn tlb_invalidate_range(
        &mut self,
        _vspace: VSpaceId,
        _asid: u16,
        _vaddr: u64,
        _len: u64,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn asid_assign(&mut self, _vspace: VSpaceId, _pool: AsidPoolId) -> Result<u16, Self::Error> {
        Ok(1)
    }
    fn iommu_map(
        &mut self,
        _domain: IommuDomainId,
        _iova: u64,
        _frame: FrameId,
        _len: u64,
        _perms: PagePerms,
    ) -> Result<(), Self::Error> {
        Err(KernelErrorCode::Unsupported)
    }
    fn iommu_unmap(
        &mut self,
        _domain: IommuDomainId,
        _iova: u64,
        _len: u64,
    ) -> Result<(), Self::Error> {
        Err(KernelErrorCode::Unsupported)
    }
    fn iommu_invalidate(&mut self, _domain: IommuDomainId) -> Result<(), Self::Error> {
        Err(KernelErrorCode::Unsupported)
    }
    fn irq_mask(&mut self, _irq: u16) -> Result<(), Self::Error> {
        Ok(())
    }
    fn irq_ack(&mut self, _irq: u16) -> Result<(), Self::Error> {
        Ok(())
    }
    fn smp_fence_acquire(&mut self) {}
    fn smp_fence_release(&mut self) {}
    fn ipi_send(&mut self, _target_cpu: u16) {}
    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        for (i, b) in out.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        if let Some(first) = out.first_mut() {
            *first |= 1;
        }
        Ok(())
    }
    fn zeroize_secret(&mut self, bytes: &mut [u8]) {
        for b in bytes {
            *b = 0;
        }
    }
    fn monotonic_ticks(&mut self) -> u64 {
        1
    }

    fn audit_root_extend(&mut self, _root_digest: &[u8; 32]) -> Result<(), Self::Error> {
        Ok(())
    }
}

fn prefix(raw: &str) -> StaticUriPrefix {
    match CanonicalUri::from_raw(raw).and_then(|c| StaticUriPrefix::from_canonical(&c)) {
        Ok(p) => p,
        Err(_) => StaticUriPrefix::empty(),
    }
}

fn build_state() -> Box<KernelState<NullArch, 32, 32, 8>> {
    let mut desc = StaticPolicyDesc::zeroed();
    desc.deny_agent_subprocesses = 1;
    desc.fail_closed_ledger = 1;
    desc.default_permit_ttl_secs = 30;
    desc.max_delegation_depth = 2;
    desc.max_budget_depth = 2;
    let id = b"trap_alloc";
    desc.profile_id[..id.len()].copy_from_slice(id);
    desc.profile_id_len = id.len() as u16;
    desc.protected_count = 1;
    desc.protected_uri_prefixes[0] = prefix("kern.vfs://system");
    desc.allowed_count = 1;
    desc.allowed_mutation_prefixes[0] = prefix("kern.vfs://workspace");
    desc.ceiling_count = 1;
    desc.ceilings[0] = PrincipalCeiling {
        kind: SVC_PRINCIPAL_AI_AGENT,
        max_tier: SVC_TIER_MAX,
        require_elicitation_for_t2: 1,
        allow_subprocesses: 0,
        max_targets: 8,
        max_bytes: 4096,
        max_deletes: 4,
        max_subprocesses: 0,
        reserved: 0,
    };
    desc.binding_count = 1;
    desc.bindings[0] = StaticNamespaceBinding {
        mount_prefix: prefix("kern.vfs://workspace"),
        provider_scheme: prefix("kern.vfs://"),
        target_root: prefix("kern.vfs://workspace"),
        read_only: 0,
        flags: 0,
        reserved: 0,
    };
    let mut boot = KernelBootInfo {
        magic: ABI_BOOT_MAGIC,
        abi_version: ABI_VERSION,
        arch_id: KERN_ARCH_X86_64,
        page_shift: ABI_PAGE_SHIFT_4K,
        hw_caps_flags: 0,
        reserved0: 0,
        mem_map_entries: 1,
        mem_map_phys_addr: 0x1000,
        boot_ring_table_phys: 0x2000,
        root_cnode_phys: 0x3000,
        hhdm_offset: 0xFFFF_8000_0000_0000,
        acpi_or_dtb_phys: 0x4000,
        boot_epoch_secs: 1_000,
        boot_flags: KERN_BOOT_FLAG_ZERO_PTY | KERN_BOOT_FLAG_STRICT_ABI,
        firmware_attest_phys: 0x5000,
        hw_topology_phys: 0x6000,
        root_cnode_slot_count: 16,
        root_cnode_radix_bits: 4,
        root_cnode_guard_bits: 0,
        boot_ring_count: 1,
        entropy_seed: [0x11; 32],
        mem_map_entry_size: core::mem::size_of::<MemoryMapEntry>() as u16,
        boot_ring_entry_size: core::mem::size_of::<BootRingTable>() as u16,
        reserved1: 0,
        kernel_cmd_ring_phys: 0x7000,
        kernel_cmd_ring_len: 64,
        reserved2: 0,
        framebuffer_desc_phys: 0,
        init_bundle_phys: 0,
        init_bundle_len: 0,
        reserved3_tail: [0; 12],
        header_crc32c: 0,
        reserved4: 0,
    };
    let raw = boot.to_le_bytes();
    boot.header_crc32c = crc32c_abi(&raw[..184]);
    let mut manifest = OperationManifest {
        tool_id: u32::from(BUS_OP_TOOLS_CALL),
        domain_id: 1,
        required_tier: SVC_TIER_T0_READ_ONLY,
        reserved0: 0,
        manifest_flags: SVC_MANIFEST_READ_ONLY,
        max_args_bytes: 512,
        max_cap_slots: 1,
        reserved1: [0; 3],
        schema_sha256: [0x33; 32],
        name_sha256_prefix: [1, 2, 3, 4, 5, 6, 7, 8],
        reserved2: 0,
        manifest_crc32c: 0,
    };
    let mraw = manifest.to_le_bytes();
    manifest.manifest_crc32c = crc32c_abi(&mraw[..60]);
    static MANIFESTS: std::sync::OnceLock<[OperationManifest; 1]> = std::sync::OnceLock::new();
    let manifests: &'static [OperationManifest] = MANIFESTS.get_or_init(|| [manifest]).as_slice();
    let mut state = match KernelState::from_boot_info(&boot, desc, manifests, NullArch, 777) {
        Ok(state) => Box::new(state),
        Err(_) => Box::new(
            match KernelState::from_boot_info(
                &boot,
                StaticPolicyDesc::zeroed(),
                manifests,
                NullArch,
                777,
            ) {
                Ok(state) => state,
                Err(_) => {
                    eprintln!("unable to construct kernel state");
                    std::process::exit(101);
                }
            },
        ),
    };
    let _ = state.register_endpoint(RegisteredEndpoint {
        session_badge: 42,
        owner_domain_id: 1,
        role: EndpointRole::Caller,
        principal_role: NativePrincipalRole::AiAgent,
        frontend: FrontendKind::ProtocolAdapter,
        approval_authority: ApprovalAuthority::None,
    });
    state
}

fn build_bus_frame() -> ([u8; 512], usize) {
    let Ok(uri) = CanonicalUri::from_raw("kern.vfs://workspace/a.log") else {
        eprintln!("uri parse failed");
        std::process::exit(101);
    };
    let args_tlv = [0x01u8, 0x00, 0x01, 0x00, 0xAA];
    let Ok(payload_len) = (ActionPayloadView {
        uri,
        pre_etag_hash: 0,
        idempotency_key: 7,
        args_tlv: &args_tlv,
    })
    .encode_into(&mut [0u8; 256]) else {
        eprintln!("payload encode failed");
        std::process::exit(101);
    };
    let view = ActionPayloadView {
        uri,
        pre_etag_hash: 0,
        idempotency_key: 7,
        args_tlv: &args_tlv,
    };
    let mut payload = [0u8; 256];
    let _ = view.encode_into(&mut payload);
    let mut header = BusFrameHeader {
        magic: ABI_BUS_FRAME_MAGIC,
        abi_version: ABI_VERSION,
        opcode: BUS_OP_TOOLS_CALL,
        flags: 0,
        schema_id: 0,
        domain_id: 1,
        reserved0: 0,
        session_badge: 42,
        request_id: 7,
        policy_epoch: 1,
        budget_epoch: 0,
        payload_len: payload_len as u32,
        cap_slots_count: 0,
        reserved1: 0,
        payload_crc32c: crc32c_abi(&payload[..payload_len]),
        header_crc32c: 0,
    };
    let hb = header.to_le_bytes();
    header.header_crc32c = crc32c_abi(&hb[..60]);
    let mut frame = [0u8; 512];
    frame[..64].copy_from_slice(&header.to_le_bytes());
    frame[64..64 + payload_len].copy_from_slice(&payload[..payload_len]);
    (frame, 64 + payload_len)
}

#[test]
fn tcb_hot_paths_allocate_zero_heap() {
    // Pre-construct state so allocations for boot/manifest setup happen outside the trap.
    let mut state = build_state();
    let (frame, frame_len) = build_bus_frame();
    let mut reply = [0u8; 256];

    measure_zero_alloc(|| {
        // cspace mint + revoke cascade
        let Some(rights) = os_abi::cap_obj::rights_mask_allowed_for_kind(KERN_OBJ_UNTYPED) else {
            return;
        };
        let mut caps: CapSpace<16> = CapSpace::new();
        let Ok(root) = caps.install_root(CapEntry {
            cap_id: NO_CAP,
            generation: 0,
            kind: KERN_OBJ_UNTYPED,
            owner_domain_id: 1,
            rights,
            flags: KERN_CAP_FLAG_LIVE,
            badge: 7,
            object_ref: 1,
            parent_cap_id: NO_CAP,
            parent_generation: 0,
            revocation_epoch: 1,
            uri_sha256_prefix: 0,
        }) else {
            return;
        };
        if let Ok(child) = caps.mint(root.cap_id, root.generation, rights, 8) {
            let _ = caps.mint(child.cap_id, child.generation, rights, 9);
            let _ = caps.revoke(child.cap_id, child.generation, 1);
        }
        let mut bitmap = EpochBitmap::new();
        for e in 0..64 {
            let _ = bitmap.mark(e);
        }
        // namespace bind/lookup/rfork/stat
        let p = prefix("kern.vfs://workspace");
        let mut ns: NamespaceTable<4> = NamespaceTable::new(1, 1);
        let _ = ns.bind(
            &p,
            10,
            5,
            1,
            1,
            NS_PERM_READ | NS_PERM_WRITE | NS_PERM_CONFIGURE,
        );
        if let Ok(uri) = CanonicalUri::from_raw("kern.vfs://workspace/x.log") {
            let _ = ns.lookup(&uri);
        }
        let _ = ns.rfork(2, 2, NS_PERM_READ | NS_PERM_CONFIGURE);
        let _ = ns.stat();
        // budget + reply table
        let mut budget = BudgetContext {
            id: 1,
            generation: 1,
            owner_domain_id: 1,
            parent_id: 0,
            parent_generation: 0,
            epoch: 0,
            max_targets: 4,
            max_bytes: 4096,
            max_deletes: 2,
            max_subprocesses: 0,
            consumed_targets: 0,
            consumed_bytes: 0,
            consumed_deletes: 0,
            consumed_subprocesses: 0,
            delegated_targets: 0,
            delegated_bytes: 0,
            delegated_deletes: 0,
            revoked: false,
            reclaimed: false,
        };
        let _ = budget.charge(1, 64, 0, 0);
        let _ = budget.charge(1, 0, 0, 1);
        let mut replies: ReplyTable<2> = ReplyTable::new();
        if let Ok(h) = replies.mint(1, 55, 100) {
            let _ = replies.reply_once(h, 1, 10);
        }
        // audit ring append + chain verification
        let mut ring: AuditRing<16> = AuditRing::new([0xAB; 32]);
        for i in 0..8u64 {
            let _ = ring.append(1, 48, 1, 0, 1, [i as u8; 16], [2; 16]);
        }
        let _ = ring.verify_chain();
        let mut drained = [os_abi::audit::MacAuditEntry::default(); 8];
        if let Some(lease) = ring.borrow_batch(&mut drained) {
            let _ = ring.ack_batch(lease.first_seq, lease.last_seq);
        }
    });

    measure_zero_alloc(|| {
        // MCP bus dispatch through Ring0ClientPort (T0 fast path + audit).
        if state.invoke(&frame[..frame_len], &mut reply).is_err() {
            return;
        }
        // Approval request/respond via approval endpoint (CSPRNG via NullArch, no heap).
        let Ok(id) = state.request_approval(
            10,
            42,
            1,
            u32::from(BUS_OP_TOOLS_CALL),
            [7; 32],
            [5; 32],
            [6; 32],
            1,
        ) else {
            return;
        };
        if let Some(approver) = state.approver_handle() {
            if let Ok(rec) = state.approval_record(approver, id) {
                let payload = ElicitationRespondPayload {
                    approval_id: id,
                    policy_epoch: rec.policy_epoch,
                    session_badge: rec.session_badge,
                    decision: SVC_APPROVAL_DECISION_APPROVE,
                    reserved0: [0; 7],
                    bound_action_sha256: approval_action_sha256(rec.domain_id, rec.manifest_id),
                    bound_uri_sha256: rec.uri_sha256,
                    bound_args_sha256: rec.args_sha256,
                    bound_profile_sha256: state.policy().sha256(),
                    nonce: rec.nonce().unwrap_or([0x5Au8; 16]),
                    crc32c: 0,
                    reserved1: 0,
                };
                let _ = state.approval_respond_payload(approver, &payload);
            }
            let mut ev = [0u8; 64];
            let _ = state.poll_event(&mut ev);
            let _ = state.poll_approval_event(approver, &mut ev);
        }
        // ReplyTable one-shot + copy-rejection under TrapAlloc.
        if let Ok(rh) = state.replies_mut().mint(1, 99, 2000) {
            let copy = rh;
            let _ = state.replies_mut().reply_once(rh, 1, 1000);
            let _ = state.replies_mut().reply_once(copy, 1, 1000);
        }
        // Gate evaluate + linear permit consume.
        let Ok(uri) = CanonicalUri::from_raw("kern.vfs://workspace/b.log") else {
            return;
        };
        let req = GateRequest {
            session_badge: 42,
            domain_id: 1,
            manifest_id: 48,
            principal_kind: SVC_PRINCIPAL_AI_AGENT,
            required_tier: SVC_TIER_T0_READ_ONLY,
            destructive: false,
            requires_elicitation: false,
            target_uri: &uri,
            args_sha256: [3; 32],
            charge: ChargeVector {
                targets: 1,
                bytes: 8,
                deletes: 0,
                subprocesses: 0,
            },
            cap_live: true,
            dry_run: false,
            approval_id: None,
        };
        if let Ok(permit) = state.evaluate_gate(&req) {
            let _ = permit.consume_for_execution_checked(
                1,
                48,
                &[3; 32],
                &uri,
                state.policy().epoch(),
                state.tick(),
                true,
            );
        }
        // Phase I/O: HierarchicalTimerWheel + CpuCoreScheduler + KernelAsyncPort zero-alloc check.
        let mut sched: os_tcb::sched::CpuCoreScheduler<16> =
            os_tcb::sched::CpuCoreScheduler::new(0, 1);
        let _ = sched.enqueue_rt(1, 32, 1, 0);
        let _ = sched.pick_next_on_cpu();
        let _ = sched.arm_timer(1, 20, 77);
        let mut exp = [os_tcb::sched::ExpiredTimer::default(); 4];
        let _ = sched.advance_timers(25, &mut exp);
        let mut port: os_tcb::async_port::KernelAsyncPort<16> =
            os_tcb::async_port::KernelAsyncPort::new();
        let sqe = os_abi::async_abi::AsyncSqe {
            event_kind: os_abi::async_abi::AsyncEventKind::TIMER_ARM.0,
            priority_class: os_abi::async_abi::AsyncPriorityClass::InteractiveForeground as u8,
            domain_id: 1,
            cancel_epoch: 1,
            task_token: 88,
            deadline_or_arg0: 40,
            ..os_abi::async_abi::AsyncSqe::EMPTY
        }
        .seal();
        let _ = port.submit_batch(&[sqe], sched.timer_wheel_mut(), 25);
        let _ = port.poll_timer_completions(sched.timer_wheel_mut(), 40);
        let _ = port.teardown_domain(1, sched.timer_wheel_mut());

        // DynamicZonePool, overflow-chained ProcessPageLedger, and DemandPagingController::fold_zero_pages.
        struct FixedBm([u64; 2]);
        impl os_tcb::mm::ZoneBitmapAccess for FixedBm {
            fn word_load(&self, _z: usize, w: usize) -> u64 {
                self.0[w & 1]
            }
            fn word_store(&mut self, _z: usize, w: usize, v: u64) {
                self.0[w & 1] = v;
            }
        }
        struct FixedLedgerAcc([[u64; 512]; 1]);
        impl os_tcb::mm::LedgerOverflowAccess for FixedLedgerAcc {
            fn read_word(&self, _p: u64, i: usize) -> u64 {
                self.0[0][i]
            }
            fn write_word(&mut self, _p: u64, i: usize, v: u64) {
                self.0[0][i] = v;
            }
        }
        let mut zpool = os_tcb::mm::DynamicZonePool::<2, 4>::new_zero();
        let mut zbm = FixedBm([0; 2]);
        if zpool.register_zone(0x0100_0000, 128).is_ok() {
            let _ = zpool.set_domain_quota(2, 32);
            if let Ok(f0) = zpool.alloc_contiguous_for(&mut zbm, 2, 1) {
                let _ = zpool.free_frame_for(&mut zbm, 2, f0, true);
            }
        }
        let mut ledger = os_tcb::mm::ProcessPageLedger::<2>::new_zero();
        ledger.domain_id = 2;
        let mut lacc = FixedLedgerAcc([[0; 512]; 1]);
        for i in 0..4u64 {
            let _ = ledger.push_chained(FrameId(0x0200_0000 + i * 4096), &mut lacc, |_| {
                Ok(FrameId(0x0400_0000))
            });
        }
        let _ = ledger.drain_all_chained(&lacc, |_, _| true);
        let mut dp = os_tcb::mm::DemandPagingController::<2, 2, 4>::new();
        let rw = PagePerms(
            os_abi::constants::KERN_PAGE_PERM_READ | os_abi::constants::KERN_PAGE_PERM_WRITE,
        );
        if dp.register_vma(1, 0x0080_0000, 8192, rw, 2).is_ok() {
            let _ = dp.record_mapped_page(1, 0x0080_0000, FrameId(0x0500_0000), 2);
            let _ = dp.fold_zero_pages(1, 4, |_, _, _| true);
        }

        // Hierarchical KernelMemoryController + SlotLeakDetector zero-alloc check.
        let mut mc = os_tcb::mm::KernelMemoryController::<2, 8>::new_zero();
        if mc.pool_mut().register_zone(0x0300_0000, 128).is_ok() {
            mc.refresh_watermarks_from_pool();
            mc.on_slot_spawned(
                3,
                5,
                1,
                os_abi::operation_abi::ProcessRealm::UserApplication,
                10,
                40,
            );
            for step in 1..=7u32 {
                let _ = mc.observe_slot_pages(3, 10 + step * 5, 0);
            }
            let _ = mc.verify_conservation();
            let _ = mc.evaluate_pressure();
            mc.on_slot_reaped(3);
        }
    });
}
