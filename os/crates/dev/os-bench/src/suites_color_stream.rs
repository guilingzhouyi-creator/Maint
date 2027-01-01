//! Stage 6 benchmarks 85..=97 covering Color Isolation, Default Streaming, Governance Watchdog,
//! Ring 1 Projected Catalog/DepGraph/Receipts/Mounts, Ring 0 JobQuotaTree/VmaRangeIndex/IpcLease/
//! PinnedChannel, and Unified DriverHostPort NAPI poll (`0` alloc).

use std::hint::black_box;
use std::time::Instant;

use os_abi::arch_port::IommuDomainId;
use os_abi::color_abi::{ClientColorResolver, ConsoleThemePreset, PAL_BG};
use os_abi::constants::{
    DOMAIN_CONSOLE, DOMAIN_GOV, DOMAIN_STORAGE, KERN_CAP_RIGHT_ALL, SVC_TIER_MAX,
};
use os_abi::device_abi::DriverClassId;
use os_abi::display_abi::DirtyRect;
use os_abi::driver_loop::{DriverHostPort, PollBudget};
use os_abi::lease::{CallScopedLease, LEASE_FLAG_READ, LEASE_FLAG_WRITE};
use os_abi::operation_abi::{
    DataFreshness, DependencyNodeState, MountAccessMode, MountLifetime, PlanLifecyclePhase,
    ProcessRealm, ResourceKind,
};
use os_abi::stream_abi::{RenderWatchdogAction, StreamBackpressureMode, StreamRenderHeartbeat};
use os_drv_block::{BlockDriverHost, DriverBlockIoReq, IsolatedBlockDomain};
use os_svc_bus::{
    IdempotencyScopeKey, IdlSchemaRegistry, LedgerRegisterOutcome, OperationReceiptLedger,
    OutputStreamRing, StreamEmitSpec, WorkspaceDepSpec, WorkspaceManifest,
    project_registry_to_view,
};
use os_svc_compositor::TrustedColorPipeline;
use os_svc_governance::{RenderLivenessWatchdog, RenderWatchdogConfig};
use os_svc_storage::MemoryVolumeTable;
use os_tcb::ipc::{ChannelPinSpec, IpcLeaseTable, LeaseAccessReq, PinnedChannelTable};
use os_tcb::mm::VmaRangeIndex;
use os_tcb::sched::KernelJobQuotaTree;

use crate::envelope::MetricSample;
use crate::suites::measure_7_rounds;

pub fn append_color_stream_isolation_benchmarks(out: &mut Vec<MetricSample>) -> Result<(), String> {
    // 85. ColorIsolation ClientColorResolver::resolve_pair
    let pal = os_gfx_raster::slate_dark_palette();
    out.push(measure_7_rounds(
        "color_resolve_pair",
        400_000,
        15.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                let fg = (i & 255) as u8;
                let (rfg, rbg) = ClientColorResolver::resolve_pair(pal, black_box(fg), PAL_BG);
                if rfg != rbg && rfg != 0 {
                    black_box((rfg, rbg));
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 86. Ring 1 TrustedColorPipeline 50% L0 half-dim veil (256x64 viewport excluding card)
    let mut veil_pipe = TrustedColorPipeline::from_preset(ConsoleThemePreset::SlateDark);
    let mut fb = vec![0x001E_1E2Eu32; 256 * 64];
    let card = DirtyRect {
        x: 64,
        y: 16,
        width: 128,
        height: 32,
    };
    out.push(measure_7_rounds(
        "l0_half_dim_veil",
        10_000,
        15_000.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                let n = veil_pipe.apply_l0_half_dim_veil(black_box(&mut fb), 256, 256, 64, card);
                if n == (256 * 64 - 128 * 32) as u64 {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 87. Default streaming OutputStreamRing<32> push + pop with DropOldestWithGapMarker
    let mut ring = OutputStreamRing::<32>::new(StreamBackpressureMode::DropOldestWithGapMarker);
    let sample_chunk = b"devices_online=3 domain=ring1.devmgr";
    out.push(measure_7_rounds(
        "stream_ring_push_pop_drop_oldest",
        150_000,
        260.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                let spec = StreamEmitSpec {
                    stream_id: 1,
                    job_id: 1,
                    req_seq: 1,
                    origin_domain_id: DOMAIN_GOV,
                    origin_realm: ProcessRealm::GovernanceControl,
                    freshness: DataFreshness::Live,
                    row_offset: 0,
                    row_count: 1,
                    flags: 0,
                    now_tick: i,
                    payload: black_box(sample_chunk),
                };
                if ring.push_chunk(&spec).is_ok()
                    && let Some(slot) = ring.pop_chunk()
                    && usize::from(slot.header.payload_len) == sample_chunk.len()
                {
                    black_box(slot.header.crc32c);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 88. Ring 1 RenderLivenessWatchdog healthy zero-syscall poll_heartbeat
    let mut wd = RenderLivenessWatchdog::new(RenderWatchdogConfig::DEFAULT_INTERACTIVE);
    let hb = StreamRenderHeartbeat::new();
    hb.pulse_loop(100, 0);
    hb.record_commit(100, 1, 1, 1);
    out.push(measure_7_rounds(
        "render_watchdog_poll",
        400_000,
        35.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                let tick = 100 + i;
                hb.pulse_loop(tick, 0);
                let d = wd.poll_heartbeat(black_box(&hb), tick);
                if d.action == RenderWatchdogAction::None {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 89. Ring 2 CatalogProjectionView<48> read-only O(log N) lookup
    let reg = IdlSchemaRegistry::<{ os_abi::constants::CONSOLE_CATALOG_CAP }>::with_builtins()
        .map_err(|e| format!("reg: {e:?}"))?;
    let mut view = os_abi::catalog_view::CatalogProjectionView::<
        { os_abi::constants::CONSOLE_CATALOG_CAP },
    >::new();
    let _ = project_registry_to_view(&reg, SVC_TIER_MAX, KERN_CAP_RIGHT_ALL, u32::MAX, &mut view);
    out.push(measure_7_rounds(
        "catalog_projection_lookup",
        400_000,
        45.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Some(e) = view.lookup_by_name(black_box("storage.mount")) {
                    black_box(e.operation_id);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 90. Ring 1 DependencyGraph<16, 24> declarative WorkspaceManifest topological resolution
    const BENCH_WS_DEPS: &[WorkspaceDepSpec] = &[
        WorkspaceDepSpec {
            kind: ResourceKind::Service,
            resource_id: 10,
            generation: 1,
            requirement_tag: 1,
            required_interface_ver: 1,
            optional: false,
            label: "toolchain:rust",
        },
        WorkspaceDepSpec {
            kind: ResourceKind::Service,
            resource_id: 11,
            generation: 1,
            requirement_tag: 1,
            required_interface_ver: 1,
            optional: false,
            label: "target:none",
        },
        WorkspaceDepSpec {
            kind: ResourceKind::Volume,
            resource_id: 20,
            generation: 1,
            requirement_tag: 1,
            required_interface_ver: 1,
            optional: false,
            label: "volume:src",
        },
        WorkspaceDepSpec {
            kind: ResourceKind::Service,
            resource_id: 30,
            generation: 1,
            requirement_tag: 2,
            required_interface_ver: 1,
            optional: false,
            label: "tool:vmm",
        },
        WorkspaceDepSpec {
            kind: ResourceKind::Service,
            resource_id: 31,
            generation: 1,
            requirement_tag: 3,
            required_interface_ver: 1,
            optional: false,
            label: "cap:virt",
        },
    ];
    let manifest = WorkspaceManifest {
        name: "workspace:bench",
        root_resource_id: 1,
        deps: BENCH_WS_DEPS,
    };
    let graph = manifest
        .build_graph(|_| DependencyNodeState::Ready)
        .map_err(|e| format!("depgraph: {e:?}"))?;
    out.push(measure_7_rounds(
        "dep_graph_resolve_16",
        100_000,
        250.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Ok(rep) = black_box(&graph).resolve()
                    && rep.runnable
                {
                    black_box(rep.topo_len);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 91. Ring 1 OperationReceiptLedger<32> idempotency check + dedup hit
    let mut receipts = OperationReceiptLedger::<32>::new();
    let rkey = IdempotencyScopeKey {
        principal_id: 1,
        domain_id: DOMAIN_STORAGE,
        operation_id: 0x0305,
        idempotency_key: 0xAAAA_BBBB,
    };
    let digest = [0x5Au8; 32];
    let _ =
        receipts.register_or_dedup(rkey, 1, digest, PlanLifecyclePhase::CommitReady, 10, 10_000);
    out.push(measure_7_rounds(
        "receipt_ledger_dedup",
        300_000,
        40.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Ok(LedgerRegisterOutcome::ReplayedExisting(r)) = receipts.register_or_dedup(
                    black_box(rkey),
                    2,
                    digest,
                    PlanLifecyclePhase::CommitReady,
                    20,
                    10_000,
                ) {
                    black_box(r.receipt_id);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 92. Ring 1 MemoryVolumeTable<8, 16> preview_mount + commit_mount + unmount cycle
    let mut vols = MemoryVolumeTable::<8, 16>::new();
    vols.register_volume(10, 7, "data-vol", false, false)
        .map_err(|e| format!("vol: {e:?}"))?;
    out.push(measure_7_rounds(
        "volume_mount_preview_commit",
        100_000,
        250.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Ok(plan) = vols.preview_mount(
                    "data-vol",
                    black_box(100),
                    MountAccessMode::ReadOnly,
                    MountLifetime::Session,
                    1,
                    DOMAIN_STORAGE,
                ) && let Ok(mref) = vols.commit_mount(&plan, true)
                    && vols.unmount(mref.resource_id, 1).is_ok()
                {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 93. Ring 0 KernelJobQuotaTree<32> charge_resources + release_resources across parent->child
    let mut jtree = KernelJobQuotaTree::<32>::new();
    let root = jtree
        .create_root_job(ProcessRealm::GovernanceControl, 16, 4096)
        .map_err(|e| format!("jroot: {e:?}"))?;
    let child = jtree
        .create_child_job(root, ProcessRealm::UserSession, 8, 1024)
        .map_err(|e| format!("jchild: {e:?}"))?;
    out.push(measure_7_rounds(
        "job_quota_tree_charge_kill",
        300_000,
        45.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if jtree.charge_resources(black_box(child), 1, 16).is_ok()
                    && jtree.release_resources(child, 1, 16).is_ok()
                {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 94. Ring 0 VmaRangeIndex<64> O(log N) lookup across 64 populated VMAs
    let mut vma_idx = VmaRangeIndex::<64>::new();
    let mut linear_vmas = [(0u64, 0u64, 0u16); 64];
    for i in 0..64u64 {
        let base = 0x1000_0000 + i * 0x10_0000;
        let end = base + 0x2_0000;
        vma_idx
            .insert(1, base, end, i as u16)
            .map_err(|e| format!("vma ins {i}: {e:?}"))?;
        linear_vmas[i as usize] = (base, end, i as u16);
    }
    out.push(measure_7_rounds(
        "vma_index_log_n_lookup",
        400_000,
        30.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                let target = 0x1000_0000 + ((i & 63) * 0x10_0000) + 4096;
                if let Some(slot) = vma_idx.find_containing(1, black_box(target)) {
                    black_box(slot);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // Controlled A/B comparison of linear VMA scan vs O(log N) VmaRangeIndex over the identical 64-VMA input.
    let ab_iters = 200_000u64;
    let t_lin = Instant::now();
    let mut lin_acc = 0u64;
    for i in 0..ab_iters {
        let target = black_box(0x1000_0000 + ((i & 63) * 0x10_0000) + 4096);
        for &(s, e, slot) in &linear_vmas {
            if target >= s && target < e {
                lin_acc = lin_acc.wrapping_add(u64::from(slot));
                break;
            }
        }
    }
    let lin_ns = t_lin.elapsed().as_nanos() as f64 / (ab_iters as f64);
    let t_log = Instant::now();
    let mut log_acc = 0u64;
    for i in 0..ab_iters {
        let target = black_box(0x1000_0000 + ((i & 63) * 0x10_0000) + 4096);
        if let Some(slot) = vma_idx.find_containing(1, target) {
            log_acc = log_acc.wrapping_add(u64::from(slot));
        }
    }
    let log_ns = t_log.elapsed().as_nanos() as f64 / (ab_iters as f64);
    if lin_acc != log_acc {
        return Err("VMA A/B equivalence check failed".to_owned());
    }
    eprintln!(
        "[A/B VMA 64-slot] linear={lin_ns:.2} ns vs VmaRangeIndex={log_ns:.2} ns (speedup={:.2}x, checksum={lin_acc})",
        lin_ns / log_ns.max(0.01)
    );

    // 95. Ring 0 IpcLeaseTable<32> grant + access_window + revoke roundtrip
    let mut leases = IpcLeaseTable::<32>::new();
    let lease_desc = CallScopedLease {
        caller_domain_id: u32::from(DOMAIN_CONSOLE),
        caller_generation: 1,
        revocation_epoch: 1,
        base_vaddr: 0x8000_0000,
        len: 4096,
        flags: LEASE_FLAG_READ | LEASE_FLAG_WRITE,
        reserved: 0,
        cap_slot: 3,
        cap_generation: 1,
    };
    out.push(measure_7_rounds(
        "ipc_lease_grant_revoke",
        200_000,
        80.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Ok(lid) = leases.grant_lease(2, DOMAIN_GOV, lease_desc)
                    && leases
                        .access_window(&LeaseAccessReq {
                            lease_id: black_box(lid),
                            borrower_domain_id: DOMAIN_GOV,
                            caller_gen: 1,
                            revocation_epoch: 1,
                            offset: 0,
                            sub_len: 512,
                            write: true,
                        })
                        .is_ok()
                    && leases.revoke_lease(lid, 2, 1).is_ok()
                {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 96. Ring 0 PinnedChannelTable<64> authenticate_call
    let mut chans = PinnedChannelTable::<64>::new();
    let cid = chans
        .pin_channel(
            ProcessRealm::GovernanceControl,
            ChannelPinSpec {
                client_pid: 2,
                client_proc_gen: 1,
                client_domain_id: DOMAIN_CONSOLE,
                client_realm: ProcessRealm::UserSession,
                service_domain_id: DOMAIN_GOV,
                session_id: 1,
                session_rights_mask: KERN_CAP_RIGHT_ALL,
                session_max_tier: SVC_TIER_MAX,
                principal_kind: 1,
                focus_generation: 1,
            },
        )
        .map_err(|e| format!("pin: {e:?}"))?;
    out.push(measure_7_rounds(
        "pinned_channel_authenticate",
        400_000,
        30.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Ok((_, peer)) =
                    chans.authenticate_call(black_box(cid), 2, 1, ProcessRealm::UserSession)
                {
                    black_box(peer.channel_id);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 97. Unified DriverHostPort NAPI poll_budget service_rx_batch + IRQ rearm
    let mut blk_dom =
        IsolatedBlockDomain::<8>::new(DriverClassId::BLOCK, 10, IommuDomainId(1), 512, 1024)
            .map_err(|e| format!("blk_dom: {e:?}"))?;
    blk_dom
        .grant_dma_window(0x10_0000, 4096, true)
        .map_err(|e| format!("dma: {e:?}"))?;
    let mut blk_host = BlockDriverHost::<16, 8>::new(blk_dom);
    let io_req = DriverBlockIoReq {
        lba: 0,
        block_count: 1,
        dma_iova: 0x10_0000,
        len_bytes: 512,
        is_write: false,
        fua_flush: false,
    };
    let budget = PollBudget {
        max_items: 8,
        irq_rearm_watermark: 1,
    };
    out.push(measure_7_rounds(
        "driver_host_napi_poll",
        200_000,
        90.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                if blk_host.enqueue_io(1, io_req).is_ok()
                    && let Ok(n) = blk_host.service_rx_batch(budget, 1, i)
                    && n == 1
                {
                    black_box(blk_host.handle_irq_or_rearm(n));
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    Ok(())
}
