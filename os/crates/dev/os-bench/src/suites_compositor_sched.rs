//! Schema v2 benchmarks 67..=76 covering Ring 0 `HierarchicalTimerWheel`, `ThreadSchedController`,
//! `KernelAsyncPort`, Ring 1 `AsyncTaskScheduler`, DOD `CompositorPipeline` (Direct-Blit + Layer 2
//! occlusion clip + 8x16 SoA rasterizer), `DiskStorageQueryService`, and Ring 2 Catppuccin Mocha
//! syntax highlighting, ghost/ListView prediction, and 0ms transient prompt folding.

use core::hint::black_box;

use os_abi::async_abi::{
    ASYNC_SQE_FLAG_DOORBELL_COALESCE, AsyncCqeV2, AsyncEventKind, AsyncPriorityClass, AsyncSqeV2,
};
use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::{ClientPaletteV2, ConsoleThemePreset, PAL_BG, PAL_FG, PAL_TOK_COMMAND};
use os_abi::compositor_abi::{
    CompositorLayerKind, SURFACE_CAP_TRUSTED_OVERLAY, SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE,
    SURFACE_LAYER_FLAG_TRUSTED_OVERLAY, SurfaceLayerDescV2,
};
use os_abi::constants::{
    DOMAIN_CONSOLE, DOMAIN_GOV, KERN_CAP_RIGHT_ALL, SVC_TIER_MAX, UI_PIXEL_FMT_BGRX8888,
};
use os_abi::display_abi::DirtyRectV2;
use os_abi::pipeline_abi::UserSessionScopeV2;
use os_console::console_history::ConsoleHistory;
use os_console::{InteractiveConsole, StyledTokenSpan, compute_predictions, highlight_input_line};
use os_svc_bus::{IdlSchemaRegistry, project_registry_to_view};
use os_svc_compositor::{CompositorEngine, RasterGridParams, rasterize_soa_grid_diff};
use os_svc_procmgr::{AsyncTaskScheduler, AsyncTaskSpec};
use os_svc_storage::storage_pool::{BlockMediaProfileId, NativeStoragePool};
use os_svc_storage::{DiskStorageQueryService, StorageGrowthAttributionEntry};
use os_tcb::async_port::KernelAsyncPort;
use os_tcb::objects::SchedulingContext;
use os_tcb::sched::{
    CpuCoreScheduler, ExpiredTimer, HierarchicalTimerWheel, IpcTcbMeta, TcbSchedState,
};

use crate::envelope::MetricSample;
use crate::suites::measure_7_rounds;

pub fn append_compositor_sched_benchmarks(out: &mut Vec<MetricSample>) -> Result<(), String> {
    // 67. Ring 0 4-level bitmap HierarchicalTimerWheel arm + advance_to (64-slot)
    let mut wheel: HierarchicalTimerWheel<64> = HierarchicalTimerWheel::new(0);
    let mut exp = [ExpiredTimer::default(); 8];
    out.push(measure_7_rounds(
        "ring0_timer_wheel_arm_advance_64",
        200_000,
        65.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            let mut tick = wheel.now_tick();
            for i in 0..iters {
                tick = tick.wrapping_add(1);
                if wheel.arm(1, tick + 1, i + 1).is_ok() {
                    let n = wheel.advance_to(tick + 1, &mut exp);
                    if n == 1 {
                        ok += 1;
                    } else {
                        err += 1;
                    }
                    tick += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 68. Ring 0 CpuCoreScheduler enqueue_rt + pick + Direct IPC roundtrip
    let mut ctrl: CpuCoreScheduler<16> = CpuCoreScheduler::new(0, 0);
    let mut caller =
        IpcTcbMeta::new(1, 30, 0, TcbSchedState::Running).map_err(|e| format!("caller: {e:?}"))?;
    let mut server = IpcTcbMeta::new(2, 10, 1, TcbSchedState::BlockedOnRecv)
        .map_err(|e| format!("server: {e:?}"))?;
    let mut scs = [
        SchedulingContext::new(1, 1, 100, 1000, 0, 30).map_err(|e| format!("sc0: {e:?}"))?,
        SchedulingContext::new(2, 1, 50, 1000, 0, 10).map_err(|e| format!("sc1: {e:?}"))?,
    ];
    out.push(measure_7_rounds(
        "ring0_thread_sched_controller_pick_direct_ipc",
        200_000,
        55.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if ctrl.enqueue_rt(3, 40, 1, 0).is_ok()
                    && ctrl.pick_next_on_cpu().is_some()
                    && ctrl
                        .direct_ipc_call_switch(&mut caller, &mut server, &mut scs)
                        .is_ok()
                    && ctrl
                        .direct_ipc_reply_switch(&mut server, &mut caller, &mut scs)
                        .is_ok()
                {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 69. Ring 0 KernelAsyncPort batch-16 SQE submit + inline complete + CQE drain
    let mut port: KernelAsyncPort<64> = KernelAsyncPort::new();
    let mut awheel: HierarchicalTimerWheel<64> = HierarchicalTimerWheel::new(100);
    let sqe_template = AsyncSqeV2 {
        event_kind: AsyncEventKind::TIMER_ARM.0,
        priority_class: AsyncPriorityClass::InteractiveForeground as u8,
        domain_id: 5,
        cancel_epoch: 1,
        task_token: 77,
        deadline_or_arg0: 100,
        flags: ASYNC_SQE_FLAG_DOORBELL_COALESCE,
        ..AsyncSqeV2::EMPTY
    }
    .seal();
    let sqes16 = [sqe_template; 16];
    let mut cqes16 = [AsyncCqeV2::EMPTY; 16];
    out.push(measure_7_rounds(
        "ring0_kernel_async_port_batch16_submit_complete",
        50_000,
        900.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                let r = port.submit_batch(black_box(&sqes16), &mut awheel, 100);
                let n = port.drain_cqes(&mut cqes16);
                if r.accepted == 16 && n == 16 {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 70. Ring 1 AsyncTaskScheduler DAG spawn + stage batch + subtree cancel
    let mut asched: AsyncTaskScheduler<16> = AsyncTaskScheduler::new();
    let mut staged = [sqe_template; 4];
    out.push(measure_7_rounds(
        "ring1_async_task_scheduler_dag_cancel_16",
        100_000,
        250.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                if let Ok(p) = asched.spawn_task(AsyncTaskSpec {
                    domain_id: 2,
                    task_token: i + 1,
                    priority: AsyncPriorityClass::InteractiveForeground,
                    budget_tokens: 2,
                    dep_mask: 0,
                    event_kind: AsyncEventKind::TIMER_ARM,
                    target_cap_slot: 0,
                    target_cap_gen: 0,
                    deadline_or_arg0: 10,
                    arg2: 0,
                }) && asched
                    .spawn_task(AsyncTaskSpec {
                        domain_id: 2,
                        task_token: i + 10_000,
                        priority: AsyncPriorityClass::ControlPlane,
                        budget_tokens: 2,
                        dep_mask: 1u64 << p,
                        event_kind: AsyncEventKind::NOTIFY_WAIT,
                        target_cap_slot: 0,
                        target_cap_gen: 0,
                        deadline_or_arg0: 0,
                        arg2: 0,
                    })
                    .is_ok()
                {
                    let _ = asched.stage_sqe_batch(&mut staged);
                    if asched.cancel_subtree(p) == 2 {
                        ok += 1;
                        continue;
                    }
                }
                err += 1;
            }
            (ok, err)
        },
    ));

    // 71. Ring 1 CompositorEngine Direct-Blit fastpath (16 dirty rects)
    let mut pipe: CompositorEngine<8> = CompositorEngine::new();
    let l0 = SurfaceLayerDescV2 {
        magic: 0,
        abi_version: 0,
        z_layer: CompositorLayerKind::Layer0ClientFullscreen as u8,
        visible: 1,
        surface_id: 1,
        owner_domain_id: u32::from(DOMAIN_CONSOLE),
        clip_rect: DirtyRectV2 {
            x: 0,
            y: 0,
            width: 1024,
            height: 768,
        },
        shm_va_or_phys: 0x80_0100_0000,
        width: 1024,
        height: 768,
        stride_pixels: 1024,
        pixel_format: UI_PIXEL_FMT_BGRX8888,
        flags: SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE,
        generation: 1,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    pipe.scene_mut()
        .upsert_layer(l0)
        .map_err(|e| format!("l0: {e:?}"))?;
    let mut rects16 = [DirtyRectV2::default(); 16];
    for (i, r) in rects16.iter_mut().enumerate() {
        *r = DirtyRectV2 {
            x: 16,
            y: 12 + (i as u16) * 16,
            width: 320,
            height: 16,
        };
    }
    let mut blits_out = [DirtyRectV2::default(); 32];
    out.push(measure_7_rounds(
        "ring1_compositor_direct_blit_fastpath_16rects",
        200_000,
        65.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                let n = pipe.plan_frame_blits(1024, 768, black_box(&rects16), 8192, &mut blits_out);
                if n == 16 {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 72. Ring 1 CompositorPipeline Layer 2 Trusted Approval occlusion subtraction
    let occ = DirtyRectV2 {
        x: 256,
        y: 300,
        width: 512,
        height: 128,
    };
    let l2 = SurfaceLayerDescV2 {
        z_layer: CompositorLayerKind::Layer2TrustedApproval as u8,
        surface_id: 2,
        owner_domain_id: u32::from(DOMAIN_GOV),
        clip_rect: occ,
        flags: SURFACE_LAYER_FLAG_TRUSTED_OVERLAY | SURFACE_CAP_TRUSTED_OVERLAY,
        ..l0
    }
    .seal();
    pipe.scene_mut()
        .upsert_layer(l2)
        .map_err(|e| format!("l2: {e:?}"))?;
    let full_rect = [DirtyRectV2 {
        x: 0,
        y: 0,
        width: 1024,
        height: 768,
    }];
    out.push(measure_7_rounds(
        "ring1_compositor_layer2_approval_occluder_clip",
        200_000,
        40.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                let n =
                    pipe.plan_frame_blits(1024, 768, black_box(&full_rect), 4096, &mut blits_out);
                if n == 4 {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 73. Ring 1 Compositor 8x16 SoA dirty-span rasterizer (1 dirty 16-char prompt span)
    let mut fb = vec![0u32; 320 * 64];
    let mut glyphs = [0x20u16; 32 * 2];
    let mut fgs = [PAL_FG; 32 * 2];
    let bgs = [PAL_BG; 32 * 2];
    for (i, &b) in b"sys.status --ok ".iter().enumerate() {
        glyphs[i] = u16::from(b);
        fgs[i] = PAL_TOK_COMMAND;
    }
    let spans = [(0u8, 15u8), (0, 0)];
    let theme = ClientPaletteV2::slate_dark();
    let mut r_out = [DirtyRectV2::default(); 4];
    out.push(measure_7_rounds(
        "ring1_compositor_glyph_8x16_soa_dirty_line",
        50_000,
        1_200.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            let params = RasterGridParams {
                cols: 32,
                rows: 2,
                ring_top: 0,
                dirty_rows: 1,
                dirty_spans: &spans,
                cells_glyph: &glyphs,
                cells_fg: &fgs,
                cells_bg: &bgs,
                cursor_col: 16,
                cursor_row: 0,
                cursor_visible: true,
                fb_width: 320,
                fb_height: 64,
                fb_stride: 320,
                pixel_format: UI_PIXEL_FMT_BGRX8888,
                theme,
            };
            for _ in 0..iters {
                let (n, px) = rasterize_soa_grid_diff(black_box(&params), &mut fb, &mut r_out);
                if n == 1 && px == 2048 {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 74. Ring 1 DiskStorageQueryService disk.list + 72h growth attribution table build
    let mut pool: NativeStoragePool<4, 8, 8> = NativeStoragePool::new();
    pool.attach_device(1, 1, BlockMediaProfileId::ZNS_ZONE, 4096)
        .map_err(|e| format!("dev1: {e:?}"))?;
    pool.attach_device(2, 2, BlockMediaProfileId::FDP_HINTED, 8192)
        .map_err(|e| format!("dev2: {e:?}"))?;
    let growth_entries = [
        StorageGrowthAttributionEntry {
            owner_domain_id: 5,
            purpose_label: "cache.build",
            added_bytes: 8_388_608,
            freed_bytes: 2_097_152,
            retained_ref_bytes: 6_291_456,
            attributed: true,
        },
        StorageGrowthAttributionEntry {
            owner_domain_id: 0,
            purpose_label: "residual",
            added_bytes: 4096,
            freed_bytes: 0,
            retained_ref_bytes: 4096,
            attributed: false,
        },
    ];
    out.push(measure_7_rounds(
        "ring1_storage_disk_growth_attribution_query",
        30_000,
        1_800.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                let t1 = DiskStorageQueryService::query_disk_list(black_box(&pool));
                let t2 =
                    DiskStorageQueryService::query_storage_growth(black_box(&growth_entries), 72);
                if t1.row_count == 2 && t2.row_count == 3 {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 75. Ring 2 live semantic token syntax highlighter (capability-scoped via CatalogProjectionView)
    let reg = IdlSchemaRegistry::<32>::with_builtins().map_err(|e| format!("reg: {e:?}"))?;
    let mut cat_view = CatalogProjectionView::<32>::new();
    let _ = project_registry_to_view(
        &reg,
        SVC_TIER_MAX,
        KERN_CAP_RIGHT_ALL,
        u32::MAX,
        &mut cat_view,
    );
    let mut spans_out = [StyledTokenSpan::default(); 8];
    let sample_line = "storage.cache.plan --older-than 30d --limit 256MiB";
    out.push(measure_7_rounds(
        "ring2_console_catppuccin_syntax_highlight_line",
        100_000,
        350.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                let n = highlight_input_line(
                    black_box(sample_line),
                    &cat_view,
                    SVC_TIER_MAX,
                    KERN_CAP_RIGHT_ALL,
                    &mut spans_out,
                );
                if n == 5 {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 76. Ring 2 InteractiveConsole ghost/ListView prediction + 0ms transient prompt fold
    let mut hist: ConsoleHistory<16> = ConsoleHistory::new();
    hist.record_redacted_head("storage.pool.inspect");
    let scope = UserSessionScopeV2 {
        principal_kind: 1,
        max_tier: SVC_TIER_MAX,
        session_id: 1,
        max_rights_mask: KERN_CAP_RIGHT_ALL,
        session_badge: 1,
        ns_epoch: 1,
        max_mem_pages: 1024,
        max_concurrent_jobs: 8,
        focus_window_id: 1,
        ..UserSessionScopeV2::empty()
    }
    .seal();
    let mut console = InteractiveConsole::<80, 24, 1920>::new(
        640,
        400,
        ConsoleThemePreset::SlateDark,
        scope,
        cat_view.clone(),
    )
    .map_err(|e| format!("console: {e:?}"))?;
    out.push(measure_7_rounds(
        "ring2_console_transient_fold_and_predict_list",
        30_000,
        3_500.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                let pred = compute_predictions(
                    black_box("storage."),
                    &cat_view,
                    &hist,
                    SVC_TIER_MAX,
                    KERN_CAP_RIGHT_ALL,
                );
                let _ = console.feed_serial_byte(b'\n', i + 1);
                if pred.list_count >= 3 && !pred.ghost_suffix().is_empty() {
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
