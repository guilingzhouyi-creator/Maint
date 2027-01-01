//! Zero-dependency bare-metal `#![no_std]`, `#![forbid(unsafe_code)]` strict ABI
//! for non-POSIX, Zero-PTY, capability-governed native Rust kernels (`os-abi`).
//!
//! Organized into 11 layered domain submodules (`codec`, `constants`, `display`, `driver`, `idl`,
//! `input`, `ipc`, `ports`, `process`, `storage`, `sync`) with flat module aliases re-exported at root.
//!
//! Design invariants:
//! - Zero heap allocation, zero `unsafe`, zero OS-specific `cfg`.
//! - Every wire/SHM descriptor carries explicit `#[repr(C)]` layout locks and CRC32C/version verification.
//! - Shared across Ring 0 (`os-kernel`/`os-tcb`), Ring 1 (`os-sysd-bin`/daemons), drivers, and Ring 2 clients.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

// ── Public Domain Submodules ────────────────────────────────────────────────
pub mod codec;
pub mod constants;
pub mod display;
pub mod driver;
pub mod idl;
pub mod input;
pub mod ipc;
pub mod ports;
pub mod process;
pub mod storage;
pub mod sync;

// ── Layered Submodule Aliases ───────────────────────────────────────────────
// Exposed at crate root for concise downstream paths across Ring 0/1/2/driver crates.
pub use codec::{
    ascii_fmt, audit, crc32c, crypto, error, locale_abi, name_index, path_name, policy,
    policy_desc, text_ref, tlv, units, uri, utf8,
};
pub(crate) use codec::{codec_bytes, locale_messages};
pub use display::{
    anim_curve, appearance_abi, color_abi, compositor_abi, cursor_config, cursor_plane,
    display_abi, display_geom, display_scale, display_scale_spec, focus_lease, render_partition,
    stream_abi, surface_lease, swapchain_abi,
};
pub(crate) use driver::driver_id;
pub use driver::{
    accel_grant, blkdrv_shm, block_abi, device_abi, dma_nvme, driver_grant, driver_loop,
    driver_ports, gpudrv_shm, hw_inventory_snapshot, inputdrv_shm, nvme, passthrough_abi,
};
pub use idl::{catalog_view, typed_table_reply};
pub use input::{input_abi, pointer_abi, ps2_emergency};
pub(crate) use ipc::plan_fsm;
pub use ipc::{
    async_abi, batch_ipc, bus_frame, bus_payload, bus_reply, client_mailbox, console_shm,
    daemon_portal, descriptors, fast_ipc, lease, native_bus, operation_abi, pipe_stage_abi,
    pipeline_abi, public_notify, service_channel, upcall_abi,
};
pub(crate) use process::init_proc_abi;
pub use process::{
    addressing, arch_port, boot, boot_handoff, boot_image_catalog, boot_info, cap_obj, clock_abi,
    diag_site, durable_receipt, fast_status, firmware_abi, gos1, gos1_types, kernel_diag,
    mem_monitor, op_dag, page_grant, proc_snapshot, proc_snapshot_ext, procmgr_abi, pt_xray,
    rescue_diag, rescue_port, runtime_telemetry, service_identity, session_mux, sys_config,
    sys_log, syscall_abi, system_settings, thread_abi, topology, trace_log, upgrade_fsm,
    version_upgrade,
};
pub use storage::storage_fs_abi;
pub use sync::{
    bitset_pool, circuit_breaker, config_dag, fixed_ring, hsm, lockfree, mpsc_ring, shared_epoch,
    shm_ring, shm_slot, shm_spsc, slot_mask, state_machine,
};

// ── Core ABI Type & Constant Re-exports ─────────────────────────────────────
// Hardware acceleration, addressing, async queues, and block/boot handoff contracts.

pub use accel_grant::{AccelQueueGrant, TimelineFence};
pub use addressing::{DiagFrame, GlobalObjectRef};
pub use arch_port::{
    ArchPort, ArchStub, AsidPoolId, BusRootScanPort, FrameId, InterruptCtrlPort, IommuDomainId,
    MonotonicClockKind, MonotonicTimerPort, PagePerms, VSpaceId,
};
pub use async_abi::{
    ASYNC_CQE_FLAG_ALL, ASYNC_CQE_FLAG_CANCELLED, ASYNC_SLOT_HINT_NONE, ASYNC_SQE_FLAG_ALL,
    ASYNC_SQE_FLAG_CANCEL_ON_EPOCH, ASYNC_SQE_FLAG_DOORBELL_COALESCE, AsyncCqe, AsyncEventKind,
    AsyncPriorityClass, AsyncSqe, KERN_TIMER_WHEEL_LEVELS, KERN_TIMER_WHEEL_MAX_SPAN_TICKS,
    KERN_TIMER_WHEEL_SHIFT_PER_LEVEL, KERN_TIMER_WHEEL_SLOTS_PER_LEVEL, WaitInterestMask,
    WaitWakeOutcome, WaitWakeReason,
};
pub use audit::{MacAuditEntry, fast_summary16, siphash24_128};
pub use batch_ipc::{
    BatchCqe, BatchSqe, FIXED_BUF_FLAG_ALL, FIXED_BUF_FLAG_PINNED, FIXED_BUF_FLAG_READ,
    FIXED_BUF_FLAG_WRITE, FixedBufDesc, KERN_BATCH_SQE_FLAG_ALL, KERN_BATCH_SQE_FLAG_FIXED_BUF,
    KERN_BATCH_SQE_FLAG_MUTATING, KERN_BATCH_SQE_FLAG_WRITE_BUF, KERN_MAX_BATCH_OPS,
};
pub use bitset_pool::{
    BitSet4096, GenHandle, GenSlotPool64, SlotMask64, SlotMaskIter, valid_mask_u64,
};
pub use blkdrv_shm::{
    BLKDRV_MARKER_DRIVER_RESTART, BLKDRV_MARKER_PERSIST_RECOVER, BLKDRV_MARKER_PERSIST_WRITE,
    BLKDRV_PORTAL_MAGIC, BLKDRV_REQ_FAULT_INJECT, BLKDRV_REQ_FLUSH, BLKDRV_REQ_NOP,
    BLKDRV_REQ_QUIESCE, BLKDRV_REQ_READ, BLKDRV_REQ_WRITE, BLKDRV_SHM_BYTES, BLKDRV_SHM_DATA_OFF,
    BLKDRV_STATE_FAULTED, BLKDRV_STATE_QUARANTINED, BLKDRV_STATE_READY, BLKDRV_STATE_UNBOUND,
    BlkDrvPortal, DRV_GRANT_CMD_BIND, DRV_GRANT_CMD_LOG_MARKER, DRV_GRANT_CMD_QUERY,
    DRV_GRANT_CMD_REVOKE, DRV_GRANT_CMD_STEP, DiskMediaState, MAX_DRIVER_RESTARTS,
};
pub use block_abi::{
    BLK_DMA_SUBOP_FLUSH, BLK_DMA_SUBOP_LOG_PERSIST_MARKER, BLK_DMA_SUBOP_QUERY_SECTORS,
    BLK_DMA_SUBOP_READ_SECTORS, BLK_DMA_SUBOP_WRITE_SECTORS, BlockGeometry, BlockTransportPort,
    DmaRegionPort, IO_REQUEST_FSM, IoRequestPhase, MmioWidth, MmioWindowPort, SliceDmaRegion,
};
// Boot handoff, external read-only boot image catalog (`GEX2`), and wire bus frames.

pub use boot::{BootCNodeDesc, BootRingTable, MemoryMapEntry};
pub use boot_handoff::{
    BOOT_NULL_PAGE_BYTES, ELF_PF_R, ELF_PF_W, ELF_PF_X, ElfSegmentDesc,
    UefiExitBootServicesMachine, UefiExitState, normalize_memory_map, validate_acpi_rsdp_v2,
    validate_acpi_sdt_table, validate_boot_info_with_memmap, validate_elf_wx_segments,
};
pub use boot_image_catalog::{
    ABI_BOOT_IMAGE_CATALOG_MAGIC, ABI_EXT_CATALOG_MAGIC, BOOT_IMAGE_CATALOG_CAP,
    BOOT_IMAGE_ID_COMPD, BOOT_IMAGE_ID_CONSOLE, BOOT_IMAGE_ID_DESKTOP, BOOT_IMAGE_ID_DEVMGRD,
    BOOT_IMAGE_ID_EXPLORER, BOOT_IMAGE_ID_FONTD, BOOT_IMAGE_ID_GPUDRV, BOOT_IMAGE_ID_INPUTDRV,
    BOOT_IMAGE_ID_LOGD, BOOT_IMAGE_ID_STORAGED, BootImageCatalog, BootImageEntry,
    EXT_CATALOG_ENTRY_STRIDE, EXT_CATALOG_HEADER_BYTES, EXT_CATALOG_MAX_PAGES,
    EXT_CATALOG_PAGE_CAP, EXT_CATALOG_PROTO_V1, EXT_CATALOG_SUPPORTED_REQ_CAPS,
    ExternalBootCatalogHeader,
};
pub use boot_info::{FirmwareAttest, HwTopologyDesc, KernelBootInfo};
pub use bus_frame::{BusFrameHeader, OperationManifest, Ring0ClientPort};
pub use bus_payload::{
    ActionPayloadView, ElicitationRespondPayload, PayloadCursor, encode_args_tlv, find_tlv_value,
    read_tlv_u8, read_tlv_u32, read_tlv_u64, validate_args_tlv,
};
pub use bus_reply::{BusReplyHeader, CapTransferDesc};
pub use cap_obj::{CapSlotDesc, rights_mask_allowed_for_kind};
pub use catalog_view::{CatalogProjectionEntry, CatalogProjectionView};
pub use client_mailbox::{
    ClientControlMailbox, MAILBOX_EVENT_CONFIG_SYNC, MAILBOX_EVENT_EXPOSE_DAMAGE,
    MAILBOX_EVENT_FOCUS_CHANGED, MAILBOX_EVENT_TOGGLE_QUICK_MENU, MAILBOX_EVENT_WINDOW_RESIZED,
    MAILBOX_WIN_FLAG_BAR_VISIBLE, MAILBOX_WIN_FLAG_FOCUSED, MAILBOX_WIN_FLAG_WINDOWED,
};
pub use clock_abi::{
    ABI_CLOCK_STATE_MAGIC, AuthoritativeClockSnapshot, AuthoritativeClockState,
    CLOCK_DEFAULT_FALLBACK_TSC_KHZ, CLOCK_FLAG_ANOMALY_FLAGGED, CLOCK_FLAG_MONOTONIC_CALIBRATED,
    CLOCK_FLAG_NET_CALIBRATED, CLOCK_FLAG_UTC_VALID, CLOCK_MAX_DRIFT_PPB, CLOCK_MAX_TZ_OFFSET_MINS,
    CLOCK_MIN_TZ_OFFSET_MINS, CivilDateTime, ClockSourceKind, SNTP_IPV4_UDP_FRAME_BYTES,
    SNTP_MINIMAL_PACKET_BYTES, SNTP_UDP_PORT, SntpMinimalPacket, SntpReplySample, SntpUdpEndpoint,
    SntpUdpFrame, TimeSyncTransportPort, TimezoneConfig, civil_to_unix_secs, parse_tz_offset_mins,
    unix_secs_to_civil,
};
pub use codec::crc32c::{
    Crc32cHasher, crc32c_abi, crc32c_const, crc32c_step_u32, crc32c_step_u64, crc32c_update,
    crc32c_update_const, is_all_zero, is_all_zero_fast, pack_u64_pair, ranges_overlap_u64,
    wrap_ring_index,
};
pub use color_abi::{
    CLIENT_COLOR_COUNT, ClientColorResolver, ClientColorSlot, ClientPalette,
    ColorIsolationContract, ConsoleThemePreset, MIN_FG_BG_CONTRAST, PAL_BG, PAL_CONTEXT_FG,
    PAL_CURSOR, PAL_ELAPSED_FG, PAL_FG, PAL_GHOST_PREDICT, PAL_LIST_FG, PAL_LIST_SEL_BG,
    PAL_OS_BADGE, PAL_PATH_FG, PAL_PROMPT_ERR, PAL_PROMPT_OK, PAL_SELECTION_BG, PAL_TOK_COMMAND,
    PAL_TOK_DURATION, PAL_TOK_ERROR, PAL_TOK_MUTED, PAL_TOK_NUMBER, PAL_TOK_PARAM, PAL_TOK_STRING,
    PAL_TOK_TYPE, TRUSTED_COLOR_BASE, TRUSTED_COLOR_COUNT, TRUSTED_COLOR_MIN_DELTA,
    TrustedColorSlot, TrustedPalette, dim_pixel_half, rgb_manhattan_distance,
    sanitize_display_byte,
};
pub use compositor_abi::{
    CONSOLE_PORTAL_FLAG_ALL, CONSOLE_PORTAL_FLAG_BAND_STAGING, CONSOLE_PORTAL_FLAG_DESKTOP_SHELL,
    CONSOLE_PORTAL_FLAG_DEV_MODE, CONSOLE_PORTAL_FLAG_FONT_ATLAS_RO, CONSOLE_PORTAL_FLAG_HAS_GOP,
    CONSOLE_PORTAL_FLAG_INTERACTIVE, CONSOLE_PORTAL_FLAG_SELFCHECK, CONSOLE_PORTAL_FLAG_WINDOWED,
    CompositorZTier, ConsoleShmPortalHeader, INIT_USER_FLAG_ALL, INIT_USER_FLAG_INTERACTIVE,
    INIT_USER_FLAG_SELFCHECK, InitUserProcessDesc, SURFACE_CAP_TRUSTED_OVERLAY,
    SURFACE_LAYER_FLAG_ALL, SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE,
    SURFACE_LAYER_FLAG_TRUSTED_OVERLAY, SurfaceLayerDesc,
};
pub use console_shm::{
    ConsoleDirtyBatch, ConsoleIpcReply, ConsoleIpcRequest, KERN_USER_EXIT_PORTAL_ERR,
    KERN_USER_EXIT_POWER_HALT, KERN_USER_EXIT_RING2_TERMINATED, KERN_USER_EXIT_SELFCHECK_OK,
    KERN_USER_EXIT_SYSCALL_OP, KERN_WAIT_FLAG_COMMIT_DIRTY, SHM_INPUT_RING_CONS_TAIL_OFF,
    SHM_INPUT_RING_PROD_HEAD_OFF, SHM_INPUT_RING_SLOTS_OFF, SHM_UPCALL_RING_BYTES,
    SHM_UPCALL_RING_CONS_TAIL_OFF, SHM_UPCALL_RING_DROPPED_OFF, SHM_UPCALL_RING_PROD_HEAD_OFF,
    SHM_UPCALL_RING_SLOTS_OFF, SYSD_WAKE_DAEMON_FAULT, SYSD_WAKE_DAEMON_REPLY,
    SYSD_WAKE_DRIVER_FAULT, SYSD_WAKE_IDL_REQUEST, SYSD_WAKE_IDLE_TICK, SYSD_WAKE_RING2_EXITED,
    SYSD_WAKE_RING2_FAULTED, SYSD_WAKE_WATCHDOG_TICK,
};
pub use constants::*;
pub use crypto::{
    Sha256, ct_eq, domain_hash, hex_nibble, hmac_sha256, hmac_sha256_domain, is_entropy_healthy,
    sha256, verify_hmac_sha256_domain,
};
pub use daemon_portal::{
    ABI_DAEMON_PORTAL_MAGIC, COMPD_OP_QUERY_DAMAGE_STATS, DAEMON_OP_ACTIVATE_GEN,
    DAEMON_OP_FREEZE_AND_DRAIN, DAEMON_OP_PING, DAEMON_PORTAL_PAGE_PERMS, DAEMON_SERVICE_COMPD,
    DAEMON_SERVICE_DEVMGRD, DAEMON_SERVICE_FONTD, DAEMON_SERVICE_LOGD, DAEMON_SERVICE_STORAGED,
    DAEMON_STATE_ACTIVE, DAEMON_STATE_FROZEN, DEVMGR_ENTRY_WIRE_BYTES, DEVMGRD_OP_BIND_DEVICE,
    DEVMGRD_OP_QUARANTINE_DEVICE, DEVMGRD_OP_QUERY_DIGEST, DEVMGRD_OP_QUERY_REGISTRY_TABLE,
    DEVMGRD_OP_RECORD_DRV_HEALTH, DEVMGRD_OP_SYNC_INVENTORY, DIAG_SELFCHECK_SENTINEL_OBJ_ID,
    DaemonCallFrame, DaemonReplyFrame, FONTD_OP_BAKE_ASCII_ATLAS, FONTD_OP_BAKE_GLYPH_A8,
    FONTD_OP_BAKE_ICON_A8, FONTD_OP_EXPORT_SHARED_ATLAS, FONTD_OP_QUERY_DIGEST,
    LOGD_FLAG_AUDIT_CRITICAL, LOGD_FLAG_CAP_EXPORT, LOGD_FLAG_CAP_READ, LOGD_FLAG_EMERGENCY_REVOKE,
    LOGD_OP_ENCODE_VAULTS, LOGD_OP_QUERY_DIGEST_AND_TAIL, LOGD_OP_RECORD_DUAL_TIER,
    LOGD_OP_RECORD_GOS1, LOGD_OP_RECORD_OP_DAG, LOGD_OP_SET_DURABILITY_STATE,
    STORAGED_FLAG_SYS_JOURNAL_INTERNAL, STORAGED_OP_RECEIPT_QUERY, STORAGED_OP_RECEIPT_UPSERT,
    STORAGED_OP_UPGRADE_CTL, STORAGED_USER_OBJ_ID_MIN, decode_devmgr_entry_16,
    encode_devmgr_entry_16, is_storaged_system_metadata_obj,
};
pub use device_abi::{
    BusEnumeratorPort, BusKind, DeviceAdmissionPort, DeviceDesc, DeviceLifecycleState,
    DriverBindPlan, DriverClassId, DriverClassManagerPort, DriverMatchRule,
};
pub use diag_site::{
    DiagSiteId, FocusSwitchReason, MenuSyncSource, PointerClickOutcome, TelemetryOriginId,
    UiHitTargetKind, pack_pointer_click_code, unpack_pointer_click_code,
};
pub use display::focus_lease::FocusLeaseTable;
pub use display::ui_contract::{
    UiActionIntent, UiActionSource, UiComponentState, UiFreshnessState, UiLayoutEpoch, UiNodeId,
};
pub use display_abi::{
    BootFramebufferDesc, DirtyRect, DisplaySurfaceGrant, PackedCell, PackedGridBandParams,
    RasterGridParams, ScrollbarMetrics, SurfaceCommitReq, encode_pixel,
};
pub use display_scale::{
    AspectClass, CANVAS_RATIO_DEFAULT_PERMILLE, CANVAS_RATIO_MIN_PERMILLE, ConsoleCellMetrics,
    DPR_X120_100, DPR_X120_125, DPR_X120_150, DPR_X120_200, DPR_X120_300, DesktopBottomBarZones,
    DesktopViewportLayout, DisplayScaleMetrics, DisplayScaleSpec, QUICK_MENU_ITEM_COUNT_SSOT,
    WINDOW_HEIGHT_DEFAULT_PERMILLE, WINDOW_RATIO_MIN_PERMILLE, WINDOW_WIDTH_DEFAULT_PERMILLE,
    safe_band_height_px, scale_px_120,
};
pub use dma_nvme::{DmaSgEntry, IommuMapDesc};
pub use driver_grant::{
    DRIVER_GRANT_FLAG_ALL, DRIVER_GRANT_FLAG_HAS_DMA, DRIVER_GRANT_FLAG_HAS_IRQ,
    DRIVER_GRANT_FLAG_HAS_MMIO, DriverGrantBundle,
};
pub use driver_loop::{
    DriverControlCmd, DriverDomainLoop, DriverHostControlState, DriverHostHealth, DriverHostPort,
    DriverLoopState, DriverTickBudget, DriverTickReport, PollBudget,
};
pub use driver_ports::{BoundDeviceTable, ClassBindProfile, DriverIdAllocator};
pub use durable_receipt::{
    DURABLE_RECEIPT_BYTES, DURABLE_RECEIPT_MAGIC, DurableEffectReceipt, DurableEffectReceiptLedger,
    EFFECT_STATE_APPLIED, EFFECT_STATE_CANCELLED, EFFECT_STATE_COMMITTING, EFFECT_STATE_FAILED,
    EFFECT_STATE_READY, EFFECT_STATE_UNKNOWN, LOGD_MAX_UNFLUSHED_AUDIT, LogdAuditBoundary,
    RECEIPT_FLAG_FLUSHED, RECEIPT_FLAG_PERSISTED, RECEIPT_FLAG_RECONCILED, RECEIPT_VAULT_MAGIC,
    ReceiptUpsertOutcome,
};
pub use error::KernelErrorCode;
pub use fast_ipc::{FastIpcCapCall, FastIpcReply};
pub use fast_status::{
    SESSION_FLAG_BOTTOM_BAR_VISIBLE, SESSION_FLAG_COMPACT_AGENT_OUTPUT,
    SESSION_FLAG_CONSOLE_FULLSCREEN, SESSION_FLAG_DESKTOP_ALIVE, SESSION_FLAG_DEV_PROFILE_ACTIVE,
    SESSION_FLAG_QUICK_MENU_OPEN, SessionModeKind,
};
pub use firmware_abi::{
    FW_SNAPSHOT_DEFAULT_MAX_NODES, FirmwareNodeDesc, FirmwareNodeKind, FirmwareTablePort,
    KernelFirmwareSnapshot,
};
pub use fixed_ring::FixedRing;
pub use gos1::{
    GOS1_ABI_VERSION, GOS1_FLAG_ALL, GOS1_FLAG_DECODE_DROP_SEEN, GOS1_FLAG_RING_OVERWRITTEN,
    GOS1_FLAG_TRUSTED_TIME, GOS1_FLAG_TX_DROP_SEEN, GOS1_HEADER_BYTES, GOS1_MAGIC,
    GOS1_MAX_FRAME_BYTES, GOS1_MAX_PAYLOAD_BYTES, GOS1_PLANE_AUDIT, GOS1_PLANE_DATA,
    GOS1_PLANE_EXEC, GOS1_PLANE_MASK, GOS1_PLANE_RECEIPT, GOS1_TRAILER_BYTES, Gos1AuditReceipt,
    Gos1BootEpoch, Gos1DataChannel, Gos1DataFlow, Gos1DecodeErr, Gos1ExecEvent, Gos1Frame,
    Gos1Header, Gos1Kind, Gos1MemLedger, Gos1Payload, Gos1ScanStep, Gos1StageBatch,
    Gos1StageSample, Gos1SysHealth, encode_gos1_frame, encode_gos1_words, scan_next_gos1,
};
pub use gpudrv_shm::{
    GPUDRV_CMD_RING_SLOTS, GPUDRV_PORTAL_MAGIC, GPUDRV_SHM_BYTES, GPUDRV_STATE_QUARANTINED,
    GPUDRV_STATE_READY, GPUDRV_STATE_TDR_RESET, GPUDRV_STATE_UNBOUND, GPUHW_OFF_SCANOUT_IOVA_ALT,
    GpuCommandDesc, GpuEngineClass, VIRTIO_GPU_CMD_GET_DISPLAY_INFO,
    VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING, VIRTIO_GPU_CMD_RESOURCE_CREATE_2D,
    VIRTIO_GPU_CMD_RESOURCE_FLUSH, VIRTIO_GPU_CMD_RESOURCE_UNREF, VIRTIO_GPU_CMD_SET_SCANOUT,
    VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D, VIRTIO_GPU_RESP_OK_NODATA,
};
pub use hsm::{
    DynamicHsm, HSM_FLAG_SHALLOW_HISTORY, HSM_FLAG_SUPERSTATE, HSM_FLAG_TERMINAL, HSM_MAX_DEPTH,
    HSM_ROOT, HSM_RULE_ACTIVE, HSM_RULE_USE_HISTORY, HsmDomainId, HsmRule, HsmStateNode,
    HsmStepOutcome, HsmTopology, HsmTransitionPlan,
};
pub use hw_inventory_snapshot::{
    HW_INVENTORY_DEFAULT_MAX_DEVS, HardwareInventorySnapshot, stable_device_uid,
};
pub use idl::session_filter::{
    complete_with_lcp_in_session, complete_with_lcp_in_session_profile,
    is_contract_visible_in_session, is_contract_visible_in_session_profile,
    is_entry_visible_in_session, is_entry_visible_in_session_profile,
};
pub use idl::{
    IdlCell, IdlColumnDesc, IdlDecodedField, IdlEffectMask, IdlFieldValue, IdlMessageHeader,
    IdlOpContract, IdlParamSpec, IdlPrimitiveType, IdlResultTable, IdlWireReader, IdlWireWriter,
    copy_fixed_ascii,
};
pub use input_abi::{
    InputQueueGrant, KeyAction, KeyCode, KeyEvent, KeyModifiers, match_global_hotkey,
    ps2_set1_to_ascii, serial_byte_to_key_event,
};
pub use ipc::descriptors::{
    EndpointDesc, FaultFrame, IpcBufferDesc, MsgTag, NotificationDesc, ReplyDesc,
};
pub use lease::{CallScopedLease, LEASE_FLAG_ALL, LEASE_FLAG_READ, LEASE_FLAG_WRITE};
pub use locale_abi::{
    ABI_LOCALE_PACK_MAGIC, BinaryLocalePackView, EnglishDefaultLocale, FontAtlasPort,
    LOCALE_ENTRY_BYTES, LOCALE_HEADER_BYTES, LOCALE_MAX_ENTRIES, LOCALE_PACK_VERSION,
    LocaleCatalogPort, LocaleEntryV1, LocaleMessageId, LocalePackHeaderV1, LocalePackStagingPort,
    MSG_ERR_DUPLICATE_FLAG, MSG_ERR_INVALID_SYNTAX, MSG_ERR_INVALID_VALUE, MSG_ERR_LINE_TOO_LONG,
    MSG_ERR_MISSING_FLAG, MSG_ERR_MISSING_VALUE, MSG_ERR_OUT_OF_RANGE, MSG_ERR_SHELL_META,
    MSG_ERR_TRAILING_ARGS, MSG_ERR_UNKNOWN_FLAG, MSG_ERR_UNKNOWN_VERB, MSG_F1_DEFAULT_HELP,
    MSG_HELP_TITLE, MSG_OVERFLOW_WARN, MSG_STATUS_HINTS, MSG_WATCHDOG_RERENDER,
    OverlayLocaleCatalog, ShmLocaleStagingBuffer, encode_locale_pack_v1, english_default_message,
};
pub use lockfree::{AtomicBitPool64, CachePadded, SeqLockWords};
pub use mem_monitor::{
    KernelMemEventKind, KernelMemMonitorRing, KernelMemMonitorSummary, KernelMemSample,
    MEM_MONITOR_RING_SLOTS, PSI_EXP_10S, PSI_EXP_60S, PSI_EXP_300S, PSI_FIXED_ONE,
    classify_pressure_2048, psi_ewma_step_2048,
};
pub use mpsc_ring::{MPSC_MAX_CAPACITY, MpscBatchRing, MpscEnqueueOutcome};
pub use name_index::{NameBucketIndex128, fnv1a32_bucket_128, inline_prefix4, inline_prefix4_mask};
pub use native_bus::{
    ApprovalAuthority, FrontendKind, LocalHandle, NativeCapRef, NativeOpKind, NativeOperationSpec,
    NativePrincipalRole, NativeReply, NativeRequest, ObjectId, ObjectVersion, OperationPhase,
    approval_action_sha256,
};
pub use nvme::{NvmeFdpZoneDesc, NvmeQueueCapDesc, ZnsObjectZoneHint};
pub use op_dag::{
    DAG_VAULT_MAGIC, DIAG_DAG_VAULT_OBJ_ID, LifecycleFailureReason, OP_DAG_RING_DEFAULT_SLOTS,
    OpDagEdge, OpDagKind, OpDagNode, OpDagRing, decode_op_dag_vault, encode_op_dag_vault,
};
pub use operation_abi::{
    AuthenticatedPeer, CatalogEntryState, DataFreshness, DependencyNodeState, MountAccessMode,
    MountLifetime, PLAN_LIFECYCLE_FSM, PlanLifecyclePhase, PrivilegeRing, ProcessRealm,
    ResourceKind, TerminalLifecycleAnchor, TypedResourceRef,
};
pub use page_grant::{PageGrantDesc, UntypedDesc};
pub use passthrough_abi::{DmaWindowTable, DriverPassthroughGrant, PassthroughMode};
pub use path_name::{
    ENTRY_NAME_MAX_BYTES, MOUNT_TARGET_PATH_MAX_BYTES, MountTargetPath, VOLUME_ALIAS_MAX_BYTES,
    VolumeAlias, validate_entry_name_bytes, validate_entry_name_strict,
};
pub use pipe_stage_abi::{MAX_SELECT_COLS, PipeStageList, PipeStageSpec};
pub use pipeline_abi::{PipeCmpOp, PipeStageOpKind, UserJobState, UserSessionScope};
pub use pointer_abi::{
    INPUT_CAP_ALL, INPUT_CAP_KEYBOARD, INPUT_CAP_MULTI_TOUCH, INPUT_CAP_POINTER_ABS,
    INPUT_CAP_POINTER_REL, INPUT_CAP_WHEEL_H, INPUT_CAP_WHEEL_V, MultiPointerMode,
    PS2_MOUSE_DEFAULT_DEVICE_UID, PTR_BTN_ALL, PTR_BTN_LEFT, PTR_BTN_MIDDLE, PTR_BTN_RIGHT,
    PTR_BTN_SIDE4, PTR_BTN_SIDE5, PTR_FLAG_ALL, PTR_FLAG_COALESCED, PTR_FLAG_HIGH_RES_WHEEL,
    PTR_FLAG_RELATIVE, PointerEvent, PointerEventKind, PointerSeatRole,
};
pub use policy::{BudgetContextDesc, PrincipalCeiling, StaticNamespaceBinding, StaticUriPrefix};
pub use policy_desc::{SVC_POLICY_DESC_BYTES, StaticPolicyDesc};
pub use ports::{
    BlockCachePort, CompositorPartitionPort, CpuTopologyProbePort, EventLogSinkPort,
    ExposedPartitionDamage, GpuQueuePort, HardwareEnumeratorPort, HistoryArchivePort, LogSeverity,
    MemMonitorSourcePort, MemoryPressureLevel, PageTableInspectorPort, PageTableWalkTrace,
    PurposeEnforcerPort, RenderBackendPort, RenderBufferGcPort, RenderBufferGcStats,
    SchedulerPolicyPort, SessionLifecyclePort, SystemConfigSourcePort,
};
pub use proc_snapshot::{
    KernelProcessTableSnapshot, PROC_SNAPSHOT_MAX_ENTRIES, ProcessSnapshotEntry,
    ProcessSnapshotState, ProcessTableView,
};
pub use proc_snapshot_ext::{
    KernelProcessTableExtSlots, PROC_SNAPSHOT_EXT_ENTRIES, ProcessTableView16,
    read_consistent_into_16, write_slot_words_16,
};
pub use procmgr_abi::{
    DeviceAdmissionReq, DeviceAdmissionVerdict, DomainTeardownHookPort, HeartbeatFrame,
    KernelLoopTelemetry, ManagedUnitKind, ProcControlPort, ProcExitNotify, ProcSpawnRequest,
};
pub use pt_xray::{ABI_PT_XRAY_MAGIC, PageTableFaultSnapshot, VmaFaultVerdict, classify_pt_fault};
pub use rescue_diag::{
    RESCUE_DIAG_RING_SLOTS, RESCUE_ERR_PAYLOAD_BYTES, RESCUE_FLAG_QUARANTINED,
    RESCUE_FLAG_RECOVERABLE, RESCUE_FLAG_RESTARTED, RescueDiagClass, RescueDiagnosticRecord,
    RescueDiagnosticRing, RescueErrorPayload, RescueHintCode, RescueLayer,
};
pub use rescue_port::{
    RESCUE_FRAME_HEADER_BYTES, RESCUE_FRAME_TRAILER_BYTES, RESCUE_MAX_FRAME_BYTES,
    RESCUE_MAX_PAYLOAD_BYTES, RescueFrame, RescueOpcode, RescueTransportPort,
};
pub use runtime_telemetry::{
    KernelRuntimeTelemetry, KernelRuntimeTelemetrySnapshot, RT_ACPI_FLAG_DMAR, RT_ACPI_FLAG_FADT,
    RT_ACPI_FLAG_HPET, RT_ACPI_FLAG_MADT, RT_ACPI_FLAG_MCFG, RT_ACPI_FLAG_RSDP, RT_ACPI_FLAG_SRAT,
    RT_ACPI_FLAG_XSDT, RT_CPU_FLAG_HYBRID, RT_CPU_FLAG_INVPCID, RT_CPU_FLAG_PCID, RT_CPU_FLAG_SMAP,
    RT_CPU_FLAG_SMEP, RT_CPU_FLAG_WAITPKG,
};
pub use service_channel::{
    CachePersistPort, DigestAccelPort, NoopCachePersist, SERVICE_CHAN_FLAG_ALL,
    SERVICE_CHAN_FLAG_FIXED_BUF, SERVICE_CHAN_FLAG_ISOLATED_DMA, SERVICE_CHAN_FLAG_MUTATING,
    ServiceChannelDesc, ServiceState, SoftDigestAccel,
};
pub use service_identity::{
    CanonicalUnitId, ServiceCluster, UNIT_HEALTH_DEGRADED, UNIT_HEALTH_LEAK_SUSPECT,
    UNIT_HEALTH_MASK, UNIT_HEALTH_READ_ONLY, UNIT_HEALTH_WRITER_ACTIVE,
};
pub use shared_epoch::SharedEpochTracker;
pub use shm_ring::{
    LocalSpscConsumer, LocalSpscProducer, ShmFrameSlotHeader, ShmRingHeader, shm_payload_crc32c,
};
pub use state_machine::{
    APPROVAL_FSM, CIRCUIT_FSM, ConstFsm, DEVICE_FSM, DRIVER_LOOP_FSM, PROCESS_FSM, SERVICE_FSM,
    THREAD_FSM,
};
pub use stream_abi::{
    RenderFrameBudget, RenderWatchdogAction, RenderWatchdogState, STREAM_CHUNK_MAX_BYTES,
    STREAM_FLAG_ALL, STREAM_FLAG_BACKPRESSURE_DROPPED, STREAM_FLAG_EOF, STREAM_FLAG_FIRST,
    STREAM_FLAG_PAGE_SCOPED, STREAM_FLAG_RECOVERED, STREAM_FLAG_RERENDER_EPOCH,
    STREAM_RING_DEFAULT_SLOTS, StreamBackpressureMode, StreamChunkHeader, StreamOriginBadge,
    StreamRenderHeartbeat,
};
pub use swapchain_abi::{
    FONT_SHARED_ATLAS_BYTES, FONT_SHARED_ATLAS_MAGIC, FONT_SHARED_DESC_BYTES,
    FONT_SHARED_GLYPH_COUNT, FONT_SHARED_HEADER_BYTES, FONT_SHARED_MASKS_OFF,
    FONT_SHARED_MAX_MASK_BYTES, SWAPCHAIN_MAX_SINGLE_BUF_BYTES, SWAPCHAIN_MIN_RESERVE_PAGES,
    ShadowAllocDecision, ShadowRebalanceAction, ShadowSwapchainPolicy, SharedGlyphAtlasHeader,
    SharedGlyphAtlasRef, SharedGlyphSlotDesc, write_shared_glyph_atlas,
};
pub use sys_config::{
    ABI_SYS_CONFIG_MAGIC, OSCFG_DEFAULT_AUTO_FOLD_LINES, OSCFG_DEFAULT_BAND_HEIGHT_PX,
    OSCFG_DEFAULT_COLD_ARCHIVE_BLOCKS, OSCFG_DEFAULT_MAX_RENDER_PAGES, OSCFG_DEFAULT_MAX_WINDOWS,
    OSCFG_DEFAULT_MEM_SAMPLE_TICKS, OSCFG_DEFAULT_RES_H, OSCFG_DEFAULT_RES_W,
    OSCFG_DEFAULT_VEIL_DIM_SHIFT, OSCFG_MAX_MEM_SAMPLE_TICKS, OSCFG_MAX_T2_TTL_SECS,
    OsSystemConfigBlob, PLATFORM_FLAG_DEFAULT, PLATFORM_FLAG_EXPOSE_DAMAGE_ATOMIC,
    PLATFORM_FLAG_STRICT_ZERO_ON_FREE, SYS_CONFIG_OBJ_ID,
};
pub use sys_log::{
    ABI_ANOMALY_LOG_MAGIC, AnomalyLogRecord, DualLogStats, DualTierSystemLog, NormalLogEntry,
};
pub use syscall_abi::{
    ClosedSyscallOp, KERN_SYS_AUDIT_ACK, KERN_SYS_AUDIT_DRAIN, KERN_SYS_BUDGET_DERIVE,
    KERN_SYS_CAP_ATTENUATE, KERN_SYS_CAP_INVOKE_BATCH, KERN_SYS_CAP_INVOKE_FAST,
    KERN_SYS_CAP_REVOKE, KERN_SYS_CLOCK_READ, KERN_SYS_DEVICE_INVENTORY_QUERY,
    KERN_SYS_DRIVER_DMA_CONTROL, KERN_SYS_DRIVER_GRANT_BIND, KERN_SYS_FIRMWARE_QUERY,
    KERN_SYS_IDL_CHANNEL_CALL, KERN_SYS_INPUT_QUEUE_OP, KERN_SYS_IRQ_ACK_WAIT, KERN_SYS_MAX_OP,
    KERN_SYS_MEM_COMMIT_OP, KERN_SYS_PREAUTH_BATCH_SUBMIT, KERN_SYS_PROC_LIFECYCLE_OP,
    KERN_SYS_RESCUE_PROBE, KERN_SYS_SERVICE_BIND_CHANNEL, KERN_SYS_SURFACE_COMMIT_OP,
    KERN_SYS_THREAD_SCHED_OP, KERN_SYS_TOPOLOGY_QUERY, KERN_SYS_USER_WAIT_NOTIFY,
    RingInteractionClass, SyscallFastFrame, pack_dirty_rect_u64, unpack_dirty_rect_u64,
};
pub use text_ref::{FixedStringPool, GenStringHandle, TextRef};
pub use thread_abi::{SchedBand, TaskPlacementClass, ThreadSpawnDesc, ThreadState};
pub use topology::{
    CPU_CORE_FLAG_ALL, CPU_CORE_FLAG_HAS_HFI, CPU_CORE_FLAG_HAS_WAITPKG, CPU_CORE_FLAG_ONLINE,
    CoreTopologyTable, CpuCoreClass, CpuCoreDesc, FULL_CORE_CAPACITY_1024, MAX_LLC_CLUSTERS,
    MAX_NUMA_NODES, MAX_TOPOLOGY_CPUS,
};
pub use typed_table_reply::{
    ABI_TYPED_TABLE_REPLY_MAGIC, ConsoleTypedTableReply, TYPED_TABLE_NOTICE_MAX_BYTES,
};
pub use units::{
    ByteFormatStyle, bytes_styled_width, duration_human_width, format_bytes_dual_parts,
    format_bytes_iec, format_bytes_iec_compact, format_bytes_raw, format_bytes_si,
    format_bytes_styled, format_duration_human, parse_byte_size, parse_duration_secs,
};
pub use upcall_abi::{KernelUpcallEvent, KernelUpcallKind, UpcallRing};
pub use upgrade_fsm::{
    AbSlotTrack, AbUpgradeFsm, BootCheckOutcome, UPGRADE_DEFAULT_BOOT_BUDGET,
    UPGRADE_REVOKED_KEY_CAP, UPGRADE_VAULT_WIRE_BYTES, UpgradeKeyRing, UpgradeKeySlot,
};
pub use uri::{
    CanonicalUri, MAX_CANONICAL_URI_BYTES, bytes_eq, prefix_bytes_match, prefix_covers,
    rewrite_uri_for_binding, uri_matches_prefix,
};
pub use utf8::{
    BoundedStrWriter, contains_ascii_ci, contains_forbidden_control_or_bidi, copy_bytes_at,
    copy_fixed_utf8, copy_utf8_at, floor_char_boundary, is_ascii_swar,
    is_forbidden_control_or_bidi_char, is_valid_utf8_bytes, sanitize_display_utf8, str_from_fixed,
    trim_nul_swar, try_copy_fixed_utf8, try_str_from_fixed,
};
pub use version_upgrade::{
    AbTrackPhase, EFFECT_RECEIPT_VAULT_OBJ_ID, GATEOS_DEFAULT_TERMINAL_VERSION,
    GATEOS_OS_MAX_TERMINAL_MAJOR, GATEOS_OS_MIN_TERMINAL_VERSION, GATEOS_OS_VERSION,
    OS_CAP_AB_UPGRADE, OS_CAP_DAEMON_PORTAL, OS_CAP_DECOUPLED_TERMINAL, OS_CAP_DURABLE_RECEIPTS,
    OS_CAP_GOS1_TELEMETRY, OS_CAP_SHADOW_SWAPCHAIN, OS_CAPS_ALL_M18, OS_VERSION_DESC_BYTES,
    OS_VERSION_DESC_MAGIC, OsVersionDesc, PROTO_CAP_A11Y_TREE, PROTO_CAP_DECOUPLED_UPGRADE,
    PROTO_CAP_SHARED_GLYPH_ATLAS, PROTO_CAP_STREAM_CHUNKS, PROTO_CAP_T2_APPROVAL_MODAL,
    PROTO_CAP_ZERO_PTY_RPC, PROTO_CAPS_ALL_M18, SemVerPacked, SignedUpgradeManifest,
    TERM_CAP_A11Y_TREE, TERM_CAP_DECOUPLED_UPGRADE, TERM_CAP_SHARED_GLYPH_ATLAS,
    TERM_CAP_STREAM_CHUNKS, TERM_CAP_T2_APPROVAL_MODAL, TERM_CAP_ZERO_PTY, TERM_CAPS_ALL_M18,
    TERMINAL_VERSION_DESC_BYTES, TERMINAL_VERSION_DESC_MAGIC, TerminalVersionDesc,
    UPGRADE_HEALTH_BIT_DAEMONS, UPGRADE_HEALTH_BIT_KERNEL, UPGRADE_HEALTH_BIT_SELFCHECK,
    UPGRADE_MANIFEST_BYTES, UPGRADE_MANIFEST_MAGIC, UPGRADE_REQUIRED_HEALTH_MASK,
    UPGRADE_SIG_DOMAIN, UPGRADE_STATE_VAULT_OBJ_ID, UPGRADE_VAULT_MAGIC, UpgradeCtlSubOp,
    UpgradeTargetKind, VersionCompatReason, VersionCompatVerdict, negotiate_os_terminal_compat,
};
