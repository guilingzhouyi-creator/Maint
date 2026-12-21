//! Zero-dependency bare-metal `#![no_std]`, `#![forbid(unsafe_code)]` strict ABI v2
//! for non-POSIX, Zero-PTY, capability-governed native Rust kernels (`os-abi`).
//!
//! All wire descriptors use canonical `*V2` naming and layered `ABI_*` / `KERN_*` / `SVC_*`
//! constants. There are no legacy `*_V1` or compatibility aliases.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod accel_grant;
pub mod addressing;
pub mod arch_port;
pub mod ascii_fmt;
pub mod async_abi;
pub mod audit;
pub mod batch_ipc;
pub mod bitset_pool;
pub mod blkdrv_shm;
pub mod block_abi;
pub mod boot;
pub mod boot_handoff;
pub mod boot_info;
pub mod bus_frame;
pub mod bus_payload;
pub mod bus_reply;
pub mod cap_obj;
pub mod catalog_view;
pub mod codec;
mod codec_bytes;
pub mod color_abi;
mod color_palettes;
pub mod compositor_abi;
pub mod console_shm;
pub mod constants;
pub mod crypto;
pub mod device_abi;
pub mod display_abi;
pub mod display_geom;
mod display_packed_raster;
mod display_raster;
pub mod dma_nvme;
pub mod driver_grant;
mod driver_id;
pub mod driver_loop;
pub mod driver_ports;
pub mod error;
pub mod fast_ipc;
pub mod fast_status;
pub mod firmware_abi;
pub mod fixed_ring;
pub mod glyph_font;
pub mod idl;
mod init_proc_abi;
pub mod input_abi;
pub mod ipc;
pub mod lease;
pub mod locale_abi;
mod locale_messages;
pub mod lockfree;
pub mod mpsc_ring;
pub mod name_index;
pub mod native_bus;
pub mod nvme;
pub mod operation_abi;
pub mod page_grant;
pub mod passthrough_abi;
pub mod pipe_stage_abi;
pub mod pipeline_abi;
mod plan_fsm;
pub mod pointer_abi;
pub mod policy;
pub mod policy_desc;
pub mod procmgr_abi;
pub mod rescue_port;
pub mod service_channel;
pub mod shared_epoch;
pub mod shm_ring;
pub mod shm_slot;
pub mod shm_spsc;
pub mod slot_mask;
pub mod state_machine;
pub mod stream_abi;
pub mod surface_lease;
pub mod syscall_abi;
pub mod thread_abi;
pub mod tlv;
pub mod topology;
pub mod typed_table_reply;
pub mod upcall_abi;
pub mod uri;
pub mod utf8;

pub use accel_grant::{AccelQueueGrantV2, TimelineFenceV2};
pub use addressing::{DiagFrameV2, GlobalObjectRefV2};
pub use arch_port::{
    ArchPort, ArchStub, AsidPoolId, BusRootScanPort, FrameId, InterruptCtrlPort, IommuDomainId,
    MonotonicClockKind, MonotonicTimerPort, PagePerms, VSpaceId,
};
pub use async_abi::{
    ASYNC_CQE_FLAG_ALL, ASYNC_CQE_FLAG_CANCELLED, ASYNC_SLOT_HINT_NONE, ASYNC_SQE_FLAG_ALL,
    ASYNC_SQE_FLAG_CANCEL_ON_EPOCH, ASYNC_SQE_FLAG_DOORBELL_COALESCE, AsyncCqeV2, AsyncEventKind,
    AsyncPriorityClass, AsyncSqeV2, KERN_TIMER_WHEEL_LEVELS, KERN_TIMER_WHEEL_MAX_SPAN_TICKS,
    KERN_TIMER_WHEEL_SHIFT_PER_LEVEL, KERN_TIMER_WHEEL_SLOTS_PER_LEVEL,
};
pub use audit::{MacAuditEntry, fast_summary16, siphash24_128};
pub use batch_ipc::{
    BatchCqeV2, BatchSqeV2, FIXED_BUF_FLAG_ALL, FIXED_BUF_FLAG_PINNED, FIXED_BUF_FLAG_READ,
    FIXED_BUF_FLAG_WRITE, FixedBufDescV2, KERN_BATCH_SQE_FLAG_ALL, KERN_BATCH_SQE_FLAG_FIXED_BUF,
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
    BlkDrvPortalV2, DRV_GRANT_CMD_BIND, DRV_GRANT_CMD_LOG_MARKER, DRV_GRANT_CMD_QUERY,
    DRV_GRANT_CMD_REVOKE, DRV_GRANT_CMD_STEP, MAX_DRIVER_RESTARTS,
};
pub use block_abi::{
    BLK_DMA_SUBOP_FLUSH, BLK_DMA_SUBOP_LOG_PERSIST_MARKER, BLK_DMA_SUBOP_QUERY_SECTORS,
    BLK_DMA_SUBOP_READ_SECTORS, BLK_DMA_SUBOP_WRITE_SECTORS, BlockGeometry, BlockTransportPort,
    DmaRegionPort, IO_REQUEST_FSM, IoRequestPhase, MmioWidth, MmioWindowPort, SliceDmaRegion,
};
pub use boot::{BootCNodeDescV2, BootRingTableV2, MemoryMapEntryV2};
pub use boot_handoff::{
    BOOT_NULL_PAGE_BYTES, ELF_PF_R, ELF_PF_W, ELF_PF_X, ElfSegmentDesc,
    UefiExitBootServicesMachine, UefiExitState, normalize_memory_map, validate_acpi_rsdp_v2,
    validate_acpi_sdt_table, validate_boot_info_with_memmap, validate_elf_wx_segments,
};
pub use boot_info::{FirmwareAttestV2, HwTopologyDescV2, KernelBootInfoV2};
pub use bus_frame::{BusFrameHeaderV2, OperationManifestV2, Ring0ClientPort};
pub use bus_payload::{
    ActionPayloadViewV2, ElicitationRespondPayloadV2, PayloadCursorV2, encode_args_tlv_v2,
    find_tlv_value, read_tlv_u8, read_tlv_u32, read_tlv_u64, validate_args_tlv_v2,
};
pub use bus_reply::{BusReplyHeaderV2, CapTransferDescV2};
pub use cap_obj::{CapSlotDescV2, rights_mask_allowed_for_kind};
pub use catalog_view::{CatalogProjectionEntry, CatalogProjectionView};
pub use codec::{
    Crc32cHasher, crc32c_abi, crc32c_const, crc32c_step_u32, crc32c_step_u64, crc32c_update,
    crc32c_update_const, is_all_zero, is_all_zero_fast, pack_u64_pair, ranges_overlap_u64,
    wrap_ring_index,
};
pub use color_abi::{
    CLIENT_COLOR_COUNT, ClientColorResolver, ClientColorSlot, ClientPaletteV2,
    ColorIsolationContract, ConsoleThemePreset, MIN_FG_BG_CONTRAST, PAL_BG, PAL_CONTEXT_FG,
    PAL_CURSOR, PAL_ELAPSED_FG, PAL_FG, PAL_GHOST_PREDICT, PAL_LIST_FG, PAL_LIST_SEL_BG,
    PAL_OS_BADGE, PAL_PATH_FG, PAL_PROMPT_ERR, PAL_PROMPT_OK, PAL_SELECTION_BG, PAL_TOK_COMMAND,
    PAL_TOK_DURATION, PAL_TOK_ERROR, PAL_TOK_MUTED, PAL_TOK_NUMBER, PAL_TOK_PARAM, PAL_TOK_STRING,
    PAL_TOK_TYPE, TRUSTED_COLOR_BASE, TRUSTED_COLOR_COUNT, TRUSTED_COLOR_MIN_DELTA,
    TrustedColorSlot, TrustedPaletteV2, dim_pixel_half, rgb_manhattan_distance,
    sanitize_display_byte,
};
pub use compositor_abi::{
    CONSOLE_PORTAL_FLAG_ALL, CONSOLE_PORTAL_FLAG_BAND_STAGING, CONSOLE_PORTAL_FLAG_HAS_GOP,
    CONSOLE_PORTAL_FLAG_INTERACTIVE, CONSOLE_PORTAL_FLAG_SELFCHECK, CompositorLayerKind,
    ConsoleShmPortalHeaderV2, INIT_USER_FLAG_ALL, INIT_USER_FLAG_INTERACTIVE,
    INIT_USER_FLAG_SELFCHECK, InitUserProcessDescV2, SURFACE_CAP_TRUSTED_OVERLAY,
    SURFACE_LAYER_FLAG_ALL, SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE,
    SURFACE_LAYER_FLAG_TRUSTED_OVERLAY, SurfaceLayerDescV2,
};
pub use console_shm::{
    CONSOLE_IPC_FLAG_NEEDS_TELEMETRY, ConsoleDirtyBatchV2, ConsoleIpcReplyV2, ConsoleIpcRequestV2,
    ConsoleLiveTelemetryV2, ConsoleStreamChunkInlineV2, KERN_USER_EXIT_PORTAL_ERR,
    KERN_USER_EXIT_POWER_HALT, KERN_USER_EXIT_RING2_TERMINATED, KERN_USER_EXIT_SELFCHECK_OK,
    KERN_USER_EXIT_SYSCALL_OP, KERN_WAIT_FLAG_COMMIT_DIRTY, SHM_INPUT_RING_CONS_TAIL_OFF,
    SHM_INPUT_RING_PROD_HEAD_OFF, SHM_INPUT_RING_SLOTS_OFF, SHM_UPCALL_RING_BYTES,
    SHM_UPCALL_RING_CONS_TAIL_OFF, SHM_UPCALL_RING_DROPPED_OFF, SHM_UPCALL_RING_PROD_HEAD_OFF,
    SHM_UPCALL_RING_SLOTS_OFF, SYSD_WAKE_DRIVER_FAULT, SYSD_WAKE_IDL_REQUEST, SYSD_WAKE_IDLE_TICK,
    SYSD_WAKE_RING2_EXITED, SYSD_WAKE_RING2_FAULTED, SYSD_WAKE_WATCHDOG_TICK,
};
pub use constants::*;
pub use crypto::{Sha256, ct_eq, domain_hash, hex_nibble, is_entropy_healthy, sha256};
pub use device_abi::{
    BusEnumeratorPort, BusKind, DeviceAdmissionPort, DeviceDescV2, DeviceLifecycleState,
    DriverBindPlanV2, DriverClassId, DriverClassManagerPort, DriverMatchRuleV2,
};
pub use display_abi::{
    BootFramebufferDescV2, DirtyRectV2, DisplaySurfaceGrantV2, PackedCell, PackedGridBandParams,
    RasterGridParams, ScrollbarMetrics, SurfaceCommitReqV2, encode_pixel_v2,
};
pub use dma_nvme::{DmaSgEntryV2, IommuMapDescV2};
pub use driver_grant::{
    DRIVER_GRANT_FLAG_ALL, DRIVER_GRANT_FLAG_HAS_DMA, DRIVER_GRANT_FLAG_HAS_IRQ,
    DRIVER_GRANT_FLAG_HAS_MMIO, DriverGrantBundleV2,
};
pub use driver_loop::{
    DriverControlCmd, DriverDomainLoop, DriverHostControlState, DriverHostHealth, DriverHostPort,
    DriverLoopState, DriverTickBudget, DriverTickReport, PollBudget,
};
pub use driver_ports::{BoundDeviceTable, ClassBindProfile, DriverIdAllocator};
pub use error::KernelErrorCode;
pub use fast_ipc::{FastIpcCapCallV2, FastIpcReplyV2};
pub use firmware_abi::{FirmwareNodeDescV2, FirmwareNodeKind, FirmwareTablePort};
pub use fixed_ring::FixedRing;
pub use glyph_font::{
    GLYPH_CHECK, GLYPH_CHEVRON, GLYPH_CROSS, GLYPH_DOT, GLYPH_ELLIPSIS, GLYPH_OS_BADGE,
    GlyphAtlas8x16, glyph_8x16,
};
pub use idl::{
    IdlCellV2, IdlColumnDescV2, IdlDecodedField, IdlEffectMask, IdlFieldValue, IdlMessageHeaderV2,
    IdlOpContractV2, IdlParamSpecV2, IdlPrimitiveType, IdlResultTableV2, IdlWireReader,
    IdlWireWriter, copy_fixed_ascii,
};
pub use input_abi::{
    InputQueueGrantV2, KeyActionV2, KeyCodeV2, KeyEventV2, KeyModifiersV2, ps2_set1_to_ascii,
    serial_byte_to_key_event,
};
pub use ipc::{
    EndpointDescV2, FaultFrameV2, IpcBufferDescV2, MsgTagV2, NotificationDescV2, ReplyDescV2,
};
pub use lease::{CallScopedLeaseV2, LEASE_FLAG_ALL, LEASE_FLAG_READ, LEASE_FLAG_WRITE};
pub use locale_abi::{
    ABI_LOCALE_PACK_MAGIC, Ascii8x16FontAtlas, BinaryLocalePackView, EnglishDefaultLocale,
    FontAtlasPort, LOCALE_ENTRY_BYTES, LOCALE_HEADER_BYTES, LOCALE_MAX_ENTRIES,
    LOCALE_PACK_VERSION, LocaleCatalogPort, LocaleEntryV1, LocaleMessageId, LocalePackHeaderV1,
    LocalePackStagingPort, MSG_ERR_DUPLICATE_FLAG, MSG_ERR_INVALID_SYNTAX, MSG_ERR_INVALID_VALUE,
    MSG_ERR_LINE_TOO_LONG, MSG_ERR_MISSING_FLAG, MSG_ERR_MISSING_VALUE, MSG_ERR_OUT_OF_RANGE,
    MSG_ERR_SHELL_META, MSG_ERR_TRAILING_ARGS, MSG_ERR_UNKNOWN_FLAG, MSG_ERR_UNKNOWN_VERB,
    MSG_F1_DEFAULT_HELP, MSG_HELP_TITLE, MSG_OVERFLOW_WARN, MSG_STATUS_HINTS,
    MSG_WATCHDOG_RERENDER, OverlayLocaleCatalog, ShmLocaleStagingBuffer, encode_locale_pack_v1,
    english_default_message,
};
pub use lockfree::{AtomicBitPool64, CachePadded, SeqLockWords};
pub use mpsc_ring::{MPSC_MAX_CAPACITY, MpscBatchRingV2, MpscEnqueueOutcome};
pub use name_index::{NameBucketIndex128, fnv1a32_bucket_128, inline_prefix4, inline_prefix4_mask};
pub use native_bus::{
    ApprovalAuthority, FrontendKind, LocalHandle, NativeCapRef, NativeOpKind, NativeOperationSpec,
    NativePrincipalRole, NativeReplyV2, NativeRequestV2, ObjectId, ObjectVersion, OperationPhase,
    approval_action_sha256,
};
pub use nvme::{NvmeFdpZoneDescV2, NvmeQueueCapDescV2, ZnsObjectZoneHintV2};
pub use operation_abi::{
    AuthenticatedPeer, CatalogEntryState, DataFreshness, DependencyNodeState, MountAccessMode,
    MountLifetime, PLAN_LIFECYCLE_FSM, PlanLifecyclePhase, PrivilegeRing, ProcessRealm,
    ResourceKind, TerminalLifecycleAnchor, TypedResourceRef,
};
pub use page_grant::{PageGrantDescV2, UntypedDescV2};
pub use passthrough_abi::{DmaWindowTable, DriverPassthroughGrantV2, PassthroughMode};
pub use pipe_stage_abi::{MAX_SELECT_COLS, PipeStageList, PipeStageSpec};
pub use pipeline_abi::{PipeCmpOp, PipeStageOpKind, UserJobStateV2, UserSessionScopeV2};
pub use pointer_abi::{
    INPUT_CAP_ALL, INPUT_CAP_KEYBOARD, INPUT_CAP_MULTI_TOUCH, INPUT_CAP_POINTER_ABS,
    INPUT_CAP_POINTER_REL, INPUT_CAP_WHEEL_H, INPUT_CAP_WHEEL_V, MultiPointerMode,
    PS2_MOUSE_DEFAULT_DEVICE_UID, PTR_BTN_ALL, PTR_BTN_LEFT, PTR_BTN_MIDDLE, PTR_BTN_RIGHT,
    PTR_BTN_SIDE4, PTR_BTN_SIDE5, PTR_FLAG_ALL, PTR_FLAG_COALESCED, PTR_FLAG_HIGH_RES_WHEEL,
    PTR_FLAG_RELATIVE, PointerEventKind, PointerEventV2, PointerSeatRole,
};
pub use policy::{
    BudgetContextDescV2, PrincipalCeilingV2, StaticNamespaceBindingV2, StaticUriPrefixV2,
};
pub use policy_desc::{SVC_POLICY_DESC_BYTES, StaticPolicyDescV2};
pub use procmgr_abi::{
    DeviceAdmissionReqV2, DeviceAdmissionVerdictV2, DomainTeardownHookPort, HeartbeatFrameV2,
    KernelLoopTelemetryV2, ManagedUnitKind, ProcControlPort, ProcExitNotifyV2, ProcSpawnRequestV2,
};
pub use rescue_port::{
    RESCUE_FRAME_HEADER_BYTES, RESCUE_FRAME_TRAILER_BYTES, RESCUE_MAX_FRAME_BYTES,
    RESCUE_MAX_PAYLOAD_BYTES, RescueFrameV2, RescueOpcode, RescueTransportPort,
};
pub use service_channel::{
    CachePersistPort, DigestAccelPort, NoopCachePersist, SERVICE_CHAN_FLAG_ALL,
    SERVICE_CHAN_FLAG_FIXED_BUF, SERVICE_CHAN_FLAG_ISOLATED_DMA, SERVICE_CHAN_FLAG_MUTATING,
    ServiceChannelDescV2, ServiceStateV2, SoftDigestAccel,
};
pub use shared_epoch::SharedEpochTracker;
pub use shm_ring::{
    LocalSpscConsumer, LocalSpscProducer, ShmFrameSlotHeaderV2, ShmRingHeaderV2, shm_payload_crc32c,
};
pub use state_machine::{
    APPROVAL_FSM, CIRCUIT_FSM, ConstFsm, DEVICE_FSM, DRIVER_LOOP_FSM, PROCESS_FSM, SERVICE_FSM,
    THREAD_FSM,
};
pub use stream_abi::{
    RenderFrameBudget, RenderWatchdogAction, RenderWatchdogState, STREAM_CHUNK_MAX_BYTES,
    STREAM_FLAG_ALL, STREAM_FLAG_BACKPRESSURE_DROPPED, STREAM_FLAG_EOF, STREAM_FLAG_FIRST,
    STREAM_FLAG_PAGE_SCOPED, STREAM_FLAG_RECOVERED, STREAM_FLAG_RERENDER_EPOCH,
    STREAM_RING_DEFAULT_SLOTS, StreamBackpressureMode, StreamChunkHeaderV2, StreamOriginBadge,
    StreamRenderHeartbeatV2,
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
    RingInteractionClass, SyscallFastFrameV2, pack_dirty_rect_u64, unpack_dirty_rect_u64,
};
pub use thread_abi::{SchedBandV2, TaskPlacementClass, ThreadSpawnDescV2, ThreadStateV2};
pub use topology::{
    CPU_CORE_FLAG_ALL, CPU_CORE_FLAG_HAS_HFI, CPU_CORE_FLAG_HAS_WAITPKG, CPU_CORE_FLAG_ONLINE,
    CoreTopologyTable, CpuCoreClass, CpuCoreDescV2, FULL_CORE_CAPACITY_1024, MAX_LLC_CLUSTERS,
    MAX_NUMA_NODES, MAX_TOPOLOGY_CPUS,
};
pub use typed_table_reply::{
    ABI_TYPED_TABLE_REPLY_MAGIC, ConsoleTypedTableReplyV2, REPLY_KIND_STREAM_CHUNKS,
    REPLY_KIND_TYPED_TABLE,
};
pub use upcall_abi::{KernelUpcallEventV2, KernelUpcallKind, UpcallRingV2};
pub use uri::{
    CanonicalUriV2, MAX_CANONICAL_URI_BYTES, bytes_eq, prefix_bytes_match, prefix_covers,
    rewrite_uri_for_binding, uri_matches_prefix,
};
pub use utf8::{
    contains_ascii_ci, copy_bytes_at, copy_fixed_utf8, copy_utf8_at, floor_char_boundary,
    is_ascii_swar, str_from_fixed, trim_nul_swar,
};
