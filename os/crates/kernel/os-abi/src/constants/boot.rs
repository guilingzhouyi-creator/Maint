//! Boot handoff, higher-half address layout, architecture IDs, memory types, and exit codes.

/// Architecture IDs.
pub const KERN_ARCH_X86_64: u16 = 1;
pub const KERN_ARCH_AARCH64: u16 = 2;
pub const KERN_ARCH_RISCV64: u16 = 3;

/// Supported page shifts.
pub const ABI_PAGE_SHIFT_4K: u8 = 12;
pub const ABI_PAGE_SHIFT_64K: u8 = 16;
pub const ABI_PAGE_SHIFT_2M: u8 = 21;
pub const ABI_PAGE_SHIFT_1G: u8 = 30;

/// Memory map entry types.
pub const KERN_MEM_TYPE_USABLE: u8 = 1;
pub const KERN_MEM_TYPE_RESERVED: u8 = 2;
pub const KERN_MEM_TYPE_ACPI_RECLAIM: u8 = 3;
pub const KERN_MEM_TYPE_KERNEL_IMAGE: u8 = 4;
pub const KERN_MEM_TYPE_MMIO: u8 = 5;
pub const KERN_MEM_TYPE_FW_RESERVED: u8 = 6;

/// Boot / hardware / firmware flags.
pub const KERN_BOOT_FLAG_ZERO_PTY: u64 = 1 << 0;
pub const KERN_BOOT_FLAG_STRICT_ABI: u64 = 1 << 1;
pub const KERN_BOOT_FLAG_ZERO_ON_ALLOC: u64 = 1 << 2;
/// Execute deterministic multi-tick closed-loop self-check and exit cleanly (headless CI).
pub const KERN_BOOT_FLAG_SELFCHECK_EXIT: u64 = 1 << 3;
/// Enter live dual-channel interactive console (COM1 + UEFI GOP graphical terminal).
pub const KERN_BOOT_FLAG_INTERACTIVE_CONSOLE: u64 = 1 << 4;
/// Indicates a verified `BootFramebufferDesc` is attached at `framebuffer_desc_phys`.
pub const KERN_BOOT_FLAG_HAS_FRAMEBUFFER: u64 = 1 << 5;
/// Indicates a measured CPL3 init console (`InitUserProcessDesc`) is attached at `init_bundle_phys`.
pub const KERN_BOOT_FLAG_HAS_INIT_CONSOLE: u64 = 1 << 6;
/// Indicates a measured Ring 1 CPL3 system daemon (`\EFI\OS\SYSD.ELF`) is attached at `KERN_BOOT_INFO_SYSD_OFF`.
pub const KERN_BOOT_FLAG_HAS_SYSD: u64 = 1 << 7;
/// Indicates a measured isolated CPL3 block driver (`\EFI\OS\BLKDRV.ELF`) is attached at `KERN_BOOT_INFO_BLKDRV_OFF`.
pub const KERN_BOOT_FLAG_HAS_BLKDRV: u64 = 1 << 8;
/// Boot directly into resident Ring 2 Desktop Shell (`DESKTOP.ELF`, 0 pre-launched `CONSOLE.ELF`).
pub const KERN_BOOT_FLAG_DESKTOP_SESSION: u64 = 1 << 9;
/// Indicates a verified read-only `BootImageCatalog` is attached at `KERN_BOOT_INFO_IMAGE_CATALOG_OFF`.
pub const KERN_BOOT_FLAG_HAS_IMAGE_CATALOG: u64 = 1 << 10;
/// Indicates a CRC32C-sealed `BootAcpiSummary` is attached at `KERN_BOOT_INFO_ACPI_SUMMARY_OFF`.
pub const KERN_BOOT_FLAG_HAS_ACPI_SUMMARY: u64 = 1 << 11;
/// Indicates a measured isolated CPL3 input driver (`\EFI\OS\INPUTDRV.ELF`) is staged.
pub const KERN_BOOT_FLAG_HAS_INPUTDRV: u64 = 1 << 12;
/// Indicates boot entered Developer Mode (`DEV` in `BOOTMODE.CFG`; enables diag replay & dev opt-in).
pub const KERN_BOOT_FLAG_DEV_MODE: u64 = 1 << 13;
/// Indicates a verified read-only external boot image catalog (`GEX2`) is referenced in `reserved3_tail`.
pub const KERN_BOOT_FLAG_HAS_EXT_CATALOG: u64 = 1 << 14;
/// Indicates `boot_epoch_secs` was seeded from verified UEFI `GetTime()` / CMOS RTC UTC clock.
pub const KERN_BOOT_FLAG_RTC_UTC_VALID: u64 = 1 << 15;
pub const KERN_BOOT_FLAG_ALL: u64 = 0xFFFF;

pub const KERN_FW_ATTEST_FLAG_ALL: u32 = 0x7;
pub const KERN_HW_CAP_IOMMU: u32 = 1 << 0;
pub const KERN_HW_CAP_CXL: u32 = 1 << 1;
pub const KERN_HW_CAP_ZNS_FDP: u32 = 1 << 2;
pub const KERN_HW_CAP_HYBRID: u32 = 1 << 3;
pub const KERN_HW_CAP_HFI: u32 = 1 << 4;
pub const KERN_HW_CAP_ALL: u32 = 0x1F;

/// Canonical 4 KiB page granularity & kernel stack/RFLAGS constants (zero scattered literals).
pub const ABI_PAGE_BYTES: usize = 4096;
pub const ABI_PAGE_BYTES_U64: u64 = 4096;
/// Compact boot page-table pool (`48 x 4 KiB = 192 KiB`; actual 4-PML4 usage ~32 pages, +50% headroom).
pub const KERN_BOOT_PT_POOL_PAGES: usize = 48;
/// L2-cache-hot Domain E staging band height (`64 px` = 4 text rows = `256 KiB` @ 1024px stride).
pub const KERN_CONSOLE_SHM_BAND_MAX_HEIGHT_PX: u32 = 64;
pub const KERN_KSTACK_SYSCALL_BYTES: usize = 8_192;
pub const KERN_KSTACK_IST_BYTES: usize = 4096;
pub const KERN_USER_RFLAGS_DEFAULT: u64 = 0x0002;
/// User CPL3 `RFLAGS` with `IF=1` (hardware interrupts enabled in Ring 1/2; masked on CPL0 entry).
pub const KERN_USER_RFLAGS_IRQ_ENABLED: u64 = 0x0202;

/// Higher-half direct map and kernel stack layout shared between `os-boot-uefi` and `os-kernel`.
pub const KERN_HHDM_OFFSET: u64 = super::memory::KERN_HIGHER_HALF_MIN;
/// Higher-half uncached dynamic device MMIO mapping window base (distinct from HHDM/GOP/kernel).
pub const KERN_MMIO_MAP_BASE_VA: u64 = 0xFFFF_B800_0000_0000;
pub const KERN_KERNEL_STACK_GUARD_VA: u64 = 0xFFFF_FFFF_8020_0000;
pub const KERN_KERNEL_STACK_BASE_VA: u64 = 0xFFFF_FFFF_8020_1000;
pub const KERN_KERNEL_STACK_PAGES: usize = 8;
/// Lower-half user-accessible W^X pages (root table slot 1, disjoint from low trampoline).
pub const KERN_CPL3_SELFTEST_CODE_VA: u64 = 0x0000_0080_0000_0000;
pub const KERN_CPL3_SELFTEST_STACK_VA: u64 = 0x0000_0080_0000_2000;
pub const KERN_CPL3_SELFTEST_STACK_TOP_VA: u64 = 0x0000_0080_0000_2FF0;

/// Lower-half user virtual layout for the measured Ring 1 CPL3 system daemon (`\EFI\OS\SYSD.ELF`).
pub const KERN_RING1_SYSD_BASE_VA: u64 = 0x0000_0080_0020_0000;
pub const KERN_RING1_SYSD_MAX_IMAGE_BYTES: usize = 512 * 1024;
pub const KERN_RING1_SYSD_STACK_GUARD_VA: u64 = 0x0000_0080_0038_0000;
pub const KERN_RING1_SYSD_STACK_BASE_VA: u64 = 0x0000_0080_0038_1000;
pub const KERN_RING1_SYSD_STACK_PAGES: usize = 10;
pub const KERN_RING1_SYSD_STACK_TOP_VA: u64 =
    KERN_RING1_SYSD_STACK_BASE_VA + (KERN_RING1_SYSD_STACK_PAGES as u64 * ABI_PAGE_BYTES_U64) - 16;
/// Ring 1 exclusive private governance/Layer-2 backing pages (strictly UNMAPPED in Ring 2 PML4 #2).
pub const KERN_RING1_PRIVATE_VA: u64 = 0x0000_0080_003F_0000;
pub const KERN_RING1_PRIVATE_PAGES: usize = 4;
/// Ring 1 exclusive Layer 2 trusted overlay staging aperture (Page 0 = private `ConsoleDirtyBatch`,
/// Pages 1..64 = 252 KiB pixel band; strictly UNMAPPED in every Ring 2 PML4).
/// Dedicated Ring 1 exclusive 256 KiB `TrustedOverlaySurface` VA (`SYSD` only; R2 UNMAPPED).
pub const KERN_RING1_TRUSTED_OVERLAY_VA: u64 = 0x0000_0080_0180_0000;
/// Unified 96 KiB (24 x 4 KiB pages) read-only shared A8 glyph atlas window (`FONTD` RW+NX, clients RO+NX).
pub const KERN_ASSET_FONT_RO_VA: u64 = 0x0000_0080_0140_0000;
pub const KERN_ASSET_FONT_RO_PAGES: usize = 24;
pub const KERN_RING1_TRUSTED_OVERLAY_PAGES: usize = 64;
pub const KERN_RING1_TRUSTED_OVERLAY_PIXELS_OFF: usize = ABI_PAGE_BYTES;
pub const KERN_RING1_TRUSTED_OVERLAY_PIXELS_BYTES: usize =
    (KERN_RING1_TRUSTED_OVERLAY_PAGES - 1) * ABI_PAGE_BYTES;
/// High-bit flag in `SurfaceCommitOp` `rect_count` selecting Ring 1 `TrustedOverlaySurface`.
pub const SURFACE_COMMIT_FLAG_TRUSTED_OVERLAY: u64 = 1 << 63;
/// High-bit flag in `SurfaceCommitOp` staging dirty rects into offscreen `ShadowScanout` without present.
pub const SURFACE_COMMIT_FLAG_STAGE_ONLY: u64 = 1 << 62;
/// High-bit flag in `SurfaceCommitOp` presenting the accumulated `ShadowScanout` frame atomically.
pub const SURFACE_COMMIT_FLAG_ATOMIC_PRESENT: u64 = 1 << 61;
/// Mask extracting raw dirty rectangle count from `SurfaceCommitOp` `rect_count`.
pub const SURFACE_COMMIT_COUNT_MASK: u64 = 0xFFFF;

/// Lower-half user virtual layout for the measured Ring 2 CPL3 console (`\EFI\OS\CONSOLE.ELF`).
pub const KERN_USER_CONSOLE_BASE_VA: u64 = 0x0000_0080_0040_0000;
pub const KERN_USER_CONSOLE_MAX_IMAGE_BYTES: usize = 512 * 1024;
pub const KERN_USER_CONSOLE_STACK_GUARD_VA: u64 = 0x0000_0080_0060_0000;
pub const KERN_USER_CONSOLE_STACK_BASE_VA: u64 = 0x0000_0080_0060_1000;
/// 12 pages (`48 KiB`): `InteractiveConsole` lives in `.bss` via `StaticBssSlot` (`< 12 KiB` peak stack).
pub const KERN_USER_CONSOLE_STACK_PAGES: usize = 12;
pub const KERN_USER_CONSOLE_STACK_TOP_VA: u64 = KERN_USER_CONSOLE_STACK_BASE_VA
    + (KERN_USER_CONSOLE_STACK_PAGES as u64 * ABI_PAGE_BYTES_U64)
    - 16;

/// Lower-half isolated CPL3 block driver layout (`\EFI\OS\BLKDRV.ELF`, `CR3 #3 / ASID=3`).
pub const KERN_DRV_BLK_BASE_VA: u64 = 0x0000_0080_0070_0000;
pub const KERN_DRV_BLK_MAX_IMAGE_BYTES: usize = 256 * 1024;
pub const KERN_DRV_BLK_STACK_GUARD_VA: u64 = 0x0000_0080_0078_0000;
pub const KERN_DRV_BLK_STACK_BASE_VA: u64 = 0x0000_0080_0078_1000;
pub const KERN_DRV_BLK_STACK_PAGES: usize = 8;
pub const KERN_DRV_BLK_STACK_TOP_VA: u64 =
    KERN_DRV_BLK_STACK_BASE_VA + (KERN_DRV_BLK_STACK_PAGES as u64 * ABI_PAGE_BYTES_U64) - 16;
/// Dedicated 8 KiB SHM mailbox mapped ONLY into `SYSD.ELF` and `BLKDRV.ELF` (unmapped in Ring 2).
pub const KERN_DRV_BLK_SHM_VA: u64 = 0x0000_0080_0090_0000;
/// Ring 0-granted UC+NX VirtIO BAR MMIO aperture mapped ONLY into `BLKDRV.ELF` while bound.
pub const KERN_DRV_BLK_BAR_VA: u64 = 0x0000_0080_00A0_0000;
/// Ring 0-granted 8 KiB RW+NX DMA Split-Virtqueue + bounce pages mapped ONLY into `BLKDRV.ELF`.
pub const KERN_DRV_BLK_DMA_VA: u64 = 0x0000_0080_00B0_0000;

/// Lower-half isolated CPL3 input driver layout (`\EFI\OS\INPUTDRV.ELF`, `CR3 #5 / ASID=5`).
/// Disjoint from `BLKDRV` (`0x70..0x7F`/`0x90..0xBF`), `SystemDaemon` (`0xA0..0xDF`), and `GPUDRV` (`0xE0..0xFF`).
pub const KERN_DRV_INPUT_BASE_VA: u64 = 0x0000_0080_0080_0000;
pub const KERN_DRV_INPUT_MAX_IMAGE_BYTES: usize = 128 * 1024;
pub const KERN_DRV_INPUT_STACK_GUARD_VA: u64 = 0x0000_0080_0084_0000;
pub const KERN_DRV_INPUT_STACK_BASE_VA: u64 = 0x0000_0080_0084_1000;
pub const KERN_DRV_INPUT_STACK_PAGES: usize = 4;
pub const KERN_DRV_INPUT_STACK_TOP_VA: u64 =
    KERN_DRV_INPUT_STACK_BASE_VA + (KERN_DRV_INPUT_STACK_PAGES as u64 * ABI_PAGE_BYTES_U64) - 16;
/// Dedicated 4 KiB SHM portal mapped ONLY into Ring 0/1 and `INPUTDRV.ELF` (unmapped in Ring 2).
pub const KERN_DRV_INPUT_SHM_VA: u64 = 0x0000_0080_0088_0000;
/// Ring 0-granted UC+NX VirtIO-Input BAR MMIO aperture base mapped ONLY into `INPUTDRV.ELF` (`64 KiB` stride/device).
pub const KERN_DRV_INPUT_BAR_VA: u64 = 0x0000_0080_0089_0000;
pub const KERN_DRV_INPUT_BAR_STRIDE: u64 = 0x0000_0000_0001_0000;
/// Ring 0-granted RW+NX DMA `eventq #0` aperture mapped ONLY into `INPUTDRV.ELF` (`4 KiB` per device).
pub const KERN_DRV_INPUT_DMA_VA: u64 = 0x0000_0080_008C_0000;

/// Lower-half isolated CPL3 GPU/Accel driver layout (`\EFI\OS\GPUDRV.ELF`, `CR3 #6 / ASID=6`).
pub const KERN_DRV_GPU_BASE_VA: u64 = 0x0000_0080_00E0_0000;
pub const KERN_DRV_GPU_MAX_IMAGE_BYTES: usize = 128 * 1024;
pub const KERN_DRV_GPU_STACK_GUARD_VA: u64 = 0x0000_0080_00E4_0000;
pub const KERN_DRV_GPU_STACK_BASE_VA: u64 = 0x0000_0080_00E4_1000;
pub const KERN_DRV_GPU_STACK_PAGES: usize = 4;
pub const KERN_DRV_GPU_STACK_TOP_VA: u64 =
    KERN_DRV_GPU_STACK_BASE_VA + (KERN_DRV_GPU_STACK_PAGES as u64 * ABI_PAGE_BYTES_U64) - 16;
/// Dedicated 4 KiB SHM portal mapped ONLY into Ring 0/1 and `GPUDRV.ELF` (unmapped in Ring 2).
pub const KERN_DRV_GPU_SHM_VA: u64 = 0x0000_0080_00F0_0000;
pub const KERN_DRV_GPU_BAR_VA: u64 = 0x0000_0080_00F2_0000;
pub const KERN_DRV_GPU_DMA_VA: u64 = 0x0000_0080_00F4_0000;
pub const KERN_DRV_GPU_CURSOR_VA: u64 = 0x0000_0080_00F6_0000;

/// Lower-half isolated Ring 1 `SystemDaemon` virtual address window (`[0x80_00A0_0000, 0x80_00E0_0000)`).
pub const KERN_DAEMON_MIN_BASE_VA: u64 = 0x0000_0080_00A0_0000;
pub const KERN_DAEMON_MAX_END_VA: u64 = 0x0000_0080_00E0_0000;
/// Lower-half isolated Ring 1 storage daemon layout (`\EFI\OS\STORAGED.ELF`).
pub const KERN_DAEMON_STORAGED_BASE_VA: u64 = 0x0000_0080_00A0_0000;
pub const KERN_DAEMON_STORAGED_MAX_IMAGE_BYTES: usize = 128 * 1024;
pub const KERN_DAEMON_STORAGED_STACK_GUARD_VA: u64 = 0x0000_0080_00A8_0000;
pub const KERN_DAEMON_STORAGED_STACK_PAGES: usize = 8;
/// Lower-half isolated Ring 1 telemetry/log daemon layout (`\EFI\OS\LOGD.ELF`).
pub const KERN_DAEMON_LOGD_BASE_VA: u64 = 0x0000_0080_00B0_0000;
pub const KERN_DAEMON_LOGD_MAX_IMAGE_BYTES: usize = 128 * 1024;
pub const KERN_DAEMON_LOGD_STACK_GUARD_VA: u64 = 0x0000_0080_00B8_0000;
pub const KERN_DAEMON_LOGD_STACK_PAGES: usize = 8;
/// Lower-half isolated Ring 1 compositor daemon layout (`\EFI\OS\COMPD.ELF`).
pub const KERN_DAEMON_COMPD_BASE_VA: u64 = 0x0000_0080_00C0_0000;
pub const KERN_DAEMON_COMPD_MAX_IMAGE_BYTES: usize = 128 * 1024;
pub const KERN_DAEMON_COMPD_STACK_GUARD_VA: u64 = 0x0000_0080_00C8_0000;
pub const KERN_DAEMON_COMPD_STACK_PAGES: usize = 8;
/// Lower-half isolated Ring 1 device manager daemon layout (`\EFI\OS\DEVMGRD.ELF`).
pub const KERN_DAEMON_DEVMGRD_BASE_VA: u64 = 0x0000_0080_00D0_0000;
pub const KERN_DAEMON_DEVMGRD_MAX_IMAGE_BYTES: usize = 128 * 1024;
pub const KERN_DAEMON_DEVMGRD_STACK_GUARD_VA: u64 = 0x0000_0080_00D4_0000;
pub const KERN_DAEMON_DEVMGRD_STACK_PAGES: usize = 8;
/// Lower-half isolated Ring 1 read-only font/asset daemon layout (`\EFI\OS\FONTD.ELF`).
pub const KERN_DAEMON_FONTD_BASE_VA: u64 = 0x0000_0080_00D8_0000;
pub const KERN_DAEMON_FONTD_MAX_IMAGE_BYTES: usize = 128 * 1024;
pub const KERN_DAEMON_FONTD_STACK_GUARD_VA: u64 = 0x0000_0080_00DC_0000;
pub const KERN_DAEMON_FONTD_STACK_PAGES: usize = 8;
/// Headless 4-page (16 KiB) `DaemonServicePortal` VA inside each isolated `SystemDaemon` PML4.
pub const KERN_DAEMON_PORTAL_VA: u64 = 0x0000_0080_0100_0000;
pub const KERN_DAEMON_PORTAL_PAGES: usize = 4;
pub const KERN_DAEMON_PORTAL_CALL_OFF: usize = ABI_PAGE_BYTES;
pub const KERN_DAEMON_PORTAL_REPLY_OFF: usize = 2 * ABI_PAGE_BYTES;
pub const KERN_DAEMON_PORTAL_PAYLOAD_OFF: usize = 3 * ABI_PAGE_BYTES;
pub const KERN_DAEMON_PORTAL_PAYLOAD_BYTES: usize = ABI_PAGE_BYTES;

/// Lower-half user virtual layout for the resident Ring 2 Desktop Shell (`\EFI\OS\DESKTOP.ELF`).
pub const KERN_USER_DESKTOP_BASE_VA: u64 = 0x0000_0080_0040_0000;
pub const KERN_USER_DESKTOP_MAX_IMAGE_BYTES: usize = 256 * 1024;
pub const KERN_USER_DESKTOP_STACK_GUARD_VA: u64 = 0x0000_0080_0060_0000;
pub const KERN_USER_DESKTOP_STACK_PAGES: usize = 8;

/// Ring 1 `SYSD.ELF` per-client portal mapping aperture (`base + slot_idx * stride`).
pub const KERN_RING1_CLIENT_PORTAL_BASE_VA: u64 = 0x0000_0080_0200_0000;
pub const KERN_RING1_CLIENT_PORTAL_STRIDE: u64 = 0x0020_0000;

pub const KERN_USER_CONSOLE_SHM_VA: u64 = 0x0000_0080_0100_0000;
/// Page 0 (`0x0000..0x1000`, Domain A: R0 RW | R1 RO | R2 RO).
pub const KERN_CONSOLE_SHM_FAST_STATUS_OFF: usize = 128;
/// Live Ring 0 extended runtime telemetry (256 B @ Page 0 `256..512`, R0 RW | R1 RO | R2 RO).
pub const KERN_CONSOLE_SHM_RUNTIME_TELEM_OFF: usize = 256;
/// Live Ring 0 process snapshot table (576 B @ Page 0 `512..1088`, R0 RW | R1 RO | R2 RO).
pub const KERN_CONSOLE_SHM_PROC_TABLE_OFF: usize = 512;
/// Structured offline/online rescue diagnostic ring (576 B @ Page 0 `1088..1664`, R0 RW | R1 RO | R2 RO).
pub const KERN_CONSOLE_SHM_RESCUE_DIAG_OFF: usize = 1_088;
/// Lock-free hardware inventory snapshot (1,600 B @ Page 0 `1664..3264`, 24 devices, R0 RW | R1 RO | R2 RO).
pub const KERN_CONSOLE_SHM_HW_INVENTORY_OFF: usize = 1_664;
pub const KERN_CONSOLE_SHM_HW_INVENTORY_MAX_DEVS: usize = 24;
/// Lock-free validated firmware node snapshot (576 B @ Page 0 `3264..3840`, 8 nodes, R0 RW | R1 RO | R2 RO).
pub const KERN_CONSOLE_SHM_FW_SNAPSHOT_OFF: usize = 3_264;
pub const KERN_CONSOLE_SHM_FW_SNAPSHOT_MAX_NODES: usize = 8;
/// Lock-free authoritative clock anchor (64 B Seqlock @ Page 0 `3840..3904`, R0 RW | R1 RO | R2 RO, `+0` pages).
pub const KERN_CONSOLE_SHM_CLOCK_STATE_OFF: usize = 3_840;
/// Page 1 (`0x1000..0x2000`, Domain B: R0 RW | R1 RW | R2 UNMAPPED).
pub const KERN_CONSOLE_SHM_PEER_OFF: usize = 4_096;
pub const KERN_CONSOLE_SHM_UPCALL_RING_OFF: usize = 4_160;
pub const KERN_CONSOLE_SHM_UPCALL_SLOTS: usize = 16;
/// Extended Ring 0 -> Ring 1 process snapshot slots `8..16` (512 B @ Page 1 `5312..5824`, R2 UNMAPPED).
pub const KERN_CONSOLE_SHM_PROC_TABLE_EXT_OFF: usize = 5_312;
/// Ring 1 -> Ring 0 compositor `SurfaceLeaseSyncSlot` (576 B @ Page 1 `5824..6400`, R2 UNMAPPED).
pub const KERN_CONSOLE_SHM_SURFACE_LEASES_OFF: usize = 5_824;
/// Ring 0 -> Ring 1 lock-free `KernelMemMonitorRing` (1,088 B @ Page 1 `6400..7488`, R2 UNMAPPED).
pub const KERN_CONSOLE_SHM_MEM_MONITOR_OFF: usize = 6_400;
/// Ring 1 -> Ring 0 lock-free `CursorRuntimeSyncSlot` (64 B @ Page 1 `7488..7552`, R2 UNMAPPED, `+0 B` RAM).
pub const KERN_CONSOLE_SHM_CURSOR_SYNC_OFF: usize = 7_488;
/// Ring 0 -> Ring 1 lock-free `KernelDiagRing<16>` (576 B @ Page 1 `7552..8128`, R2 UNMAPPED, `+0 B` RAM).
pub const KERN_CONSOLE_SHM_DIAG_RING_OFF: usize = 7_552;
/// Page 2 (`0x2000..0x3000`, Domain C1: R0 RW | R1 RO | R2 RO) — KeyEvent + PointerEvent SPSC rings.
pub const KERN_CONSOLE_SHM_INPUT_RING_OFF: u32 = 8_192;
pub const KERN_CONSOLE_SHM_INPUT_SLOTS: u16 = 64;
/// PointerRing producer head + 32 x 32 B `PointerEvent` slots inside Page 2 free tail (0 extra RAM!).
pub const KERN_CONSOLE_SHM_POINTER_RING_OFF: usize = 8_192 + 2_304;
pub const KERN_CONSOLE_SHM_POINTER_SLOTS: usize = 32;
/// Page 3 (`0x3000..0x4000`, Domain C2: R0 RW | R1 RW | R2 RW) — cons_tails + Heartbeat + DirtyBatch.
pub const KERN_CONSOLE_SHM_INPUT_CONS_OFF: usize = 12_288;
pub const KERN_CONSOLE_SHM_POINTER_CONS_OFF: usize = 12_292;
pub const KERN_CONSOLE_SHM_HEARTBEAT_OFF: usize = 12_352;
pub const KERN_CONSOLE_SHM_DIRTY_BATCH_OFF: usize = 12_416;
pub const KERN_CONSOLE_SHM_MAX_DIRTY_RECTS: usize = 48;
/// Lock-free 64 B Ring 1 -> Ring 2 client control mailbox inside Domain C2 Page 3 (`13312..13376`).
pub const KERN_CONSOLE_SHM_CLIENT_MAILBOX_OFF: usize = 13_312;
/// Lock-free 64 B declarative animation intent & `Q16.16` progress slot inside Domain C2 (`13376..13440`, `+0 B` RAM).
pub const KERN_CONSOLE_SHM_ANIM_STATE_OFF: usize = 13_376;
/// Page 4 (`0x4000..0x5000`, Domain C3: R0 RW | R1 RO | R2 RW) — Ring 2 -> Ring 1 IDL request.
pub const KERN_CONSOLE_SHM_IDL_REQ_OFF: u32 = 16_384;
/// Pages 5..15 (`0x5000..0x10000`, Domain D: R0 RW | R1 RW | R2 RO) — Reply + WatchRing + Catalog + Locale.
pub const KERN_CONSOLE_SHM_IDL_REP_OFF: u32 = 20_480;
pub const KERN_CONSOLE_SHM_IPC_REPLY_OFF: usize = 20_480;
/// Lock-free Ring 1 -> Ring 2 WNF-style `PublicNotificationRing<8>` (576 B in Page 5 free tail `20608..21184`, `R1:RW | R2:RO`, `+0 B` RAM).
pub const KERN_CONSOLE_SHM_NOTIFY_RING_OFF: usize = 20_608;
/// Lock-free Ring 1 -> Ring 2 broadcast `StorageWatchRing` (576 B in Page 5 free tail `23680..24256`, +0 B RAM).
pub const KERN_CONSOLE_SHM_STORAGE_WATCH_OFF: usize = 23_680;
pub const KERN_CONSOLE_SHM_STORAGE_WATCH_SLOTS: usize = 16;
pub const KERN_CONSOLE_SHM_TYPED_TABLE_OFF: usize = 24_576;
pub const KERN_CONSOLE_SHM_CATALOG_OFF: usize = 32_768;
pub const KERN_CONSOLE_SHM_LOCALE_OFF: usize = 61_440;
pub const KERN_CONSOLE_SHM_LOCALE_BYTES: usize = 4_096;
pub const KERN_CONSOLE_SHM_IDL_BUF_BYTES: u32 = 4_096;
/// Pages 16+ (`0x10000..`, Domain E: R0 RW | R1 RW | R2 RW) — L0 Pixel Surface.
pub const KERN_CONSOLE_SHM_SURFACE_OFF: u32 = 65_536;

/// Canonical byte offsets within the 4 KiB `boot_info_phys` handoff page.
pub const KERN_BOOT_INFO_ATTEST_OFF: u64 = 256;
pub const KERN_BOOT_INFO_RING_TABLE_OFF: u64 = 512;
pub const KERN_BOOT_INFO_ROOT_CNODE_OFF: u64 = 1024;
pub const KERN_BOOT_INFO_ACPI_FALLBACK_OFF: u64 = 1536;
/// Verified compact `BootAcpiSummary` (<= 256 B) handed off from `os-boot-uefi` to `os-kernel`.
pub const KERN_BOOT_INFO_ACPI_SUMMARY_OFF: u64 = 1536;
pub const KERN_BOOT_INFO_TOPO_OFF: u64 = 2048;
pub const KERN_BOOT_INFO_CMD_RING_OFF: u64 = 2560;
pub const KERN_BOOT_INFO_FB_OFF: u64 = 3072;
pub const KERN_BOOT_INFO_INIT_OFF: u64 = 3328;
pub const KERN_BOOT_INFO_SYSD_OFF: u64 = 3456;
pub const KERN_BOOT_INFO_BLKDRV_OFF: u64 = 3584;
/// Verified read-only `BootImageCatalog` (336 B @ `3712..4048` inside `boot_info_phys` 4 KiB page).
pub const KERN_BOOT_INFO_IMAGE_CATALOG_OFF: u64 = 3712;

/// QEMU `isa-debug-exit` I/O port (`iobase=0xf4,iosize=0x04`) and deterministic exit codes.
/// Note: QEMU computes process exit code as `(value << 1) | 1` (`0x10` -> `33`).
pub const KERN_QEMU_DEBUG_EXIT_PORT: u16 = 0x00F4;
pub const KERN_EXIT_CODE_OK: u32 = 0x10;
pub const KERN_EXIT_CODE_H0_FAIL: u32 = 0x11;
pub const KERN_EXIT_CODE_BS_FAIL: u32 = 0x12;
pub const KERN_EXIT_CODE_FS_FAIL: u32 = 0x13;
pub const KERN_EXIT_CODE_ELF_FAIL: u32 = 0x14;
pub const KERN_EXIT_CODE_ALLOC_FAIL: u32 = 0x15;
pub const KERN_EXIT_CODE_PT_FAIL: u32 = 0x16;
pub const KERN_EXIT_CODE_PT_AUDIT_FAIL: u32 = 0x17;
pub const KERN_EXIT_CODE_EXIT_BS_FAIL: u32 = 0x18;
pub const KERN_EXIT_CODE_BOOT_PANIC: u32 = 0x19;
pub const KERN_EXIT_CODE_KERNEL_NULL_INFO: u32 = 0x20;
pub const KERN_EXIT_CODE_KERNEL_WX_FAIL: u32 = 0x21;
pub const KERN_EXIT_CODE_KERNEL_SEC_BITS_FAIL: u32 = 0x22;
pub const KERN_EXIT_CODE_KERNEL_INVALID_INFO: u32 = 0x23;
pub const KERN_EXIT_CODE_KERNEL_HW_CAPS_FAIL: u32 = 0x24;
pub const KERN_EXIT_CODE_KERNEL_TSC_FAIL: u32 = 0x25;
pub const KERN_EXIT_CODE_KERNEL_LOOP_FAIL: u32 = 0x26;
pub const KERN_EXIT_CODE_KERNEL_CPL3_FAIL: u32 = 0x27;
pub const KERN_EXIT_CODE_KERNEL_USER_CONSOLE_FAIL: u32 = 0x28;
pub const KERN_EXIT_CODE_KERNEL_PANIC: u32 = 0x2F;

/// Canonical boot attestation policy label and self-test frame tag (zero scattered literals).
pub const KERN_UEFI_DEFAULT_POLICY_LABEL: &[u8] = b"os-boot-uefi-default-policy-v2";
pub const KERN_UEFI_SELFTEST_TAG: &[u8] = b"UEFI_H0_OK";

/// Primordial Ring 1 control-plane & isolated driver default address-space layout constants.
pub const KERN_PRIMORDIAL_PT_PROCMGR: u64 = 0x0011_0000;
pub const KERN_PRIMORDIAL_PT_GOV: u64 = 0x0012_0000;
pub const KERN_PRIMORDIAL_PT_DEVMGR: u64 = 0x0013_0000;
pub const KERN_PRIMORDIAL_IPC_BASE_VA: u64 = 0x1000_0000;
pub const KERN_PRIMORDIAL_IPC_STRIDE: u64 = 0x0001_0000;
pub const KERN_DRIVER_PT_BASE_PHYS: u64 = 0x0020_0000;
pub const KERN_DEFAULT_DRIVER_AFFINITY: u64 = 0x000F;
pub const KERN_DEFAULT_DRIVER_PRIO: u8 = 4;
pub const KERN_DEFAULT_DRIVER_FIXED_BUFS: u16 = 4;
