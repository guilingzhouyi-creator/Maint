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

// ── Consolidated Submodule: `device` ─────────────────────────────────────
/// Open bus kinds, open driver class IDs, managed unit kinds, match flags, and FSM state IDs.
pub mod device {
    /// Well-known open bus kind identifiers (`0x8000..=0xFFFF` reserved for external buses).
    pub const BUS_KIND_PCIE_ECAM: u16 = 1;
    pub const BUS_KIND_ACPI_PLATFORM: u16 = 2;
    pub const BUS_KIND_VIRTIO_MMIO: u16 = 3;
    pub const BUS_KIND_VIRTUAL_SYNTH: u16 = 4;
    pub const BUS_KIND_FIRMWARE_TABLE: u16 = 5;
    pub const BUS_KIND_USB_XHCI_HID: u16 = 6;
    pub const BUS_KIND_EXT_BASE: u16 = 0x8000;

    /// Well-known open driver class identifiers (`0x8000..=0xFFFF` reserved for external classes).
    pub const DRV_CLASS_BLOCK: u16 = 1;
    pub const DRV_CLASS_ACCEL: u16 = 2;
    pub const DRV_CLASS_NET: u16 = 3;
    pub const DRV_CLASS_DISPLAY: u16 = 4;
    pub const DRV_CLASS_INPUT: u16 = 5;
    pub const DRV_CLASS_SERIAL_RESCUE: u16 = 6;
    pub const DRV_CLASS_FIRMWARE_PLATFORM: u16 = 7;
    pub const DRV_CLASS_EXT_BASE: u16 = 0x8000;

    /// Well-known open managed unit kinds for Ring 1 `ProcessManager`.
    pub const SVC_UNIT_KIND_CONTROL_PLANE: u16 = 1;
    pub const SVC_UNIT_KIND_SERVICE: u16 = 2;
    pub const SVC_UNIT_KIND_DRIVER: u16 = 3;
    pub const SVC_UNIT_KIND_RESCUE: u16 = 4;
    pub const SVC_UNIT_KIND_EXT_BASE: u16 = 0x8000;

    /// Declarative driver match predicate bitmask (`DriverMatchRule::match_mask`).
    pub const SVC_MATCH_BUS: u16 = 1 << 0;
    pub const SVC_MATCH_VENDOR: u16 = 1 << 1;
    pub const SVC_MATCH_DEVICE: u16 = 1 << 2;
    pub const SVC_MATCH_CLASS: u16 = 1 << 3;
    pub const SVC_MATCH_SUBCLASS: u16 = 1 << 4;
    pub const SVC_MATCH_PROGIF: u16 = 1 << 5;
    pub const SVC_MATCH_COMPAT_HASH: u16 = 1 << 6;
    pub const SVC_MATCH_REQUIRE_ACS: u16 = 1 << 7;
    pub const SVC_MATCH_ALL: u16 = 0x00FF;

    /// Hardware device descriptor flags (`DeviceDesc::flags`).
    pub const SVC_DEV_FLAG_ACS_ISOLATED: u16 = 1 << 0;
    pub const SVC_DEV_FLAG_MSIX_CAPABLE: u16 = 1 << 1;
    pub const SVC_DEV_FLAG_IOMMU_PROTECTED: u16 = 1 << 2;
    pub const SVC_DEV_FLAG_HOTPLUGGABLE: u16 = 1 << 3;
    pub const SVC_DEV_FLAG_PASID_CAPABLE: u16 = 1 << 4;
    pub const SVC_DEV_FLAG_SRIOV_CAPABLE: u16 = 1 << 5;
    pub const SVC_DEV_FLAG_ALL: u16 = 0x003F;

    /// Ring 0 <-> Ring 1 driver data-plane passthrough modes (`DriverPassthroughGrant::mode`).
    pub const SVC_PASSTHROUGH_MODE_ZERO_SYSCALL_DOORBELL: u8 = 1;
    pub const SVC_PASSTHROUGH_MODE_PREAUTH_BATCH: u8 = 2;
    pub const SVC_PASSTHROUGH_MODE_KERNEL_MEDIATED: u8 = 3;

    /// Driver passthrough grant flags (`DriverPassthroughGrant::flags`).
    pub const SVC_PASSTHROUGH_FLAG_PRE_PINNED_IOVA: u16 = 1 << 0;
    pub const SVC_PASSTHROUGH_FLAG_FENCE_ENABLED: u16 = 1 << 1;
    pub const SVC_PASSTHROUGH_FLAG_PASID_BOUND: u16 = 1 << 2;
    pub const SVC_PASSTHROUGH_FLAG_ALL: u16 = 0x0007;

    /// Deterministic governance admission deny reason codes (`DeviceAdmissionVerdict::deny_reason`).
    pub const SVC_DENY_REASON_NONE: u8 = 0;
    pub const SVC_DENY_REASON_NO_POLICY_RULE: u8 = 1;
    pub const SVC_DENY_REASON_ACS_REQUIRED: u8 = 2;
    pub const SVC_DENY_REASON_DMA_BUDGET_EXCEEDED: u8 = 3;
    pub const SVC_DENY_REASON_PASID_DENIED: u8 = 4;
    pub const SVC_DENY_REASON_IMAGE_HASH_DENIED: u8 = 5;
    pub const SVC_DENY_REASON_STALE_POLICY_EPOCH: u8 = 6;

    /// Device lifecycle states aligned 1:1 with `state_machine::DEVICE_FSM`.
    pub const SVC_DEV_STATE_DISCOVERED: u8 = 0;
    pub const SVC_DEV_STATE_MATCHED: u8 = 1;
    pub const SVC_DEV_STATE_ADMITTED: u8 = 2;
    pub const SVC_DEV_STATE_BINDING: u8 = 3;
    pub const SVC_DEV_STATE_ONLINE: u8 = 4;
    pub const SVC_DEV_STATE_DEGRADED: u8 = 5;
    pub const SVC_DEV_STATE_QUARANTINED: u8 = 6;
    pub const SVC_DEV_STATE_DETACHED: u8 = 7;

    /// Circuit breaker states aligned 1:1 with `state_machine::CIRCUIT_FSM`.
    pub const SVC_CIRCUIT_CLOSED: u8 = 0;
    pub const SVC_CIRCUIT_OPEN: u8 = 1;
    pub const SVC_CIRCUIT_HALF_OPEN: u8 = 2;
    pub const SVC_CIRCUIT_QUARANTINED: u8 = 3;
    pub const SVC_DEFAULT_CB_QUARANTINE_TRIP_LIMIT: u8 = 5;

    /// Isolated CPL3 driver domain loop states aligned 1:1 with `state_machine::DRIVER_LOOP_FSM`.
    pub const DRV_LOOP_INIT: u8 = 0;
    pub const DRV_LOOP_ARMED: u8 = 1;
    pub const DRV_LOOP_RUNNING: u8 = 2;
    pub const DRV_LOOP_QUIESCING: u8 = 3;
    pub const DRV_LOOP_FAULTED: u8 = 4;
    pub const DRV_LOOP_STOPPED: u8 = 5;
}

// ── Consolidated Submodule: `input` ─────────────────────────────────────
/// Centralized hardware-neutral input event keycodes, modifier masks, and queue limits.
pub mod input {
    /// Maximum events buffered in one isolated `os-drv-input` SPSC driver ring (power of two).
    pub const UI_INPUT_RING_CAPACITY: usize = 64;
    /// Maximum raw scancode bytes drained per bounded `DriverDomainLoop` tick.
    pub const UI_INPUT_MAX_DRAIN_PER_TICK: usize = 32;

    /// Key event action variants (`KeyEvent::action`).
    pub const KEY_ACTION_RELEASE: u8 = 0;
    pub const KEY_ACTION_PRESS: u8 = 1;
    pub const KEY_ACTION_REPEAT: u8 = 2;

    /// Modifier bitmask (`KeyEvent::modifiers`).
    pub const KEY_MOD_SHIFT: u8 = 1 << 0;
    pub const KEY_MOD_CTRL: u8 = 1 << 1;
    pub const KEY_MOD_ALT: u8 = 1 << 2;
    pub const KEY_MOD_SUPER: u8 = 1 << 3;
    pub const KEY_MOD_CAPS: u8 = 1 << 4;
    pub const KEY_MOD_ALL: u8 = 0x1F;

    /// Canonical hardware-neutral logical keycodes (`KeyCode`).
    pub const KEY_NONE: u16 = 0;
    pub const KEY_ESC: u16 = 1;
    pub const KEY_BACKSPACE: u16 = 14;
    pub const KEY_TAB: u16 = 15;
    pub const KEY_W: u16 = 17;
    pub const KEY_E: u16 = 18;
    pub const KEY_T: u16 = 20;
    pub const KEY_U: u16 = 22;
    pub const KEY_I: u16 = 23;
    pub const KEY_ENTER: u16 = 28;
    pub const KEY_LCTRL: u16 = 29;
    pub const KEY_RCTRL: u16 = 97;
    pub const KEY_D: u16 = 32;
    pub const KEY_F: u16 = 33;
    pub const KEY_L: u16 = 38;
    pub const KEY_LSHIFT: u16 = 42;
    pub const KEY_X: u16 = 45;
    pub const KEY_C: u16 = 46;
    pub const KEY_B: u16 = 48;
    pub const KEY_RSHIFT: u16 = 54;
    pub const KEY_LALT: u16 = 56;
    pub const KEY_SPACE: u16 = 57;
    pub const KEY_CAPSLOCK: u16 = 58;
    pub const KEY_F1: u16 = 59;
    pub const KEY_F2: u16 = 60;
    pub const KEY_F3: u16 = 61;
    pub const KEY_F4: u16 = 62;
    pub const KEY_RALT: u16 = 100;
    pub const KEY_HOME: u16 = 102;
    pub const KEY_UP: u16 = 103;
    pub const KEY_PGUP: u16 = 104;
    pub const KEY_LEFT: u16 = 105;
    pub const KEY_RIGHT: u16 = 106;
    pub const KEY_END: u16 = 107;
    pub const KEY_DOWN: u16 = 108;
    pub const KEY_PGDN: u16 = 109;
    pub const KEY_DELETE: u16 = 111;
    pub const KEY_LSUPER: u16 = 125;
    pub const KEY_RSUPER: u16 = 126;
    pub const KEY_MENU: u16 = 127;

    /// Ring 0 -> Ring 1 global system hotkey identifiers (`KernelUpcallKind::GlobalHotkey` detail_code).
    pub const HOTKEY_ID_QUICK_MENU: u32 = 1;
    pub const HOTKEY_ID_FOCUS_CYCLE: u32 = 2;

    /// Domain B global hotkey enable bitmask published by Ring 1 (`SurfaceLeaseSyncSlot`).
    pub const GLOBAL_HOTKEY_BIT_SUPER_X: u32 = 1 << 0;
    pub const GLOBAL_HOTKEY_BIT_ALT_X: u32 = 1 << 1;
    pub const GLOBAL_HOTKEY_BIT_ALT_TAB: u32 = 1 << 2;
    pub const GLOBAL_HOTKEY_BIT_CUSTOM: u32 = 1 << 3;
    /// Default enables BOTH `Win+X` and `Alt+X` (so WSLg/Windows hosts never lock out the quick menu) + `Alt+Tab`.
    pub const GLOBAL_HOTKEY_MASK_DEFAULT: u32 =
        GLOBAL_HOTKEY_BIT_SUPER_X | GLOBAL_HOTKEY_BIT_ALT_X | GLOBAL_HOTKEY_BIT_ALT_TAB;

    /// Live active input transport bitflags projected into `KernelRuntimeTelemetry`.
    pub const INPUT_TRANSPORT_FLAG_PS2_TIER0: u16 = 1 << 0;
    pub const INPUT_TRANSPORT_FLAG_COM1_SERIAL: u16 = 1 << 1;
    pub const INPUT_TRANSPORT_FLAG_VIRTIO_KBD: u16 = 1 << 2;
    pub const INPUT_TRANSPORT_FLAG_VIRTIO_MOUSE: u16 = 1 << 3;
    /// Dedicated flag distinguishing 1:1 `EV_ABS` `virtio-tablet-pci` from relative mice.
    pub const INPUT_TRANSPORT_FLAG_VIRTIO_TABLET_ABS: u16 = 1 << 4;

    /// Input queue grant flags (`InputQueueGrant::flags`).
    pub const UI_INPUT_FLAG_PS2_LEGACY: u16 = 1 << 0;
    pub const UI_INPUT_FLAG_VIRTIO_INPUT: u16 = 1 << 1;
    pub const UI_INPUT_FLAG_ALL: u16 = 0x0003;
}

// ── Consolidated Submodule: `telemetry` ─────────────────────────────────────
/// Centralized boot & Ring 0 structured serial telemetry markers (zero scattered literals).
pub mod telemetry {
    pub const ABI_CRLF: &str = "\r\n";

    // UEFI bootloader structured serial markers.
    pub const KERN_TAG_BOOT_H0_OK: &str = "OS_BOOT_UEFI_H0_OK\r\n";
    pub const KERN_TAG_BOOT_H0_FAIL: &str = "OS_BOOT_UEFI_H0_FAIL";
    pub const KERN_TAG_BOOT_ERR_BS: &str = "OS_BOOT_UEFI_ERR_BS";
    pub const KERN_TAG_BOOT_ERR_FS: &str = "OS_BOOT_UEFI_ERR_FS";
    pub const KERN_TAG_BOOT_ERR_ELF: &str = "OS_BOOT_UEFI_ERR_ELF";
    pub const KERN_TAG_BOOT_ELF_LOADED: &str = "OS_BOOT_UEFI_ELF_LOADED\r\n";
    pub const KERN_TAG_BOOT_SYSD_LOADED: &str = "OS_BOOT_UEFI_SYSD_LOADED\r\n";
    pub const KERN_TAG_BOOT_CONSOLE_LOADED: &str = "OS_BOOT_UEFI_CONSOLE_LOADED\r\n";
    pub const KERN_TAG_BOOT_BLKDRV_LOADED: &str = "OS_BOOT_UEFI_BLKDRV_LOADED\r\n";
    pub const KERN_TAG_BOOT_ACPI_OK: &str = "OS_BOOT_UEFI_ACPI_OK\r\n";
    pub const KERN_TAG_BOOT_GOP_OK: &str = "OS_BOOT_UEFI_GOP_OK\r\n";
    pub const KERN_TAG_BOOT_ERR_ALLOC: &str = "OS_BOOT_UEFI_ERR_ALLOC";
    pub const KERN_TAG_BOOT_ERR_PT: &str = "OS_BOOT_UEFI_ERR_PT";
    pub const KERN_TAG_BOOT_ERR_PT_AUDIT: &str = "OS_BOOT_UEFI_ERR_PT_AUDIT";
    pub const KERN_TAG_BOOT_PT_AUDITED: &str = "OS_BOOT_UEFI_PT_AUDITED\r\n";
    pub const KERN_TAG_BOOT_ERR_EXIT: &str = "OS_BOOT_UEFI_ERR_EXIT";
    pub const KERN_TAG_BOOT_PANIC: &str = "OS_BOOT_UEFI_PANIC\r\n";

    // Ring 0 higher-half kernel structured serial markers.
    pub const KERN_TAG_KERNEL_BOOT_NULL_INFO: &str = "OS_KERNEL_BOOT_NULL_INFO\r\n";
    pub const KERN_TAG_KERNEL_WX_FAIL: &str = "OS_KERNEL_WX_BOUNDARY_FAIL\r\n";
    pub const KERN_TAG_KERNEL_CPU_SEC_FAIL: &str = "OS_KERNEL_CPU_SEC_BITS_FAIL\r\n";
    pub const KERN_TAG_KERNEL_BOOT_INVALID: &str = "OS_KERNEL_BOOT_INVALID_INFO\r\n";
    pub const KERN_TAG_KERNEL_HW_CAPS_MISMATCH: &str = "OS_KERNEL_HW_CAPS_MISMATCH\r\n";
    pub const KERN_TAG_KERNEL_TSC_NONMONOTONIC: &str = "OS_KERNEL_TSC_NONMONOTONIC\r\n";
    pub const KERN_TAG_KERNEL_HW_SELFCHECK_OK: &str = "OS_KERNEL_HW_SELFCHECK_OK\r\n";
    pub const KERN_TAG_KERNEL_HIGHER_HALF_OK: &str = "OS_KERNEL_HIGHER_HALF_OK\r\n";
    pub const KERN_TAG_KERNEL_CPL3_SYSCALL_OK: &str = "OS_KERNEL_CPL3_SYSCALL_OK\r\n";
    pub const KERN_TAG_KERNEL_CPL3_FAIL: &str = "OS_KERNEL_CPL3_FAIL\r\n";
    pub const KERN_TAG_KERNEL_GOP_READY: &str = "OS_KERNEL_GOP_READY\r\n";
    pub const KERN_TAG_KERNEL_ACPI_PCIE_OK: &str = "OS_KERNEL_ACPI_PCIE_OK\r\n";
    pub const KERN_TAG_KERNEL_SMP_AP_ONLINE_OK: &str = "OS_KERNEL_SMP_AP_ONLINE_OK\r\n";
    pub const KERN_TAG_KERNEL_TLB_SHOOTDOWN_OK: &str = "OS_KERNEL_TLB_SHOOTDOWN_OK\r\n";
    pub const KERN_TAG_KERNEL_SMP_STEAL_OK: &str = "OS_KERNEL_SMP_STEAL_OK\r\n";
    pub const KERN_TAG_KERNEL_VTD_DMA_ENFORCED_OK: &str = "OS_KERNEL_VTD_DMA_ENFORCED_OK\r\n";
    pub const KERN_TAG_KERNEL_VTD_DENY_OK: &str = "OS_KERNEL_VTD_DENY_OK\r\n";
    pub const KERN_TAG_BLK_PERSIST_WRITE_OK: &str = "OS_BLK_PERSIST_WRITE_OK\r\n";
    pub const KERN_TAG_BLK_PERSIST_RECOVER_OK: &str = "OS_BLK_PERSIST_RECOVER_OK\r\n";
    pub const KERN_TAG_KERNEL_BLKDRV_BOUND: &str = "OS_KERNEL_BLKDRV_BOUND_OK\r\n";
    pub const KERN_TAG_KERNEL_DRIVER_FAULT_CONTAINED: &str = "OS_KERNEL_DRIVER_FAULT_CONTAINED\r\n";
    pub const KERN_TAG_SYSD_DRIVER_RESTART_OK: &str = "OS_SYSD_DRIVER_RESTART_OK\r\n";
    pub const KERN_TAG_KERNEL_TIMER_PREEMPT_OK: &str = "OS_KERNEL_TIMER_PREEMPT_OK\r\n";
    pub const KERN_TAG_KERNEL_INTERACTIVE_READY: &str = "OS_KERNEL_INTERACTIVE_READY\r\n";
    pub const KERN_TAG_KERNEL_USER_CONSOLE_LAUNCH: &str = "OS_KERNEL_USER_CONSOLE_LAUNCH\r\n";
    pub const KERN_TAG_KERNEL_DUAL_CPL3_LAUNCH: &str = "OS_KERNEL_DUAL_CPL3_LAUNCH\r\n";
    pub const KERN_TAG_KERNEL_RING2_ESCALATION_BLOCKED: &str =
        "OS_KERNEL_RING2_ESCALATION_BLOCKED\r\n";
    pub const KERN_TAG_KERNEL_WATCHDOG_RERENDER_OK: &str = "OS_KERNEL_WATCHDOG_RERENDER_OK\r\n";
    pub const KERN_TAG_KERNEL_RING2_FAULT_RECOVERED: &str = "OS_KERNEL_RING2_FAULT_RECOVERED\r\n";
    pub const KERN_TAG_SYSD_HALT_AUTHORIZED: &str = "OS_SYSD_HALT_AUTHORIZED\r\n";
    pub const KERN_TAG_USER_CONSOLE_SELFCHECK_OK: &str = "OS_USER_CONSOLE_SELFCHECK_OK\r\n";
    pub const KERN_TAG_USER_CONSOLE_HALT_REQ: &str = "OS_USER_CONSOLE_HALT_REQ\r\n";
    pub const KERN_TAG_KERNEL_LOOP_OK: &str = "OS_KERNEL_LOOP_OK\r\n";
    pub const KERN_TAG_KERNEL_LOOP_FAIL: &str = "OS_KERNEL_LOOP_FAIL\r\n";
    pub const KERN_TAG_KERNEL_PANIC: &str = "OS_KERNEL_PANIC\r\n";
    pub const KERN_TAG_KERNEL_TRAP_UNHANDLED: &str = "OS_KERNEL_TRAP_UNHANDLED\r\n";
}

// ── Consolidated Submodule: `pci_spec` ─────────────────────────────────────
/// Pure PCI-SIG standard configuration-space offsets, class codes, and capability IDs.
///
/// Strictly specification-level constants ONLY — NEVER product-specific vendor/device IDs.
pub mod pci_spec {
    pub const PCI_SPEC_VENDOR_INVALID: u16 = 0xFFFF;
    pub const PCI_SPEC_ECAM_FUNC_BYTES: usize = 4096;
    pub const PCI_SPEC_STD_HEADER_BYTES: usize = 256;

    // Standard Type 0 / Type 1 PCI configuration header offsets.
    pub const PCI_SPEC_CFG_VENDOR_ID: usize = 0x00;
    pub const PCI_SPEC_CFG_DEVICE_ID: usize = 0x02;
    pub const PCI_SPEC_CFG_COMMAND: usize = 0x04;
    pub const PCI_SPEC_CFG_STATUS: usize = 0x06;
    pub const PCI_SPEC_CFG_REV_CLASS: usize = 0x08;
    pub const PCI_SPEC_CFG_HEADER_TYPE: usize = 0x0E;
    pub const PCI_SPEC_CFG_BAR0: usize = 0x10;
    pub const PCI_SPEC_CFG_BRIDGE_BUS_NUMS: usize = 0x18;
    pub const PCI_SPEC_CFG_CAP_PTR: usize = 0x34;
    pub const PCI_SPEC_CFG_IRQ_LINE: usize = 0x3C;

    pub const PCI_SPEC_CMD_MEM_SPACE: u16 = 1 << 1;
    pub const PCI_SPEC_CMD_BUS_MASTER: u16 = 1 << 2;
    pub const PCI_SPEC_CMD_INTX_DISABLE: u16 = 1 << 10;
    pub const PCI_SPEC_STATUS_CAP_LIST: u16 = 1 << 4;
    pub const PCI_SPEC_HEADER_TYPE_MASK: u8 = 0x7F;
    pub const PCI_SPEC_HEADER_TYPE_BRIDGE: u8 = 0x01;
    pub const PCI_SPEC_HEADER_MULTIFUNC: u8 = 1 << 7;
    pub const PCI_SPEC_BAR_IS_IO: u32 = 1 << 0;
    pub const PCI_SPEC_BAR_TYPE_64BIT: u32 = 0x04;
    pub const PCI_SPEC_BAR_MEM_ADDR_MASK: u32 = 0xFFFF_FFF0;
    pub const PCI_SPEC_MAX_CAP_HOPS: u8 = 48;

    // PCI-SIG standard capability & extended capability IDs.
    pub const PCI_SPEC_CAP_ID_VENDOR: u8 = 0x09;
    pub const PCI_SPEC_CAP_ID_PCIE: u8 = 0x10;
    pub const PCI_SPEC_CAP_ID_MSIX: u8 = 0x11;
    pub const PCI_SPEC_ECAP_BASE: usize = 0x100;
    pub const PCI_SPEC_ECAP_ID_ACS: u16 = 0x000D;
    pub const PCI_SPEC_ECAP_ID_SRIOV: u16 = 0x0010;
    pub const PCI_SPEC_ECAP_ID_PASID: u16 = 0x001B;

    // PCI-SIG standard base class / subclass / prog-if codes.
    pub const PCI_SPEC_CLASS_MASS_STORAGE: u8 = 0x01;
    pub const PCI_SPEC_SUBCLASS_NVME: u8 = 0x08;
    pub const PCI_SPEC_PROGIF_NVME: u8 = 0x02;
    pub const PCI_SPEC_CLASS_NETWORK: u8 = 0x02;
    pub const PCI_SPEC_CLASS_DISPLAY: u8 = 0x03;
    pub const PCI_SPEC_CLASS_INPUT: u8 = 0x09;
    pub const PCI_SPEC_CLASS_PROCESSING_ACCEL: u8 = 0x12;
}

// ── Consolidated Submodule: `console` ─────────────────────────────────────
/// Centralized Ring 2 interactive console layout, color palette, and trusted UI labels.
pub mod console {
    /// Default console character grid dimensions for 1024x768 @ 8x16 font.
    pub const UI_CONSOLE_DEFAULT_COLS: usize = 128;
    pub const UI_CONSOLE_DEFAULT_ROWS: usize = 48;
    /// Default full-viewport terminal grid geometry (`160x50 = 8,000` cells covering 1280x720 & 1280x800).
    pub const UI_GRID_DEFAULT_COLS: usize = 160;
    pub const UI_GRID_DEFAULT_ROWS: usize = 50;
    pub const UI_GRID_DEFAULT_CELLS: usize = UI_GRID_DEFAULT_COLS * UI_GRID_DEFAULT_ROWS;
    /// Canonical Layer 2 Trusted Human Approval Card dimensions (pixels).
    pub const UI_APPROVAL_CARD_WIDTH_PX: u16 = 520;
    pub const UI_APPROVAL_CARD_HEIGHT_PX: u16 = 112;
    /// Reserved rows for trusted top status bar (never writable by untrusted apps).
    pub const UI_CONSOLE_STATUS_ROWS: usize = 2;
    /// Reserved rows for bottom typed command input and capability completion drawer.
    pub const UI_CONSOLE_INPUT_ROWS: usize = 5;
    /// Minimum arming delay ticks before a newly opened Approval Overlay accepts decision keys.
    pub const SVC_APPROVAL_ARM_DELAY_TICKS: u64 = 2;

    /// Canonical 0x00RRGGBB UI theme palette (high-contrast dark engineering console).
    pub const UI_COLOR_BG: u32 = 0x000F_141C;
    pub const UI_COLOR_FG: u32 = 0x00E6_EDF3;
    pub const UI_COLOR_MUTED: u32 = 0x008B_949E;
    pub const UI_COLOR_STATUS_BG: u32 = 0x0016_2436;
    pub const UI_COLOR_STATUS_FG: u32 = 0x0079_C0FF;
    pub const UI_COLOR_ACCENT: u32 = 0x003F_B950;
    pub const UI_COLOR_WARN: u32 = 0x00D2_9922;
    pub const UI_COLOR_DANGER_BG: u32 = 0x003D_1218;
    pub const UI_COLOR_DANGER_FG: u32 = 0x00FF_7B72;
    pub const UI_COLOR_BORDER: u32 = 0x0030_363D;

    /// Centralized static UI chrome strings (zero scattered literals in console code).
    pub const UI_CONSOLE_BANNER: &str = "GATEOS ZERO-PTY TYPED CONSOLE";
    pub const UI_CONSOLE_HEADER_LINE: &str = "GateOS Native Console 0.1.0";
    pub const UI_CONSOLE_PROMPT: &str = "os> ";
    pub const UI_CONSOLE_GLYPH_CHEVRON: u16 = 0x276F; // '❯'
    pub const UI_CONSOLE_GLYPH_OS_BADGE: u16 = 0x25A3; // '▣'
    pub const UI_CONSOLE_DEFAULT_NS_PATH: &str = "kern.ns://session/workspace";
    pub const UI_CONSOLE_APPROVAL_TITLE: &str = "TRUSTED HUMAN APPROVAL REQUIRED (T2)";
    pub const UI_CONSOLE_APPROVAL_HINT: &str =
        "[A] APPROVE   [D] DENY   (Enter disabled; focus-locked)";
    pub const UI_CONSOLE_CANCEL_MSG: &str = "[CANCEL] operation cancellation requested";
}

// ── Consolidated Submodule: `crypto_domains` ─────────────────────────────────────
/// Centralized cryptographic domain-separation tags and rescue protocol byte labels.
///
/// Single source of truth for every `domain_hash`, `fast_summary16`, and rescue authentication
/// tag across Ring 0 and Ring 1 (zero scattered inline byte-string literals).
pub mod crypto_domains {
    pub const ABI_DOM_POLICY_V2: &[u8] = b"RING0_POLICY_V2";
    pub const ABI_DOM_URI_V2: &[u8] = b"RING0_URI_V2";
    pub const ABI_DOM_ACTION_V1: &[u8] = b"R0ACT1";
    pub const ABI_DOM_ARGS_V1: &[u8] = b"R0ARGS1";
    pub const ABI_DOM_INTENT_V1: &[u8] = b"R0INTENT1";
    pub const ABI_DOM_ARG_LN: &[u8; 8] = b"R0ARG-LN";
    pub const ABI_DOM_URI_LN: &[u8; 8] = b"R0URI-LN";
    pub const ABI_DOM_ARG_T0: &[u8; 8] = b"R0ARG-T0";
    pub const ABI_DOM_URI_T0: &[u8; 8] = b"R0URI-T0";
    pub const ABI_DOM_FAULT_DETAIL: &[u8; 8] = b"R0FAULT!";
    pub const ABI_DOM_AUDIT_KEY1: &[u8] = b"R0AUDIT-KEY1";
    pub const ABI_DOM_BOOT_GEN1: &[u8] = b"R0BOOT-GEN1";
    pub const ABI_DOM_RESCUE_AUTH1: &[u8] = b"R0RESCUE-AUTH1";
    pub const ABI_DOM_IDL_CONTRACT_V2: &[u8] = b"R0IDL-CONTRACT-V2";
    pub const ABI_DOM_RING1_OP_IR_V1: &[u8; 17] = b"OS-RING1-OP-IR-V1";
    pub const ABI_DOM_RING1_URI_V2: &[u8; 9] = b"OS-URI-V2";
    pub const ABI_DOM_RING1_NONCE_V2: &[u8; 17] = b"OS-RING1-NONCE-V2";
    pub const ABI_DOM_RING1_ARGS_V2: &[u8; 10] = b"OS-ARGS-V2";
    pub const ABI_DOM_RING1_PROFILE_V2: &[u8; 13] = b"OS-PROFILE-V2";
    pub const ABI_DOM_SIDECAR_SEM_V1: &[u8; 17] = b"OS-SIDECAR-SEM-V1";
    pub const ABI_DOM_STORAGE_MOUNT_PLAN_V1: &[u8; 24] = b"OS-STORAGE-MOUNT-PLAN-V1";
    pub const SVC_TAG_RESCUE_AUTH_OK: &[u8] = b"AUTH_OK";
    pub const ABI_REDACTED_DEBUG_LABEL: &str = "<redacted>";
}

// ── Consolidated Submodule: `display` ─────────────────────────────────────
/// Centralized UEFI GOP framebuffer, display surface grant, and dirty-rect constants.
pub mod display {
    /// Canonical higher-half virtual base where linear framebuffer VRAM is mapped (PAT WC + NX).
    pub const KERN_FB_BASE_VA: u64 = 0xFFFF_B000_0000_0000;
    /// Maximum linear framebuffer bytes mapped at boot (32 MiB supports up to 4K 32bpp).
    pub const KERN_FB_MAX_BYTES: u64 = 32 * 1024 * 1024;
    /// Preferred boot framebuffer geometry (1280x720x32bpp 16:9 widescreen = 3.5 MiB VRAM).
    pub const KERN_FB_PREF_WIDTH: u32 = 1280;
    pub const KERN_FB_PREF_HEIGHT: u32 = 720;
    /// Full-bleed edge-to-edge bottom status dock height (`1 px` hairline + `3 px` top + `16 px` text + `2 px` bottom).
    pub const UI_STATUS_BAR_HEIGHT_PX: u16 = 22;
    /// Vertical glyph offset inside the docked bottom status bar (`1 px` hairline + `3 px` top pad).
    pub const UI_STATUS_BAR_TEXT_OFF_Y: u16 = 4;
    /// Symmetrical top viewport padding (`10 px`: `720-22-10=43*16`, `768-22-10=46*16`, `800-22-10=48*16`).
    pub const UI_VIEWPORT_PAD_TOP_PX: u16 = 10;

    /// Pixel format identifiers (`BootFramebufferDesc::pixel_format`).
    pub const UI_PIXEL_FMT_BGRX8888: u16 = 1;
    pub const UI_PIXEL_FMT_RGBX8888: u16 = 2;

    /// Framebuffer descriptor flags (`BootFramebufferDesc::flags`).
    pub const KERN_FB_FLAG_PAT_WC_MAPPED: u16 = 1 << 0;
    pub const KERN_FB_FLAG_VIRTIO_GPU: u16 = 1 << 1;
    pub const KERN_FB_FLAG_ALL: u16 = 0x0003;

    /// Maximum dirty rectangles batched into one `SurfaceCommitReq`.
    pub const UI_MAX_DIRTY_RECTS: usize = 16;
    /// Fixed bitmap glyph cell size in pixels (8x16 monospace).
    pub const UI_GLYPH_WIDTH_PX: u16 = 8;
    pub const UI_GLYPH_HEIGHT_PX: u16 = 16;

    /// OASIS VirtIO 1.2 standard PCI transport identifiers for declarative matching.
    pub const VIRTIO_SPEC_PCI_VENDOR_ID: u16 = 0x1AF4;
    pub const VIRTIO_SPEC_DEV_BLK_TRANSITIONAL: u16 = 0x1001;
    pub const VIRTIO_SPEC_DEV_BLK_MODERN: u16 = 0x1042;
    pub const VIRTIO_SPEC_DEV_GPU: u16 = 0x1050;
    pub const VIRTIO_SPEC_DEV_INPUT: u16 = 0x1052;
    /// Standard hardware block sector size (512 B).
    pub const BLK_SECTOR_BYTES: usize = 512;
    pub const BLK_SECTOR_BYTES_U64: u64 = 512;
}
