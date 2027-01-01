//! Audited bare-metal x86_64 CPL3 `SYSCALL` primitive (1 audited `unsafe` block total).

use os_abi::console_shm::{KERN_USER_EXIT_POWER_HALT, KERN_USER_EXIT_SYSCALL_OP};
use os_abi::display_abi::DirtyRect;
#[cfg(feature = "ring1-broker")]
use os_abi::gos1::{Gos1Header, Gos1Kind};
#[cfg(any(feature = "ring1-broker", feature = "daemon-blk-client"))]
use os_abi::syscall_abi::KERN_SYS_DRIVER_GRANT_BIND;
use os_abi::syscall_abi::{
    KERN_SYS_CLOCK_READ, KERN_SYS_IDL_CHANNEL_CALL, KERN_SYS_INPUT_QUEUE_OP,
    KERN_SYS_SERVICE_BIND_CHANNEL, KERN_SYS_SURFACE_COMMIT_OP, KERN_SYS_USER_WAIT_NOTIFY,
    pack_dirty_rect_u64,
};
#[cfg(feature = "ring1-broker")]
use os_abi::syscall_abi::{
    KERN_SYS_DRIVER_DMA_CONTROL, KERN_SYS_PREAUTH_BATCH_SUBMIT, KERN_SYS_PROC_LIFECYCLE_OP,
    PROC_LIFECYCLE_SUBOP_CLOCK_CTL, PROC_LIFECYCLE_SUBOP_COMPACT_MEM,
    PROC_LIFECYCLE_SUBOP_QUERY_EXIT, PROC_LIFECYCLE_SUBOP_REAP_SLOT,
    PROC_LIFECYCLE_SUBOP_SET_FOCUS, PROC_LIFECYCLE_SUBOP_SPAWN_IMAGE,
    PROC_LIFECYCLE_SUBOP_STEP_DAEMON, PROC_LIFECYCLE_SUBOP_TERMINATE_SLOT,
};

/// Pack a `DirtyRect` into one 64-bit register via `os-abi` SSOT (`x | y<<16 | w<<32 | h<<48`).
#[inline(always)]
#[must_use]
pub const fn pack_dirty_rect_arg(rect: DirtyRect) -> u64 {
    pack_dirty_rect_u64(rect)
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[inline(always)]
fn raw_syscall6(op: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> u64 {
    let ret: u64;
    // SAFETY: CPL3 x86_64 `syscall` invokes Ring 0 `os_arch_syscall_entry` (clobbering rcx/r11
    // per AMD64 System V ABI); kernel preserves callee-saved registers and returns status in rax.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") op => ret,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            in("r10") a3,
            in("r8") a4,
            in("r9") a5,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    ret
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
#[inline(always)]
fn raw_syscall6(_op: u64, _a0: u64, _a1: u64, _a2: u64, _a3: u64, _a4: u64, _a5: u64) -> u64 {
    0
}

#[inline(always)]
fn raw_syscall5(op: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> u64 {
    raw_syscall6(op, a0, a1, a2, a3, a4, 0)
}

/// Read monotonic hardware ticks via Ring 0 `ClosedSyscallOp::ClockRead` (7) audited fallback.
#[inline]
#[must_use]
pub fn sys_clock_read() -> u64 {
    raw_syscall5(KERN_SYS_CLOCK_READ, 0, 0, 0, 0, 0)
}

/// Zero-syscall CPL3 monotonic hardware tick read (`RDTSC` with `CR4.TSD = 0`, ~25 cycles vs trap).
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[inline(always)]
#[must_use]
pub fn user_monotonic_ticks() -> u64 {
    // SAFETY: `CR4.TSD = 0` permits unprivileged `RDTSC` at CPL3 with zero memory side effects.
    unsafe { core::arch::x86_64::_rdtsc() }.max(1)
}

/// Host fallback for `user_monotonic_ticks`.
#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
#[inline(always)]
#[must_use]
pub fn user_monotonic_ticks() -> u64 {
    1
}

/// Commit a batched list of up to 48 dirty rectangles staged in SHM `ConsoleDirtyBatch` in
/// ONE Ring 0 `ClosedSyscallOp::SurfaceCommitOp` (21) trap with explicit staging/present flags.
#[inline]
#[must_use]
pub fn sys_surface_commit_batch_flags(rect_count: u16, flags: u64, frame_seq: u64) -> u64 {
    raw_syscall5(
        KERN_SYS_SURFACE_COMMIT_OP,
        u64::from(rect_count) | flags,
        frame_seq,
        0,
        0,
        0,
    )
}

/// Commit a batched list of up to 48 dirty rectangles staged in SHM `ConsoleDirtyBatch` in
/// ONE Ring 0 `ClosedSyscallOp::SurfaceCommitOp` (21) trap.
#[inline]
#[must_use]
pub fn sys_surface_commit_batch(rect_count: u16, frame_seq: u64) -> u64 {
    sys_surface_commit_batch_flags(rect_count, 0, frame_seq)
}

/// Ring 1-only: commit dirty rectangles from hardware-isolated `TrustedOverlaySurface`.
#[cfg(feature = "ring1-broker")]
#[inline]
#[must_use]
pub fn sys_trusted_overlay_commit_batch(rect_count: u16, frame_seq: u64) -> u64 {
    raw_syscall5(
        KERN_SYS_SURFACE_COMMIT_OP,
        u64::from(rect_count) | os_abi::constants::SURFACE_COMMIT_FLAG_TRUSTED_OVERLAY,
        frame_seq,
        0,
        0,
        0,
    )
}

/// Submit a pre-authorized Ring 1 driver/service batch in ONE Ring 0 trap (`12 = PreAuthBatchSubmit`).
#[cfg(feature = "ring1-broker")]
#[inline]
#[must_use]
pub fn sys_preauth_batch_submit(lane_slot: u32, lane_gen: u32, sqe_count: u32) -> u64 {
    raw_syscall5(
        KERN_SYS_PREAUTH_BATCH_SUBMIT,
        u64::from(lane_slot),
        u64::from(lane_gen),
        u64::from(sqe_count),
        0,
        0,
    )
}

/// Notify Ring 0 input focus router of a new monotonic `focus_generation` (`22 = InputQueueOp`).
#[cfg(feature = "ring1-broker")]
#[inline]
#[must_use]
pub fn sys_input_focus_bump(new_focus_gen: u64) -> u64 {
    raw_syscall5(KERN_SYS_INPUT_QUEUE_OP, new_focus_gen, 0, 0, 0, 0)
}

/// Switch Ring 0 active Ring 2 input focus to `target_slot` (`u64::MAX` cycles to next runnable slot).
#[cfg(feature = "ring1-broker")]
#[inline]
#[must_use]
pub fn sys_input_focus_switch(new_focus_gen: u64, target_slot: u64) -> u64 {
    raw_syscall5(KERN_SYS_INPUT_QUEUE_OP, new_focus_gen, target_slot, 0, 0, 0)
}

/// Ring 1-only: dynamically instantiate a measured ELF from `BootImageCatalog` (`ProcLifecycleOp` #17).
/// Returns packed `pid | (slot_idx << 16) | (generation << 32)`, or `u64::MAX` on error.
#[cfg(feature = "ring1-broker")]
#[inline]
#[must_use]
pub fn sys_proc_spawn_image(image_id: u16, realm: u8, hint_slot: u16, win_rect: DirtyRect) -> u64 {
    let a1 = u64::from(image_id) | (u64::from(realm) << 16);
    let a2 = u64::from(hint_slot) << 16;
    raw_syscall5(
        KERN_SYS_PROC_LIFECYCLE_OP,
        PROC_LIFECYCLE_SUBOP_SPAWN_IMAGE,
        a1,
        a2,
        pack_dirty_rect_u64(win_rect),
        0,
    )
}

/// Ring 1-only: mark a Ring 2 slot terminated & latch exit before reaping (`ProcLifecycleOp` #17),
/// verifying `expected_gen` in `rdx` when non-zero to prevent stale-generation termination.
#[cfg(feature = "ring1-broker")]
#[inline]
#[must_use]
pub fn sys_proc_terminate_slot_gen(slot_idx: u16, reason_code: u16, expected_gen: u32) -> u64 {
    raw_syscall5(
        KERN_SYS_PROC_LIFECYCLE_OP,
        PROC_LIFECYCLE_SUBOP_TERMINATE_SLOT,
        u64::from(slot_idx) | (u64::from(reason_code) << 16),
        u64::from(expected_gen),
        0,
        0,
    )
}

/// Ring 1-only: mark a Ring 2 slot terminated & latch exit before reaping (`ProcLifecycleOp` #17).
#[cfg(feature = "ring1-broker")]
#[inline]
#[must_use]
pub fn sys_proc_terminate_slot(slot_idx: u16, reason_code: u16) -> u64 {
    sys_proc_terminate_slot_gen(slot_idx, reason_code, 0)
}

/// Ring 1-only: destroy PML4, Zero-on-Free scrub private frames, and free slot (`ProcLifecycleOp` #17).
#[cfg(feature = "ring1-broker")]
#[inline]
#[must_use]
pub fn sys_proc_reap_slot(slot_idx: u16, expected_gen: u32) -> u64 {
    raw_syscall5(
        KERN_SYS_PROC_LIFECYCLE_OP,
        PROC_LIFECYCLE_SUBOP_REAP_SLOT,
        u64::from(slot_idx) | (u64::from(expected_gen) << 16),
        0,
        0,
        0,
    )
}

/// Ring 1-only: query the first unacknowledged slot in Ring 0 `exit_latch` (`ProcLifecycleOp`).
/// Returns `0` when no slot is pending, else packed
/// `slot_idx:8 | (pid:16 << 8) | (realm:8 << 24) | (generation:32 << 32)`.
#[cfg(feature = "ring1-broker")]
#[inline]
#[must_use]
pub fn sys_proc_query_exit() -> u64 {
    raw_syscall5(
        KERN_SYS_PROC_LIFECYCLE_OP,
        PROC_LIFECYCLE_SUBOP_QUERY_EXIT,
        0,
        0,
        0,
        0,
    )
}

/// Ring 1-only: set interactive window focus (`u64::MAX` cycles runnable Ring 2 windows).
#[cfg(feature = "ring1-broker")]
#[inline]
#[must_use]
pub fn sys_proc_set_focus(slot_idx: u64) -> u64 {
    raw_syscall5(
        KERN_SYS_PROC_LIFECYCLE_OP,
        PROC_LIFECYCLE_SUBOP_SET_FOCUS,
        slot_idx,
        0,
        0,
        0,
    )
}

/// Ring 1-only: trigger bounded Ring 0 memory compaction / zero-page folding (`ProcLifecycleOp`).
#[cfg(feature = "ring1-broker")]
#[inline]
#[must_use]
pub fn sys_proc_compact_mem(max_pages: u32) -> u64 {
    raw_syscall5(
        KERN_SYS_PROC_LIFECYCLE_OP,
        PROC_LIFECYCLE_SUBOP_COMPACT_MEM,
        u64::from(max_pages),
        0,
        0,
        0,
    )
}

/// Ring 1-only: emit one CRC32C-framed `GOS1` binary telemetry record over COM2 (`0` = ok, `1` = COM2 drop).
#[cfg(feature = "ring1-broker")]
#[inline]
#[must_use]
pub fn sys_proc_emit_gos1(
    kind: Gos1Kind,
    flags: u8,
    origin_id: u8,
    stream_gen: u16,
    words: [u64; 5],
) -> u64 {
    let rdi = Gos1Header::pack_syscall_rdi(kind, flags, origin_id, stream_gen);
    raw_syscall6(
        KERN_SYS_PROC_LIFECYCLE_OP,
        rdi,
        words[0],
        words[1],
        words[2],
        words[3],
        words[4],
    )
}

/// Ring 1-only: synchronously step an isolated `SystemDaemon` slot (`LOGD`/`STORAGED`/`COMPD`)
/// to process a staged `DaemonCallFrame`. Returns `SYSD_WAKE_DAEMON_REPLY` (`7`) on clean reply,
/// `SYSD_WAKE_DAEMON_FAULT` (`6`) on daemon fault/exit, or `u64::MAX` on invalid slot/gen.
#[cfg(feature = "ring1-broker")]
#[inline]
#[must_use]
pub fn sys_proc_step_daemon(slot_idx: u16, expected_gen: u32) -> u64 {
    raw_syscall5(
        KERN_SYS_PROC_LIFECYCLE_OP,
        PROC_LIFECYCLE_SUBOP_STEP_DAEMON,
        u64::from(slot_idx) | (u64::from(expected_gen) << 16),
        0,
        0,
        0,
    )
}

/// Ring 1-only: atomically update Ring 0's `AuthoritativeClockState` Seqlock (`subop 9`).
/// Pass `utc_secs == 0` to keep the current UTC anchor while updating timezone/drift.
// ALLOW_REASON: Ring 1 syscall wrapper packs scalar clock control fields into 4 syscall registers.
#[allow(clippy::too_many_arguments)]
#[cfg(feature = "ring1-broker")]
#[inline]
#[must_use]
pub fn sys_proc_clock_ctl(
    utc_secs: u64,
    subsec_us: u32,
    source_kind: u8,
    flags: u8,
    drift_ppb: i32,
    tz_offset_mins: i16,
    tz_flags: u8,
    last_sync_mono_secs: u32,
) -> u64 {
    let meta = u64::from(subsec_us) | (u64::from(source_kind) << 32) | (u64::from(flags) << 40);
    let drift_tz = u64::from(drift_ppb as u32)
        | (u64::from(tz_offset_mins as u16) << 32)
        | (u64::from(tz_flags) << 48);
    raw_syscall5(
        KERN_SYS_PROC_LIFECYCLE_OP,
        PROC_LIFECYCLE_SUBOP_CLOCK_CTL,
        utc_secs,
        meta,
        drift_tz,
        u64::from(last_sync_mono_secs),
    )
}

/// Invoke Ring 1 over the pinned IDL channel with explicit request sequence correlation.
#[inline]
#[must_use]
pub fn sys_idl_channel_call(domain_id: u16, operation_id: u32, req_seq: u32, req_len: u32) -> u64 {
    raw_syscall5(
        KERN_SYS_IDL_CHANNEL_CALL,
        u64::from(domain_id),
        u64::from(operation_id),
        u64::from(req_len),
        u64::from(req_seq),
        0,
    )
}

/// Ring 1-only broker syscall: pin a Ring 2 terminal channel & lifecycle anchor (`13 = ServiceBindChannel`).
#[cfg(feature = "ring1-broker")]
#[inline]
#[must_use]
pub fn sys_service_bind_channel(
    client_pid: u16,
    session_id: u32,
    rights_mask: u32,
    tier_and_realm: u16,
) -> u64 {
    raw_syscall5(
        KERN_SYS_SERVICE_BIND_CHANNEL,
        u64::from(client_pid),
        u64::from(session_id),
        u64::from(rights_mask),
        u64::from(tier_and_realm),
        0,
    )
}

/// Ring 1-only broker syscall: invoke VT-d-enforced block DMA transport (`9 = DriverDmaControl`).
#[cfg(feature = "ring1-broker")]
#[inline]
#[must_use]
pub fn sys_driver_dma_control(subop: u64, lba: u64, shm_off: u64, byte_len: u64) -> u64 {
    raw_syscall5(
        KERN_SYS_DRIVER_DMA_CONTROL,
        subop,
        lba,
        shm_off,
        byte_len,
        0,
    )
}

/// Ring 1 broker / isolated storage daemon syscall: bind, step, revoke, or log isolated CPL3 drivers (`19 = DriverGrantBind`).
#[cfg(any(feature = "ring1-broker", feature = "daemon-blk-client"))]
#[inline]
#[must_use]
pub fn sys_driver_grant_bind(slot: u64, cmd: u64, arg2: u64, arg3: u64) -> u64 {
    raw_syscall5(KERN_SYS_DRIVER_GRANT_BIND, slot, cmd, arg2, arg3, 0)
}

/// Ring 1-only governance broker syscall: atomically quiesce `SLOT_BLKDRV`, unmap `KERN_DRV_BLK_SHM_VA`
/// from `SYSD`, and transfer exclusive ownership to isolated `STORAGED.ELF` `(target_slot, target_gen)`.
#[cfg(feature = "ring1-broker")]
#[inline]
#[must_use]
pub fn sys_driver_transfer_blk_owner(target_slot: u16, target_gen: u32) -> u64 {
    raw_syscall5(
        KERN_SYS_DRIVER_GRANT_BIND,
        2,
        os_abi::blkdrv_shm::DRV_GRANT_CMD_TRANSFER_OWNER,
        u64::from(target_slot) | (u64::from(target_gen) << 16),
        0,
        0,
    )
}

/// Attempt hardware power-halt via Ring 0 (strictly authorized ONLY for Ring 1; Ring 2 gets `PermissionDenied`).
#[cfg(feature = "ring1-broker")]
#[inline]
#[must_use]
pub fn sys_power_halt_request(permit_approval_id: u64) -> u64 {
    raw_syscall5(
        KERN_USER_EXIT_SYSCALL_OP,
        KERN_USER_EXIT_POWER_HALT,
        permit_approval_id,
        0,
        0,
        0,
    )
}

/// Ring 2 negative self-check probe: verifies Ring 0 rejects unprivileged escalation attempts
/// (`InputQueueOp`, `ServiceBindChannel`, `PowerHalt`) without exposing broker APIs to Ring 2.
#[must_use]
pub fn verify_ring2_escalation_denied() -> bool {
    let focus_rc = raw_syscall5(KERN_SYS_INPUT_QUEUE_OP, 99, 0, 0, 0, 0);
    let bind_rc = raw_syscall5(KERN_SYS_SERVICE_BIND_CHANNEL, 2, 1, 0, 0, 0);
    let halt_rc = raw_syscall5(
        KERN_USER_EXIT_SYSCALL_OP,
        KERN_USER_EXIT_POWER_HALT,
        1,
        0,
        0,
        0,
    );
    focus_rc == u64::MAX && bind_rc == u64::MAX && halt_rc == u64::MAX
}

/// Isolated `SystemDaemon` negative self-check probe: verifies Ring 0 blocks non-`SYSD` callers
/// from setting `SURFACE_COMMIT_FLAG_TRUSTED_OVERLAY` (`returns u64::MAX` + `SecurityViolation`).
#[must_use]
pub fn verify_daemon_overlay_denied() -> bool {
    raw_syscall5(
        KERN_SYS_SURFACE_COMMIT_OP,
        os_abi::constants::SURFACE_COMMIT_FLAG_TRUSTED_OVERLAY | 1,
        0,
        0,
        0,
        0,
    ) == u64::MAX
}

/// Sleep/pump Ring 0 input & tick loop when the zero-syscall `InputRing` is empty (24).
#[inline]
#[must_use]
pub fn sys_wait_notify(deadline_ticks: u64) -> u64 {
    raw_syscall5(KERN_SYS_USER_WAIT_NOTIFY, deadline_ticks, 0, 0, 0, 0)
}

/// Cleanly hand control back to Ring 0 after self-check completion or approved `power.halt`.
pub fn sys_exit_console(reason: u64) -> ! {
    let _ = raw_syscall5(KERN_USER_EXIT_SYSCALL_OP, reason, 0, 0, 0, 0);
    loop {
        core::hint::spin_loop();
    }
}
