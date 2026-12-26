//! Zero-unsafe Ring 2 -> Ring 1 typed IDL channel client (`#![no_std]`, 0 heap).

use os_abi::console_shm::{
    CONSOLE_IPC_FLAG_CANCEL_JOB, ConsoleIpcReply, ConsoleIpcRequest, ConsoleTypedTableReply,
};
use os_abi::constants::{DOMAIN_CONSOLE, OP_CONSOLE_STATUS};
use os_abi::error::KernelErrorCode;
use os_abi::pipe_stage_abi::PipeStageList;
use os_abi::stream_abi::StreamRenderHeartbeat;

use crate::bss_slot::StaticBssSlot;
use crate::portal::Ring2PortalView;
use crate::syscall::{sys_idl_channel_call, user_monotonic_ticks};

/// Maximum serialized argument payload accepted by the synchronous Ring 2 -> Ring 1 IDL slot.
pub const IDL_CLIENT_MAX_WIRE_ARGS: usize = 256;

/// Typed invocation envelope staged into Domain C3 (`ConsoleIpcRequest`) for a Ring 1 call.
#[derive(Debug, Clone, Copy)]
pub struct IdlCallSpec<'a> {
    pub domain_id: u16,
    pub operation_id: u32,
    pub req_seq: u32,
    pub request_flags: u16,
    pub schema_fingerprint: u64,
    pub pipe_stages: PipeStageList,
    pub wire_args: &'a [u8],
}

#[cfg_attr(target_os = "none", inline(never))]
fn pulse_hb(portal: &mut Ring2PortalView, idle: bool) {
    let now = user_monotonic_ticks();
    portal.with_regions(|r| {
        r.heartbeat.pulse_loop(now, 0);
        r.heartbeat.set_idle_sleeping(idle);
    });
}

fn checked_call_ring1_idl(
    portal: &mut Ring2PortalView,
    spec: &IdlCallSpec<'_>,
) -> Result<(), KernelErrorCode> {
    if spec.wire_args.len() > IDL_CLIENT_MAX_WIRE_ARGS {
        return Err(KernelErrorCode::InvalidLength);
    }
    let rc = stage_and_call_ring1_idl(portal, spec);
    pulse_hb(portal, false);
    if rc == u64::MAX {
        return Err(KernelErrorCode::InternalCorruption);
    }
    Ok(())
}

/// Checked Ring 2 -> Ring 1 typed IDL invocation: rejects `wire_args.len() > 256` before encoding
/// (zero silent truncation) and fails closed if `sys_idl_channel_call` reports a transport error.
pub fn try_invoke_ring1_idl<R>(
    portal: &mut Ring2PortalView,
    spec: &IdlCallSpec<'_>,
    on_reply: impl FnOnce(&ConsoleIpcReply, &ConsoleTypedTableReply, &StreamRenderHeartbeat) -> R,
) -> Result<R, KernelErrorCode> {
    checked_call_ring1_idl(portal, spec)?;
    Ok(portal.with_regions(|r| on_reply(r.ipc_reply, r.typed_table, r.heartbeat)))
}

/// All-zero `.bss` fallback table (`0 B` `.rodata`, `0 B` `.data`, `0 B` hot stack).
static EMPTY_FAIL_TABLE: StaticBssSlot<ConsoleTypedTableReply> =
    StaticBssSlot::new(ConsoleTypedTableReply::ZERO);

#[cold]
#[inline(never)]
fn make_fail_reply(err: KernelErrorCode, req_seq: u32) -> ConsoleIpcReply {
    let mut fail_reply = ConsoleIpcReply::empty();
    fail_reply.status = err.as_u16();
    fail_reply.req_seq = req_seq;
    fail_reply
}

#[cold]
#[inline(never)]
fn invoke_fail_reentry_fallback<R>(
    portal: &mut Ring2PortalView,
    fail_reply: &ConsoleIpcReply,
    on_reply: impl FnOnce(&ConsoleIpcReply, &ConsoleTypedTableReply, &StreamRenderHeartbeat) -> R,
) -> R {
    let empty_tbl = ConsoleTypedTableReply::ZERO;
    portal.with_regions(|r| on_reply(fail_reply, &empty_tbl, r.heartbeat))
}

/// Stage `spec` in Domain C3, perform a synchronous Dual-CPL3 Ring 1 call, and borrow Domain D
/// (`ipc_reply`, `typed_table`) plus Domain C2 (`heartbeat`) zero-copy.
/// Fails closed (populates error reply without reading stale table) on oversize payload or IPC error.
pub fn invoke_ring1_idl<R>(
    portal: &mut Ring2PortalView,
    spec: &IdlCallSpec<'_>,
    on_reply: impl FnOnce(&ConsoleIpcReply, &ConsoleTypedTableReply, &StreamRenderHeartbeat) -> R,
) -> R {
    match checked_call_ring1_idl(portal, spec) {
        Ok(()) => portal.with_regions(|r| on_reply(r.ipc_reply, r.typed_table, r.heartbeat)),
        Err(err) => {
            let fail_reply = make_fail_reply(err, spec.req_seq);
            EMPTY_FAIL_TABLE.with_exclusive_or(
                (portal, on_reply),
                |tbl, (p, f)| p.with_regions(|r| f(&fail_reply, tbl, r.heartbeat)),
                |(p, f)| invoke_fail_reentry_fallback(p, &fail_reply, f),
            )
        }
    }
}

#[cfg_attr(target_os = "none", inline(never))]
fn stage_and_call_ring1_idl(portal: &mut Ring2PortalView, spec: &IdlCallSpec<'_>) -> u64 {
    let wire_len = spec.wire_args.len();
    let mut wire_buf = [0u8; IDL_CLIENT_MAX_WIRE_ARGS];
    wire_buf[..wire_len].copy_from_slice(spec.wire_args);
    portal.with_regions(|r| {
        *r.ipc_req = ConsoleIpcRequest {
            req_seq: spec.req_seq,
            domain_id: spec.domain_id,
            wire_len: wire_len as u16,
            operation_id: spec.operation_id,
            request_flags: spec.request_flags,
            reserved0: 0,
            schema_fingerprint: spec.schema_fingerprint,
            pipe_stages: spec.pipe_stages,
            wire_args: wire_buf,
        };
    });
    // Bug W1b fix: mark idle-sleeping while blocked synchronously on Ring 1 IDL/T2 modal.
    pulse_hb(portal, true);
    sys_idl_channel_call(
        spec.domain_id,
        spec.operation_id,
        spec.req_seq,
        wire_len as u32,
    )
}

/// Request Ring 1 cancellation of an active remote session job (`target_req_seq != 0`).
pub fn cancel_ring1_job(portal: &mut Ring2PortalView, target_req_seq: u32) -> bool {
    if target_req_seq == 0 {
        return false;
    }
    let rid_bytes = u64::from(target_req_seq).to_le_bytes();
    let spec = IdlCallSpec {
        domain_id: DOMAIN_CONSOLE,
        operation_id: OP_CONSOLE_STATUS,
        req_seq: target_req_seq,
        request_flags: CONSOLE_IPC_FLAG_CANCEL_JOB,
        schema_fingerprint: 0,
        pipe_stages: PipeStageList::new(),
        wire_args: &rid_bytes,
    };
    try_invoke_ring1_idl(portal, &spec, |reply, _, _| reply.status == 0).unwrap_or(false)
}
