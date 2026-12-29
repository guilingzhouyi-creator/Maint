//! Ring 0 `.bss`-hosted causal operation DAG flight recorder, 4-level page-table X-Ray,
//! and structured `LIFECYCLE_EVT` COM1 emitter (`#![cfg(target_os = "none")]`).

#![cfg(target_os = "none")]

use core::sync::atomic::{AtomicU32, Ordering};

use os_abi::constants::DOMAIN_GOV;
use os_abi::op_dag::{OP_DAG_RING_DEFAULT_SLOTS, OpDagEdge, OpDagKind};

use crate::boot::arch_bringup::log_com1;
use crate::ipc::rescue_io::{emit_hex_list, emit_hex_list_pfx, write_com1_u64};

static mut R0_DAG_RING: [[u64; 4]; OP_DAG_RING_DEFAULT_SLOTS] = [[0; 4]; OP_DAG_RING_DEFAULT_SLOTS];
static DAG_RING_HEAD: AtomicU32 = AtomicU32::new(0);

/// Record one Ring 0 causal operation DAG node into `.bss` (`64 x 32 B`, `0 B` ELF / `.data`).
#[cold]
pub fn record_r0_dag(meta: u64, op_or_vec: u32, arg_a: u64, _arg_b: u64) {
    let seq = DAG_RING_HEAD
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_add(1);
    let idx = ((seq.wrapping_sub(1)) as usize) & (OP_DAG_RING_DEFAULT_SLOTS - 1);
    // SAFETY: Single-BSP Ring 0 `.bss` ring (`64 x 32 B`) indexed by power-of-two mask.
    unsafe {
        let s = &mut *(&raw mut R0_DAG_RING).cast::<[u64; 4]>().add(idx);
        *s = [
            u64::from(seq),
            u64::from(op_or_vec) | ((meta >> 24) << 32),
            u64::from(DOMAIN_GOV) | ((meta & 0xFFFF_FF) << 16),
            arg_a,
        ];
    }
}

#[inline(always)]
pub const fn pack_r0_dag_meta(
    kind: OpDagKind,
    edge: OpDagEdge,
    slot: u8,
    pid: u16,
    err: u16,
) -> u64 {
    (kind as u64)
        | ((edge as u64) << 8)
        | ((slot as u64) << 16)
        | ((pid as u64) << 24)
        | ((err as u64) << 40)
}

/// Walk 4-level page tables via HHDM for `va`, optionally printing each level to COM1 (`print == true`),
/// and return the leaf 4 KiB PTE (`0` if unmapped or terminated at a huge/non-present level).
#[cold]
#[inline(never)]
pub(crate) fn walk_leaf_pte_hhdm(hhdm: u64, cr3: u64, va: u64, print: bool) -> u64 {
    let mut tbl = cr3 & os_abi::constants::ABI_PAGE_FRAME_MASK_52;
    let mut sh = 39u8;
    let mut leaf = 0u64;
    while sh >= 12 {
        // SAFETY: Validated HHDM page-table physical frame walk at CPL0 on `#PF`.
        let e = unsafe {
            core::ptr::read(hhdm.wrapping_add(tbl + (((va >> sh) & 0x1FF) << 3)) as *const u64)
        };
        if print {
            write_com1_u64(b" ", e, 16);
        }
        if sh == 12 {
            leaf = e;
            break;
        }
        if (e & 1) == 0 || (sh < 39 && (e & 0x80) != 0) {
            break;
        }
        tbl = e & os_abi::constants::ABI_PAGE_FRAME_MASK_52;
        sh -= 9;
    }
    leaf
}

/// Emit a 4-level read-only page-table X-Ray (`PML4E -> PDPTE -> PDE -> PTE`) and the last
/// causal DAG flight-recorder nodes to COM1 on fatal trap.
#[cold]
pub fn dump_crash_xray_and_dag(frame: &os_arch_x86_64::trap::TrapFrame, cr2: u64) {
    emit_hex_list_pfx(
        os_abi::constants::KERN_TAG_KERNEL_TRAP_UNHANDLED,
        &[frame.vector, frame.error_code, frame.rip, frame.rsp, cr2],
    );
    let hhdm = crate::mm::mem_domain::hhdm_offset();
    let cr3 = crate::boot::arch_bringup::read_cr3_phys();
    if hhdm != 0 && cr3 != 0 && frame.vector == 14 {
        write_com1_u64(b"PT ", cr3, 16);
        let _ = walk_leaf_pte_hhdm(hhdm, cr3, cr2, true);
        log_com1("\n");
    }
    let head = DAG_RING_HEAD.load(Ordering::Acquire);
    let count = (head as usize).min(8);
    let start = head.wrapping_sub(count as u32);
    let base = (&raw const R0_DAG_RING).cast::<[u64; 4]>();
    let mut i = 0usize;
    while i < count {
        let idx = (start.wrapping_add(i as u32) as usize) & (OP_DAG_RING_DEFAULT_SLOTS - 1);
        // SAFETY: `R0_DAG_RING` is a 64-entry `.bss` ring (`4 x u64` each).
        let w = unsafe { &*base.add(idx) };
        emit_hex_list("DAG", b" ", w);
        i += 1;
    }
}
