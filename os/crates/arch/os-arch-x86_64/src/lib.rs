//! `os-arch-x86_64`: Asterinas OSTD-style audited bare-metal x86_64 hardware abstraction
//! (`#![no_std]`, depends ONLY on `os-abi`, per-submodule unsafe budgets + full safety proofs).

#![no_std]
#![doc(hidden)]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]

pub mod acpi;
pub mod apic;
pub mod arch;
/// Minimal integer-only context switch frame and lazy `XSAVEOPT` FPU/SSE ownership tracker.
pub mod context {
    pub use crate::trap::entry_asm::switch;
    pub use switch::{ContextFrame, XSaveArea512, XSaveArea832, XSaveOwnerTracker};
    #[cfg(target_os = "none")]
    pub use switch::{restore_user_fpu_state, save_user_fpu_state, write_cr3_with_pcid};
}
pub mod cpu;
pub use sha256_hw::crc_hw;
pub mod fb_blit;
pub mod iommu;
pub mod mm;
pub use arch::mmio;
pub mod paging;
pub mod pci;
pub use fb_blit::ps2_port;
pub use sha256_hw::serial;
pub mod sha256_hw;
pub mod simd;
/// OSTD-style local interrupt guard and compile-time `AtomicMode` non-blocking token.
pub mod sync {
    pub use crate::mm::pcid::atomic_guard;
    pub use atomic_guard::{AtomicMode, DisableLocalIrqGuard, PreemptDisabledGuard};
}
/// Dual monotonic clock tracker separating `ActiveOnly` CPU ticks from `IncludeSleep` lease ticks.
pub mod time {
    pub use crate::acpi::tables::clock;
    pub use clock::DualMonotonicClock;
}
pub mod trap;
pub use fb_blit::user_vspace;

pub use arch::X86_64Arch;
pub use cpu::CpuFeatures;
pub use crc_hw::{crc32c_gpr, crc32c_gpr_compact, has_hw_crc32c};
pub use fb_blit::{
    WcBlitTarget, blit_dirty_rect_band_slice, blit_dirty_rect_slice, blit_dirty_rect_wc,
};
pub use mmio::{CheckedMmioWindow, WindowDmaRegion};
pub use ps2_port::try_read_ps2_scancode;
pub use serial::Uart16550;
pub use sha256_hw::{
    HwSha256Accel, has_hw_sha256, sha256_accel, sha256_compress_block_accel,
    sha256_rfc6962_leaf_96_accel, sha256_rfc6962_node_accel,
};
pub use simd::{
    find_u64_key_scalar, find_u64_key_simd, has_hw_avx2, is_forbidden_ascii,
    scan_forbidden_ascii_scalar, scan_forbidden_ascii_simd, sha256_batch_leaves_accel,
};
