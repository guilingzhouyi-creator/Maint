//! `os-arch-x86_64`: Asterinas OSTD-style audited bare-metal x86_64 hardware abstraction
//! (`#![no_std]`, depends ONLY on `os-abi`, per-submodule unsafe budgets + full safety proofs).

#![no_std]
#![doc(hidden)]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]

pub mod acpi;
pub mod apic;
pub mod arch;
pub mod context;
pub mod cpu;
pub mod crc_hw;
pub mod fb_blit;
pub mod iommu;
pub mod mm;
pub mod mmio;
pub mod paging;
pub mod pci;
pub mod ps2_port;
pub mod serial;
pub mod sha256_hw;
pub mod simd;
pub mod sync;
pub mod time;
pub mod trap;
pub mod user_vspace;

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
