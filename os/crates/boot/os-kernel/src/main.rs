//! Higher-half ELF64 bare-metal kernel entry point (`_start`) for `x86_64-unknown-none`.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[cfg(target_os = "none")]
mod boot {
    pub mod arch_bringup;
    pub mod boot_discovery;
    pub use boot_discovery::fw_snapshot;
    pub mod smp;
    pub use smp::trap_entry;
}
#[cfg(target_os = "none")]
mod drivers {
    pub use input_decode::driver_slots;
    pub mod input_decode;
    pub mod vtd_blk;
    pub use input_decode::vtd_common;
    pub mod vtd_gpu;
}
#[cfg(target_os = "none")]
mod ipc {
    pub use portal_bridge::input_pump;
    pub use shm_io::crash_xray;
    pub mod portal_bridge;
    pub use shm_io::rescue_io;
    pub mod shadow_scanout;
    pub mod shm_io;
    pub use portal_bridge::status_pub;
}
#[cfg(target_os = "none")]
mod mm {
    pub use mem_domain::demand_paging;
    pub mod mem_domain;
}
#[cfg(target_os = "none")]
mod proc {
    pub mod context_switch;
    pub use context_switch::cpl3_table;
    pub mod proc_lifecycle;
    pub mod syscall_entry;
    pub use syscall_entry::waitset;
}

#[cfg(target_os = "none")]
pub(crate) use boot::arch_bringup::baremetal_entry;

#[cfg(not(target_os = "none"))]
fn main() {
    for op in 1u64..=24 {
        assert!(os_kernel::ClosedSyscallOp::from_u64(op).is_some());
    }
    assert_eq!(os_kernel::ClosedSyscallOp::from_u64(25), None);
}
