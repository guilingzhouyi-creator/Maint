//! `os-kernel`: Higher-half bare-metal ELF64 Ring 0 kernel library (`#![no_std]`, zero alloc,
//! zero POSIX syscalls, zero dependency on host `crates/core/*`).

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod boot;
pub mod ipc;

pub use boot::main_loop::{KernelMainLoop, PrimordialControlHandles};
pub use boot::runtime::KernelRuntime;
pub use boot::{main_loop, runtime};
pub use ipc::syscall_dispatch::{
    ClosedSyscallOp, DeviceInventoryAction, DriverGrantBindAction, FirmwareQueryAction,
    InputQueueAction, KernelSyscallArgs, KernelSyscallResult, MemCommitAction, ProcLifecycleAction,
    SurfaceCommitAction, ThreadSchedAction, dispatch_cap_invoke_batch, dispatch_closed_syscall,
    dispatch_driver_syscall, dispatch_preauth_batch_syscall, dispatch_surface_input_syscall,
};
pub use ipc::{syscall_dispatch, syscall_types};
pub use os_arch_x86_64::X86_64Arch;
