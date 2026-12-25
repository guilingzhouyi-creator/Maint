//! Process/thread descriptors, closed syscalls, boot handoff, topology, capabilities, and rescue.

pub mod addressing;
pub mod arch_port;
pub mod boot;
pub mod boot_handoff;
pub mod boot_image_catalog;
pub mod boot_info;
pub mod cap_obj;
pub mod fast_status;
pub mod firmware_abi;
pub(crate) mod init_proc_abi;
pub mod kernel_diag;
pub mod mem_monitor;
pub mod page_grant;
pub mod proc_snapshot;
pub mod procmgr_abi;
pub mod pt_xray;
pub mod rescue_diag;
pub mod rescue_port;
pub mod rescue_ring;
pub mod runtime_telemetry;
pub mod sys_config;
pub mod sys_log;
pub mod syscall_abi;
pub mod system_settings;
pub mod thread_abi;
pub mod topology;
