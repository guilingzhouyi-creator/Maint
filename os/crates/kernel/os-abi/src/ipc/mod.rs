//! Capability IPC, async queues, native bus frames, SHM console portal, and Plan 9 pipelines.

pub use console_shm::async_abi;
pub use operation_abi::batch_ipc;
pub mod bus_frame;
pub use bus_frame::bus_reply;
pub use native_bus::bus_payload;
pub mod client_mailbox;
pub mod console_shm;
pub mod daemon_portal;
pub mod descriptors;
pub use console_shm::lease;
pub use native_bus::fast_ipc;
pub mod native_bus;
pub mod operation_abi;
pub(crate) use bus_frame::plan_fsm;
pub use client_mailbox::pipe_stage_abi;
pub use client_mailbox::upcall_abi;
pub use descriptors::pipeline_abi;
pub use descriptors::service_channel;
pub use operation_abi::public_notify;

pub use descriptors::*;
