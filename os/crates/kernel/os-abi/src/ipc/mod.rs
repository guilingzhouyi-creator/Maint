//! Capability IPC, async queues, native bus frames, SHM console portal, and Plan 9 pipelines.

pub mod async_abi;
pub mod batch_ipc;
pub mod bus_frame;
pub mod bus_payload;
pub mod bus_reply;
pub mod client_mailbox;
pub mod console_shm;
pub mod daemon_portal;
pub mod descriptors;
pub mod fast_ipc;
pub mod lease;
pub mod native_bus;
pub mod operation_abi;
pub mod pipe_stage_abi;
pub mod pipeline_abi;
pub(crate) mod plan_fsm;
pub mod public_notify;
pub mod service_channel;
pub mod upcall_abi;

pub use descriptors::*;
