//! IPC endpoints, notifications, one-shot replies, IPC buffers, and fault endpoints.

pub const KERN_IPC_MAX_WORDS: usize = 64;
pub const KERN_IPC_MAX_CAPS: usize = 4;
pub mod buffer;
pub mod channel_pin;
pub mod endpoint;
pub mod fault;
pub mod lease_table;
pub mod notification;
pub mod reply;
pub mod terminal_anchor;

pub use buffer::IpcBuffer;
pub use channel_pin::{
    ChannelPinSpec, PinnedChannelTable, SyscallRealmPolicy, TerminalLifecycleAnchorTable,
    TerminalTeardownReport,
};
pub use endpoint::{Endpoint, EndpointQueue};
pub use fault::FaultEndpoint;
pub use lease_table::{ActiveIpcLease, IpcLeaseTable, LeaseAccessReq};
pub use notification::Notification;
pub use reply::{ReplyHandle, ReplyTable};
