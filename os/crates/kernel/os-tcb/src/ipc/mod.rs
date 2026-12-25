//! IPC endpoints, notifications, one-shot replies, IPC buffers, and fault endpoints.

pub const KERN_IPC_MAX_WORDS: usize = 64;
pub const KERN_IPC_MAX_CAPS: usize = 4;
pub mod buffer;
pub mod channel_pin;
pub mod client_portal;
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
pub use client_portal::{
    CLIENT_EVENT_CONFIG_SYNC, CLIENT_EVENT_EXPOSE_DAMAGE, CLIENT_EVENT_FOCUS_CHANGED,
    CLIENT_EVENT_TOGGLE_QUICK_MENU, ClientPortalEntry, ClientPortalTable, MAX_CLIENT_PORTALS,
};
pub use endpoint::{Endpoint, EndpointQueue};
pub use fault::FaultEndpoint;
pub use lease_table::{ActiveIpcLease, IpcLeaseTable, LeaseAccessReq};
pub use notification::Notification;
pub use reply::{ReplyHandle, ReplyTable};
