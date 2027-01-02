//! Interactive console session loop, local built-ins, local pipe filtering, history & streams.

pub mod headless_session;
pub use user_iface::history;
pub mod interactive_console;
pub mod local_commands;
pub use headless_session::local_pipe;
pub use headless_session::palette_bind;
pub use interactive_console::stream_consumer;
pub use local_commands::status_bar_anim;
pub use user_iface::status_bar;
pub mod user_iface;
pub use headless_session::viewport_layout;
