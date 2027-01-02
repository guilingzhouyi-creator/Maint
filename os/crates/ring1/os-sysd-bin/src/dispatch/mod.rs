//! Registry-driven Ring 1 request dispatcher and typed reply formatting.

pub mod dispatcher;
pub use dispatcher::query_dispatch;
pub mod reply_fmt;
