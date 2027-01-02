//! Zero-heap typed IDL command parser, wire codec, and Plan 9 pipeline parser.

pub use idl_codec::command;
pub mod idl_codec;
pub use idl_codec::pipeline;
