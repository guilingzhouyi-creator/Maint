//! Streaming zero-alloc `GOS1` binary decoder, `index.gix1` columnar zone-map index,
//! pinned-EOF live tail follower, and zero-dependency pure-Rust SHA-256 + PNG codec.

pub mod columnar_index;
pub mod sha256_png;
pub mod stream_reader;
pub mod tail_follower;
