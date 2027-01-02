//! Self-contained strict bounded JSON value, parser, and serializer (zero serde).

pub mod parser;
pub use parser::value;
pub use parser::writer;

pub use parser::{parse_json_bytes_strict, parse_json_strict, parse_json_with_limits};
pub use value::{JsonNumber, JsonValue};
pub use writer::to_json_string_strict;
