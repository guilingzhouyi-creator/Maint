//! Language-neutral Native OS IDL module (`os-abi::idl`, zero-dep, `#![no_std]`, zero unsafe).

pub mod catalog_view;
pub mod prim;
pub mod table;
pub mod typed_table_reply;
pub mod types;
pub mod wire;

pub use catalog_view::{CatalogProjectionEntry, CatalogProjectionView};
pub use table::{IdlCell, IdlColumnDesc, IdlResultTable};
pub use typed_table_reply::{
    ABI_TYPED_TABLE_REPLY_MAGIC, ConsoleTypedTableReply, REPLY_KIND_STREAM_CHUNKS,
    REPLY_KIND_TYPED_TABLE,
};
pub use types::{IdlEffectMask, IdlOpContract, IdlParamSpec, IdlPrimitiveType, copy_fixed_ascii};
pub use wire::{IdlDecodedField, IdlFieldValue, IdlMessageHeader, IdlWireReader, IdlWireWriter};
