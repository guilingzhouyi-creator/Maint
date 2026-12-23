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
    ABI_TYPED_TABLE_REPLY_MAGIC, ConsoleTypedTableReply, REPLY_FLAG_ACTION_COMMITTED,
    REPLY_FLAG_HAS_MORE_PAGES, REPLY_FLAG_TRUNCATED, TYPED_TABLE_NOTICE_MAX_BYTES,
};
pub use types::{IdlEffectMask, IdlOpContract, IdlParamSpec, IdlPrimitiveType, copy_fixed_ascii};
pub use wire::{IdlDecodedField, IdlFieldValue, IdlMessageHeader, IdlWireReader, IdlWireWriter};
