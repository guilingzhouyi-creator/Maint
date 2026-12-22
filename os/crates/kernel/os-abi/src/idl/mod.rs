//! Language-neutral Native OS IDL module (`os-abi::idl`, zero-dep, `#![no_std]`, zero unsafe).

pub mod prim;
pub mod table;
pub mod types;
pub mod wire;

pub use table::{IdlCellV2, IdlColumnDescV2, IdlResultTableV2};
pub use types::{
    IdlEffectMask, IdlOpContractV2, IdlParamSpecV2, IdlPrimitiveType, copy_fixed_ascii,
};
pub use wire::{IdlDecodedField, IdlFieldValue, IdlMessageHeaderV2, IdlWireReader, IdlWireWriter};
