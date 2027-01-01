//! cspace: fixed-capacity capability node, capability derivation tree (CDT), and operations.

pub mod cdt;
pub mod cnode;
pub use cdt::ops;
pub use cnode::types;

pub use cdt::Cdt;
pub use cnode::{CNode, ColdCapMeta, HotCapSlot};
pub use ops::CapSpace;
pub use types::{CAP_ID_RETIRED, CapEntry, EpochBitmap, MAX_EPOCH_WINDOW, NO_CAP, SlotState};
