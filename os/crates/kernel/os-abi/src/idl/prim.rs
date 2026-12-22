//! Canonical language-neutral IDL primitive types, effect masks, and fixed ASCII copy helper
//! split out of `idl/types.rs` to keep every module `<= 450` lines (`#![no_std]`, zero unsafe).

use crate::constants::{IDL_EFFECT_ALL, IDL_EFFECT_DESTRUCTIVE, IDL_EFFECT_READ_ONLY};
use crate::error::KernelErrorCode;

/// Canonical language-neutral IDL primitive types (WIT / FIDL aligned, zero C width ambiguity).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum IdlPrimitiveType {
    #[default]
    Unit = 0,
    Bool = 1,
    U8 = 2,
    U16 = 3,
    U32 = 4,
    U64 = 5,
    I64 = 6,
    DurationSecs = 7,
    ByteSize = 8,
    ObjectId128 = 9,
    BoundedUtf8 = 10,
    BoundedBytes = 11,
    CanonicalUri = 12,
    EnumU16 = 13,
    FlagsU32 = 14,
    CapHandle = 15,
    PageLease = 16,
}

impl IdlPrimitiveType {
    const ALL: [Self; 17] = [
        Self::Unit,
        Self::Bool,
        Self::U8,
        Self::U16,
        Self::U32,
        Self::U64,
        Self::I64,
        Self::DurationSecs,
        Self::ByteSize,
        Self::ObjectId128,
        Self::BoundedUtf8,
        Self::BoundedBytes,
        Self::CanonicalUri,
        Self::EnumU16,
        Self::FlagsU32,
        Self::CapHandle,
        Self::PageLease,
    ];

    const LABEL_LIST: [&'static str; 17] = [
        "unit",
        "bool",
        "u8",
        "u16",
        "u32",
        "u64",
        "i64",
        "duration",
        "bytes",
        "object_id",
        "utf8",
        "blob",
        "uri",
        "enum16",
        "flags32",
        "cap",
        "lease",
    ];

    const LABEL_TOTAL: usize = {
        let mut s = 0usize;
        let mut i = 0usize;
        while i < Self::LABEL_LIST.len() {
            s += Self::LABEL_LIST[i].len();
            i += 1;
        }
        s
    };

    const LABEL_PACKED: ([u8; Self::LABEL_TOTAL], [u16; 18]) = {
        let mut buf = [0u8; Self::LABEL_TOTAL];
        let mut offs = [0u16; 18];
        let mut pos = 0usize;
        let mut i = 0usize;
        while i < Self::LABEL_LIST.len() {
            offs[i] = pos as u16;
            let b = Self::LABEL_LIST[i].as_bytes();
            let mut j = 0usize;
            while j < b.len() {
                buf[pos + j] = b[j];
                j += 1;
            }
            pos += b.len();
            i += 1;
        }
        offs[Self::LABEL_LIST.len()] = pos as u16;
        (buf, offs)
    };

    #[inline]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        let idx = raw as usize;
        if idx < Self::ALL.len() {
            Some(Self::ALL[idx])
        } else {
            None
        }
    }

    #[inline]
    #[must_use]
    pub const fn type_label(self) -> &'static str {
        let idx = self as usize;
        let start = Self::LABEL_PACKED.1[idx] as usize;
        let end = Self::LABEL_PACKED.1[idx + 1] as usize;
        match core::str::from_utf8(Self::LABEL_PACKED.0.split_at(end).0.split_at(start).1) {
            Ok(s) => s,
            Err(_) => "",
        }
    }
}

/// Explicit operation effect bitmask; unknown critical effect bits MUST fail closed.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct IdlEffectMask(pub u32);

impl IdlEffectMask {
    pub const READ_ONLY: Self = Self(IDL_EFFECT_READ_ONLY);
    pub const DESTRUCTIVE: Self = Self(IDL_EFFECT_DESTRUCTIVE);

    #[inline(always)]
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_unknown_bits(self) -> bool {
        (self.0 & !IDL_EFFECT_ALL) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_read_only(self) -> bool {
        self.0 == IDL_EFFECT_READ_ONLY
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_destructive(self) -> bool {
        (self.0 & IDL_EFFECT_DESTRUCTIVE) != 0
    }

    pub const fn validate(self) -> Result<(), KernelErrorCode> {
        if self.0 == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.has_unknown_bits() {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if (self.0 & IDL_EFFECT_READ_ONLY) != 0 && self.0 != IDL_EFFECT_READ_ONLY {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(())
    }
}

/// Compile-time helper copying UTF-8/ASCII bytes into a fixed buffer without splitting multi-byte
/// UTF-8 scalars or panicking.
#[must_use]
pub const fn copy_fixed_ascii<const N: usize>(src: &str) -> ([u8; N], u8) {
    let bytes = src.as_bytes();
    let mut out = [0u8; N];
    let cap = if N <= 255 { N } else { 255 };
    let len = crate::utf8::floor_char_boundary(bytes, cap);
    let mut i = 0usize;
    while i < len {
        out[i] = bytes[i];
        i += 1;
    }
    (out, len as u8)
}
