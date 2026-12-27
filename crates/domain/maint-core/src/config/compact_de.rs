//! Compact non-generic JSON object deserialization helpers for large config structs.
//!
//! Replaces per-struct `serde_derive` state machines (`visit_seq` + `FieldVisitor` + duplicate/
//! missing-field error formatting) with one shared `serde_json::Map<String, Value>` extractor.
//! Preserves exact `serde::Deserialize` trait compatibility, default-on-omission semantics,
//! strict primitive type checking, and unknown-field ignoring.

use serde::de::{self, Deserialize, DeserializeOwned, Deserializer};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// Type-erased extraction from an owned JSON [`Value`], returning a single non-generic error type.
pub trait FromJsonVal: Sized {
    fn from_json_val(val: Value) -> Result<Self, String>;
}

#[cold]
#[inline(never)]
fn type_err(expected: &str) -> String {
    format!("expected {expected}")
}

impl FromJsonVal for bool {
    fn from_json_val(val: Value) -> Result<Self, String> {
        val.as_bool().ok_or_else(|| type_err("boolean"))
    }
}

impl FromJsonVal for String {
    fn from_json_val(val: Value) -> Result<Self, String> {
        match val {
            Value::String(s) => Ok(s),
            _ => Err(type_err("string")),
        }
    }
}

impl FromJsonVal for f64 {
    fn from_json_val(val: Value) -> Result<Self, String> {
        val.as_f64().ok_or_else(|| type_err("number"))
    }
}

impl FromJsonVal for f32 {
    fn from_json_val(val: Value) -> Result<Self, String> {
        val.as_f64()
            .map(|n| n as f32)
            .ok_or_else(|| type_err("number"))
    }
}

impl FromJsonVal for u64 {
    fn from_json_val(val: Value) -> Result<Self, String> {
        val.as_u64().ok_or_else(|| type_err("non-negative integer"))
    }
}

impl FromJsonVal for i64 {
    fn from_json_val(val: Value) -> Result<Self, String> {
        val.as_i64().ok_or_else(|| type_err("integer"))
    }
}

impl FromJsonVal for u32 {
    fn from_json_val(val: Value) -> Result<Self, String> {
        val.as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| type_err("u32"))
    }
}

impl FromJsonVal for u16 {
    fn from_json_val(val: Value) -> Result<Self, String> {
        val.as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .ok_or_else(|| type_err("u16"))
    }
}

impl FromJsonVal for u8 {
    fn from_json_val(val: Value) -> Result<Self, String> {
        val.as_u64()
            .and_then(|n| u8::try_from(n).ok())
            .ok_or_else(|| type_err("u8"))
    }
}

impl FromJsonVal for i32 {
    fn from_json_val(val: Value) -> Result<Self, String> {
        val.as_i64()
            .and_then(|n| i32::try_from(n).ok())
            .ok_or_else(|| type_err("i32"))
    }
}

impl FromJsonVal for usize {
    fn from_json_val(val: Value) -> Result<Self, String> {
        val.as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| type_err("usize"))
    }
}

impl<T: FromJsonVal> FromJsonVal for Option<T> {
    fn from_json_val(val: Value) -> Result<Self, String> {
        match val {
            Value::Null => Ok(None),
            other => T::from_json_val(other).map(Some),
        }
    }
}

impl<T: FromJsonVal> FromJsonVal for Vec<T> {
    fn from_json_val(val: Value) -> Result<Self, String> {
        let Value::Array(items) = val else {
            return Err(type_err("array"));
        };
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            out.push(T::from_json_val(item)?);
        }
        Ok(out)
    }
}

impl FromJsonVal for Value {
    #[inline]
    fn from_json_val(val: Value) -> Result<Self, String> {
        Ok(val)
    }
}

impl FromJsonVal for maint_primitives::OptF32 {
    fn from_json_val(val: Value) -> Result<Self, String> {
        match val {
            Value::Null => Ok(Self::NONE),
            Value::Number(n) => n
                .as_f64()
                .map(|v| Self::from_f32(v as f32))
                .ok_or_else(|| type_err("number")),
            _ => Err(type_err("number or null")),
        }
    }
}

impl<T: FromJsonVal> FromJsonVal for Box<T> {
    fn from_json_val(val: Value) -> Result<Self, String> {
        T::from_json_val(val).map(Box::new)
    }
}

impl<T: FromJsonVal> FromJsonVal for BTreeMap<String, T> {
    fn from_json_val(val: Value) -> Result<Self, String> {
        let Value::Object(map) = val else {
            return Err(type_err("object"));
        };
        let mut out = BTreeMap::new();
        for (k, v) in map {
            out.insert(k, T::from_json_val(v)?);
        }
        Ok(out)
    }
}

#[cold]
#[inline(never)]
pub fn field_err(field: &str, msg: String) -> String {
    format!("field `{field}`: {msg}")
}

/// Assign a field from a [`Value`] using [`FromJsonVal`], attributing errors in caller loop.
#[inline(never)]
pub fn assign_field<T: FromJsonVal>(slot: &mut T, val: Value) -> Result<(), String> {
    *slot = T::from_json_val(val)?;
    Ok(())
}

/// Assign a field from a [`Value`] via the shared `SliceRead` [`crate::json_val::from_json_value`] bridge.
#[inline(never)]
pub fn assign_serde_field<T: DeserializeOwned>(slot: &mut T, val: Value) -> Result<(), String> {
    *slot = crate::json_val::from_json_value(val).map_err(|err| err.to_string())?;
    Ok(())
}

/// Convert a JSON [`Value`] into a [`Map<String, Value>`], failing cleanly for non-objects.
pub fn expect_obj_map(val: Value) -> Result<Map<String, Value>, String> {
    match val {
        Value::Object(map) => Ok(map),
        _ => Err(type_err("JSON object")),
    }
}

/// Remove a field from a JSON object map by key and parse it with [`FromJsonVal`].
#[inline(never)]
pub fn take_opt_field<T: FromJsonVal>(
    map: &mut Map<String, Value>,
    key: &str,
) -> Result<Option<T>, String> {
    match map.remove(key) {
        Some(v) => T::from_json_val(v)
            .map(Some)
            .map_err(|msg| field_err(key, msg)),
        None => Ok(None),
    }
}

/// Remove a required field from a JSON object map by key and parse it with [`FromJsonVal`].
#[inline(never)]
pub fn take_req_field<T: FromJsonVal>(
    map: &mut Map<String, Value>,
    key: &str,
) -> Result<T, String> {
    match map.remove(key) {
        Some(v) => T::from_json_val(v).map_err(|msg| field_err(key, msg)),
        None => Err(field_err(key, type_err("required field"))),
    }
}

/// Deserialize a JSON object via a single shared `serde_json::Map<String, Value>` pass and a
/// non-generic field-dispatch function `apply`.
pub fn deserialize_obj_with<'de, D, T>(
    deserializer: D,
    apply: fn(Map<String, Value>) -> Result<T, String>,
) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
{
    let map = Map::<String, Value>::deserialize(deserializer)?;
    apply(map).map_err(de::Error::custom)
}

/// Implement [`FromJsonVal`] and [`serde::Deserialize`] for a `Default` JSON-object struct using
/// the shared non-generic `assign_field` / `assign_serde_field` extractors with hoisted error attribution.
#[macro_export]
macro_rules! compact_json_struct {
    (
        $ty:ty {
            $( $key:literal => $field:ident ),* $(,)?
            $( ; serde: $( $skey:literal => $sfield:ident ),* $(,)? )?
        }
    ) => {
        impl $crate::config::compact_de::FromJsonVal for $ty {
            fn from_json_val(
                val: serde_json::Value,
            ) -> std::result::Result<Self, String> {
                let map = $crate::config::compact_de::expect_obj_map(val)?;
                let mut out = <Self as Default>::default();
                for (k, v) in map {
                    let r = match k.as_str() {
                        $( $key => $crate::config::compact_de::assign_field(&mut out.$field, v), )*
                        $( $( $skey => $crate::config::compact_de::assign_serde_field(&mut out.$sfield, v), )* )?
                        _ => Ok(()),
                    };
                    if let Err(msg) = r {
                        return Err($crate::config::compact_de::field_err(&k, msg));
                    }
                }
                Ok(out)
            }
        }

        impl<'de> serde::Deserialize<'de> for $ty {
            fn deserialize<D: serde::de::Deserializer<'de>>(
                deserializer: D,
            ) -> std::result::Result<Self, D::Error> {
                $crate::config::compact_de::deserialize_obj_with(deserializer, |map| {
                    <Self as $crate::config::compact_de::FromJsonVal>::from_json_val(
                        serde_json::Value::Object(map),
                    )
                })
            }
        }
    };
}
