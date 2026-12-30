use serde_json::{Value, json};

#[must_use]
pub fn rpc_ok(id: Value, result: Value) -> Value {
    // Move the already serialized result tree directly into the envelope.
    let mut fields = serde_json::Map::with_capacity(3);
    fields.insert("jsonrpc".into(), Value::from("2.0"));
    fields.insert("id".into(), id);
    fields.insert("result".into(), result);
    Value::Object(fields)
}

#[must_use]
pub fn rpc_err(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

#[must_use]
pub fn rpc_err_with_data(id: Value, code: i64, message: &str, data: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
            "data": data
        }
    })
}

#[must_use]
pub fn mcp_ro_annotations() -> Value {
    json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    })
}

#[must_use]
pub fn val_f64(v: &Value, key: &str) -> Option<f64> {
    v.get(key).and_then(Value::as_f64)
}

#[must_use]
pub fn val_i64(v: &Value, key: &str) -> Option<i64> {
    v.get(key).and_then(Value::as_i64)
}

#[must_use]
pub fn val_bool(v: &Value, key: &str) -> Option<bool> {
    v.get(key).and_then(Value::as_bool)
}

#[must_use]
pub fn val_str(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(Value::as_str).map(ToOwned::to_owned)
}

#[must_use]
pub fn val_str_arr(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// Indent compact JSON text emitted by `serde_json::to_string` to match `serde_json::to_string_pretty`
/// byte-for-byte directly into a `String` buffer (zero `Vec<u8>`->`String::from_utf8` validation).
#[must_use]
pub fn pretty_indent_json(compact: &str) -> String {
    const SPACES: &str = "                                                                ";
    fn push_indent(out: &mut String, depth: usize) {
        let mut rem = depth.saturating_mul(2);
        while rem > 0 {
            let chunk = rem.min(SPACES.len());
            out.push_str(&SPACES[..chunk]);
            rem -= chunk;
        }
    }

    let bytes = compact.as_bytes();
    let mut out = String::with_capacity(bytes.len() + bytes.len() / 2);
    let mut depth: usize = 0;
    let mut in_str = false;
    let mut escaped = false;
    let mut chunk_start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
                out.push_str(&compact[chunk_start..=i]);
                chunk_start = i + 1;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => {
                if i > chunk_start {
                    out.push_str(&compact[chunk_start..i]);
                }
                in_str = true;
                chunk_start = i;
            }
            b'{' | b'[' => {
                if i > chunk_start {
                    out.push_str(&compact[chunk_start..i]);
                }
                let close = if b == b'{' { b'}' } else { b']' };
                if bytes.get(i + 1) == Some(&close) {
                    out.push_str(&compact[i..=i + 1]);
                    i += 2;
                    chunk_start = i;
                    continue;
                }
                out.push(b as char);
                depth += 1;
                out.push('\n');
                push_indent(&mut out, depth);
                chunk_start = i + 1;
            }
            b'}' | b']' => {
                if i > chunk_start {
                    out.push_str(&compact[chunk_start..i]);
                }
                depth = depth.saturating_sub(1);
                out.push('\n');
                push_indent(&mut out, depth);
                out.push(b as char);
                chunk_start = i + 1;
            }
            b',' => {
                if i > chunk_start {
                    out.push_str(&compact[chunk_start..i]);
                }
                out.push_str(",\n");
                push_indent(&mut out, depth);
                chunk_start = i + 1;
            }
            b':' => {
                if i > chunk_start {
                    out.push_str(&compact[chunk_start..i]);
                }
                out.push_str(": ");
                chunk_start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if chunk_start < bytes.len() {
        out.push_str(&compact[chunk_start..]);
    }
    out
}

/// Serialize `val` as pretty-printed JSON without instantiating per-type `serde_json::PrettyFormatter`.
pub fn to_pretty_json<T: serde::Serialize + ?Sized>(val: &T) -> serde_json::Result<String> {
    let compact = serde_json::to_string(val)?;
    Ok(pretty_indent_json(&compact))
}

/// Convert `val` into [`serde_json::Value`] via the shared slice serializer/deserializer
/// so callers avoid per-type `serde_json::value::Serializer` codegen bloat.
pub fn to_json_value<T: serde::Serialize>(val: T) -> serde_json::Result<Value> {
    let bytes = serde_json::to_vec(&val)?;
    serde_json::from_slice(&bytes)
}

/// Deserialize an owned [`serde_json::Value`] via `serde_json::from_slice` so config/report
/// types monomorphize only one `serde_json` Deserializer (`SliceRead`).
pub fn from_json_value<T: serde::de::DeserializeOwned>(val: Value) -> serde_json::Result<T> {
    let bytes = serde_json::to_vec(&val)?;
    serde_json::from_slice(&bytes)
}

/// Deserialize JSON directly from UTF-8 bytes via `serde_json::from_slice` (stripping optional UTF-8 BOM).
pub fn from_json_bytes<'a, T: serde::Deserialize<'a>>(bytes: &'a [u8]) -> serde_json::Result<T> {
    let clean = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    serde_json::from_slice(clean)
}

/// Serialize `val` as compact JSON directly into writer `w`.
pub fn write_json_bytes<W: std::io::Write, T: serde::Serialize + ?Sized>(
    w: W,
    val: &T,
) -> serde_json::Result<()> {
    serde_json::to_writer(w, val)
}
