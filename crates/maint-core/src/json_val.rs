use serde_json::{json, Value};

#[must_use]
pub fn rpc_ok(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

#[must_use]
pub fn rpc_err(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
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
    v.get(key).and_then(|x| match x {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    })
}

#[must_use]
pub fn val_i64(v: &Value, key: &str) -> Option<i64> {
    v.get(key).and_then(|x| match x {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    })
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
/// byte-for-byte while compiling formatting logic once instead of per-type monomorphization.
#[must_use]
pub fn pretty_indent_json(compact: &str) -> String {
    const SPACES: &[u8] = b"                                                                ";
    fn push_indent(out: &mut Vec<u8>, depth: usize) {
        let mut rem = depth.saturating_mul(2);
        while rem > 0 {
            let chunk = rem.min(SPACES.len());
            out.extend_from_slice(&SPACES[..chunk]);
            rem -= chunk;
        }
    }

    let bytes = compact.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() + bytes.len() / 2);
    let mut depth: usize = 0;
    let mut in_str = false;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            out.push(b);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => {
                in_str = true;
                out.push(b);
            }
            b'{' | b'[' => {
                let close = if b == b'{' { b'}' } else { b']' };
                if bytes.get(i + 1) == Some(&close) {
                    out.push(b);
                    out.push(close);
                    i += 2;
                    continue;
                }
                out.push(b);
                depth += 1;
                out.push(b'\n');
                push_indent(&mut out, depth);
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                out.push(b'\n');
                push_indent(&mut out, depth);
                out.push(b);
            }
            b',' => {
                out.push(b',');
                out.push(b'\n');
                push_indent(&mut out, depth);
            }
            b':' => {
                out.extend_from_slice(b": ");
            }
            _ => out.push(b),
        }
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| compact.to_owned())
}

/// Serialize `val` as pretty-printed JSON without instantiating per-type `serde_json::PrettyFormatter`.
pub fn to_pretty_json<T: serde::Serialize + ?Sized>(val: &T) -> serde_json::Result<String> {
    let compact = serde_json::to_string(val)?;
    Ok(pretty_indent_json(&compact))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Serialize;

    #[derive(Serialize)]
    struct FieldOrderSample<'a> {
        z_first: Vec<&'a str>,
        a_empty_obj: serde_json::Map<String, Value>,
        m_empty_arr: Vec<i32>,
        b_escaped: &'a str,
        c_nested: InnerSample,
    }

    #[derive(Serialize)]
    struct InnerSample {
        flag: bool,
        count: u64,
        none: Option<String>,
    }

    #[test]
    fn to_pretty_json_matches_serde_json_pretty_byte_for_byte() {
        let sample = FieldOrderSample {
            z_first: vec!["one", "two:three", "{[a,b]}"],
            a_empty_obj: serde_json::Map::new(),
            m_empty_arr: Vec::new(),
            b_escaped: "quote:\" slash:\\\\ nested:\\\"[]{} 中文",
            c_nested: InnerSample {
                flag: true,
                count: 42,
                none: None,
            },
        };
        let expected = serde_json::to_string_pretty(&sample).unwrap_or_default();
        let actual = to_pretty_json(&sample).unwrap_or_default();
        assert_eq!(actual, expected);
        assert_eq!(
            to_pretty_json(&serde_json::json!({})).unwrap_or_default(),
            "{}"
        );
        assert_eq!(
            to_pretty_json(&serde_json::json!([])).unwrap_or_default(),
            "[]"
        );
    }
}
