use crate::sessions_core::{parse_ts_i64, parse_ts_str};
use maint_core::val_str;
use serde::de::{self, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use serde_json::Value;
use std::borrow::Cow;
use std::fmt;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

fn read_lines_buffered<R: Read, F: FnMut(&str)>(reader: R, on_line: &mut F) {
    let mut rdr = BufReader::with_capacity(64 * 1024, reader);
    let mut buf = Vec::with_capacity(4096);
    while let Ok(n) = rdr.read_until(b'\n', &mut buf) {
        if n == 0 {
            break;
        }
        let s = String::from_utf8_lossy(&buf);
        on_line(s.trim_end_matches(['\r', '\n']));
        buf.clear();
    }
}

/// Stream UTF-8 lines cleanly with a single reusable line buffer (handles plain text and `.zst`/`.zstd`).
pub(super) fn for_each_session_line<F>(path: &Path, is_zst: bool, mut on_line: F)
where
    F: FnMut(&str),
{
    let Ok(f) = File::open(path) else {
        return;
    };
    if is_zst {
        let Ok(dec) = ruzstd::decoding::StreamingDecoder::new(f) else {
            return;
        };
        read_lines_buffered(dec, &mut on_line);
    } else {
        read_lines_buffered(f, &mut on_line);
    }
}

/// Zero-DOM serde wrapper that extracts text from String, Array<String|Obj>, or Object(`text`/`content`).
#[derive(Default)]
pub(super) struct ExtractedText(pub String);

impl<'de> Deserialize<'de> for ExtractedText {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct BlockItemVisitor;
        impl<'de> Visitor<'de> for BlockItemVisitor {
            type Value = String;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("string or content block")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<String, E> {
                Ok(v.to_owned())
            }
            fn visit_string<E: de::Error>(self, v: String) -> std::result::Result<String, E> {
                Ok(v)
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<String, A::Error> {
                // INTEROP_EXTERNAL: external assistant content blocks store string in `text`, `content`, or `output`.
                let mut text_f: Option<String> = None;
                let mut content_f: Option<String> = None;
                let mut output_f: Option<String> = None;
                while let Some(k) = map.next_key::<Cow<'de, str>>()? {
                    match k.as_ref() {
                        "text" => {
                            text_f = map
                                .next_value::<Option<Cow<'de, str>>>()?
                                .map(Cow::into_owned);
                        }
                        "content" => {
                            content_f = map
                                .next_value::<Option<Cow<'de, str>>>()?
                                .map(Cow::into_owned);
                        }
                        "output" => {
                            output_f = map
                                .next_value::<Option<Cow<'de, str>>>()?
                                .map(Cow::into_owned);
                        }
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(text_f.or(content_f).or(output_f).unwrap_or_default())
            }
            fn visit_unit<E: de::Error>(self) -> std::result::Result<String, E> {
                Ok(String::new())
            }
            fn visit_none<E: de::Error>(self) -> std::result::Result<String, E> {
                Ok(String::new())
            }
            fn visit_some<D2: serde::Deserializer<'de>>(
                self,
                d: D2,
            ) -> std::result::Result<String, D2::Error> {
                d.deserialize_any(self)
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> std::result::Result<String, E> {
                Ok(String::new())
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> std::result::Result<String, E> {
                Ok(String::new())
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> std::result::Result<String, E> {
                Ok(String::new())
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> std::result::Result<String, E> {
                Ok(String::new())
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<String, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(String::new())
            }
        }
        struct BlockItem(String);
        impl<'de> Deserialize<'de> for BlockItem {
            fn deserialize<D2: serde::Deserializer<'de>>(
                d: D2,
            ) -> std::result::Result<Self, D2::Error> {
                d.deserialize_any(BlockItemVisitor).map(BlockItem)
            }
        }
        struct RootVisitor;
        impl<'de> Visitor<'de> for RootVisitor {
            type Value = ExtractedText;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("string, array, or content object")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<ExtractedText, E> {
                Ok(ExtractedText(v.to_owned()))
            }
            fn visit_string<E: de::Error>(
                self,
                v: String,
            ) -> std::result::Result<ExtractedText, E> {
                Ok(ExtractedText(v))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<ExtractedText, A::Error> {
                let mut out = String::new();
                while let Some(item) = seq.next_element::<BlockItem>()? {
                    if !item.0.is_empty() {
                        if !out.is_empty() {
                            out.push('\n');
                        }
                        out.push_str(&item.0);
                    }
                }
                Ok(ExtractedText(out))
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<ExtractedText, A::Error> {
                // INTEROP_EXTERNAL: external content objects store string in `text` or `content`.
                let mut text_f: Option<String> = None;
                let mut content_f: Option<String> = None;
                while let Some(k) = map.next_key::<Cow<'de, str>>()? {
                    match k.as_ref() {
                        "text" => {
                            text_f = map
                                .next_value::<Option<Cow<'de, str>>>()?
                                .map(Cow::into_owned);
                        }
                        "content" => {
                            content_f = map
                                .next_value::<Option<Cow<'de, str>>>()?
                                .map(Cow::into_owned);
                        }
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(ExtractedText(text_f.or(content_f).unwrap_or_default()))
            }
            fn visit_unit<E: de::Error>(self) -> std::result::Result<ExtractedText, E> {
                Ok(ExtractedText(String::new()))
            }
            fn visit_none<E: de::Error>(self) -> std::result::Result<ExtractedText, E> {
                Ok(ExtractedText(String::new()))
            }
            fn visit_some<D2: serde::Deserializer<'de>>(
                self,
                d: D2,
            ) -> std::result::Result<ExtractedText, D2::Error> {
                d.deserialize_any(self)
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> std::result::Result<ExtractedText, E> {
                Ok(ExtractedText(String::new()))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> std::result::Result<ExtractedText, E> {
                Ok(ExtractedText(String::new()))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> std::result::Result<ExtractedText, E> {
                Ok(ExtractedText(String::new()))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> std::result::Result<ExtractedText, E> {
                Ok(ExtractedText(String::new()))
            }
        }
        deserializer.deserialize_any(RootVisitor)
    }
}

pub(super) fn extract_content_text(v: Option<&Value>) -> String {
    let Some(val) = v else {
        return String::new();
    };
    match val {
        Value::String(s) => s.clone(),
        Value::Array(arr) => {
            let mut parts = Vec::new();
            for item in arr {
                if let Some(s) = item.as_str() {
                    parts.push(s.to_owned());
                } else if item.is_object() {
                    // INTEROP_EXTERNAL: external assistant content blocks store string in `text`, `content`, or `output`.
                    let t = val_str(item, "text")
                        .or_else(|| val_str(item, "content"))
                        .or_else(|| val_str(item, "output"))
                        .unwrap_or_default();
                    if !t.is_empty() {
                        parts.push(t);
                    }
                }
            }
            parts.join("\n")
        }
        // INTEROP_EXTERNAL: external content objects store string in `text` or `content`.
        Value::Object(_) => val_str(val, "text")
            .or_else(|| val_str(val, "content"))
            .unwrap_or_default(),
        _ => String::new(),
    }
}

pub(super) fn sql_val_to_f64(v: &rusqlite::types::Value) -> f64 {
    match v {
        rusqlite::types::Value::Integer(i) => parse_ts_i64(*i),
        rusqlite::types::Value::Real(f) => {
            if *f > 1e12 {
                f / 1000.0
            } else {
                *f
            }
        }
        rusqlite::types::Value::Text(s) => parse_ts_str(s),
        _ => 0.0,
    }
}

pub(super) fn safe_session_filename(sid: &str) -> String {
    sid.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub fn extract_uuid_from_filename(name: &str) -> Option<String> {
    let stem = name
        .strip_suffix(".jsonl.zst")
        .or_else(|| name.strip_suffix(".jsonl"))
        .unwrap_or(name);
    if stem.len() < 36 {
        return None;
    }
    let tail = &stem[stem.len() - 36..];
    maint_core::is_ascii_uuid(tail).then(|| tail.to_ascii_lowercase())
}
