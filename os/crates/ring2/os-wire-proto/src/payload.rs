//! JSON <-> canonical ABI `McpPayloadV2` conversion with strict hex/TLV validation.

use alloc::string::String;
use alloc::vec::Vec;

use os_abi::bus_payload::{ActionPayloadViewV2, PayloadCursorV2, validate_args_tlv_v2};
use os_abi::constants::ABI_MAX_BUS_PAYLOAD_BYTES;
use os_abi::crypto::hex_nibble;
use os_abi::error::KernelErrorCode;
use os_abi::uri::CanonicalUriV2;

use crate::error::ProtoError;
use crate::json::JsonValue;

/// Lowercase hex encoding (zero dependencies, single ASCII buffer allocation).
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut raw = Vec::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        raw.push(os_abi::ascii_fmt::hex_nibble_lower(b >> 4));
        raw.push(os_abi::ascii_fmt::hex_nibble_lower(b));
    }
    String::from_utf8(raw).unwrap_or_default()
}

/// Decode exact `dst.len() * 2` hex characters into `dst` (single SSOT for fixed & dynamic hex decode).
pub fn decode_hex_into(text: &str, dst: &mut [u8]) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() != dst.len().saturating_mul(2) {
        return false;
    }
    let (pairs, _) = bytes.as_chunks::<2>();
    for (out_byte, &[hi_ch, lo_ch]) in dst.iter_mut().zip(pairs.iter()) {
        let (Some(hi), Some(lo)) = (hex_nibble(hi_ch), hex_nibble(lo_ch)) else {
            return false;
        };
        *out_byte = (hi << 4) | lo;
    }
    true
}

/// Strict hex decoding (even length, bounded, rejects non-hex bytes).
pub fn hex_decode(text: &str) -> Result<Vec<u8>, ProtoError> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) || bytes.len() > 2 * ABI_MAX_BUS_PAYLOAD_BYTES.max(1024) {
        return Err(ProtoError::JsonOutOfRange("hex length"));
    }
    let mut out = alloc::vec![0u8; bytes.len() / 2];
    if !decode_hex_into(text, &mut out) {
        return Err(ProtoError::JsonOutOfRange("hex byte"));
    }
    Ok(out)
}

/// Encode an ordered, strictly increasing set of TLV `(tag, value)` items.
pub fn encode_tlv_items(items: &[(u16, &[u8])]) -> Result<Vec<u8>, ProtoError> {
    let total_len: usize = items
        .iter()
        .map(|(_, v)| 4usize.saturating_add(v.len()))
        .sum();
    let mut out = Vec::with_capacity(total_len);
    let mut prev_tag = 0u16;
    for (idx, (tag, value)) in items.iter().enumerate() {
        if *tag == 0 || (idx > 0 && *tag <= prev_tag) {
            return Err(ProtoError::PayloadEncode(KernelErrorCode::InvalidField));
        }
        let len = u16::try_from(value.len())
            .map_err(|_| ProtoError::PayloadEncode(KernelErrorCode::InvalidLength))?;
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(value);
        prev_tag = *tag;
    }
    validate_args_tlv_v2(&out).map_err(ProtoError::PayloadEncode)?;
    Ok(out)
}

/// Decode canonical args TLV bytes into `(tag, value)` pairs.
pub fn decode_tlv_items(bytes: &[u8]) -> Result<Vec<(u16, Vec<u8>)>, ProtoError> {
    validate_args_tlv_v2(bytes).map_err(ProtoError::PayloadDecode)?;
    let mut out = Vec::new();
    let mut cursor = PayloadCursorV2::new(bytes);
    while cursor.remaining() > 0 {
        let tag = cursor.read_u16_le().map_err(ProtoError::PayloadDecode)?;
        let len = usize::from(cursor.read_u16_le().map_err(ProtoError::PayloadDecode)?);
        let value = cursor.read_bytes(len).map_err(ProtoError::PayloadDecode)?;
        out.push((tag, value.to_vec()));
    }
    Ok(out)
}

/// Convert strict JSON object `{uri, preEtagHash, idempotencyKey, argsTlvHex}` into
/// canonical binary `ActionPayloadViewV2`.
pub fn action_payload_from_json(value: &JsonValue) -> Result<Vec<u8>, ProtoError> {
    value.reject_unknown_keys(&["uri", "preEtagHash", "idempotencyKey", "argsTlvHex"])?;
    let uri_raw = value
        .get("uri")
        .and_then(JsonValue::as_str)
        .ok_or(ProtoError::JsonMissingField("uri"))?;
    let uri = CanonicalUriV2::from_raw(uri_raw).map_err(ProtoError::Kernel)?;
    let pre_etag_hash = value
        .get("preEtagHash")
        .and_then(JsonValue::as_u64)
        .ok_or(ProtoError::JsonMissingField("preEtagHash"))?;
    let idempotency_key = value
        .get("idempotencyKey")
        .and_then(JsonValue::as_u64)
        .ok_or(ProtoError::JsonMissingField("idempotencyKey"))?;
    let args_hex = value
        .get("argsTlvHex")
        .and_then(JsonValue::as_str)
        .ok_or(ProtoError::JsonMissingField("argsTlvHex"))?;
    let args_tlv = hex_decode(args_hex)?;
    validate_args_tlv_v2(&args_tlv).map_err(ProtoError::PayloadEncode)?;
    let view = ActionPayloadViewV2 {
        uri,
        pre_etag_hash,
        idempotency_key,
        args_tlv: &args_tlv,
    };
    let mut out = [0u8; ABI_MAX_BUS_PAYLOAD_BYTES];
    let written = view
        .encode_into(&mut out)
        .map_err(ProtoError::PayloadEncode)?;
    out.get(..written)
        .map(<[u8]>::to_vec)
        .ok_or(ProtoError::PayloadEncode(KernelErrorCode::InvalidLength))
}

/// Decode canonical binary `ActionPayloadViewV2` back to strict JSON.
pub fn action_payload_to_json(bytes: &[u8]) -> Result<JsonValue, ProtoError> {
    let view = ActionPayloadViewV2::parse(bytes).map_err(ProtoError::PayloadDecode)?;
    Ok(JsonValue::object(alloc::vec![
        ("uri", JsonValue::string(view.uri.as_str())),
        ("preEtagHash", JsonValue::u64(view.pre_etag_hash)),
        ("idempotencyKey", JsonValue::u64(view.idempotency_key)),
        ("argsTlvHex", JsonValue::string(hex_encode(view.args_tlv))),
    ]))
}
