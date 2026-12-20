//! Deterministic fuzz corpus and property regression tests for the strict bounded JSON
//! parser/serializer, JSON-RPC, MCP params, and canonical payload/approval codecs.

use os_wire_proto::{
    ApprovalDecisionKind, ApprovalDecisionV2, ApprovalRequestV2, JsonValue, MAX_JSON_BYTES,
    MAX_JSON_DEPTH, MAX_JSON_STRING_BYTES, ProtoError, action_payload_from_json,
    action_payload_to_json, encode_tlv_items, parse_json_bytes_strict, parse_json_strict,
    parse_jsonrpc_text, to_json_string_strict,
};

fn expect_ok<T, E: core::fmt::Debug>(r: Result<T, E>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{what}: {e:?}");
            std::process::exit(101);
        }
    }
}

struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 ^ (self.0 >> 33)
    }
}

#[test]
fn adversarial_json_corpus_is_rejected_deterministically() {
    let over_depth = format!(
        "{}0{}",
        "[".repeat(MAX_JSON_DEPTH + 1),
        "]".repeat(MAX_JSON_DEPTH + 1)
    );
    let over_string = format!("\"{}\"", "x".repeat(MAX_JSON_STRING_BYTES + 1));
    let over_bytes = format!("[{}]", "0,".repeat(MAX_JSON_BYTES / 2 + 10));
    let corpus: Vec<String> = vec![
        "".into(),
        "   ".into(),
        "{".into(),
        "}".into(),
        "[1,]".into(),
        "{\"a\":1,}".into(),
        "{\"a\":1,\"a\":2}".into(),
        "[01]".into(),
        "[-]".into(),
        "[1.]".into(),
        "[.5]".into(),
        "[1e]".into(),
        "[1e309]".into(),
        "[-1e309]".into(),
        "NaN".into(),
        "Infinity".into(),
        "-Infinity".into(),
        "\"unterminated".into(),
        "\"line\nbreak\"".into(),
        "\"\\uD800\"".into(),
        "\"\\uDC00\"".into(),
        "\"\\uD800\\u0041\"".into(),
        "\"\\uD800\\uDC00\"".into(),
        concat!("tr", "u").into(),
        "nul".into(),
        "[] trailing".into(),
        over_depth,
        over_string,
        over_bytes,
        "{\"a\":1} {\"b\":2}".into(),
        "[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]".into(),
    ];
    for raw in &corpus {
        let result = parse_json_strict(raw);
        // Only the two valid unicode surrogate inputs succeed; everything else fails closed
        // with a deterministic ProtoError (never panics).
        if raw == "\"\\uD800\\uDC00\"" {
            assert!(result.is_ok(), "valid surrogate pair must parse");
        } else {
            assert!(result.is_err(), "corpus input must be rejected: {raw:?}");
        }
    }
    // Duplicate keys in distinct nested objects are independent and remain valid.
    assert!(parse_json_strict(r#"{"a":{"b":{"a":1}}}"#).is_ok());
    // Invalid UTF-8 bytes are rejected before parsing.
    assert_eq!(
        parse_json_bytes_strict(&[b'"', 0xFF, b'"']).err(),
        Some(ProtoError::JsonInvalidUtf8)
    );
    // JSON-RPC malformed corpus: duplicate keys / non-2.0 / wrong param type all fail.
    for bad in [
        r#"{"jsonrpc":"2.0","jsonrpc":"2.0","id":1,"method":"ping"}"#,
        r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":{},"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":1}"#,
        r#"{"jsonrpc":"2.0","id":1,"result":1,"error":{"code":1,"message":"x"}}"#,
    ] {
        assert!(parse_jsonrpc_text(bad).is_err(), "bad rpc must fail: {bad}");
    }
}

#[test]
fn deterministic_property_json_roundtrip_and_payload_approval_invariants() {
    let mut rng = Lcg(0x5230_5F46_555A_5A31);
    for seed in 0..256u64 {
        // Build nested JSON values with bounded randomness and verify strict roundtrip.
        let n = (rng.next() % 6) as usize;
        let mut pairs: Vec<(String, JsonValue)> = Vec::new();
        for i in 0..n {
            let kind = rng.next() % 5;
            let key = format!("k{seed}_{i}");
            let value = match kind {
                0 => JsonValue::Null,
                1 => JsonValue::Bool(rng.next() & 1 == 0),
                2 => JsonValue::u64(rng.next()),
                3 => JsonValue::i64(-(rng.next() as i64).abs()),
                _ => {
                    let text_len = (rng.next() % 24) as usize;
                    let snippet: String = (0..text_len)
                        .map(|j| char::from(b'a' + (((seed as u8).wrapping_add(j as u8)) % 26)))
                        .collect();
                    JsonValue::string(snippet)
                }
            };
            pairs.push((key, value));
        }
        let value = JsonValue::Object(pairs);
        let text = expect_ok(to_json_string_strict(&value), "json serialize");
        let reparsed = expect_ok(parse_json_strict(&text), "json reparse");
        assert_eq!(value, reparsed, "roundtrip mismatch seed {seed}");

        // Canonical TLV payload roundtrip.
        let tag = (seed % 5 + 1) as u16;
        let tlv = expect_ok(
            encode_tlv_items(&[(tag, &[seed as u8, (seed >> 8) as u8][..])]),
            "tlv encode",
        );
        let payload_json = expect_ok(
            parse_json_strict(&format!(
                r#"{{"uri":"kern.vfs://workspace/f{seed}.log","preEtagHash":{seed},"idempotencyKey":{seed},"argsTlvHex":"{}"}}"#,
                os_wire_proto::hex_encode(&tlv)
            )),
            "payload json",
        );
        let bin = expect_ok(action_payload_from_json(&payload_json), "payload encode");
        let back = expect_ok(action_payload_to_json(&bin), "payload decode");
        assert_eq!(
            back.get("argsTlvHex").and_then(JsonValue::as_str),
            Some(os_wire_proto::hex_encode(&tlv).as_str())
        );

        // Approval request codec: nonce health and binding tamper rejection.
        let mut nonce = [0u8; 16];
        for (i, b) in nonce.iter_mut().enumerate() {
            *b = ((seed as u8).wrapping_add(i as u8 * 17)) | 1;
        }
        let request = ApprovalRequestV2 {
            approval_id: seed + 1,
            session_badge: 42,
            domain_id: 1,
            manifest_id: 48,
            tool_name: "vfs.clean".to_owned(),
            target_uri: format!("kern.vfs://workspace/f{seed}.log"),
            principal_id_hash: [1; 32],
            args_sha256: [seed as u8; 32],
            uri_sha256: [2; 32],
            policy_epoch: 1,
            budget_ctx_id: 1,
            budget_ctx_gen: 1,
            issued_tick: 1_000,
            expires_tick: 1_010,
            nonce,
        };
        let text = expect_ok(request.to_json_string(), "approval serialize");
        let parsed = expect_ok(ApprovalRequestV2::from_json_str(&text), "approval parse");
        assert_eq!(parsed, request);
        let mut weak = request;
        weak.nonce = [seed as u8; 16];
        assert!(weak.validate().is_err());

        let decision = ApprovalDecisionV2 {
            approval_id: seed + 1,
            decision: match seed % 3 {
                0 => ApprovalDecisionKind::Approve,
                1 => ApprovalDecisionKind::Deny,
                _ => ApprovalDecisionKind::Cancel,
            },
            decision_tick: 1_005,
            approver_badge: 777,
        };
        let dtext = expect_ok(decision.to_json_string(), "decision serialize");
        let dparsed = expect_ok(ApprovalDecisionV2::from_json_str(&dtext), "decision parse");
        assert_eq!(dparsed, decision);
    }
}

#[test]
fn w6_json_utf8_bulk_spans_control_escapes_and_extreme_ints_roundtrip() {
    let mut ctrl = String::from("GateOS中文🚀\t\n\r\"\\");
    for b in 0u8..0x20 {
        ctrl.push(char::from(b));
    }
    ctrl.push_str("tail_bulk_span_0123456789abcdef_中文");

    let val = JsonValue::Object(vec![
        ("utf8_ctrl".to_owned(), JsonValue::String(ctrl)),
        ("i64_min".to_owned(), JsonValue::i64(i64::MIN)),
        ("i64_max".to_owned(), JsonValue::i64(i64::MAX)),
        ("u64_max".to_owned(), JsonValue::u64(u64::MAX)),
        ("zero".to_owned(), JsonValue::u64(0)),
        ("neg_one".to_owned(), JsonValue::i64(-1)),
    ]);
    let encoded = expect_ok(to_json_string_strict(&val), "encode utf8+extremes");
    assert!(encoded.contains("\\u0000") && encoded.contains("\\u001f"));
    let decoded = expect_ok(parse_json_strict(&encoded), "decode utf8+extremes");
    assert_eq!(decoded, val);
}
