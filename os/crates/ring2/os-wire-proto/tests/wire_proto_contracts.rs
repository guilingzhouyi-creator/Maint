//! Strict wire-proto contract tests: bounded JSON, JSON-RPC/MCP frames, canonical
//! payload/policy/approval codecs, and bus frame encoding/decoding.

use os_abi::bus_reply::BusReplyHeaderV2;
use os_abi::codec::crc32c_abi;
use os_abi::constants::{ABI_BUS_REPLY_MAGIC, ABI_VERSION, SVC_PRINCIPAL_AI_AGENT};
use os_abi::error::KernelErrorCode;
use os_wire_proto::*;

fn expect_ok<T, E: core::fmt::Debug>(result: Result<T, E>, what: &str) -> T {
    match result {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{what}: {e:?}");
            std::process::exit(101);
        }
    }
}

fn policy_json(deny_agent_subprocesses: bool, allow_subprocesses: bool) -> String {
    format!(
        r#"{{"schemaVersion":2,"profileId":"ring0-prod","defaultPermitTtlSecs":30,"maxDelegationDepth":2,"maxBudgetDepth":2,"denyAgentSubprocesses":{deny_agent_subprocesses},"failClosedLedger":true,"protectedUriPrefixes":["kern.vfs://system","kern.gov://"],"allowedMutationUriPrefixes":["kern.vfs://workspace"],"ceilings":[{{"kind":"ai_agent_mcp","maxTier":2,"requireElicitationForT2":true,"allowSubprocesses":{allow_subprocesses},"maxTargets":8,"maxBytes":4096,"maxDeletes":4,"maxSubprocesses":0}}],"namespaceBindings":[{{"mountPrefix":"kern.vfs://workspace","providerScheme":"kern.vfs://","targetRoot":"kern.vfs://workspace","readOnly":false}}]}}"#
    )
}

#[test]
fn strict_json_enforces_bounds_and_rejects_duplicates_nonfinite_and_trailing() {
    let value = expect_ok(
        parse_json_strict(r#"{"a":[1,-2,3.5,true,false,null,"x\n\u00e9\ud83d\ude00"]}"#),
        "valid json",
    );
    assert!(value.get("a").is_some());
    let rendered = expect_ok(to_json_string_strict(&value), "write json");
    let reparsed = expect_ok(parse_json_strict(&rendered), "reparse json");
    assert_eq!(value, reparsed);

    assert_eq!(
        parse_json_strict(r#"{"a":1,"a":2}"#).err(),
        Some(ProtoError::JsonDuplicateKey)
    );
    assert_eq!(
        parse_json_strict("01").err(),
        Some(ProtoError::JsonSyntax("leading zero"))
    );
    assert_eq!(
        parse_json_strict("1 2").err(),
        Some(ProtoError::JsonSyntax("trailing tokens"))
    );
    assert_eq!(
        parse_json_strict("NaN").err(),
        Some(ProtoError::JsonSyntax("unexpected token"))
    );
    assert_eq!(
        parse_json_strict("1e999").err(),
        Some(ProtoError::JsonNonFinite)
    );
    let deep = format!(
        "{}1{}",
        "[".repeat(MAX_JSON_DEPTH + 1),
        "]".repeat(MAX_JSON_DEPTH + 1)
    );
    assert_eq!(
        parse_json_strict(&deep).err(),
        Some(ProtoError::JsonDepthExceeded)
    );
    let long = format!("\"{}\"", "a".repeat(MAX_JSON_STRING_BYTES + 1));
    assert_eq!(
        parse_json_strict(&long).err(),
        Some(ProtoError::JsonStringTooLong)
    );
    assert_eq!(
        parse_json_bytes_strict(&[0xFF, 0xFE]).err(),
        Some(ProtoError::JsonInvalidUtf8)
    );
    // >1024 keys across the document fails closed.
    let mut many = String::from("{");
    for i in 0..=MAX_JSON_KEYS {
        if i > 0 {
            many.push(',');
        }
        many.push_str(&format!("\"k{i}\":0"));
    }
    many.push('}');
    assert_eq!(
        parse_json_strict(&many).err(),
        Some(ProtoError::JsonTooManyKeys)
    );

    // Writer rejects non-finite floats and duplicate object keys.
    assert_eq!(
        to_json_string_strict(&JsonValue::Number(JsonNumber::F64(f64::NAN))).err(),
        Some(ProtoError::JsonNonFinite)
    );
    let dup_obj = JsonValue::Object(vec![
        ("a".to_owned(), JsonValue::u64(1)),
        ("a".to_owned(), JsonValue::u64(2)),
    ]);
    assert_eq!(
        to_json_string_strict(&dup_obj).err(),
        Some(ProtoError::JsonDuplicateKey)
    );

    // Duplicate-key rejection across the >16-key BTreeSet transition (including Unicode escapes).
    let mut wide_json = String::from("{");
    let mut wide_pairs = Vec::new();
    for i in 0..24usize {
        if i > 0 {
            wide_json.push(',');
        }
        wide_json.push_str(&format!("\"k{i}\":{i}"));
        wide_pairs.push((format!("k{i}"), JsonValue::u64(i as u64)));
    }
    let mut dup_escaped = wide_json.clone();
    dup_escaped.push_str(",\"\\u006b0\":99}");
    assert_eq!(
        parse_json_strict(&dup_escaped).err(),
        Some(ProtoError::JsonDuplicateKey)
    );
    wide_json.push('}');
    let parsed_wide = expect_ok(parse_json_strict(&wide_json), "wide valid object");
    assert_eq!(
        expect_ok(to_json_string_strict(&parsed_wide), "wide serialize"),
        wide_json
    );
    wide_pairs.push(("k0".to_owned(), JsonValue::u64(99)));
    assert_eq!(
        to_json_string_strict(&JsonValue::Object(wide_pairs)).err(),
        Some(ProtoError::JsonDuplicateKey)
    );
}

#[test]
fn jsonrpc_framing_and_batch_contracts() {
    let req = expect_ok(
        parse_jsonrpc_text(r#"{"jsonrpc":"2.0","id":7,"method":"tools/list","params":{}}"#),
        "parse request",
    );
    assert_eq!(
        req,
        JsonRpcFrame::Request(JsonRpcRequest {
            id: JsonRpcId::Number(7),
            method: "tools/list".to_owned(),
            params: Some(JsonValue::Object(Vec::new())),
        })
    );
    let note = expect_ok(
        parse_jsonrpc_text(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#),
        "parse notification",
    );
    assert!(matches!(note, JsonRpcFrame::Notification { .. }));
    let ok_resp = JsonRpcFrame::success(JsonRpcId::Number(1), JsonValue::u64(2));
    let serialized = expect_ok(ok_resp.to_json_string(), "serialize response");
    let decoded = expect_ok(parse_jsonrpc_text(&serialized), "decode response");
    assert_eq!(decoded, ok_resp);

    assert_eq!(
        parse_jsonrpc_text(r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#).err(),
        Some(ProtoError::InvalidJsonRpc("jsonrpc must be 2.0"))
    );
    assert_eq!(
        parse_jsonrpc_text(r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#).err(),
        Some(ProtoError::InvalidJsonRpc("invalid id"))
    );
    assert_eq!(
        parse_jsonrpc_text(r#"{"jsonrpc":"2.0","id":1,"method":"ping","result":1}"#).err(),
        Some(ProtoError::InvalidJsonRpc(
            "call frame must not have result/error"
        ))
    );
    assert_eq!(
        parse_jsonrpc_text(
            r#"{"jsonrpc":"2.0","id":1,"result":1,"error":{"code":-1,"message":"x"}}"#
        )
        .err(),
        Some(ProtoError::InvalidJsonRpc(
            "exactly one of result/error required"
        ))
    );
    assert_eq!(
        parse_jsonrpc_text(r#"{"jsonrpc":"2.0","id":1,"method":"ping","extra":1}"#).err(),
        Some(ProtoError::JsonUnexpectedKey)
    );
    assert_eq!(
        parse_jsonrpc_batch("[]").err(),
        Some(ProtoError::InvalidJsonRpc("invalid batch size"))
    );
    let batch = expect_ok(
        parse_jsonrpc_batch(
            r#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"}]"#,
        ),
        "valid batch",
    );
    assert_eq!(batch.len(), 2);
    let mut too_many = String::from("[");
    for i in 0..=MAX_RPC_BATCH_FRAMES {
        if i > 0 {
            too_many.push(',');
        }
        too_many.push_str(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#);
    }
    too_many.push(']');
    assert_eq!(
        parse_jsonrpc_batch(&too_many).err(),
        Some(ProtoError::InvalidJsonRpc("invalid batch size"))
    );
    // Protocol error mapping is deterministic.
    let err = ProtoError::JsonDuplicateKey;
    assert_eq!(err.json_rpc_code(), RPC_ERR_PARSE);
    let frame = JsonRpcFrame::error_from_proto(JsonRpcId::Number(1), &err);
    assert!(matches!(frame, JsonRpcFrame::Error { error, .. } if error.code == RPC_ERR_PARSE));
}

#[test]
fn mcp_params_capabilities_and_allowlists() {
    assert_eq!(negotiate_protocol_version("2026-07-28"), Ok("2026-07-28"));
    assert_eq!(negotiate_protocol_version("2025-11-25"), Ok("2025-11-25"));
    assert_eq!(
        negotiate_protocol_version("2024-01-01").err(),
        Some(ProtoError::UnsupportedProtocolVersion)
    );
    let init = expect_ok(
        parse_json_strict(
            r#"{"protocolVersion":"2026-07-28","capabilities":{"elicitation":{}},"clientInfo":{"name":"agent","version":"1.0"}}"#,
        ),
        "init json",
    );
    let params = expect_ok(parse_initialize_params(Some(&init)), "init params");
    assert_eq!(params.protocol_version, "2026-07-28");
    assert!(params.capabilities.elicitation);
    let no_caps = expect_ok(
        parse_json_strict(
            r#"{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"agent","version":"1.0"}}"#,
        ),
        "no caps json",
    );
    let params = expect_ok(parse_initialize_params(Some(&no_caps)), "no caps");
    assert!(!params.capabilities.elicitation);
    let bad_caps = expect_ok(
        parse_json_strict(
            r#"{"protocolVersion":"2026-07-28","capabilities":{"elicitation":true},"clientInfo":{"name":"a","version":"1"}}"#,
        ),
        "bad caps json",
    );
    assert!(parse_initialize_params(Some(&bad_caps)).is_err());

    let long_cursor = JsonValue::object(vec![(
        "cursor",
        JsonValue::string("c".repeat(MAX_CURSOR_BYTES + 1)),
    )]);
    assert_eq!(
        parse_tools_list_params(Some(&long_cursor)).err(),
        Some(ProtoError::InvalidCursor)
    );
    let call = expect_ok(
        parse_json_strict(
            r#"{"name":"vfs.clean","arguments":{"target":"kern.vfs://workspace/a"}}"#,
        ),
        "call json",
    );
    let parsed_call = expect_ok(parse_tool_call_params(Some(&call)), "call params");
    assert_eq!(parsed_call.name, "vfs.clean");
    let bad_call = expect_ok(
        parse_json_strict(r#"{"name":"bad name!","arguments":{}}"#),
        "bad call json",
    );
    assert!(parse_tool_call_params(Some(&bad_call)).is_err());

    for level in LOG_LEVELS {
        let v = JsonValue::object(vec![("level", JsonValue::string(level))]);
        assert_eq!(expect_ok(parse_log_level(Some(&v)), "level"), level);
    }
    let bad_level = JsonValue::object(vec![("level", JsonValue::string("trace"))]);
    assert!(parse_log_level(Some(&bad_level)).is_err());

    let cancel_num = expect_ok(parse_json_strict(r#"{"requestId":42}"#), "cancel num");
    assert_eq!(
        expect_ok(
            parse_cancelled_params(Some(&cancel_num)),
            "cancel num parse"
        )
        .request_id,
        CancelId::Number(42)
    );
    let cancel_str = expect_ok(
        parse_json_strict(r#"{"requestId":"req-1","reason":"user"}"#),
        "cancel str",
    );
    assert_eq!(
        expect_ok(
            parse_cancelled_params(Some(&cancel_str)),
            "cancel str parse"
        )
        .request_id,
        CancelId::String("req-1".to_owned())
    );
    let read = expect_ok(
        parse_json_strict(r#"{"uri":"kern.vfs://workspace/a.log"}"#),
        "read json",
    );
    let read_params = expect_ok(parse_resource_read_params(Some(&read)), "read params");
    assert_eq!(
        read_params.canonical_uri.as_str(),
        "kern.vfs://workspace/a.log"
    );
    let traversal = expect_ok(
        parse_json_strict(r#"{"uri":"kern.vfs://workspace/../secret"}"#),
        "traversal json",
    );
    assert!(parse_resource_read_params(Some(&traversal)).is_err());
}

#[test]
fn payload_and_tlv_roundtrip_is_canonical() {
    let tlv = expect_ok(
        encode_tlv_items(&[(1u16, &[0xAA][..]), (3u16, &[1, 2, 3][..])]),
        "encode tlv",
    );
    assert_eq!(expect_ok(decode_tlv_items(&tlv), "decode tlv").len(), 2);
    assert!(encode_tlv_items(&[(3u16, &[1][..]), (1u16, &[2][..])]).is_err());
    let payload_json = expect_ok(
        parse_json_strict(&format!(
            r#"{{"uri":"kern.vfs://workspace/a.log","preEtagHash":7,"idempotencyKey":9,"argsTlvHex":"{}"}}"#,
            hex_encode(&tlv)
        )),
        "payload json",
    );
    let bin = expect_ok(action_payload_from_json(&payload_json), "payload encode");
    let back = expect_ok(action_payload_to_json(&bin), "payload decode");
    assert_eq!(
        back.get("uri").and_then(JsonValue::as_str),
        Some("kern.vfs://workspace/a.log")
    );
    assert_eq!(
        back.get("argsTlvHex").and_then(JsonValue::as_str),
        Some(hex_encode(&tlv).as_str())
    );
    let bad = expect_ok(
        parse_json_strict(
            r#"{"uri":"kern.vfs://workspace/a","preEtagHash":0,"idempotencyKey":0,"argsTlvHex":"010001"}"#,
        ),
        "bad payload json",
    );
    assert!(action_payload_from_json(&bad).is_err());
}

#[test]
fn policy_json_strict_conversion_rejects_unsafe_configs() {
    let good = expect_ok(
        parse_json_strict(&policy_json(true, false)),
        "policy json parse",
    );
    let desc = expect_ok(static_policy_from_json(&good), "policy convert");
    assert_eq!(desc.deny_agent_subprocesses, 1);
    assert_eq!(desc.ceilings[0].kind, SVC_PRINCIPAL_AI_AGENT);
    let roundtrip = expect_ok(static_policy_to_json(&desc), "policy to json");
    let reparsed = expect_ok(static_policy_from_json(&roundtrip), "policy reparsed");
    assert_eq!(desc.policy_sha256, reparsed.policy_sha256);

    let bad_pty = expect_ok(
        parse_json_strict(&policy_json(false, false)),
        "bad pty json",
    );
    assert_eq!(
        static_policy_from_json(&bad_pty).err(),
        Some(ProtoError::PolicyReject(KernelErrorCode::InvalidPolicy))
    );
    let bad_sub = expect_ok(
        parse_json_strict(&policy_json(true, true)),
        "bad subprocess json",
    );
    assert_eq!(
        static_policy_from_json(&bad_sub).err(),
        Some(ProtoError::PolicyReject(KernelErrorCode::PermissionDenied))
    );
    let mut unknown = good;
    if let JsonValue::Object(pairs) = &mut unknown {
        pairs.push(("extraKey".to_owned(), JsonValue::Bool(true)));
    }
    assert_eq!(
        static_policy_from_json(&unknown).err(),
        Some(ProtoError::JsonUnexpectedKey)
    );
}

#[test]
fn approval_messages_roundtrip_and_reject_weak_nonce() {
    let request = ApprovalRequestV2 {
        approval_id: 1,
        session_badge: 42,
        domain_id: 1,
        manifest_id: 48,
        tool_name: "vfs.clean".to_owned(),
        target_uri: "kern.vfs://workspace/a.log".to_owned(),
        principal_id_hash: [1; 32],
        args_sha256: [2; 32],
        uri_sha256: [3; 32],
        policy_epoch: 1,
        budget_ctx_id: 1,
        budget_ctx_gen: 1,
        issued_tick: 1_000,
        expires_tick: 1_010,
        nonce: [
            0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 1, 2, 3, 4, 5, 6, 7, 8,
        ],
    };
    let text = expect_ok(request.to_json_string(), "approval request serialize");
    let parsed = expect_ok(
        ApprovalRequestV2::from_json_str(&text),
        "approval request parse",
    );
    assert_eq!(parsed, request);

    let mut weak = request;
    weak.nonce = [0; 16];
    assert!(weak.validate().is_err());
    let decision = ApprovalDecisionV2 {
        approval_id: 1,
        decision: ApprovalDecisionKind::Approve,
        decision_tick: 1_005,
        approver_badge: 777,
    };
    let dtext = expect_ok(decision.to_json_string(), "decision serialize");
    let dparsed = expect_ok(ApprovalDecisionV2::from_json_str(&dtext), "decision parse");
    assert_eq!(dparsed, decision);
    assert!(ApprovalDecisionV2::from_json_str(r#"{"schemaVersion":2,"approvalId":1,"decision":"maybe","decisionTick":1,"approverBadge":2}"#).is_err());
}

#[test]
fn bus_frame_roundtrip_and_crc_tamper_detection() {
    let meta = McpBusRequestMeta {
        opcode: 0x0030,
        flags: 0,
        schema_id: 0,
        domain_id: 1,
        session_badge: 42,
        request_id: 100,
        policy_epoch: 1,
        budget_epoch: 0,
    };
    let frame = expect_ok(
        encode_mcp_bus_request(&meta, &[1, 2, 3], &[]),
        "encode bus request",
    );
    assert_eq!(frame.len(), 64 + 3);
    let mut hdr_buf = [0u8; 64];
    hdr_buf.copy_from_slice(&frame[..64]);
    let hdr = os_abi::bus_frame::BusFrameHeaderV2::from_le_bytes(&hdr_buf);
    assert!(hdr.validate_header().is_ok());
    assert!(hdr.validate_frame(&frame).is_ok());

    // Construct a valid reply frame and verify decode + payload CRC tamper rejection.
    let payload = [9u8, 8, 7, 6];
    let mut rh = BusReplyHeaderV2 {
        magic: ABI_BUS_REPLY_MAGIC,
        abi_version: ABI_VERSION,
        status_code: 0,
        flags: 0,
        schema_id: 0,
        domain_id: 1,
        cap_slots_count: 0,
        request_id: 100,
        policy_epoch: 1,
        receipt_seq: 1,
        payload_len: payload.len() as u32,
        reserved0: 0,
        reserved1: 0,
        payload_crc32c: crc32c_abi(&payload),
        audit_chain_prefix: 0,
        header_crc32c: 0,
        reserved2: 0,
    };
    let base = rh.to_le_bytes();
    rh.header_crc32c = crc32c_abi(&base[..56]);
    let mut reply = Vec::new();
    reply.extend_from_slice(&rh.to_le_bytes());
    reply.extend_from_slice(&payload);
    let decoded = expect_ok(decode_mcp_bus_reply(&reply), "decode reply");
    assert!(decoded.is_ok());
    assert_eq!(decoded.payload, payload);
    // Tampered payload -> InvalidCrc transport error.
    reply[64] ^= 0xFF;
    assert_eq!(
        decode_mcp_bus_reply(&reply).err(),
        Some(ProtoError::Transport(KernelErrorCode::InvalidCrc))
    );
}

#[test]
fn bus_request_with_caps_crc_and_reply_correlation_and_512b_bounds() {
    use os_abi::Ring0ClientPort;
    use os_abi::bus_frame::BusFrameHeaderV2;
    use os_abi::bus_reply::CapTransferDescV2;
    use os_abi::constants::{KERN_CAP_FLAG_LIVE, KERN_CAP_RIGHT_READ, KERN_OBJ_DEVICE};
    use os_wire_proto::invoke_mcp_bus;

    // 1. encode_mcp_bus_request with non-empty caps MUST hash `payload || caps` so Ring 0 passes!
    let mut cap = CapTransferDescV2 {
        src_cspace_slot: 1,
        src_generation: 1,
        dst_cspace_slot: 1,
        rights_mask: KERN_CAP_RIGHT_READ,
        badge: 42,
        object_kind: KERN_OBJ_DEVICE,
        flags: KERN_CAP_FLAG_LIVE,
        transfer_crc32c: 0,
    };
    cap = CapTransferDescV2::from_le_bytes(&cap.to_le_bytes());
    let meta = McpBusRequestMeta {
        opcode: 0x0030,
        flags: 0,
        schema_id: 0,
        domain_id: 2,
        session_badge: 42,
        request_id: 777,
        policy_epoch: 1,
        budget_epoch: 0,
    };
    let frame = expect_ok(
        encode_mcp_bus_request(&meta, &[1, 2, 3, 4], &[cap]),
        "encode with cap",
    );
    assert_eq!(frame.len(), 64 + 4 + 32);
    assert!(BusFrameHeaderV2::parse_and_validate_frame(&frame).is_ok());

    struct ScriptedPort {
        reply_domain_id: u16,
        reply_request_id: u64,
        reply_payload_len: usize,
    }
    impl Ring0ClientPort for ScriptedPort {
        fn invoke(&mut self, _req: &[u8], out: &mut [u8]) -> Result<usize, KernelErrorCode> {
            let total = 64 + self.reply_payload_len;
            if out.len() < total {
                return Err(KernelErrorCode::BufferTooSmall);
            }
            let payload = vec![0x5Au8; self.reply_payload_len];
            let rh = BusReplyHeaderV2 {
                magic: ABI_BUS_REPLY_MAGIC,
                abi_version: ABI_VERSION,
                status_code: 0,
                flags: 0,
                schema_id: 0,
                domain_id: self.reply_domain_id,
                cap_slots_count: 0,
                request_id: self.reply_request_id,
                policy_epoch: 1,
                receipt_seq: 9,
                payload_len: self.reply_payload_len as u32,
                reserved0: 0,
                reserved1: 0,
                payload_crc32c: crc32c_abi(&payload),
                audit_chain_prefix: 0,
                header_crc32c: 0,
                reserved2: 0,
            };
            out[..64].copy_from_slice(&rh.to_le_bytes());
            out[64..total].copy_from_slice(&payload);
            Ok(total)
        }
        fn poll_event(&mut self, _out: &mut [u8]) -> Result<Option<usize>, KernelErrorCode> {
            Ok(None)
        }
    }

    // 2. Reply buffers support full ABI payload upper bound (up to ABI_MAX_BUS_PAYLOAD_BYTES).
    let max_payload = os_abi::constants::ABI_MAX_BUS_PAYLOAD_BYTES;
    let mut exact_max = ScriptedPort {
        reply_domain_id: 2,
        reply_request_id: 777,
        reply_payload_len: max_payload,
    };
    let ok = expect_ok(
        invoke_mcp_bus(&mut exact_max, &frame),
        "max ABI payload bound",
    );
    assert_eq!(ok.payload.len(), max_payload);

    // 3. Exceeding ABI_MAX_BUS_PAYLOAD_BYTES fails closed with InvalidLength.
    let mut over_max = ScriptedPort {
        reply_domain_id: 2,
        reply_request_id: 777,
        reply_payload_len: max_payload + 1,
    };
    assert_eq!(
        invoke_mcp_bus(&mut over_max, &frame).err(),
        Some(ProtoError::Transport(KernelErrorCode::InvalidLength))
    );

    // 4. Mismatched request_id or domain_id fails closed with IdentityMismatch!
    let mut bad_req_id = ScriptedPort {
        reply_domain_id: 2,
        reply_request_id: 778,
        reply_payload_len: 4,
    };
    assert_eq!(
        invoke_mcp_bus(&mut bad_req_id, &frame).err(),
        Some(ProtoError::Transport(KernelErrorCode::IdentityMismatch))
    );
    let mut bad_dom_id = ScriptedPort {
        reply_domain_id: 3,
        reply_request_id: 777,
        reply_payload_len: 4,
    };
    assert_eq!(
        invoke_mcp_bus(&mut bad_dom_id, &frame).err(),
        Some(ProtoError::Transport(KernelErrorCode::IdentityMismatch))
    );
}
