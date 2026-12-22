#![no_main]

use libfuzzer_sys::fuzz_target;
use os_wire_proto::{
    ApprovalDecision, ApprovalRequest, action_payload_from_json, parse_json_bytes_strict,
    parse_json_strict, parse_jsonrpc_text, static_policy_from_json, to_json_string_strict,
};

fuzz_target!(|data: &[u8]| {
    let _ = parse_json_bytes_strict(data);
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = parse_json_strict(text);
    let _ = parse_jsonrpc_text(text);
    let _ = ApprovalRequest::from_json_str(text);
    let _ = ApprovalDecision::from_json_str(text);
    if let Ok(value) = parse_json_strict(text) {
        let _ = static_policy_from_json(&value);
        let _ = action_payload_from_json(&value);
        if let Ok(roundtrip) = to_json_string_strict(&value) {
            let _ = parse_json_strict(&roundtrip);
        }
    }
});
