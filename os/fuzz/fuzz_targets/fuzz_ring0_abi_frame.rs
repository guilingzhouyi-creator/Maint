#![no_main]

use libfuzzer_sys::fuzz_target;
use os_abi::boot_handoff::{validate_acpi_rsdp_v2, validate_acpi_sdt_table};
use os_abi::bus_frame::BusFrameHeader;
use os_abi::bus_payload::{
    ActionPayloadView, ElicitationRespondPayload, ResourceReadPayloadView, parse_dispatch_tlv_meta,
    validate_args_tlv,
};
use os_abi::bus_reply::BusReplyHeader;
use os_abi::uri::CanonicalUri;

fuzz_target!(|data: &[u8]| {
    // 1. Canonical TLV validator & single-pass dispatch metadata extraction.
    let _ = validate_args_tlv(data);
    let _ = parse_dispatch_tlv_meta(data);

    // 2. Zero-copy structured action/resource/elicitation payload parsers.
    let _ = ActionPayloadView::parse(data);
    let _ = ResourceReadPayloadView::parse(data);
    let _ = ElicitationRespondPayload::parse(data);

    // 3. ACPI RSDP/SDT checksum & bounds validators.
    let _ = validate_acpi_rsdp_v2(data);
    let _ = validate_acpi_sdt_table(data, b"DMAR");
    let _ = validate_acpi_sdt_table(data, b"MADT");

    // 4. Fixed-width ABI frame headers (64 B bus request, 64 B reply).
    if let Ok(req_arr) = <[u8; 64]>::try_from(data.get(..64).unwrap_or(&[])) {
        let hdr = BusFrameHeader::from_le_bytes(&req_arr);
        let _ = hdr.validate_frame(data);
    }
    if let Ok(rep_arr) = <[u8; 64]>::try_from(data.get(..64).unwrap_or(&[])) {
        let hdr = BusReplyHeader::from_le_bytes(&rep_arr);
        let _ = hdr.validate();
    }

    // 5. Canonical URI parser.
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = CanonicalUri::from_raw(text);
    }
});
