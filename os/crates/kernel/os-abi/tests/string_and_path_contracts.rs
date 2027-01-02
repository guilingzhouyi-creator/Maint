//! Layer 0 contracts for strict UTF-8, forbidden control/Bidi screening, `BoundedStrWriter`,
//! single-component entry names, `MountTargetPath`, `VolumeAlias`, `TextRef`, `FixedStringPool`,
//! `NameBucketIndex128::try_insert`, and `StorageDirEntry::try_*`.

use os_abi::error::KernelErrorCode;
use os_abi::name_index::{NAME_BUCKET_EMPTY, NameBucketIndex128};
use os_abi::path_name::{
    ENTRY_NAME_MAX_BYTES, MOUNT_TARGET_PATH_MAX_BYTES, MountTargetPath, VOLUME_ALIAS_MAX_BYTES,
    VolumeAlias, validate_entry_name_strict,
};
use os_abi::storage_fs_abi::{StorageDirEntry, StorageEntryKind};
use os_abi::text_ref::{FixedStringPool, GenStringHandle, TextRef};
use os_abi::utf8::{
    BoundedStrWriter, contains_forbidden_control_or_bidi, sanitize_display_utf8,
    try_copy_fixed_utf8, try_str_from_fixed,
};

#[test]
fn strict_fixed_utf8_boundaries_and_invalid_sequences() {
    // 0/1/4/8/11/12/13/24/43 byte boundaries copy losslessly.
    for len in [0usize, 1, 4, 8, 11, 12, 13, 24, 43] {
        let mut src = [b'a'; 48];
        let s = core::str::from_utf8(&src[..len]).unwrap_or("");
        let (buf, out_len) = try_copy_fixed_utf8::<43>(s).unwrap_or(([0u8; 43], 0));
        assert_eq!(usize::from(out_len), len);
        assert_eq!(try_str_from_fixed(&buf, usize::from(out_len)), Ok(s));
        src[0] = b'b';
        assert_ne!(src[0], b'a');
    }

    // 44 bytes fails closed instead of silently truncating.
    let over = "a".repeat(44);
    assert_eq!(
        try_copy_fixed_utf8::<43>(&over),
        Err(KernelErrorCode::InvalidLength)
    );

    // Out-of-bounds length and invalid UTF-8 never collapse into "".
    let mut bad = [0u8; 16];
    bad[0] = 0xE4;
    bad[1] = 0xB8;
    assert_eq!(
        try_str_from_fixed(&bad, 2),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        try_str_from_fixed(&bad, 17),
        Err(KernelErrorCode::InvalidLength)
    );

    // Multi-byte UTF-8 exact byte length (A=1, 中=3, 😀=4 -> 8 B total).
    let mixed = "A\u{4E2D}\u{1F600}";
    assert_eq!(mixed.len(), 8);
    let (mbuf, mlen) = try_copy_fixed_utf8::<8>(mixed).unwrap_or(([0u8; 8], 0));
    assert_eq!(mlen, 8);
    assert_eq!(try_str_from_fixed(&mbuf, usize::from(mlen)), Ok(mixed));
    assert_eq!(
        try_copy_fixed_utf8::<7>(mixed),
        Err(KernelErrorCode::InvalidLength)
    );

    // Pure-byte RFC 3629 UTF-8 validator matches core::str::from_utf8 on all boundary classes.
    for sample in [
        &b""[..],
        b"ascii",
        mixed.as_bytes(),
        &[0xC0, 0xAF],             // overlong 2-byte
        &[0xE0, 0x9F, 0x80],       // overlong 3-byte
        &[0xED, 0xA0, 0x80],       // UTF-16 high surrogate U+D800
        &[0xF0, 0x8F, 0xBF, 0xBF], // overlong 4-byte
        &[0xF4, 0x90, 0x80, 0x80], // > U+10FFFF
        &[0xF4, 0x8F, 0xBF, 0xBF], // valid U+10FFFF
        &[0xE4, 0xB8],             // truncated 3-byte
    ] {
        assert_eq!(
            os_abi::utf8::is_valid_utf8_bytes(sample),
            core::str::from_utf8(sample).is_ok()
        );
    }
}

#[test]
fn control_bidi_screen_and_display_sanitization() {
    assert!(!contains_forbidden_control_or_bidi(
        "hello-世界-😀".as_bytes()
    ));
    // C0 (NUL, LF, ESC), DEL, C1 CSI (U+009B), ALM (U+061C), LRM/RLM, Bidi RLO (U+202E), LRI (U+2066).
    for sample in [
        "a\0b",
        "a\nb",
        "a\x1b[31m",
        "a\x7fb",
        "a\u{009B}31m",
        "a\u{061C}b",
        "a\u{200E}b",
        "a\u{200F}b",
        "spoof\u{202E}txt",
        "iso\u{2066}x\u{2069}",
    ] {
        assert!(
            contains_forbidden_control_or_bidi(sample.as_bytes()),
            "expected forbidden screen match for {:?}",
            sample
        );
    }

    // Display sanitizer replaces controls/Bidi with '?' and flags alteration/truncation.
    let mut out = [0u8; 16];
    let (n, altered) = sanitize_display_utf8("ab\x1b\u{202E}cd", &mut out);
    assert!(altered);
    assert_eq!(core::str::from_utf8(&out[..n]), Ok("ab??cd"));

    // Clean string fitting in buffer reports altered == false.
    let (n2, altered2) = sanitize_display_utf8("ok-\u{4E2D}", &mut out);
    assert!(!altered2);
    assert_eq!(core::str::from_utf8(&out[..n2]), Ok("ok-\u{4E2D}"));

    // Truncation splits cleanly on char boundary and reports altered == true.
    let mut tiny = [0u8; 4];
    let (n3, altered3) = sanitize_display_utf8("A\u{1F600}", &mut tiny);
    assert!(altered3);
    assert_eq!(core::str::from_utf8(&tiny[..n3]), Ok("A"));
}

#[test]
fn bounded_str_writer_exact_vs_display() {
    let mut buf = [0u8; 32];
    let mut w = BoundedStrWriter::new(&mut buf);
    w.push_str("id=")
        .push_u64(42)
        .push_str(" h=")
        .push_hex32(0x12AB_34CD);
    assert!(!w.is_overflowed());
    assert_eq!(w.finish_exact(), Ok("id=42 h=12AB34CD"));

    // Authoritative exact writer fails closed on any overflow.
    let mut small = [0u8; 6];
    let mut w2 = BoundedStrWriter::new(&mut small);
    w2.push_str("abc").push_str("\u{1F600}");
    assert!(w2.is_overflowed());
    assert_eq!(w2.finish_exact(), Err(KernelErrorCode::BufferTooSmall));

    // Display writer exposes valid char-boundary prefix plus explicit overflow flag.
    let mut small2 = [0u8; 6];
    let mut w3 = BoundedStrWriter::new(&mut small2);
    w3.push_display_sanitized("A\x1b").push_str("\u{1F600}Z");
    let (text, truncated) = w3.finish_display();
    assert!(truncated);
    assert_eq!(text, "A?\u{1F600}");
}

#[test]
fn entry_name_mount_target_and_volume_alias_contracts() {
    // Entry name boundaries: 1..=43 B valid; 0 B -> InvalidField; 44 B -> InvalidLength.
    assert_eq!(
        validate_entry_name_strict(""),
        Err(KernelErrorCode::InvalidField)
    );
    let exact43 = "x".repeat(ENTRY_NAME_MAX_BYTES);
    assert_eq!(validate_entry_name_strict(&exact43), Ok(()));
    let over44 = "x".repeat(ENTRY_NAME_MAX_BYTES + 1);
    assert_eq!(
        validate_entry_name_strict(&over44),
        Err(KernelErrorCode::InvalidLength)
    );
    // 14 CJK chars = 42 B (valid), 15 CJK chars = 45 B (InvalidLength).
    let cjk14 = "\u{4E2D}".repeat(14);
    let cjk15 = "\u{4E2D}".repeat(15);
    assert_eq!(cjk14.len(), 42);
    assert_eq!(validate_entry_name_strict(&cjk14), Ok(()));
    assert_eq!(
        validate_entry_name_strict(&cjk15),
        Err(KernelErrorCode::InvalidLength)
    );
    // Forbidden syntax, separators, C0/C1/DEL, and Bidi overrides.
    for bad in [
        ".",
        "..",
        "a/b",
        "a\\b",
        "a:b",
        "a\0b",
        "a\x1bb",
        "a\u{009B}b",
        "safe\u{202E}exe",
    ] {
        assert_eq!(
            validate_entry_name_strict(bad),
            Err(KernelErrorCode::InvalidUri),
            "expected InvalidUri for {:?}",
            bad
        );
    }

    // MountTargetPath valid examples including exact 48 B.
    let p_work = MountTargetPath::parse_strict("/work").unwrap_or(MountTargetPath::ZERO);
    assert_eq!(p_work.as_str(), "/work");
    assert!(p_work.candidate_hash_u64() >= 1);
    let p_nested =
        MountTargetPath::parse_strict("/mnt/data/vol-\u{4E2D}").unwrap_or(MountTargetPath::ZERO);
    assert_eq!(p_nested.as_str(), "/mnt/data/vol-\u{4E2D}");
    let exact48 = format!("/abc/{}", "b".repeat(ENTRY_NAME_MAX_BYTES));
    assert_eq!(exact48.len(), MOUNT_TARGET_PATH_MAX_BYTES);
    assert!(MountTargetPath::parse_strict(&exact48).is_ok());
    // A single segment exceeding ENTRY_NAME_MAX_BYTES (43 B) is rejected even within 48 B total.
    let seg_over44 = format!("/a/{}", "b".repeat(ENTRY_NAME_MAX_BYTES + 1));
    assert_eq!(seg_over44.len(), 47);
    assert_eq!(
        MountTargetPath::parse_strict(&seg_over44),
        Err(KernelErrorCode::InvalidLength)
    );
    let over49 = format!("/abcd/{}", "b".repeat(ENTRY_NAME_MAX_BYTES));
    assert_eq!(over49.len(), 49);
    assert_eq!(
        MountTargetPath::parse_strict(&over49),
        Err(KernelErrorCode::InvalidLength)
    );
    // MountTargetPath negative vectors.
    assert_eq!(
        MountTargetPath::parse_strict(""),
        Err(KernelErrorCode::InvalidField)
    );
    for bad_path in [
        "/",
        "work",
        "/work/",
        "//work",
        "/a//b",
        "/.",
        "/..",
        "/a/../b",
        "/a/./b",
        "/a\\b",
        "/a:b",
        "/a\u{202E}b",
        "/work ",
    ] {
        // Note: "/work " is NOT trimmed; wait - spaces inside a segment are allowed by entry name,
        // so test trailing slash/control/dot strictly below.
        if bad_path == "/work " {
            let parsed = MountTargetPath::parse_strict(bad_path).unwrap_or(MountTargetPath::ZERO);
            assert_eq!(parsed.as_str(), "/work ");
            assert_ne!(parsed.as_bytes(), p_work.as_bytes());
        } else {
            assert_eq!(
                MountTargetPath::parse_strict(bad_path),
                Err(KernelErrorCode::InvalidUri),
                "expected InvalidUri for {:?}",
                bad_path
            );
        }
    }

    // VolumeAlias boundaries: 1..=24 B, no whitespace/slashes/controls.
    assert_eq!(
        VolumeAlias::parse_strict(""),
        Err(KernelErrorCode::InvalidField)
    );
    let alias24 = "v".repeat(VOLUME_ALIAS_MAX_BYTES);
    assert!(VolumeAlias::parse_strict(&alias24).is_ok());
    let alias25 = "v".repeat(VOLUME_ALIAS_MAX_BYTES + 1);
    assert_eq!(
        VolumeAlias::parse_strict(&alias25),
        Err(KernelErrorCode::InvalidLength)
    );
    for bad_alias in ["bad alias", "a/b", "..", "v\x1b", "v\u{202E}"] {
        assert_eq!(
            VolumeAlias::parse_strict(bad_alias),
            Err(KernelErrorCode::InvalidUri)
        );
    }
}

#[test]
fn text_ref_zero_length_non_exemption_and_overflow_checks() {
    let region = b"prefix-111111\xFF";
    let ok_ref = TextRef {
        region_id: 7,
        generation: 3,
        offset: 0,
        length: 13,
    };
    assert_eq!(ok_ref.validate_in_region(7, 3, region), Ok("prefix-111111"));

    // Invalid UTF-8 tail rejected on text validation, allowed on raw bytes validation.
    let bad_utf8 = TextRef {
        region_id: 7,
        generation: 3,
        offset: 13,
        length: 1,
    };
    assert_eq!(
        bad_utf8.validate_in_region(7, 3, region),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        bad_utf8.validate_bytes_in_region(7, 3, region),
        Ok(&b"\xFF"[..])
    );

    // Zero-length does NOT exempt region_id or generation verification!
    let zero_ref = TextRef {
        region_id: 7,
        generation: 3,
        offset: 0,
        length: 0,
    };
    assert_eq!(zero_ref.validate_in_region(7, 3, region), Ok(""));
    assert_eq!(
        zero_ref.validate_in_region(8, 3, region),
        Err(KernelErrorCode::OwnerMismatch)
    );
    assert_eq!(
        zero_ref.validate_in_region(7, 4, region),
        Err(KernelErrorCode::InvalidGeneration)
    );
    assert_eq!(
        zero_ref.validate_in_region(0, 3, region),
        Err(KernelErrorCode::OwnerMismatch)
    );

    // u32::MAX addition overflow fails closed with Overrun.
    let wrap = TextRef {
        region_id: 7,
        generation: 3,
        offset: u32::MAX,
        length: 2,
    };
    assert_eq!(
        wrap.validate_in_region(7, 3, region),
        Err(KernelErrorCode::Overrun)
    );
}

#[test]
fn fixed_string_pool_dedup_cross_pool_anti_aba_and_retirement() {
    let mut pool_a: FixedStringPool<64, 4> = FixedStringPool::ZERO;
    assert_eq!(pool_a.intern("x"), Err(KernelErrorCode::NotInitialized));
    assert_eq!(pool_a.init_zeroed(0), Err(KernelErrorCode::InvalidField));
    assert_eq!(pool_a.init_zeroed(10), Ok(()));

    let mut pool_b: FixedStringPool<64, 4> = FixedStringPool::ZERO;
    assert_eq!(pool_b.init_zeroed(11), Ok(()));

    // Exact-byte deduplication reuses same offset and consumes zero extra bytes.
    let h1 = pool_a
        .intern("prefix-111111")
        .unwrap_or(GenStringHandle::ZERO);
    let h1_dup = pool_a
        .intern("prefix-111111")
        .unwrap_or(GenStringHandle::ZERO);
    assert_eq!(h1, h1_dup);
    assert_eq!(pool_a.used_bytes(), 13);
    assert_eq!(pool_a.entry_count(), 1);
    assert_eq!(pool_a.get(h1), Ok("prefix-111111"));

    // Cross-pool handle with identical offset/length is rejected with OwnerMismatch.
    let hb = pool_b
        .intern("prefix-111111")
        .unwrap_or(GenStringHandle::ZERO);
    assert_eq!(hb.offset, h1.offset);
    assert_eq!(hb.len, h1.len);
    assert_eq!(pool_b.get(h1), Err(KernelErrorCode::OwnerMismatch));
    assert_eq!(pool_a.get(hb), Err(KernelErrorCode::OwnerMismatch));

    // Offset-reuse ABA reproduction from STRING_STORAGE.md: clear() -> re-intern same len/prefix.
    pool_a.clear();
    assert_eq!(pool_a.generation(), 2);
    assert_eq!(pool_a.get(h1), Err(KernelErrorCode::InvalidGeneration));
    let h2 = pool_a
        .intern("prefix-222222")
        .unwrap_or(GenStringHandle::ZERO);
    assert_eq!(h2.offset, h1.offset);
    assert_eq!(h2.len, h1.len);
    assert_eq!(pool_a.get(h1), Err(KernelErrorCode::InvalidGeneration));
    assert_eq!(pool_a.get(h2), Ok("prefix-222222"));

    // Generation exhaustion retires pool permanently without wrap-around.
    assert_eq!(pool_a.init_with_generation(10, u16::MAX), Ok(()));
    let h_last = pool_a.intern("final").unwrap_or(GenStringHandle::ZERO);
    assert_eq!(pool_a.get(h_last), Ok("final"));
    pool_a.clear();
    assert!(pool_a.is_retired());
    assert_eq!(pool_a.get(h_last), Err(KernelErrorCode::CapRetired));
    assert_eq!(pool_a.intern("new"), Err(KernelErrorCode::CapRetired));

    // Negative security test: cross-entry slice forgery ("ab" + "cd" -> forged "bc") MUST fail!
    let mut pool_f: FixedStringPool<64, 4> = FixedStringPool::ZERO;
    assert_eq!(pool_f.init_zeroed(42), Ok(()));
    let hab = pool_f.intern("ab").unwrap_or(GenStringHandle::ZERO);
    let hcd = pool_f.intern("cd").unwrap_or(GenStringHandle::ZERO);
    assert_eq!(pool_f.get(hab), Ok("ab"));
    assert_eq!(pool_f.get(hcd), Ok("cd"));
    let tab = pool_f.to_text_ref(hab).unwrap_or(TextRef::ZERO);
    assert_eq!(pool_f.resolve_text_ref(tab), Ok("ab"));
    let forged_handle = GenStringHandle {
        pool_id: hab.pool_id,
        generation: hab.generation,
        offset: 1,
        len: 2,
    };
    assert_eq!(
        pool_f.get(forged_handle),
        Err(KernelErrorCode::InvalidField)
    );
    let forged_ref = TextRef {
        region_id: tab.region_id,
        generation: tab.generation,
        offset: 1,
        length: 2,
    };
    assert_eq!(
        pool_f.resolve_text_ref(forged_ref),
        Err(KernelErrorCode::InvalidField)
    );
}

#[test]
fn name_bucket_index_try_insert_and_storage_dir_entry_strict_apis() {
    let mut idx = NameBucketIndex128::new();
    assert_eq!(idx.try_insert(0, b""), Err(KernelErrorCode::InvalidField));
    assert_eq!(
        idx.try_insert(usize::from(NAME_BUCKET_EMPTY), b"x"),
        Err(KernelErrorCode::InvalidField)
    );
    // Fill all 128 buckets under distinct slots sharing the same key -> 129th fails QuotaExceeded.
    for slot in 0..128usize {
        assert_eq!(idx.try_insert(slot, b"collide"), Ok(()));
    }
    // Re-inserting an existing slot is idempotent.
    assert_eq!(idx.try_insert(0, b"collide"), Ok(()));
    // 129th distinct slot returns QuotaExceeded instead of silently dropping!
    assert_eq!(
        idx.try_insert(128, b"collide"),
        Err(KernelErrorCode::QuotaExceeded)
    );

    // StorageDirEntry strict getters & setters.
    let mut entry = StorageDirEntry::ZERO;
    entry.entry_kind = 99;
    assert_eq!(entry.try_kind(), Err(KernelErrorCode::InvalidObjectKind));
    entry.entry_kind = StorageEntryKind::Object as u8;
    assert_eq!(entry.try_kind(), Ok(StorageEntryKind::Object));

    let name43 = "n".repeat(43);
    assert_eq!(entry.try_set_name(&name43), Ok(()));
    assert_eq!(entry.try_name_str(), Ok(name43.as_str()));
    assert_eq!(
        entry.try_set_name(&"n".repeat(44)),
        Err(KernelErrorCode::InvalidLength)
    );
    assert_eq!(
        entry.try_set_name("bad\u{202E}name"),
        Err(KernelErrorCode::InvalidUri)
    );
    // Corrupt length > 43 rejected strictly.
    entry.name_len = 44;
    assert_eq!(entry.try_name_str(), Err(KernelErrorCode::InvalidLength));
    // Internal root setter produces "/".
    entry.set_root_name();
    assert_eq!(entry.try_name_str(), Ok("/"));
}
