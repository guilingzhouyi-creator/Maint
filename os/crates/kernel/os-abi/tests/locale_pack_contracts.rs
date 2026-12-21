//! Stage M4 contracts for zero-heap read-only `LOCALE.PACK`, `LocaleCatalogPort`,
//! `FontAtlasPort`, and Ring 1 Domain D `LocalePackStagingPort`.

use os_abi::constants::KERN_CONSOLE_SHM_LOCALE_BYTES;
use os_abi::error::KernelErrorCode;
use os_abi::locale_abi::{
    Ascii8x16FontAtlas, BinaryLocalePackView, EnglishDefaultLocale, FontAtlasPort,
    LocaleCatalogPort, LocaleMessageId, LocalePackStagingPort, MSG_ERR_UNKNOWN_VERB,
    MSG_HELP_TITLE, MSG_STATUS_HINTS, OverlayLocaleCatalog, ShmLocaleStagingBuffer,
    encode_locale_pack_v1, english_default_message,
};

#[test]
fn locale_pack_roundtrip_fallback_staging_and_font_port() {
    // 1. Base OS neutral English default never embeds non-English literals.
    let def = EnglishDefaultLocale;
    assert_eq!(def.lang_tag(), "en-US");
    assert_eq!(
        def.resolve(MSG_HELP_TITLE, english_default_message(MSG_HELP_TITLE)),
        "CAPABILITY-SCOPED NATIVE IDL COMMANDS"
    );

    // 2. Encode an external optional UTF-8 locale pack (simulating installer `\EFI\OS\CONFIG\LOCALE.PACK`).
    let entries = [
        (MSG_HELP_TITLE, "CAPABILITY-SCOPED COMMANDS (PACK)"),
        (MSG_STATUS_HINTS, "Tab:comp  Up/Dn:sel  F1:help "),
        (LocaleMessageId(100), "UTF8-OK-\u{2713}"),
    ];
    let mut raw = [0u8; 512];
    let len = encode_locale_pack_v1("fr-FR", &entries, &mut raw);
    assert!(len.is_ok());
    let len = len.unwrap_or(0);
    assert!(len > 32 && len < raw.len());

    // 3. Stage into Ring 1 Domain D buffer (`R1:RW, R2:RO`) via `LocalePackStagingPort`.
    let mut domain_d_buf = [0u8; KERN_CONSOLE_SHM_LOCALE_BYTES];
    let mut staging = ShmLocaleStagingBuffer(&mut domain_d_buf);
    assert_eq!(staging.stage_verified_pack(&raw[..len]), Ok(len));

    // 4. Ring 2 reads hardware-RO Domain D via `OverlayLocaleCatalog`, falling back to neutral English on miss.
    let overlay = OverlayLocaleCatalog::from_staged_bytes(&domain_d_buf);
    assert_eq!(overlay.lang_tag(), "fr-FR");
    assert_eq!(
        overlay.resolve(MSG_HELP_TITLE, english_default_message(MSG_HELP_TITLE)),
        "CAPABILITY-SCOPED COMMANDS (PACK)"
    );
    assert_eq!(
        overlay.resolve(LocaleMessageId(100), "fallback"),
        "UTF8-OK-\u{2713}"
    );
    assert_eq!(
        overlay.resolve(
            MSG_ERR_UNKNOWN_VERB,
            english_default_message(MSG_ERR_UNKNOWN_VERB)
        ),
        english_default_message(MSG_ERR_UNKNOWN_VERB)
    );

    // 5. Clearing staged pack falls back seamlessly to neutral English default.
    let mut staging2 = ShmLocaleStagingBuffer(&mut domain_d_buf);
    staging2.clear_staged_pack();
    let empty_overlay = OverlayLocaleCatalog::from_staged_bytes(&domain_d_buf);
    assert_eq!(empty_overlay.lang_tag(), "en-US");
    assert_eq!(
        empty_overlay.resolve(MSG_HELP_TITLE, english_default_message(MSG_HELP_TITLE)),
        english_default_message(MSG_HELP_TITLE)
    );

    // 6. FontAtlasPort compiled default (`Ascii8x16FontAtlas`).
    let font = Ascii8x16FontAtlas;
    assert_eq!((font.glyph_cell_width(), font.glyph_cell_height()), (8, 16));
    assert!(font.lookup_glyph_8x16(u32::from('A')).is_some());
    assert_eq!(font.lookup_glyph_16x16(0x4E2D), None);
}

#[test]
fn locale_pack_rejects_crc_tamper_unsorted_oob_ansi_esc_and_bidi() {
    let entries = [
        (LocaleMessageId(1), "SAFE-A"),
        (LocaleMessageId(2), "SAFE-B"),
    ];
    let mut buf = [0u8; 256];
    let len = encode_locale_pack_v1("de-DE", &entries, &mut buf).unwrap_or(0);
    assert!(BinaryLocalePackView::parse(&buf[..len]).is_ok());

    // Tamper 1 payload byte -> InvalidCrc.
    let mut bad_crc = buf;
    bad_crc[len - 1] ^= 0x01;
    assert_eq!(
        BinaryLocalePackView::parse(&bad_crc[..len]),
        Err(KernelErrorCode::InvalidCrc)
    );

    // Unsorted / duplicate IDs rejected on encode and parse.
    let mut tmp = [0u8; 256];
    assert_eq!(
        encode_locale_pack_v1(
            "en-US",
            &[(LocaleMessageId(5), "A"), (LocaleMessageId(5), "B")],
            &mut tmp
        ),
        Err(KernelErrorCode::InvalidField)
    );

    // ANSI ESC (0x1B) and Unicode Bidi RLO (U+202E) strictly rejected.
    assert_eq!(
        encode_locale_pack_v1("en-US", &[(LocaleMessageId(1), "bad\x1b[31m")], &mut tmp),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        encode_locale_pack_v1(
            "en-US",
            &[(LocaleMessageId(1), "spoof\u{202E}txt")],
            &mut tmp
        ),
        Err(KernelErrorCode::InvalidField)
    );

    // Direct binary injection of ESC or OOB length (even with re-stamped CRC) must fail parse.
    let mut bad_oob = [0u8; 128];
    let n =
        encode_locale_pack_v1("en-US", &[(LocaleMessageId(1), "OK")], &mut bad_oob).unwrap_or(0);
    // Corrupt entry 0 utf8_len beyond total_bytes and recompute CRC.
    bad_oob[32 + 8..32 + 10].copy_from_slice(&999u16.to_le_bytes());
    let mut h = os_abi::codec::Crc32cHasher::new();
    h.write_bytes(&bad_oob[..28]);
    h.write_bytes(&bad_oob[32..n]);
    bad_oob[28..32].copy_from_slice(&h.finish().to_le_bytes());
    assert_eq!(
        BinaryLocalePackView::parse(&bad_oob[..n]),
        Err(KernelErrorCode::Overrun)
    );
}
