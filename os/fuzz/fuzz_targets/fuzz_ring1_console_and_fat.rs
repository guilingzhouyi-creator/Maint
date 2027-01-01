#![no_main]

use libfuzzer_sys::fuzz_target;
use os_abi::catalog_view::CatalogProjectionView;
use os_console::console::{
    ConsoleParseErrorKind, parse_byte_size, parse_duration_secs, parse_idl_command,
};
use os_svc_storage::storage_views::LegacyFatVolume;

fuzz_target!(|data: &[u8]| {
    // 1. Untrusted removable FAT BPB boot-sector parser (strictly fail-closed, read-only).
    let mounted = LegacyFatVolume::mount_readonly(data);

    // 2. Ring 2 finite-grammar console parser & projected FAT path validator.
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = parse_duration_secs(text);
    let _ = parse_byte_size(text);
    let catalog = CatalogProjectionView::<8>::new();
    let mut wire = [0u8; 128];
    let parsed = parse_idl_command(text, &catalog, &mut wire);
    if text
        .as_bytes()
        .iter()
        .any(|b| matches!(b, b'|' | b';' | b'&' | b'`' | b'>' | b'<' | b'$'))
    {
        // Shell metacharacters must NEVER produce a parsed command.
        assert!(
            parsed.is_err(),
            "shell metacharacter accepted by Ring 2 console parser"
        );
        if let Err(err) = parsed {
            assert!(matches!(
                err.kind,
                ConsoleParseErrorKind::ShellMetacharForbidden
                    | ConsoleParseErrorKind::ControlCharForbidden
                    | ConsoleParseErrorKind::LineTooLong
            ));
        }
    }
    if let Ok(vol) = mounted {
        let _ = vol.validate_projected_path(text);
    }
});
