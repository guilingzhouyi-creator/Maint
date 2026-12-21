//! Neutral English base OS UI message identifiers and compiled fallback strings
//! (`#![no_std]`, `#![forbid(unsafe_code)]`; overridden optionally by Domain D `LOCALE.PACK`).

/// Strongly-typed UI message identifier resolved via [`crate::locale_abi::LocaleCatalogPort`].
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LocaleMessageId(pub u32);

pub const MSG_HELP_TITLE: LocaleMessageId = LocaleMessageId(1);
pub const MSG_STATUS_HINTS: LocaleMessageId = LocaleMessageId(2);
pub const MSG_ERR_SHELL_META: LocaleMessageId = LocaleMessageId(10);
pub const MSG_ERR_UNKNOWN_VERB: LocaleMessageId = LocaleMessageId(11);
pub const MSG_ERR_UNKNOWN_FLAG: LocaleMessageId = LocaleMessageId(12);
pub const MSG_ERR_MISSING_FLAG: LocaleMessageId = LocaleMessageId(13);
pub const MSG_ERR_INVALID_SYNTAX: LocaleMessageId = LocaleMessageId(14);
pub const MSG_ERR_MISSING_VALUE: LocaleMessageId = LocaleMessageId(15);
pub const MSG_ERR_DUPLICATE_FLAG: LocaleMessageId = LocaleMessageId(16);
pub const MSG_ERR_INVALID_VALUE: LocaleMessageId = LocaleMessageId(17);
pub const MSG_ERR_OUT_OF_RANGE: LocaleMessageId = LocaleMessageId(18);
pub const MSG_ERR_LINE_TOO_LONG: LocaleMessageId = LocaleMessageId(19);
pub const MSG_F1_DEFAULT_HELP: LocaleMessageId = LocaleMessageId(20);
pub const MSG_OVERFLOW_WARN: LocaleMessageId = LocaleMessageId(21);
pub const MSG_WATCHDOG_RERENDER: LocaleMessageId = LocaleMessageId(22);
pub const MSG_ERR_TRAILING_ARGS: LocaleMessageId = LocaleMessageId(23);

/// Canonical standardized neutral English strings compiled into the base OS.
#[must_use]
pub const fn english_default_message(id: LocaleMessageId) -> &'static str {
    match id.0 {
        1 => "CAPABILITY-SCOPED NATIVE IDL COMMANDS",
        2 => "Tab:complete  PgUp/Dn:scroll  F1:help  Ctrl+P:preview ",
        10 => "ERR: shell metacharacters forbidden (Zero-PTY typed IDL only)",
        11 => "ERR: unknown IDL verb (run console.help or press Tab)",
        12 => "ERR: unknown --flag for verb (press Tab after verb for valid flags)",
        13 => "ERR: missing required --flag (press Tab or F1 for required schema)",
        14 => "ERR: invalid typed IDL syntax (zero kernel dispatch)",
        15 => "ERR: --flag requires a value (press Tab after --flag for hints)",
        16 => "ERR: duplicate --flag specified",
        17 => "ERR: invalid typed argument value (check duration/bytes/int/bool format)",
        18 => "ERR: argument value out of contract bounds",
        19 => "ERR: command line exceeded 256-byte hard limit",
        20 => "[F1 HELP] Type verb + Tab/F2/Ctrl+P; F1 toggles parameter help",
        21 => "[OVERFLOW >256B: line invalidated, press Backspace/Ctrl+C]",
        22 => "[WATCHDOG] FORCED FULL VIEWPORT RERENDER",
        23 => "ERR: unexpected positional argument (use explicit --flag <value>)",
        _ => "",
    }
}
