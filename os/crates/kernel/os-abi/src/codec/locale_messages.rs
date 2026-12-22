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

const MSG_LIST: [&str; 16] = [
    "CAPABILITY-SCOPED NATIVE IDL COMMANDS",
    "Tab:complete  PgUp/Dn:scroll  F1:help  Ctrl+P:preview ",
    "ERR: shell metacharacters forbidden (Zero-PTY typed IDL only)",
    "ERR: unknown IDL verb (run console.help or press Tab)",
    "ERR: unknown --flag for verb (press Tab after verb for valid flags)",
    "ERR: missing required --flag (press Tab or F1 for required schema)",
    "ERR: invalid typed IDL syntax (zero kernel dispatch)",
    "ERR: --flag requires a value (press Tab after --flag for hints)",
    "ERR: duplicate --flag specified",
    "ERR: invalid typed argument value (check duration/bytes/int/bool format)",
    "ERR: argument value out of contract bounds",
    "ERR: command line exceeded 256-byte hard limit",
    "[F1 HELP] Type verb + Tab/F2/Ctrl+P; F1 toggles parameter help",
    "[OVERFLOW >256B: line invalidated, press Backspace/Ctrl+C]",
    "[WATCHDOG] FORCED FULL VIEWPORT RERENDER",
    "ERR: unexpected positional argument (use explicit --flag <value>)",
];

const MSG_TOTAL: usize = {
    let mut s = 0usize;
    let mut i = 0usize;
    while i < MSG_LIST.len() {
        s += MSG_LIST[i].len();
        i += 1;
    }
    s
};

const MSG_PACKED: ([u8; MSG_TOTAL], [u16; 17]) = {
    let mut buf = [0u8; MSG_TOTAL];
    let mut offs = [0u16; 17];
    let mut pos = 0usize;
    let mut i = 0usize;
    while i < MSG_LIST.len() {
        offs[i] = pos as u16;
        let b = MSG_LIST[i].as_bytes();
        let mut j = 0usize;
        while j < b.len() {
            buf[pos + j] = b[j];
            j += 1;
        }
        pos += b.len();
        i += 1;
    }
    offs[MSG_LIST.len()] = pos as u16;
    (buf, offs)
};

/// Canonical standardized neutral English strings compiled into zero-relocation packed `.rodata`.
#[must_use]
pub const fn english_default_message(id: LocaleMessageId) -> &'static str {
    let idx = match id.0 {
        1 => 0,
        2 => 1,
        10..=23 => (id.0 - 8) as usize,
        _ => return "",
    };
    let start = MSG_PACKED.1[idx] as usize;
    let end = MSG_PACKED.1[idx + 1] as usize;
    match core::str::from_utf8(MSG_PACKED.0.split_at(end).0.split_at(start).1) {
        Ok(s) => s,
        Err(_) => "",
    }
}
