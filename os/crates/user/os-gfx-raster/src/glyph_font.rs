//! Crisp native 8x16 monospace bitmap glyph atlas (`GlyphAtlas8x16`, `0` unsafe, `0` alloc,
//! `.rodata` LUT only). Single source of truth for bitmap glyphs across Ring 1 and Ring 2.

/// Special Unicode codepoints rendered directly by [`GlyphAtlas8x16::lookup`] / [`glyph_8x16`].
pub const GLYPH_CHEVRON: u16 = 0x276F; // '❯'
pub const GLYPH_OS_BADGE: u16 = 0x25A3; // '▣'
pub const GLYPH_CHECK: u16 = 0x2713; // '✓'
pub const GLYPH_CROSS: u16 = 0x2717; // '✗'
pub const GLYPH_DOT: u16 = 0x25CF; // '●'
pub const GLYPH_ELLIPSIS: u16 = 0x2026; // '…'
pub const GLYPH_FOLD_CLOSED: u16 = 0x25B8; // '▸'
pub const GLYPH_FOLD_OPEN: u16 = 0x25BE; // '▾'

/// Compact `1,520 B` `.rodata` lookup table for printable ASCII `0x20..=0x7E` (replaces 95-arm
/// inlined `match`, reclaiming ~12-16 KiB `.text` across CPL3 binaries).
static ASCII_GLYPHS_8X16: [[u8; 16]; 95] = [
    [0; 16], // 0x20 ' '
    [
        0, 0, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0, 0x18, 0x18, 0, 0, 0, 0,
    ], // '!'
    [0, 0, 0x66, 0x66, 0x66, 0x24, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], // '"'
    [
        0, 0, 0, 0x36, 0x36, 0x7F, 0x36, 0x36, 0x7F, 0x36, 0x36, 0, 0, 0, 0, 0,
    ], // '#'
    [
        0, 0x18, 0x3E, 0x60, 0x60, 0x3C, 0x06, 0x06, 0x06, 0x7C, 0x18, 0x18, 0, 0, 0, 0,
    ], // '$'
    [
        0, 0, 0, 0x62, 0x64, 0x08, 0x10, 0x10, 0x26, 0x46, 0, 0, 0, 0, 0, 0,
    ], // '%'
    [
        0, 0, 0x1C, 0x36, 0x36, 0x1C, 0x3A, 0x6E, 0x66, 0x66, 0x3B, 0, 0, 0, 0, 0,
    ], // '&'
    [0, 0, 0x18, 0x18, 0x18, 0x30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], // '\''
    [
        0, 0, 0x0C, 0x18, 0x30, 0x30, 0x30, 0x30, 0x30, 0x18, 0x0C, 0, 0, 0, 0, 0,
    ], // '('
    [
        0, 0, 0x30, 0x18, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x18, 0x30, 0, 0, 0, 0, 0,
    ], // ')'
    [
        0, 0, 0, 0, 0x66, 0x3C, 0xFF, 0x3C, 0x66, 0, 0, 0, 0, 0, 0, 0,
    ], // '*'
    [
        0, 0, 0, 0, 0x18, 0x18, 0x7E, 0x18, 0x18, 0, 0, 0, 0, 0, 0, 0,
    ], // '+'
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0x18, 0x18, 0x18, 0x30, 0, 0, 0], // ','
    [0, 0, 0, 0, 0, 0, 0x7E, 0x7E, 0, 0, 0, 0, 0, 0, 0, 0], // '-'
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x18, 0x18, 0, 0, 0, 0], // '.'
    [
        0, 0, 0x02, 0x04, 0x04, 0x08, 0x10, 0x10, 0x20, 0x20, 0x40, 0x40, 0, 0, 0, 0,
    ], // '/'
    [
        0, 0, 0x3C, 0x66, 0x6E, 0x6E, 0x76, 0x76, 0x66, 0x66, 0x3C, 0, 0, 0, 0, 0,
    ], // '0'
    [
        0, 0, 0x18, 0x38, 0x78, 0x18, 0x18, 0x18, 0x18, 0x18, 0x7E, 0, 0, 0, 0, 0,
    ], // '1'
    [
        0, 0, 0x3C, 0x66, 0x06, 0x06, 0x0C, 0x18, 0x30, 0x60, 0x7E, 0, 0, 0, 0, 0,
    ], // '2'
    [
        0, 0, 0x3C, 0x66, 0x06, 0x06, 0x1C, 0x06, 0x06, 0x66, 0x3C, 0, 0, 0, 0, 0,
    ], // '3'
    [
        0, 0, 0x0C, 0x1C, 0x3C, 0x6C, 0x6C, 0x7E, 0x0C, 0x0C, 0x0C, 0, 0, 0, 0, 0,
    ], // '4'
    [
        0, 0, 0x7E, 0x60, 0x60, 0x7C, 0x06, 0x06, 0x06, 0x66, 0x3C, 0, 0, 0, 0, 0,
    ], // '5'
    [
        0, 0, 0x3C, 0x60, 0x60, 0x7C, 0x66, 0x66, 0x66, 0x66, 0x3C, 0, 0, 0, 0, 0,
    ], // '6'
    [
        0, 0, 0x7E, 0x06, 0x06, 0x0C, 0x18, 0x18, 0x30, 0x30, 0x30, 0, 0, 0, 0, 0,
    ], // '7'
    [
        0, 0, 0x3C, 0x66, 0x66, 0x66, 0x3C, 0x66, 0x66, 0x66, 0x3C, 0, 0, 0, 0, 0,
    ], // '8'
    [
        0, 0, 0x3C, 0x66, 0x66, 0x66, 0x3E, 0x06, 0x06, 0x0C, 0x38, 0, 0, 0, 0, 0,
    ], // '9'
    [0, 0, 0, 0, 0x18, 0x18, 0, 0, 0, 0x18, 0x18, 0, 0, 0, 0, 0], // ':'
    [
        0, 0, 0, 0, 0x18, 0x18, 0, 0, 0, 0x18, 0x18, 0x30, 0, 0, 0, 0,
    ], // ';'
    [
        0, 0, 0, 0x06, 0x0C, 0x18, 0x30, 0x18, 0x0C, 0x06, 0, 0, 0, 0, 0, 0,
    ], // '<'
    [0, 0, 0, 0, 0, 0x7E, 0, 0, 0x7E, 0, 0, 0, 0, 0, 0, 0], // '='
    [
        0, 0, 0, 0x60, 0x30, 0x18, 0x0C, 0x18, 0x30, 0x60, 0, 0, 0, 0, 0, 0,
    ], // '>'
    [
        0, 0, 0x3C, 0x66, 0x06, 0x0C, 0x18, 0x18, 0, 0x18, 0x18, 0, 0, 0, 0, 0,
    ], // '?'
    [
        0, 0, 0x3C, 0x66, 0x6E, 0x6E, 0x6E, 0x60, 0x62, 0x3C, 0, 0, 0, 0, 0, 0,
    ], // '@'
    [
        0, 0, 0x18, 0x3C, 0x66, 0x66, 0x66, 0x7E, 0x66, 0x66, 0x66, 0, 0, 0, 0, 0,
    ], // 'A'
    [
        0, 0, 0x7C, 0x66, 0x66, 0x66, 0x7C, 0x66, 0x66, 0x66, 0x7C, 0, 0, 0, 0, 0,
    ], // 'B'
    [
        0, 0, 0x3C, 0x66, 0x60, 0x60, 0x60, 0x60, 0x60, 0x66, 0x3C, 0, 0, 0, 0, 0,
    ], // 'C'
    [
        0, 0, 0x78, 0x6C, 0x66, 0x66, 0x66, 0x66, 0x66, 0x6C, 0x78, 0, 0, 0, 0, 0,
    ], // 'D'
    [
        0, 0, 0x7E, 0x60, 0x60, 0x60, 0x78, 0x60, 0x60, 0x60, 0x7E, 0, 0, 0, 0, 0,
    ], // 'E'
    [
        0, 0, 0x7E, 0x60, 0x60, 0x60, 0x78, 0x60, 0x60, 0x60, 0x60, 0, 0, 0, 0, 0,
    ], // 'F'
    [
        0, 0, 0x3C, 0x66, 0x60, 0x60, 0x6E, 0x66, 0x66, 0x66, 0x3E, 0, 0, 0, 0, 0,
    ], // 'G'
    [
        0, 0, 0x66, 0x66, 0x66, 0x66, 0x7E, 0x66, 0x66, 0x66, 0x66, 0, 0, 0, 0, 0,
    ], // 'H'
    [
        0, 0, 0x3C, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x3C, 0, 0, 0, 0, 0,
    ], // 'I'
    [
        0, 0, 0x1E, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x6C, 0x6C, 0x38, 0, 0, 0, 0, 0,
    ], // 'J'
    [
        0, 0, 0x66, 0x6C, 0x78, 0x70, 0x78, 0x6C, 0x66, 0x66, 0x66, 0, 0, 0, 0, 0,
    ], // 'K'
    [
        0, 0, 0x60, 0x60, 0x60, 0x60, 0x60, 0x60, 0x60, 0x60, 0x7E, 0, 0, 0, 0, 0,
    ], // 'L'
    [
        0, 0, 0x63, 0x77, 0x7F, 0x6B, 0x6B, 0x63, 0x63, 0x63, 0x63, 0, 0, 0, 0, 0,
    ], // 'M'
    [
        0, 0, 0x66, 0x76, 0x7E, 0x7E, 0x6E, 0x66, 0x66, 0x66, 0x66, 0, 0, 0, 0, 0,
    ], // 'N'
    [
        0, 0, 0x3C, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0, 0, 0, 0, 0,
    ], // 'O'
    [
        0, 0, 0x7C, 0x66, 0x66, 0x66, 0x7C, 0x60, 0x60, 0x60, 0x60, 0, 0, 0, 0, 0,
    ], // 'P'
    [
        0, 0, 0x3C, 0x66, 0x66, 0x66, 0x66, 0x66, 0x6A, 0x6C, 0x36, 0, 0, 0, 0, 0,
    ], // 'Q'
    [
        0, 0, 0x7C, 0x66, 0x66, 0x66, 0x7C, 0x6C, 0x66, 0x66, 0x66, 0, 0, 0, 0, 0,
    ], // 'R'
    [
        0, 0, 0x3C, 0x66, 0x60, 0x30, 0x18, 0x0C, 0x06, 0x66, 0x3C, 0, 0, 0, 0, 0,
    ], // 'S'
    [
        0, 0, 0x7E, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0, 0, 0, 0, 0,
    ], // 'T'
    [
        0, 0, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0, 0, 0, 0, 0,
    ], // 'U'
    [
        0, 0, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x18, 0x18, 0, 0, 0, 0, 0,
    ], // 'V'
    [
        0, 0, 0x63, 0x63, 0x63, 0x63, 0x6B, 0x6B, 0x7F, 0x77, 0x63, 0, 0, 0, 0, 0,
    ], // 'W'
    [
        0, 0, 0x66, 0x66, 0x3C, 0x18, 0x18, 0x3C, 0x66, 0x66, 0x66, 0, 0, 0, 0, 0,
    ], // 'X'
    [
        0, 0, 0x66, 0x66, 0x66, 0x3C, 0x18, 0x18, 0x18, 0x18, 0x18, 0, 0, 0, 0, 0,
    ], // 'Y'
    [
        0, 0, 0x7E, 0x06, 0x0C, 0x18, 0x18, 0x30, 0x60, 0x60, 0x7E, 0, 0, 0, 0, 0,
    ], // 'Z'
    [
        0, 0, 0x3C, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x3C, 0, 0, 0, 0, 0,
    ], // '['
    [
        0, 0, 0x40, 0x20, 0x20, 0x10, 0x08, 0x08, 0x04, 0x04, 0x02, 0x02, 0, 0, 0, 0,
    ], // '\\'
    [
        0, 0, 0x3C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x3C, 0, 0, 0, 0, 0,
    ], // ']'
    [0, 0, 0x18, 0x3C, 0x66, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], // '^'
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x7E, 0, 0, 0, 0], // '_'
    [0, 0, 0x30, 0x18, 0x0C, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], // '`'
    [
        0, 0, 0, 0, 0, 0x3C, 0x06, 0x3E, 0x66, 0x66, 0x3E, 0, 0, 0, 0, 0,
    ], // 'a'
    [
        0, 0, 0x60, 0x60, 0x60, 0x7C, 0x66, 0x66, 0x66, 0x66, 0x7C, 0, 0, 0, 0, 0,
    ], // 'b'
    [
        0, 0, 0, 0, 0, 0x3C, 0x66, 0x60, 0x60, 0x66, 0x3C, 0, 0, 0, 0, 0,
    ], // 'c'
    [
        0, 0, 0x06, 0x06, 0x06, 0x3E, 0x66, 0x66, 0x66, 0x66, 0x3E, 0, 0, 0, 0, 0,
    ], // 'd'
    [
        0, 0, 0, 0, 0, 0x3C, 0x66, 0x7E, 0x60, 0x66, 0x3C, 0, 0, 0, 0, 0,
    ], // 'e'
    [
        0, 0, 0x1C, 0x30, 0x30, 0x7C, 0x30, 0x30, 0x30, 0x30, 0x30, 0, 0, 0, 0, 0,
    ], // 'f'
    [
        0, 0, 0, 0, 0, 0x3E, 0x66, 0x66, 0x66, 0x3E, 0x06, 0x06, 0x3C, 0, 0, 0,
    ], // 'g'
    [
        0, 0, 0x60, 0x60, 0x60, 0x7C, 0x66, 0x66, 0x66, 0x66, 0x66, 0, 0, 0, 0, 0,
    ], // 'h'
    [
        0, 0, 0x18, 0x18, 0, 0x38, 0x18, 0x18, 0x18, 0x18, 0x3C, 0, 0, 0, 0, 0,
    ], // 'i'
    [
        0, 0, 0x0C, 0x0C, 0, 0x1C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x6C, 0x38, 0, 0, 0,
    ], // 'j'
    [
        0, 0, 0x60, 0x60, 0x60, 0x66, 0x6C, 0x78, 0x6C, 0x66, 0x66, 0, 0, 0, 0, 0,
    ], // 'k'
    [
        0, 0, 0x38, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x3C, 0, 0, 0, 0, 0,
    ], // 'l'
    [
        0, 0, 0, 0, 0, 0x76, 0x7F, 0x6B, 0x6B, 0x63, 0x63, 0, 0, 0, 0, 0,
    ], // 'm'
    [
        0, 0, 0, 0, 0, 0x7C, 0x66, 0x66, 0x66, 0x66, 0x66, 0, 0, 0, 0, 0,
    ], // 'n'
    [
        0, 0, 0, 0, 0, 0x3C, 0x66, 0x66, 0x66, 0x66, 0x3C, 0, 0, 0, 0, 0,
    ], // 'o'
    [
        0, 0, 0, 0, 0, 0x7C, 0x66, 0x66, 0x66, 0x7C, 0x60, 0x60, 0x60, 0, 0, 0,
    ], // 'p'
    [
        0, 0, 0, 0, 0, 0x3E, 0x66, 0x66, 0x66, 0x3E, 0x06, 0x06, 0x06, 0, 0, 0,
    ], // 'q'
    [
        0, 0, 0, 0, 0, 0x5C, 0x66, 0x60, 0x60, 0x60, 0x60, 0, 0, 0, 0, 0,
    ], // 'r'
    [
        0, 0, 0, 0, 0, 0x3E, 0x60, 0x3C, 0x06, 0x06, 0x7C, 0, 0, 0, 0, 0,
    ], // 's'
    [
        0, 0, 0x30, 0x30, 0x30, 0x7C, 0x30, 0x30, 0x30, 0x34, 0x18, 0, 0, 0, 0, 0,
    ], // 't'
    [
        0, 0, 0, 0, 0, 0x66, 0x66, 0x66, 0x66, 0x66, 0x3E, 0, 0, 0, 0, 0,
    ], // 'u'
    [
        0, 0, 0, 0, 0, 0x66, 0x66, 0x66, 0x3C, 0x3C, 0x18, 0, 0, 0, 0, 0,
    ], // 'v'
    [
        0, 0, 0, 0, 0, 0x63, 0x63, 0x6B, 0x6B, 0x7F, 0x36, 0, 0, 0, 0, 0,
    ], // 'w'
    [
        0, 0, 0, 0, 0, 0x66, 0x3C, 0x18, 0x3C, 0x66, 0x66, 0, 0, 0, 0, 0,
    ], // 'x'
    [
        0, 0, 0, 0, 0, 0x66, 0x66, 0x66, 0x66, 0x3E, 0x06, 0x0C, 0x38, 0, 0, 0,
    ], // 'y'
    [
        0, 0, 0, 0, 0, 0x7E, 0x0C, 0x18, 0x30, 0x60, 0x7E, 0, 0, 0, 0, 0,
    ], // 'z'
    [
        0, 0, 0x0E, 0x18, 0x18, 0x30, 0x70, 0x30, 0x18, 0x18, 0x0E, 0, 0, 0, 0, 0,
    ], // '{'
    [
        0, 0, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0, 0, 0, 0, 0,
    ], // '|'
    [
        0, 0, 0x70, 0x18, 0x18, 0x0C, 0x0E, 0x0C, 0x18, 0x18, 0x70, 0, 0, 0, 0, 0,
    ], // '}'
    [0, 0, 0, 0, 0, 0x32, 0x4C, 0, 0, 0, 0, 0, 0, 0, 0, 0], // '~'
];

/// Canonical 8x16 monospace glyph atlas facade.
#[derive(Debug, Clone, Copy, Default)]
pub struct GlyphAtlas8x16;

impl GlyphAtlas8x16 {
    #[inline(always)]
    #[must_use]
    pub const fn lookup(cp: u16) -> [u8; 16] {
        glyph_8x16(cp)
    }
}

static SPECIAL_GLYPHS: [(u16, [u8; 16]); 14] = [
    (
        GLYPH_CHEVRON,
        [
            0, 0, 0x60, 0x30, 0x18, 0x0C, 0x06, 0x0C, 0x18, 0x30, 0x60, 0, 0, 0, 0, 0,
        ],
    ),
    (
        GLYPH_OS_BADGE,
        [
            0, 0, 0x18, 0x3C, 0x66, 0x5A, 0x5A, 0x66, 0x3C, 0x18, 0, 0, 0, 0, 0, 0,
        ],
    ),
    (
        GLYPH_CHECK,
        [
            0, 0, 0, 0x02, 0x04, 0x08, 0x50, 0x70, 0x20, 0, 0, 0, 0, 0, 0, 0,
        ],
    ),
    (
        GLYPH_CROSS,
        [
            0, 0, 0, 0x66, 0x3C, 0x18, 0x3C, 0x66, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
    ),
    (
        GLYPH_DOT,
        [0, 0, 0, 0, 0x18, 0x3C, 0x3C, 0x18, 0, 0, 0, 0, 0, 0, 0, 0],
    ),
    (
        GLYPH_ELLIPSIS,
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x55, 0x55, 0, 0, 0, 0],
    ),
    (0x2500, [0, 0, 0, 0, 0, 0, 0, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0]),
    (0x2502, [0x18; 16]),
    (
        0x256D,
        [
            0, 0, 0, 0, 0, 0, 0, 0x0F, 0x10, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18,
        ],
    ),
    (
        0x256E,
        [
            0, 0, 0, 0, 0, 0, 0, 0xF0, 0x08, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18,
        ],
    ),
    (
        0x256F,
        [
            0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x08, 0xF0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
    ),
    (
        0x2570,
        [
            0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x10, 0x0F, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
    ),
    (
        GLYPH_FOLD_CLOSED,
        [
            0, 0, 0, 0x30, 0x38, 0x3C, 0x3E, 0x3F, 0x3E, 0x3C, 0x38, 0x30, 0, 0, 0, 0,
        ],
    ),
    (
        GLYPH_FOLD_OPEN,
        [
            0, 0, 0, 0, 0, 0x7E, 0x7E, 0x3C, 0x3C, 0x18, 0x18, 0, 0, 0, 0, 0,
        ],
    ),
];

static FALLBACK_GLYPH: [u8; 16] = [
    0, 0, 0x7E, 0x42, 0x5A, 0x5A, 0x5A, 0x5A, 0x42, 0x7E, 0, 0, 0, 0, 0, 0,
];

/// Zero-copy static reference to the 16-byte 8x16 ASCII bitmap (`0x20..=0x7E`, zero `SPECIAL_GLYPHS`).
#[inline]
#[must_use]
pub const fn ascii_glyph_8x16_ref(b: u8) -> &'static [u8; 16] {
    if b >= 0x20 && b <= 0x7E {
        &ASCII_GLYPHS_8X16[(b - 0x20) as usize]
    } else {
        &FALLBACK_GLYPH
    }
}

/// Zero-copy static reference to the 16-byte 8x16 bitmap for `cp` (`0` stack copy).
#[cfg_attr(not(target_os = "none"), inline)]
#[cfg_attr(target_os = "none", inline(never))]
#[must_use]
pub const fn glyph_8x16_ref(cp: u16) -> &'static [u8; 16] {
    if cp >= 0x20 && cp <= 0x7E {
        return &ASCII_GLYPHS_8X16[(cp - 0x20) as usize];
    }
    let mut i = 0usize;
    while i < SPECIAL_GLYPHS.len() {
        if SPECIAL_GLYPHS[i].0 == cp {
            return &SPECIAL_GLYPHS[i].1;
        }
        i += 1;
    }
    &FALLBACK_GLYPH
}

/// Return a crisp 16-row x 8-column bitmap (MSB = leftmost pixel) for `codepoint`.
#[inline]
#[must_use]
pub const fn glyph_8x16(cp: u16) -> [u8; 16] {
    *glyph_8x16_ref(cp)
}

/// Compiled ASCII + box-drawing 8x16 glyph atlas default implementing [`os_abi::locale_abi::FontAtlasPort`].
#[derive(Debug, Clone, Copy, Default)]
pub struct Ascii8x16FontAtlas;

impl os_abi::locale_abi::FontAtlasPort for Ascii8x16FontAtlas {
    #[inline]
    fn glyph_cell_width(&self) -> u8 {
        8
    }

    #[inline]
    fn glyph_cell_height(&self) -> u8 {
        16
    }

    #[inline]
    fn lookup_glyph_8x16(&self, cp: u32) -> Option<[u8; 16]> {
        u16::try_from(cp).ok().map(glyph_8x16)
    }
}

// ── Consolidated Submodule: `rounded` ─────────────────────────────────────
/// Pure-integer `4x4` supersampled quarter-circle SDF rounded corners & focused/blurred
/// Specular Rim rasterizer (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, 0 FPU).
///
/// Strictly single-window (no tabs): honors `SurfaceAppearanceSpec::corner_radius_px` (`0|4|8|12`).
pub mod rounded {
    use os_abi::display_abi::DirtyRect;

    use crate::swar_pixel::blend_argb32_scalar;

    /// Compute exact 4x4 supersampled quarter-circle coverage (`0..=255` Q8) at corner pixel `(dx, dy)`
    /// measured inward from the rectangle corner (`0 <= dx, dy < r`).
    const fn sdf_corner_cov_q8(dx: usize, dy: usize, r: usize) -> u8 {
        if r == 0 || dx >= r || dy >= r {
            return 255;
        }
        // Scale by 8 so subpixel centers (sx, sy in 0..4) sit at 8*d + 2*s + 1 and center is 8*r.
        let c = (r * 8) as i32;
        let r2 = c * c;
        let mut hits = 0u32;
        let mut sy = 0usize;
        while sy < 4 {
            let py = (dy * 8 + sy * 2 + 1) as i32 - c;
            let py2 = py * py;
            let mut sx = 0usize;
            while sx < 4 {
                let px = (dx * 8 + sx * 2 + 1) as i32 - c;
                if px * px + py2 <= r2 {
                    hits += 1;
                }
                sx += 1;
            }
            sy += 1;
        }
        ((hits * 255 + 8) / 16) as u8
    }

    const fn build_lut<const R: usize, const N: usize>() -> [u8; N] {
        let mut out = [255u8; N];
        let mut dy = 0usize;
        while dy < R {
            let mut dx = 0usize;
            while dx < R {
                out[dy * R + dx] = sdf_corner_cov_q8(dx, dy, R);
                dx += 1;
            }
            dy += 1;
        }
        out
    }

    /// Precomputed `4x4` integer SDF alpha LUTs for supported `corner_radius_px` values (`4|8|12`).
    pub const CORNER_SDF_R4: [u8; 16] = build_lut::<4, 16>();
    pub const CORNER_SDF_R8: [u8; 64] = build_lut::<8, 64>();
    pub const CORNER_SDF_R12: [u8; 144] = build_lut::<12, 144>();

    /// Look up integer SDF interior coverage (`0` = outside, `255` = inside) for `radius` (`0|4|8|12`).
    #[inline]
    #[must_use]
    pub const fn corner_alpha_q8(dx: usize, dy: usize, radius: u8) -> u8 {
        match radius {
            4 if dx < 4 && dy < 4 => CORNER_SDF_R4[dy * 4 + dx],
            8 if dx < 8 && dy < 8 => CORNER_SDF_R8[dy * 8 + dx],
            12 if dx < 12 && dy < 12 => CORNER_SDF_R12[dy * 12 + dx],
            _ => 255,
        }
    }

    /// Normalize arbitrary radius into the canonical `{0, 4, 8, 12}` envelope.
    #[inline]
    #[must_use]
    pub const fn normalize_corner_radius(radius: u8) -> u8 {
        let step = radius >> 2;
        if step > 3 { 12 } else { step << 2 }
    }

    /// Apply integer SDF anti-aliased rounded corners to `rect` inside `[band_y, band_y + band_h)`,
    /// blending corner exterior pixels smoothly toward `outer_bg_px` (0 work when `radius == 0`).
    // ALLOW_REASON: zero-alloc band rasterizer accepts scalar coordinates directly.
    #[allow(clippy::too_many_arguments)]
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn apply_rounded_corners_band(
        surface: &mut [u32],
        stride: usize,
        band_y: u16,
        band_h: u16,
        rect: DirtyRect,
        radius_px: u8,
        outer_bg_px: u32,
    ) {
        let r = usize::from(normalize_corner_radius(radius_px));
        if r == 0
            || rect.is_empty()
            || stride == 0
            || usize::from(rect.width) < r * 2
            || usize::from(rect.height) < r * 2
        {
            return;
        }
        let b0 = usize::from(band_y);
        let b1 = b0.saturating_add(usize::from(band_h));
        let rx0 = usize::from(rect.x);
        let rx1 = (rect.right() as usize).min(stride);
        let ry0 = usize::from(rect.y);
        let ry1 = rect.bottom() as usize;
        if rx1 <= rx0 + r * 2 || ry1 <= ry0 + r * 2 {
            return;
        }
        let y0 = ry0.max(b0);
        let y1 = ry1.min(b1);
        for y in y0..y1 {
            let dy = if y < ry0 + r {
                y - ry0
            } else if y + r >= ry1 {
                ry1 - 1 - y
            } else {
                continue;
            };
            let off = (y - b0).saturating_mul(stride);
            if off + rx1 > surface.len() {
                continue;
            }
            for dx in 0..r {
                let cov = corner_alpha_q8(dx, dy, r as u8);
                if cov == 255 {
                    break;
                }
                for x in [off + rx0 + dx, off + rx1 - 1 - dx] {
                    surface[x] = if cov == 0 {
                        outer_bg_px
                    } else {
                        blend_argb32_scalar(outer_bg_px, surface[x], cov)
                    };
                }
            }
        }
    }

    /// Draw a focused/blurred differentiated 1px inner Specular Rim along the top edge of `rect`,
    /// inset cleanly by `corner_radius_px` so it never bleeds past rounded corners.
    // ALLOW_REASON: zero-alloc band rasterizer accepts scalar coordinates directly.
    #[allow(clippy::too_many_arguments)]
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn draw_specular_rim_band(
        surface: &mut [u32],
        stride: usize,
        band_y: u16,
        band_h: u16,
        rect: DirtyRect,
        radius_px: u8,
        border_px: u16,
        rim_px: u32,
        focused: bool,
    ) {
        if rect.is_empty() || stride == 0 {
            return;
        }
        let inset_x = usize::from(normalize_corner_radius(radius_px)).max(usize::from(border_px));
        let rim_y = usize::from(rect.y).saturating_add(usize::from(border_px.max(1)));
        let b0 = usize::from(band_y);
        let b1 = b0.saturating_add(usize::from(band_h));
        if rim_y < b0 || rim_y >= b1 || rim_y >= rect.bottom() as usize {
            return;
        }
        let x0 = usize::from(rect.x).saturating_add(inset_x).min(stride);
        let x1 = (rect.right() as usize).saturating_sub(inset_x).min(stride);
        if x0 >= x1 {
            return;
        }
        let alpha_q8 = if focused { 72 } else { 26 };
        let off = (rim_y - b0).saturating_mul(stride);
        if let Some(row) = surface.get_mut(off + x0..off + x1) {
            crate::swar_pixel::blend_argb32_row_solid_swar(row, rim_px, alpha_q8);
        }
    }
}
