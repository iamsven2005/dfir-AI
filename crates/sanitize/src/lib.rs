/// Sanitize text for terminal display, neutralizing hostile content in
/// evidence-derived strings before they reach a terminal or log.
///
/// Port of `.reference/internal/sanitize/sanitize.go` (`Terminal`):
///
/// * `\t`, `\n` and `\r` become a single space.
/// * C0/C1 control characters (U+0000..U+001F and U+007F..U+009F, including
///   ESC, which neutralizes ANSI escape sequences) become U+FFFD.
/// * Invisible / reordering Unicode — bidi controls, zero-width characters,
///   Unicode tag characters and the remaining Unicode `Cf` format
///   characters — is dropped entirely.
/// * All other characters pass through unchanged.
pub fn terminal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\t' | '\n' | '\r' => out.push(' '),
            c if (c as u32) < 0x20 || ((0x7f..=0x9f).contains(&(c as u32))) => {
                out.push('\u{FFFD}');
            }
            c if is_invisible(c) => {}
            c => out.push(c),
        }
    }
    out
}

/// Whether `c` is an invisible / reordering Unicode character that should be
/// dropped entirely. Mirrors `isInvisible` in the original Go implementation, including its
/// `unicode.Is(unicode.Cf, r)` catch-all for remaining format characters.
fn is_invisible(c: char) -> bool {
    let cp = c as u32;
    match cp {
        // Zero-width space/joiners, LRM/RLM.
        0x200B..=0x200F => true,
        // Bidi embedding/override.
        0x202A..=0x202E => true,
        // Bidi isolates.
        0x2066..=0x2069 => true,
        // Zero-width no-break space / BOM.
        0xFEFF => true,
        // Unicode tag characters (ASCII smuggling).
        0xE0000..=0xE007F => true,
        // Remaining Unicode `Cf` (Other, Format) characters.
        0x00AD => true,            // SOFT HYPHEN
        0x0600..=0x0605 => true,   // ARABIC NUMBER SIGN etc.
        0x061C => true,            // ARABIC LETTER MARK
        0x06DD => true,            // ARABIC END OF AYAH
        0x06DE => true,            // ARABIC START OF RUB EL HIZB
        0x06E5..=0x06E6 => true,   // ARABIC...
        0x06ED => true,            // ARABIC...
        0x070F => true,            // SYRIAC ABBREVIATION MARK
        0x08E2 => true,            // ARABIC...
        0x0890..=0x0891 => true,   // ARABIC...
        0x08E3..=0x08E4 => true,   // ARABIC...
        0x180E => true,            // MONGOLIAN VOWEL SEPARATOR
        0x2060..=0x2064 => true,   // WORD JOINER, FUNCTIONAL FORMAT...
        0x206A..=0x206F => true,   // INHIBIT SYMMETRIC SWAPPING etc.
        0x3164 => true,            // HANGUL FILLER
        0xFFA0 => true,            // HALFWIDTH HANGUL FILLER
        0xFE00..=0xFE0F => true,   // VARIATION SELECTOR-1..16
        0xFFF9..=0xFFFB => true,   // INTERLINEAR ANNOTATION...
        0x1BCA0..=0x1BCA3 => true, // SHORTHAND FORMAT...
        0x1D173..=0x1D17A => true, // MUSICAL SYMBOL...
        0xE0100..=0xE01EF => true, // VARIATION SELECTOR-17..256
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_ansi_escapes() {
        // Go: ESC is a C0 control, replaced by U+FFFD; the rest of the
        // sequence is ordinary printable text and survives.
        let out = terminal("before\x1b[2J\x1b[1;31mafter");
        assert!(!out.contains('\x1b'));
        assert_eq!(out, "before\u{FFFD}[2J\u{FFFD}[1;31mafter");
    }

    #[test]
    fn strips_control_characters() {
        // C0 controls, DEL, and C1 controls all become U+FFFD.
        assert_eq!(
            terminal("\x00\x07\x1b\x7f\u{85}\u{9f}"),
            "\u{FFFD}".repeat(6)
        );
        // Space (U+0020) is not a control for this purpose and is preserved.
        assert_eq!(terminal("a b"), "a b");
    }

    #[test]
    fn strips_bidi_controls() {
        // U+202A..U+202E (embedding/override) and U+2066..U+2069 (isolates).
        for cp in [
            0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069,
        ] {
            let input = format!("a{}b", char::from_u32(cp).unwrap());
            assert_eq!(terminal(&input), "ab", "U+{cp:04X} should be dropped");
        }
        assert_eq!(terminal("user\u{202E}txt.exe"), "usertxt.exe");
    }

    #[test]
    fn strips_zero_width_characters() {
        // U+200B..U+200E, U+200F, and U+FEFF.
        for cp in [0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0xFEFF] {
            let input = format!("a{}b", char::from_u32(cp).unwrap());
            assert_eq!(terminal(&input), "ab", "U+{cp:04X} should be dropped");
        }
        assert_eq!(terminal("user\u{200B}\u{FEFF}"), "user");
    }

    #[test]
    fn strips_unicode_tag_characters() {
        // Go test: tag characters smuggling "ignore".
        let input = "hello\u{E0069}\u{E0067}\u{E006E}\u{E006F}\u{E0072}\u{E0065}";
        assert_eq!(terminal(input), "hello");
        // Boundaries of the tag range.
        assert_eq!(terminal("a\u{E0000}b\u{E007F}c"), "abc");
    }

    #[test]
    fn strips_other_format_characters() {
        // Remaining `Cf` characters beyond the explicit ranges.
        assert_eq!(terminal("a\u{00AD}b"), "ab"); // SOFT HYPHEN
        assert_eq!(terminal("a\u{2060}b"), "ab"); // WORD JOINER
        assert_eq!(terminal("a\u{FE0F}b"), "ab"); // VARIATION SELECTOR-16
        assert_eq!(terminal("a\u{061C}b"), "ab"); // ARABIC LETTER MARK
    }

    #[test]
    fn tab_newline_and_carriage_return_become_spaces() {
        // Go converts all three to a single space (not preserved verbatim).
        assert_eq!(terminal("a\tb\nc\rd"), "a b c d");
        assert_eq!(terminal("\t\n\r"), "   ");
    }

    #[test]
    fn preserves_normal_text() {
        let input = "normal path /Users/x/.claude/projects \u{2014} \u{5E9}\u{5D1}\u{5D1}\u{5D5}\u{5D5}\u{5D9}\u{5D4} \u{4E2D}\u{6587} ok";
        assert_eq!(terminal(input), input);
        assert_eq!(terminal(""), "");
        assert_eq!(terminal("plain ascii 123 !@#"), "plain ascii 123 !@#");
    }
}
