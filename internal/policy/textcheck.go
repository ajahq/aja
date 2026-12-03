package policy

import (
	"fmt"
	"unicode"
	"unicode/utf8"
)

// Policy text is what human approvers read and sign, so anything that can
// make the text on screen differ from the text the parser sees is refused
// (the "Trojan Source" class: bidi overrides, zero-width and other invisible
// format characters, controls, line separators).
//
// Decision: the lexer and the JSON model path both accept printable
// Unicode raw (any script, emoji, combining marks, symbols, punctuation and
// the Zs spaces such as U+00A0 and U+3000) and refuse everything else with an
// error naming the code point. Format writes accepted characters raw and
// escapes only ", \, newline and tab, exactly the escapes the lexer reads, so
// Format, Parse, Format is byte-identical. Format never emits \u or \U.
//
// Allowed: letters, marks, numbers, punctuation, symbols and Zs spaces, which
// excludes by construction C0/C1 controls and DEL (Cc), invisible format
// characters including bidi controls, ZWSP/ZWJ, BOM and tags (Cf), U+2028 and
// U+2029 (Zl, Zp), surrogates (Cs), private use (Co) and every code point the
// Go unicode tables do not assign (Cn, which includes the noncharacters
// U+FDD0-U+FDEF and U+xFFFE/U+xFFFF). NBSP is allowed: it looks like a space
// but never matches one in a pattern, so it fails closed.
//
// \n and \t are allowed by the caller where the context permits them; this
// predicate is the single rule shared by the lexer and the JSON path.

// disallowedRune reports whether r may not appear in policy text, other than
// the \n and \t the caller handles itself.
func disallowedRune(r rune) bool {
	if r == utf8.RuneError {
		return true
	}
	if r < 0x80 {
		return r < 0x20 || r == 0x7f
	}
	return !unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Zs)
}

// disallowedRuneMsg is the error text for a refused code point.
func disallowedRuneMsg(r rune) string {
	return fmt.Sprintf("U+%04X is not allowed in policy text", r)
}

// quote renders s as an .aja string literal. It escapes only the sequences
// the lexer accepts (\" \\ \n \t) and writes every other rune raw.
func quote(s string) string {
	b := make([]byte, 0, len(s)+2)
	b = append(b, '"')
	for _, r := range s {
		switch r {
		case '"':
			b = append(b, '\\', '"')
		case '\\':
			b = append(b, '\\', '\\')
		case '\n':
			b = append(b, '\\', 'n')
		case '\t':
			b = append(b, '\\', 't')
		default:
			b = utf8.AppendRune(b, r)
		}
	}
	return string(append(b, '"'))
}
