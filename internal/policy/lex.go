package policy

import (
	"unicode/utf8"
)

// Token kinds.
const (
	tIdent   = "ident"
	tString  = "string"
	tInteger = "integer"
	tTrue    = "true"
	tFalse   = "false"
	tEq      = "eq"
	tBraceO  = "brace_open"
	tBraceC  = "brace_close"
	tBrackO  = "bracket_open"
	tBrackC  = "bracket_close"
	tComma   = "comma"
	tNewline = "newline"
	tEOF     = "eof"
)

// Token is one lexed token with its 1-based line and column.
type Token struct {
	Kind string
	Val  string
	Line int
	Col  int
}

// Lexer lexes .aja input into tokens. The input must be valid UTF-8 and at
// most 256 KiB; otherwise it reports invalid_utf8 / too_large.
type Lexer struct {
	src  []byte
	pos  int // byte offset
	line int
	col  int
}

func NewLexer(src []byte) *Lexer {
	return &Lexer{src: src, line: 1, col: 1}
}

// Lex tokenizes the whole input. It stops at the first error and returns a
// *ParseError.
func (lx *Lexer) Lex() ([]Token, *ParseError) {
	if len(lx.src) > 256*1024 {
		return nil, &ParseError{1, 1, "too_large", "input is larger than 256 KiB"}
	}
	// Invalid UTF-8 fails closed at the first invalid byte (before any
	// token is produced).
	for lx.pos < len(lx.src) {
		r, w := utf8.DecodeRune(lx.src[lx.pos:])
		if r == utf8.RuneError && w == 1 {
			return nil, lx.errAt("invalid_utf8", "input is not valid UTF-8")
		}
		// Refuse invisible/bidi/format/unassigned code points anywhere in
		// the input, comments included (see disallowedRune). ASCII controls
		// keep their context-specific errors below.
		if r >= 0x80 && disallowedRune(r) {
			return nil, lx.errAt("bad_string", disallowedRuneMsg(r))
		}
		lx.pos += w
		if r == '\n' {
			lx.line++
			lx.col = 1
		} else {
			lx.col++
		}
	}
	lx.pos, lx.line, lx.col = 0, 1, 1
	var toks []Token
	for {
		lx.skipSpace()
		tok, err := lx.next()
		if err != nil {
			return nil, err
		}
		toks = append(toks, *tok)
		if tok.Kind == tEOF {
			return toks, nil
		}
	}
}

// skipSpace consumes spaces and tabs (not newlines).
func (lx *Lexer) skipSpace() {
	for lx.pos < len(lx.src) {
		c := lx.src[lx.pos]
		if c == ' ' || c == '\t' {
			lx.advance()
			continue
		}
		return
	}
}

// advance consumes one rune, updating line and col.
func (lx *Lexer) advance() (r rune, width int) {
	if lx.pos >= len(lx.src) {
		return 0, 0
	}
	r, w := utf8.DecodeRune(lx.src[lx.pos:])
	lx.pos += w
	if r == '\n' {
		lx.line++
		lx.col = 1
	} else {
		lx.col++
	}
	return r, w
}

func (lx *Lexer) peek() (r rune, width int) {
	if lx.pos >= len(lx.src) {
		return 0, 0
	}
	return utf8.DecodeRune(lx.src[lx.pos:])
}

// peekAt returns the rune n runes ahead (0 = current), without consuming.
func (lx *Lexer) peekAt(n int) (r rune, ok bool) {
	p := lx.pos
	for i := 0; i < n; i++ {
		if p >= len(lx.src) {
			return 0, false
		}
		_, w := utf8.DecodeRune(lx.src[p:])
		p += w
	}
	if p >= len(lx.src) {
		return 0, false
	}
	r2, _ := utf8.DecodeRune(lx.src[p:])
	return r2, true
}

// next lexes the next token. It assumes leading spaces/tabs are already
// skipped; newlines, comments and other structure are handled here.
func (lx *Lexer) next() (*Token, *ParseError) {
	r, _ := lx.peek()
	switch {
	case r == 0:
		return &Token{tEOF, "", lx.line, lx.col}, nil
	case r == '\n':
		lx.advance()
		return &Token{tNewline, "", lx.line, lx.col - 1}, nil
	case r == '\r':
		// \r\n is treated as \n; a lone \r is also a newline.
		next, _ := lx.peekAt(1)
		lx.advance()
		if next == '\n' {
			lx.advance()
		}
		return &Token{tNewline, "", lx.line, lx.col - 1}, nil
	case r == '#':
		lx.skipToNewline()
		return lx.next()
	case r == '/':
		next, _ := lx.peekAt(1)
		if next == '/' {
			lx.skipToNewline()
			return lx.next()
		}
		return nil, lx.errAt("syntax", "unexpected character '/'")
	case r == '=':
		lx.advance()
		return &Token{tEq, "=", lx.line, lx.col - 1}, nil
	case r == '{':
		lx.advance()
		return &Token{tBraceO, "{", lx.line, lx.col - 1}, nil
	case r == '}':
		lx.advance()
		return &Token{tBraceC, "}", lx.line, lx.col - 1}, nil
	case r == '[':
		lx.advance()
		return &Token{tBrackO, "[", lx.line, lx.col - 1}, nil
	case r == ']':
		lx.advance()
		return &Token{tBrackC, "]", lx.line, lx.col - 1}, nil
	case r == ',':
		lx.advance()
		return &Token{tComma, ",", lx.line, lx.col - 1}, nil
	case r == '"':
		return lx.lexString()
	case r >= '0' && r <= '9':
		return lx.lexInteger()
	case r >= 'a' && r <= 'z' || r == '_':
		return lx.lexIdent()
	default:
		return nil, lx.errAt("syntax", "unexpected character")
	}
}

func (lx *Lexer) errAt(code, msg string) *ParseError {
	return &ParseError{lx.line, lx.col, code, msg}
}

// skipToNewline consumes a comment to end of line (not including the newline).
func (lx *Lexer) skipToNewline() {
	for lx.pos < len(lx.src) {
		c := lx.src[lx.pos]
		if c == '\n' || c == '\r' {
			return
		}
		lx.advance()
	}
}

// lexString lexes a double-quoted string with escapes \" \\ \n \t.
func (lx *Lexer) lexString() (*Token, *ParseError) {
	startLine, startCol := lx.line, lx.col
	lx.advance() // consume opening quote
	var b []byte
	for {
		r, _ := lx.peek()
		switch r {
		case 0:
			return nil, lx.errAt("bad_string", "unterminated string")
		case '\n':
			return nil, &ParseError{startLine, startCol, "bad_string", "string contains a raw newline"}
		case '\r':
			next, _ := lx.peekAt(1)
			if next == '\n' {
				return nil, &ParseError{startLine, startCol, "bad_string", "string contains a raw newline"}
			}
			lx.advance()
			return nil, lx.errAt("bad_string", "string contains a control character")
		case '"':
			lx.advance()
			return &Token{tString, string(b), startLine, startCol}, nil
		case '\\':
			lx.advance()
			esc, _ := lx.peek()
			switch esc {
			case '"', '\\', 'n', 't':
				lx.advance()
				switch esc {
				case 'n':
					b = append(b, '\n')
				case 't':
					b = append(b, '\t')
				default:
					b = append(b, byte(esc))
				}
			default:
				return nil, lx.errAt("bad_string", "bad escape in string")
			}
		default:
			if disallowedRune(r) {
				return nil, lx.errAt("bad_string", disallowedRuneMsg(r)+" (control character in string)")
			}
			lx.advance()
			b = utf8.AppendRune(b, r)
		}
	}
}

// lexInteger lexes an integer: "0" | [1-9][0-9]{0,8}.
func (lx *Lexer) lexInteger() (*Token, *ParseError) {
	startLine, startCol := lx.line, lx.col
	var b []byte
	r, _ := lx.peek()
	if r == '0' {
		lx.advance()
		b = append(b, '0')
		next, _ := lx.peek()
		if next >= '0' && next <= '9' {
			return nil, &ParseError{startLine, startCol, "bad_number", "invalid number " + string(b)}
		}
		return &Token{tInteger, string(b), startLine, startCol}, nil
	}
	for r >= '0' && r <= '9' && len(b) < 9 {
		lx.advance()
		b = append(b, byte(r))
		r, _ = lx.peek()
	}
	if r >= '0' && r <= '9' {
		for r >= '0' && r <= '9' {
			lx.advance()
			r, _ = lx.peek()
		}
		return nil, &ParseError{startLine, startCol, "bad_number", "invalid number " + string(b)}
	}
	return &Token{tInteger, string(b), startLine, startCol}, nil
}

// lexIdent lexes an identifier or the true/false keywords.
func (lx *Lexer) lexIdent() (*Token, *ParseError) {
	startLine, startCol := lx.line, lx.col
	var b []byte
	for {
		r, _ := lx.peek()
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			lx.advance()
			b = append(b, byte(r))
		} else {
			break
		}
	}
	s := string(b)
	switch s {
	case "true":
		return &Token{tTrue, s, startLine, startCol}, nil
	case "false":
		return &Token{tFalse, s, startLine, startCol}, nil
	}
	return &Token{tIdent, s, startLine, startCol}, nil
}
