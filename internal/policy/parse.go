package policy

import (
	"strconv"
)

// Value is one parsed value with its line:col.
type Value struct {
	Line  int
	Col   int
	Kind  string  // "string" | "integer" | "bool" | "list"
	Str   string  // for string
	Int   int64   // for integer
	Bool  bool    // for bool
	Items []Value // for list
}

// Attr is one `ident = value` with positions of the ident and the value.
type Attr struct {
	IdentLine int
	IdentCol  int
	Name      string
	Val       Value
}

// Block is one `ident [string] { items }` with the label's position.
type Block struct {
	IdentLine int
	IdentCol  int
	Name      string
	Label     string
	LabelLine int
	LabelCol  int
	Attrs     []Attr
	Blocks    []Block
}

// File is the parsed .aja document.
type File struct {
	Attrs  []Attr
	Blocks []Block
}

// Parse parses .aja text into a File. It stops at the first error and
// returns a *ParseError.
func Parse(src []byte) (*File, *ParseError) {
	toks, err := NewLexer(src).Lex()
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks}
	f, err := p.parseFile()
	if err != nil {
		return nil, err
	}
	return f, nil
}

type parser struct {
	toks []Token
	pos  int
}

func (p *parser) cur() Token { return p.toks[p.pos] }

func (p *parser) next() Token {
	t := p.toks[p.pos]
	p.pos++
	return t
}

// skipNewlines consumes newlines between items.
func (p *parser) skipNewlines() {
	for p.cur().Kind == tNewline {
		p.next()
	}
}

// parseItem parses a newline-terminated item; the trailing newline (if any)
// is consumed.
func (p *parser) parseItem() (any, bool, *ParseError) {
	p.skipNewlines()
	t := p.cur()
	switch t.Kind {
	case tEOF:
		return nil, false, nil
	case tIdent:
		p.next()
		if p.cur().Kind == tString {
			b, err := p.parseBlockBody(t)
			if err != nil {
				return nil, false, err
			}
			p.expectNewline()
			return b, true, nil
		}
		if p.cur().Kind == tBraceO {
			b, err := p.parseBlockBody(t)
			if err != nil {
				return nil, false, err
			}
			p.expectNewline()
			return b, true, nil
		}
		if p.cur().Kind != tEq {
			return nil, false, &ParseError{t.Line, t.Col, "syntax", "expected \"=\" or \"{\""}
		}
		p.next()
		v, err := p.parseValue()
		if err != nil {
			return nil, false, err
		}
		p.expectNewline()
		a := Attr{IdentLine: t.Line, IdentCol: t.Col, Name: t.Val, Val: v}
		return a, true, nil
	default:
		return nil, false, &ParseError{t.Line, t.Col, "syntax", "unexpected token"}
	}
}

// expectNewline ensures the item ends at a newline or EOF.
func (p *parser) expectNewline() *ParseError {
	if p.cur().Kind == tEOF {
		return nil
	}
	t := p.cur()
	if t.Kind != tNewline {
		return &ParseError{t.Line, t.Col, "syntax", "expected end of line"}
	}
	p.next()
	return nil
}

// parseBlockBody parses after the block's ident has been consumed and the
// opening brace seen.
func (p *parser) parseBlockBody(ident Token) (*Block, *ParseError) {
	b := &Block{IdentLine: ident.Line, IdentCol: ident.Col, Name: ident.Val}
	if p.cur().Kind == tString {
		st := p.next()
		b.Label = st.Val
		b.LabelLine = st.Line
		b.LabelCol = st.Col
	}
	if p.cur().Kind != tBraceO {
		return nil, &ParseError{p.cur().Line, p.cur().Col, "syntax", "expected \"{\""}
	}
	p.next()
	for {
		p.skipNewlines()
		if p.cur().Kind == tBraceC {
			p.next()
			return b, nil
		}
		if p.cur().Kind == tEOF {
			return nil, &ParseError{p.cur().Line, p.cur().Col, "syntax", "expected \"}\""}
		}
		item, ok, err := p.parseItem()
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, &ParseError{p.cur().Line, p.cur().Col, "syntax", "expected item"}
		}
		switch v := item.(type) {
		case *Block:
			b.Blocks = append(b.Blocks, *v)
		case Attr:
			b.Attrs = append(b.Attrs, v)
		}
	}
}

func (p *parser) parseFile() (*File, *ParseError) {
	f := &File{}
	p.skipNewlines()
	for {
		p.skipNewlines()
		if p.cur().Kind == tEOF {
			return f, nil
		}
		item, ok, err := p.parseItem()
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, &ParseError{p.cur().Line, p.cur().Col, "syntax", "expected item"}
		}
		switch v := item.(type) {
		case *Block:
			f.Blocks = append(f.Blocks, *v)
		case Attr:
			f.Attrs = append(f.Attrs, v)
		}
	}
}

func (p *parser) parseValue() (Value, *ParseError) {
	t := p.cur()
	switch t.Kind {
	case tString:
		p.next()
		return Value{Line: t.Line, Col: t.Col, Kind: "string", Str: t.Val}, nil
	case tInteger:
		p.next()
		n, err := strconv.ParseInt(t.Val, 10, 64)
		if err != nil {
			return Value{}, &ParseError{t.Line, t.Col, "bad_number", "invalid number " + t.Val}
		}
		return Value{Line: t.Line, Col: t.Col, Kind: "integer", Int: n}, nil
	case tTrue, tFalse:
		p.next()
		return Value{Line: t.Line, Col: t.Col, Kind: "bool", Bool: t.Kind == tTrue}, nil
	case tBrackO:
		p.next()
		v := Value{Line: t.Line, Col: t.Col, Kind: "list"}
		for {
			p.skipNewlines()
			if p.cur().Kind == tBrackC {
				p.next()
				return v, nil
			}
			item, err := p.parseValue()
			if err != nil {
				return Value{}, err
			}
			v.Items = append(v.Items, item)
			p.skipNewlines()
			if p.cur().Kind == tComma {
				p.next()
				p.skipNewlines()
				if p.cur().Kind == tBrackC {
					// Trailing comma.
					p.next()
					return v, nil
				}
				continue
			}
			if p.cur().Kind == tBrackC {
				p.next()
				return v, nil
			}
			return Value{}, &ParseError{p.cur().Line, p.cur().Col, "syntax", "expected \",\" or \"]\""}
		}
	default:
		return Value{}, &ParseError{t.Line, t.Col, "syntax", "unexpected value"}
	}
}
