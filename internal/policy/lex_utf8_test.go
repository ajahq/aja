package policy

import (
	"testing"
)

func TestLexStringUTF8(t *testing.T) {
	tests := []struct {
		name string
		want string
	}{
		{name: "accented latin", want: "é"},
		{name: "euro sign", want: "€"},
		{name: "emoji", want: "smile 😀"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := "group \"g\" {\n  description = \"" + tt.want + "\"\n}\n"
			toks, err := NewLexer([]byte(src)).Lex()
			if err != nil {
				t.Fatalf("lex: %v", err)
			}
			var strs []string
			for _, tok := range toks {
				if tok.Kind == tString {
					strs = append(strs, tok.Val)
				}
			}
			if len(strs) != 2 || strs[0] != "g" || strs[1] != tt.want {
				t.Errorf("string tokens = %q, want [\"g\" %q]", strs, tt.want)
			}
		})
	}
}
