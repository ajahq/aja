package policy

import (
	"testing"
)

func TestParse(t *testing.T) {
	tests := []struct {
		name    string
		src     string
		wantErr bool
		errCode string
	}{
		{name: "empty file", src: ""},
		{name: "single group", src: "group \"a\" {\n  members = [\"x\"]\n}\n"},
		{name: "group with description", src: "group \"a\" {\n  description = \"desc\"\n  members = [\"x\"]\n}\n"},
		{name: "settings block", src: "settings {\n  policy_approvers = [\"a\"]\n}\n"},
		{name: "rule with ssh", src: "rule \"r\" {\n  ssh {\n    hosts = [\"h\"]\n    logins = [\"l\"]\n  }\n  max_ttl = \"1h\"\n  approvers = [\"a\"]\n}\n"},
		{name: "rule with k8s", src: "rule \"r\" {\n  k8s {\n    cluster = \"c\"\n    namespaces = [\"n\"]\n    resources = [\"pods\"]\n    verbs = [\"get\"]\n  }\n  max_ttl = \"1h\"\n  approvers = [\"a\"]\n}\n"},
		{name: "rule with deny", src: "rule \"r\" {\n  decision = \"deny\"\n  ssh {\n    logins = [\"root\"]\n  }\n}\n"},
		{name: "multiple items", src: "group \"a\" {\n  members = [\"x\"]\n}\nsettings {\n  policy_approvers = [\"a\"]\n}\nrule \"r\" {\n  ssh {\n    hosts = [\"h\"]\n    logins = [\"l\"]\n  }\n  max_ttl = \"1h\"\n  approvers = [\"a\"]\n}\n"},
		{name: "comments", src: "# comment\n// comment\ngroup \"a\" {\n  members = [\"x\"]\n}\n"},
		{name: "empty list", src: "group \"a\" {\n  members = []\n}\n"},
		{name: "list with trailing comma", src: "group \"a\" {\n  members = [\"x\", \"y\",]\n}\n"},
		{name: "multi-line list", src: "group \"a\" {\n  members = [\n    \"x\",\n    \"y\",\n  ]\n}\n"},
		{name: "integer value", src: "settings {\n  policy_approvers = [\"a\"]\n  policy_approvals = 2\n}\n"},
		{name: "bool value", src: "rule \"r\" {\n  ssh {\n    hosts = [\"h\"]\n    logins = [\"l\"]\n    full_shell = true\n  }\n  max_ttl = \"1h\"\n  approvers = [\"a\"]\n}\n"},
		{name: "CRLF line endings", src: "group \"a\" {\r\n  members = [\"x\"]\r\n}\r\n"},
		{name: "tab whitespace", src: "group \"a\" {\n\tmembers = [\"x\"]\n}\n"},
		{name: "escaped quote in string", src: "group \"a\" {\n  description = \"has \\\" quote\"\n  members = [\"x\"]\n}\n"},
		{name: "unterminated string", src: "group \"a {", wantErr: true, errCode: "bad_string"},
		{name: "string with raw newline", src: "group \"a\n\" {\n}\n", wantErr: true, errCode: "bad_string"},
		{name: "string with bad escape", src: "group \"a\\q\" {\n}\n", wantErr: true, errCode: "bad_string"},
		{name: "bad number leading zero", src: "settings {\n  policy_approvers = [\"a\"]\n  policy_approvals = 01\n}\n", wantErr: true, errCode: "bad_number"},
		{name: "number too large", src: "settings {\n  policy_approvers = [\"a\"]\n  policy_approvals = 9999999999\n}\n", wantErr: true, errCode: "bad_number"},
		{name: "unexpected char", src: "group @ \"a\" {\n}\n", wantErr: true, errCode: "syntax"},
		{name: "missing brace", src: "group \"a\" {\n  members = [\"x\"]\n", wantErr: true, errCode: "syntax"},
		{name: "unexpected token at top", src: "42\n", wantErr: true, errCode: "syntax"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := Parse([]byte(tt.src))
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				if tt.errCode != "" && err.Code != tt.errCode {
					t.Errorf("err code = %q, want %q", err.Code, tt.errCode)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			_ = f
		})
	}
}

func TestParseLineCol(t *testing.T) {
	src := "group \"a\" {\n  x = 42\n  y = 01\n}\n"
	_, err := Parse([]byte(src))
	if err == nil {
		t.Fatal("expected error for bad number")
	}
	// The 01 is on line 3, col 7.
	if err.Line != 3 || err.Col != 7 {
		t.Errorf("err at %d:%d, want 3:7", err.Line, err.Col)
	}
}

func TestParseTooLarge(t *testing.T) {
	// Over 256 KiB.
	src := make([]byte, 256*1024+1)
	for i := range src {
		src[i] = 'a'
	}
	_, err := Parse(src)
	if err == nil {
		t.Fatal("expected error for too large")
	}
	if err.Code != "too_large" {
		t.Errorf("err code = %q, want too_large", err.Code)
	}
}
