package policy

import (
	"reflect"
	"testing"
)

// An empty optional list compiles to the same policy as an omitted one.
// Format leaves an empty optional list out of the text, so the two must be
// equal or the formatted text would compile to a different policy.
func TestCompileEmptyOptionalListEqualsOmitted(t *testing.T) {
	const sshRule = "rule \"r\" {\n  ssh {\n    hosts = [\"web1\"]\n    logins = [\"deploy\"]\n%s  }\n  max_ttl = \"1m\"\n  approvers = [\"g\"]\n}\n"
	const settings = "settings {\n  policy_approvers = [\"g\"]\n}\n"
	cases := []struct{ name, withEmpty, omitted string }{
		{"ssh commands",
			groupsWith("") + settings + sprintf(sshRule, "    commands = []\n"),
			groupsWith("") + settings + sprintf(sshRule, "")},
		{"group agents",
			groupsWith("  agents = []\n") + settings + sprintf(sshRule, ""),
			groupsWith("") + settings + sprintf(sshRule, "")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := compileOK(t, c.withEmpty)
			b := compileOK(t, c.omitted)
			if !reflect.DeepEqual(a, b) {
				t.Fatalf("empty list differs from omitted:\n%s\n%s", policyDump(a), policyDump(b))
			}
			// The formatted text must compile to an equal policy.
			c2 := compileOK(t, string(Format(a)))
			if !reflect.DeepEqual(a, c2) {
				t.Fatalf("formatted text compiles differently:\n%s\n%s", policyDump(a), policyDump(c2))
			}
		})
	}
}

func groupsWith(extra string) string {
	return "group \"g\" {\n  members = [\"a\"]\n" + extra + "}\n"
}

func sprintf(f, a string) string { return replaceOnce(f, "%s", a) }

func replaceOnce(s, old, new string) string {
	for i := 0; i+len(old) <= len(s); i++ {
		if s[i:i+len(old)] == old {
			return s[:i] + new + s[i+len(old):]
		}
	}
	return s
}

func compileOK(t *testing.T, src string) *Policy {
	t.Helper()
	f, err := Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	p, errs := Compile(f, fuzzCeil)
	if len(errs) > 0 {
		t.Fatalf("%v\n%s", errs, src)
	}
	return p
}
