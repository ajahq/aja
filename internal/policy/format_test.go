package policy

import (
	"bytes"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

var testCeil = Ceilings{
	Agents: []string{"assistant", "worker"},
	Hosts: []HostCeiling{
		{Name: "web1", Logins: []string{"deploy", "readonly"}},
	},
	Clusters: []ClusterCeiling{
		{Name: "prod", Namespaces: []NSCeiling{
			{Name: "aja-lab", Resources: map[string][]string{
				"pods": {"get", "list", "delete", "watch", "patch"},
			}},
		}},
	},
	MaxTTL:    3600,
	K8sMaxTTL: 3600,
}

func loadExample(t *testing.T) *Policy {
	t.Helper()
	raw, err := os.ReadFile("testdata/example.aja")
	if err != nil {
		t.Fatal(err)
	}
	f, perr := Parse(raw)
	if perr != nil {
		t.Fatal("parse error:", perr)
	}
	p, errs := Compile(f, testCeil)
	if len(errs) > 0 {
		t.Fatal("compile errors:", errs)
	}
	return p
}

func TestFormatGolden(t *testing.T) {
	p := loadExample(t)
	got := Format(p)

	want, err := os.ReadFile("testdata/example.golden")
	if err != nil {
		t.Fatal("read golden:", err)
	}
	if string(got) != string(want) {
		t.Errorf("Format output differs from golden:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestFormatIdempotent(t *testing.T) {
	p := loadExample(t)
	out1 := Format(p)

	f2, perr := Parse(out1)
	if perr != nil {
		t.Fatal("re-parse error:", perr)
	}
	p2, errs := Compile(f2, testCeil)
	if len(errs) > 0 {
		t.Fatal("re-compile errors:", errs)
	}
	out2 := Format(p2)

	if string(out1) != string(out2) {
		t.Errorf("Format not idempotent:\nfirst:\n%s\nsecond:\n%s", out1, out2)
	}
}

func TestFormatJSONRoundTrip(t *testing.T) {
	p := loadExample(t)
	out1 := Format(p)

	jsonBytes, err := json.Marshal(p)
	if err != nil {
		t.Fatal("json marshal:", err)
	}
	var p2 Policy
	if err := json.Unmarshal(jsonBytes, &p2); err != nil {
		t.Fatal("json unmarshal:", err)
	}
	out2 := Format(&p2)

	if string(out1) != string(out2) {
		t.Errorf("JSON round-trip not idempotent:\nfirst:\n%s\nsecond:\n%s", out1, out2)
	}
}

func formatSrc(desc string) string {
	return "group \"g\" {\n  description = " + desc + "\n  members = [\"a\"]\n}\n"
}

func TestFormatRoundTripRawPrintable(t *testing.T) {
	for _, s := range []string{"nbsp here", "smile \U0001F600", "你好 世界", "café é", "ideographic　space"} {
		f, perr := Parse([]byte(formatSrc(quote(s))))
		if perr != nil {
			t.Fatalf("%q: %v", s, perr)
		}
		p := PolicyFromAST(f)
		out1 := Format(p)
		if !bytes.Contains(out1, []byte(s)) {
			t.Fatalf("%q not written raw: %q", s, out1)
		}
		if bytes.Contains(out1, []byte(`\u`)) || bytes.Contains(out1, []byte(`\U`)) {
			t.Fatalf("Format emitted a \\u escape: %q", out1)
		}
		f2, perr := Parse(out1)
		if perr != nil {
			t.Fatalf("%q reparse: %v", s, perr)
		}
		if out2 := Format(PolicyFromAST(f2)); !bytes.Equal(out1, out2) {
			t.Fatalf("not idempotent:\n%s\n%s", out1, out2)
		}
	}
}

func TestFormatStructuralCharsRoundTrip(t *testing.T) {
	s := "a\"b\\c\nd\te\\\"\\n"
	f, perr := Parse([]byte(formatSrc(quote(s))))
	if perr != nil {
		t.Fatal(perr)
	}
	p := PolicyFromAST(f)
	if p.Groups[0].Description != s {
		t.Fatalf("got %q", p.Groups[0].Description)
	}
	out1 := Format(p)
	f2, perr := Parse(out1)
	if perr != nil {
		t.Fatal(perr)
	}
	p2 := PolicyFromAST(f2)
	if p2.Groups[0].Description != s || len(p2.Groups) != 1 || !bytes.Equal(out1, Format(p2)) {
		t.Fatalf("round trip changed: %q", p2.Groups[0].Description)
	}
}

var formatRejected = []struct {
	name string
	r    rune
}{
	{"C0 ESC", 0x1b}, {"NUL", 0}, {"DEL", 0x7f}, {"C1 NEL", 0x85}, {"C1 0x9f", 0x9f},
	{"ALM", 0x61c}, {"LRM", 0x200e}, {"RLM", 0x200f},
	{"LRE", 0x202a}, {"RLO", 0x202e}, {"LRI", 0x2066}, {"PDI", 0x2069},
	{"ZWSP", 0x200b}, {"ZWNJ", 0x200c}, {"ZWJ", 0x200d}, {"BOM", 0xfeff}, {"WJ", 0x2060}, {"tag", 0xe0041},
	{"LS", 0x2028}, {"PS", 0x2029},
	{"private use", 0xe000}, {"private use plane 15", 0xf0000},
	{"noncharacter FDD0", 0xfdd0}, {"noncharacter FFFE", 0xfffe}, {"noncharacter 1FFFF", 0x1ffff},
	{"unassigned 32600", 0x32600}, {"surrogate", 0xd800},
}

func TestFormatLexerRejects(t *testing.T) {
	for _, c := range formatRejected {
		if c.r == 0xd800 {
			continue // not encodable as UTF-8; covered by TestFormatInvalidUTF8
		}
		want := "U+" + strings.ToUpper(hex4(c.r))
		// inside a string, and inside a comment (except ASCII controls,
		// which have their own context errors there)
		_, perr := Parse([]byte(formatSrc(`"x` + string(c.r) + `y"`)))
		if perr == nil || perr.Code != "bad_string" {
			t.Errorf("%s in string: %v", c.name, perr)
		} else if c.r >= 0x80 && !strings.Contains(perr.Msg, want+" is not allowed in policy text") {
			t.Errorf("%s: message %q lacks %s", c.name, perr.Msg, want)
		}
		if c.r >= 0x80 {
			_, perr = Parse([]byte("# note " + string(c.r) + "\n" + formatSrc(`"ok"`)))
			if perr == nil || !strings.Contains(perr.Msg, want) {
				t.Errorf("%s in comment: %v", c.name, perr)
			}
		}
	}
}

func hex4(r rune) string {
	const d = "0123456789abcdef"
	var b []byte
	for v := int(r); v > 0; v >>= 4 {
		b = append([]byte{d[v&15]}, b...)
	}
	for len(b) < 4 {
		b = append([]byte{'0'}, b...)
	}
	return string(b)
}

func TestFormatInvalidUTF8(t *testing.T) {
	// UTF-8 encoded surrogate (ED A0 80) and a lone continuation byte.
	for _, in := range []string{"x = \"\xed\xa0\x80\"\n", "x = \"\x80\"\n"} {
		if _, perr := Parse([]byte(in)); perr == nil || perr.Code != "invalid_utf8" {
			t.Errorf("%q: %v", in, perr)
		}
	}
}

func TestFormatModelRejectsSameSet(t *testing.T) {
	for _, c := range formatRejected {
		if c.r == 0xd800 {
			continue
		}
		for name, p := range map[string]*Policy{
			"description": {Groups: []Group{{Name: "g", Description: "a" + string(c.r), Members: []string{"a"}}}},
			"member":      {Groups: []Group{{Name: "g", Members: []string{"a" + string(c.r)}}}},
			"hint":        {Settings: &Settings{ReasonHint: "a" + string(c.r)}},
		} {
			out, errs := FormatModel(p)
			if len(errs) != 1 || errs[0].Code != "bad_string" || !strings.Contains(errs[0].Msg, "is not allowed in policy text") || out != nil {
				t.Errorf("%s/%s: %v", c.name, name, errs)
			}
		}
	}
	// Invalid UTF-8 in a model string.
	p := &Policy{Groups: []Group{{Name: "g", Description: "a\xffb", Members: []string{"a"}}}}
	if _, errs := FormatModel(p); len(errs) != 1 {
		t.Errorf("invalid utf8: %v", errs)
	}
	// And the accepted set is accepted.
	p = &Policy{Groups: []Group{{Name: "g", Description: "x \U0001F600你\n\t\"\\", Members: []string{"a"}}}}
	out, errs := FormatModel(p)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	if _, perr := Parse(out); perr != nil {
		t.Fatal(perr)
	}
}

// The JSON model the policy forms send must become text without losing a
// field. The two-person setting and the reason patterns are part of the
// policy: a form edit that drops them changes what the policy means.

// formModelFixture is a model with the fields the language knows: the settings
// (the policy approvers, the policy approvals, the approval window, the
// two-person rule, the reason pattern and its hint), the roles and the
// rules (the description, the decision, the agents, the max_ttl, the
// approvers, the approvals, the notify flag, the reason pattern and its
// hint, the ssh block and the k8s block).
func formModelFixture() *Policy {
	twoPerson := false
	notify := true
	return &Policy{
		Groups: []Group{{Name: "ops", Description: "the team", Members: []string{"gracie"}}},
		Roles:  &Roles{Owners: []string{"gracie"}},
		Settings: &Settings{
			PolicyApprovers: []string{"ops"},
			PolicyApprovals: 2,
			ApprovalWindow:  "30m",
			TwoPerson:       &twoPerson,
			ReasonPattern:   "TICKET-[0-9]+",
			ReasonHint:      "the ticket id",
		},
		Rules: []Rule{
			{
				Name:          "web-access",
				Description:   "the web servers",
				Decision:      "approve",
				Agents:        []string{"assistant"},
				MaxTTLSeconds: 3600,
				Approvers:     []string{"ops"},
				Approvals:     2,
				ReasonPattern: "TICKET-[0-9]+",
				ReasonHint:    "the ticket id",
				SSH:           &SSHPolicy{Hosts: []string{"web1"}, Logins: []string{"deploy"}},
			},
			{
				Name:          "read-only",
				Description:   "read only",
				Decision:      "allow",
				Notify:        &notify,
				MaxTTLSeconds: 900,
				SSH:           &SSHPolicy{Hosts: []string{"web1"}, Logins: []string{"readonly"}},
			},
			{
				Name:        "no-pods",
				Description: "never the pods",
				Decision:    "deny",
				Agents:      []string{"assistant"},
				K8s: &K8sPolicy{
					Cluster:    "prod",
					Namespaces: []string{"aja-lab"},
					Resources:  []string{"pods"},
					Verbs:      []string{"get", "list"},
					Names:      []string{"web-*"},
				},
			},
			{
				Name:          "s3-deploy",
				Description:   "deploy the site",
				Decision:      "approve",
				Agents:        []string{"assistant"},
				MaxTTLSeconds: 1800,
				Approvers:     []string{"ops"},
				Approvals:     1,
				AWS: &AWSPolicy{
					Account:   "prod",
					Role:      "deploy",
					Actions:   []string{"s3:PutObject", "s3:Get*"},
					Resources: []string{"arn:aws:s3:::example-site/*"},
					Regions:   []string{"eu-west-2"},
				},
			},
		},
	}
}

// TestFormatModelKeepsEveryField: the text built from the model carries
// every field of the model: a form edit cannot drop the two-person setting,
// the reason patterns or the notify flag.
func TestFormatModelKeepsEveryField(t *testing.T) {
	text, errs := FormatModel(formModelFixture())
	if len(errs) > 0 {
		t.Fatalf("FormatModel: %v", errs)
	}
	out := string(text)
	wants := []struct {
		pattern string
		count   int
	}{
		{`(?m)^\s*two_person\s*=\s*false$`, 1},
		{`(?m)^\s*reason_pattern\s*=\s*"TICKET-\[0-9\]\+"$`, 2},
		{`(?m)^\s*reason_hint\s*=\s*"the ticket id"$`, 2},
		{`(?m)^\s*policy_approvals\s*=\s*2$`, 1},
		{`(?m)^\s*approval_window\s*=\s*"30m"$`, 1},
		{`(?m)^\s*max_ttl\s*=\s*"1h"$`, 1},
		{`(?m)^\s*max_ttl\s*=\s*"15m"$`, 1},
		{`(?m)^\s*approvals\s*=\s*2$`, 1},
		{`(?m)^\s*notify\s*=\s*true$`, 1},
		{`(?m)^\s*agents\s*=\s*\["assistant"\]$`, 3},
		{`(?m)^\s*approvers\s*=\s*\["ops"\]$`, 2},
		{`(?m)^\s*description\s*=\s*"the web servers"$`, 1},
		{`(?m)^\s*decision\s*=\s*"allow"$`, 1},
		{`(?m)^\s*decision\s*=\s*"deny"$`, 1},
		{`(?m)^\s*cluster\s*=\s*"prod"$`, 1},
		{`(?m)^\s*namespaces\s*=\s*\["aja-lab"\]$`, 1},
		{`(?m)^\s*resources\s*=\s*\["pods"\]$`, 1},
		{`(?m)^\s*verbs\s*=\s*\["get", "list"\]$`, 1},
		{`(?m)^\s*names\s*=\s*\["web-\*"\]$`, 1},
		{`(?m)^\s*account\s*=\s*"prod"$`, 1},
		{`(?m)^\s*role\s*=\s*"deploy"$`, 1},
		{`(?m)^\s*actions\s*=\s*\["s3:PutObject", "s3:Get\*"\]$`, 1},
		{`(?m)^\s*resources\s*=\s*\["arn:aws:s3:::example-site/\*"\]$`, 1},
		{`(?m)^\s*regions\s*=\s*\["eu-west-2"\]$`, 1},
		{`(?m)^\s*hosts\s*=\s*\["web1"\]$`, 2},
		{`(?m)^\s*logins\s*=\s*\["deploy"\]$`, 1},
	}
	for _, want := range wants {
		got := len(regexp.MustCompile(want.pattern).FindAllString(out, -1))
		if got != want.count {
			t.Errorf("the text has %d matches of %q, want %d:\n%s", got, want.pattern, want.count, out)
		}
	}
}

// TestFormatModelFillsTheMissingLists: a model that leaves the lists the
// language requires out gets a text that parses: the lists are written
// empty, so the compiler says what is missing instead of the parser
// choking on the text.
func TestFormatModelFillsTheMissingLists(t *testing.T) {
	text, errs := FormatModel(&Policy{
		Groups:   []Group{{Name: "ops"}},
		Settings: &Settings{},
		Roles:    &Roles{},
	})
	if len(errs) > 0 {
		t.Fatalf("FormatModel: %v", errs)
	}
	f, perr := Parse(text)
	if perr != nil {
		t.Fatalf("the text does not parse: %v\n%s", perr, text)
	}
	if _, errs := Compile(f, testCeil); len(errs) == 0 {
		t.Error("the policy compiles, want the errors of the missing fields")
	}
}

// TestFormatModelLeavesTheModelAlone: the model of the caller is not
// changed: the lists it leaves out stay nil.
func TestFormatModelLeavesTheModelAlone(t *testing.T) {
	m := &Policy{Groups: []Group{{Name: "ops"}}}
	if _, errs := FormatModel(m); len(errs) > 0 {
		t.Fatalf("FormatModel: %v", errs)
	}
	if m.Groups[0].Members != nil {
		t.Error("FormatModel changed the members of the model's group")
	}
}

// TestFormatModelRefusesTwoConnectorBlocks: a rule with both connector
// blocks cannot be written: the text would keep one of them and drop the
// other, so the model is refused instead.
func TestFormatModelRefusesTwoConnectorBlocks(t *testing.T) {
	m := formModelFixture()
	m.Rules[0].K8s = &K8sPolicy{Cluster: "prod"}
	_, errs := FormatModel(m)
	if len(errs) != 1 {
		t.Fatalf("FormatModel: %v, want one error", errs)
	}
	if errs[0].Code != "duplicate" {
		t.Errorf("the error code is %q, want %q", errs[0].Code, "duplicate")
	}
}

func TestFormatModelRejectsControlCharsInReasonText(t *testing.T) {
	p := &Policy{Settings: &Settings{ReasonPattern: "^A$", ReasonHint: "x\u001b[31m"}}
	if _, errs := FormatModel(p); len(errs) != 1 || errs[0].Code != "bad_string" {
		t.Fatalf("settings: %v", errs)
	}
	p = &Policy{Rules: []Rule{{Name: "r", ReasonPattern: "^A$", ReasonHint: "ok\u202e"}}}
	if _, errs := FormatModel(p); len(errs) != 1 {
		t.Fatalf("rule: %v", errs)
	}
}
