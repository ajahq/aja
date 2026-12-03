package policy

import (
	"encoding/json"
	"strings"
	"testing"
)

// The roles block (docs/policy.md) and the
// two-person rule.

// rolesExample is the complete example of the roles block.
const rolesExample = `
# Teams
group "admins" {
  description = "Can change the policy and approve anything"
  members     = ["gracie"]
}

group "ops" {
  members = ["gracie", "alice"]
}

roles {
  owners = ["gracie"]
  admins = ["alice"]
}

settings {
  policy_approvers = ["admins"]
  policy_approvals = 1
}

rule "web-restarts" {
  description = "Restart services on the web hosts"
  agents      = ["assistant"]
  ssh {
    hosts    = ["web*"]
    logins   = ["deploy"]
    commands = ["sudo systemctl restart *", "sudo systemctl status *"]
  }
  max_ttl   = "30m"
  approvers = ["ops"]
  approvals = 1
}
`

// The example of the roles block compiles, and the roles are readable.
func TestRolesValidExample(t *testing.T) {
	f := mustParse(t, rolesExample)
	p, errs := Compile(f, agentCeilings())
	if len(errs) != 0 {
		t.Fatalf("expected no errors, got: %v", errs)
	}
	if !p.HasRoles() {
		t.Fatal("expected the policy to have a roles block")
	}
	if got, want := p.Owners(), []string{"gracie"}; !sameNames(got, want) {
		t.Errorf("owners: got %v, want %v", got, want)
	}
	if got, want := p.Admins(), []string{"alice"}; !sameNames(got, want) {
		t.Errorf("admins: got %v, want %v", got, want)
	}
	if !p.TwoPerson() {
		t.Error("expected the two-person rule to be on by default with a roles block")
	}
}

// A policy without a roles block has no owner and no admin.
func TestRolesNoRolesBlock(t *testing.T) {
	src := `
group "ops" {
  members = ["gracie"]
}
settings {
  policy_approvers = ["ops"]
}
`
	f := mustParse(t, src)
	p, errs := Compile(f, agentCeilings())
	if len(errs) != 0 {
		t.Fatalf("expected no errors, got: %v", errs)
	}
	if p.HasRoles() {
		t.Error("expected no roles block")
	}
	if len(p.Owners()) != 0 || len(p.Admins()) != 0 {
		t.Errorf("expected no owners and no admins, got %v and %v", p.Owners(), p.Admins())
	}
}

// The errors of the roles checks, rows 1-7.
func TestRolesErrors(t *testing.T) {
	cases := []struct {
		name string
		src  string
		opts CompileOptions
		code string
	}{
		{
			name: "two roles blocks",
			src: `
roles {
  owners = ["gracie"]
}
roles {
  owners = ["alice"]
}
`,
			code: "duplicate",
		},
		{
			name: "unknown attribute",
			src: `
roles {
  owners = ["gracie"]
  owner  = "gracie"
}
`,
			code: "unknown_item",
		},
		{
			name: "unknown block",
			src: `
roles {
  owners = ["gracie"]
  ssh {
    hosts = ["web1"]
  }
}
`,
			code: "unknown_item",
		},
		{
			name: "owners is not a list",
			src: `
roles {
  owners = "gracie"
}
`,
			code: "bad_type",
		},
		{
			name: "admins is not a list of strings",
			src: `
roles {
  owners = ["gracie"]
  admins = [1]
}
`,
			code: "bad_type",
		},
		{
			name: "a name that is not a person name",
			src: `
roles {
  owners = ["Gracie"]
}
`,
			code: "bad_name",
		},
		{
			name: "a name that is too long",
			src: `
roles {
  owners = ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
}
`,
			code: "bad_name",
		},
		{
			name: "the same name twice in one list",
			src: `
roles {
  owners = ["gracie", "gracie"]
}
`,
			code: "duplicate_value",
		},
		{
			name: "the same name twice in the admins",
			src: `
roles {
  owners = ["gracie"]
  admins = ["alice", "alice"]
}
`,
			code: "duplicate_value",
		},
		{
			name: "an owner listed again as an admin",
			src: `
roles {
  owners = ["gracie"]
  admins = ["gracie"]
}
`,
			code: "duplicate_value",
		},
		{
			name: "a configured agent as an owner",
			src: `
roles {
  owners = ["assistant"]
}
`,
			code: "agent_cannot_be_admin",
		},
		{
			name: "a configured agent as an admin",
			src: `
roles {
  owners = ["gracie"]
  admins = ["assistant"]
}
`,
			code: "agent_cannot_be_admin",
		},
		{
			name: "an agent a group lists",
			src: `
group "ops" {
  members = ["gracie"]
  agents  = ["reviewer"]
}
roles {
  owners = ["reviewer"]
}
`,
			code: "agent_cannot_be_admin",
		},
		{
			name: "an agent the server passes in the options",
			src: `
roles {
  owners = ["helper"]
}
`,
			opts: CompileOptions{Agents: []string{"helper"}},
			code: "agent_cannot_be_admin",
		},
		{
			name: "no owner",
			src: `
roles {
  owners = []
}
`,
			code: "no_owner",
		},
		{
			name: "owners is required",
			src: `
roles {
  admins = ["alice"]
}
`,
			code: "missing",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := mustParse(t, c.src)
			_, errs := CompileWithOptions(f, agentCeilings(), c.opts)
			found := false
			for _, e := range errs {
				if e.Code == c.code {
					found = true
					if e.Line == 0 && e.Col == 0 {
						t.Errorf("error %q has no position: %v", c.code, e)
					}
				}
			}
			if !found {
				t.Errorf("expected a %q error, got: %v", c.code, errs)
			}
		})
	}
}

// TwoPerson: the explicit value if the file sets one, otherwise true with
// a roles block and false without one.
func TestRolesTwoPerson(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want bool
	}{
		{
			name: "no roles block: off",
			src: `
settings {
  policy_approvers = ["ops"]
}
`,
			want: false,
		},
		{
			name: "a roles block: on",
			src: `
roles {
  owners = ["gracie"]
}
`,
			want: true,
		},
		{
			name: "written false without a roles block",
			src: `
settings {
  policy_approvers = ["ops"]
  two_person       = false
}
`,
			want: false,
		},
		{
			name: "written true without a roles block",
			src: `
settings {
  policy_approvers = ["ops"]
  two_person       = true
}
`,
			want: true,
		},
		{
			name: "written false with a roles block",
			src: `
roles {
  owners = ["gracie"]
}
settings {
  policy_approvers = ["ops"]
  two_person       = false
}
`,
			want: false,
		},
		{
			name: "written true with a roles block",
			src: `
roles {
  owners = ["gracie"]
}
settings {
  policy_approvers = ["ops"]
  two_person       = true
}
`,
			want: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := mustParse(t, c.src)
			p, errs := Compile(f, agentCeilings())
			if len(errs) != 0 {
				t.Fatalf("expected no errors, got: %v", errs)
			}
			if got := p.TwoPerson(); got != c.want {
				t.Errorf("TwoPerson: got %v, want %v", got, c.want)
			}
		})
	}
}

// The canonical text: the roles block before the settings block, and the
// round trip Format(Parse(Format(p))) == Format(p).
func TestRolesFormatRoundTrip(t *testing.T) {
	f := mustParse(t, rolesExample)
	p, errs := Compile(f, agentCeilings())
	if len(errs) != 0 {
		t.Fatalf("expected no errors, got: %v", errs)
	}
	out1 := string(Format(p))

	want := "roles {\n  owners = [\"gracie\"]\n  admins = [\"alice\"]\n}\n"
	if !strings.Contains(out1, want) {
		t.Errorf("expected the roles block in the canonical text, got:\n%s", out1)
	}
	iSettings := strings.Index(out1, "settings {")
	iRoles := strings.Index(out1, "roles {")
	iRule := strings.Index(out1, "rule ")
	if iSettings < 0 || iRoles < 0 || iRule < 0 {
		t.Fatalf("expected settings, roles and a rule in the canonical text, got:\n%s", out1)
	}
	if !(iRoles < iSettings && iSettings < iRule) {
		t.Errorf("expected the order groups, roles, settings, rules, got:\n%s", out1)
	}

	f2 := mustParse(t, out1)
	p2, errs := Compile(f2, agentCeilings())
	if len(errs) != 0 {
		t.Fatalf("expected no errors after re-parsing, got: %v", errs)
	}
	out2 := string(Format(p2))
	if out1 != out2 {
		t.Errorf("canonical text is not stable:\nfirst:\n%s\nsecond:\n%s", out1, out2)
	}
	if !p2.HasRoles() || !sameNames(p2.Owners(), []string{"gracie"}) || !sameNames(p2.Admins(), []string{"alice"}) {
		t.Errorf("the roles did not survive the round trip: %v %v", p2.Owners(), p2.Admins())
	}
}

// The canonical text writes two_person only when the file sets it, and the
// value survives the round trip.
func TestRolesFormatTwoPerson(t *testing.T) {
	src := `
roles {
  owners = ["gracie"]
}
settings {
  policy_approvers = ["ops"]
  two_person       = false
}
`
	f := mustParse(t, src)
	p, errs := Compile(f, agentCeilings())
	if len(errs) != 0 {
		t.Fatalf("expected no errors, got: %v", errs)
	}
	out1 := string(Format(p))
	if !strings.Contains(out1, "two_person") || !strings.Contains(out1, "false") {
		t.Errorf("expected two_person = false in the canonical text, got:\n%s", out1)
	}
	f2 := mustParse(t, out1)
	p2, errs := Compile(f2, agentCeilings())
	if len(errs) != 0 {
		t.Fatalf("expected no errors after re-parsing, got: %v", errs)
	}
	if p2.TwoPerson() {
		t.Error("expected the two-person rule to stay off after the round trip")
	}
	if out2 := string(Format(p2)); out1 != out2 {
		t.Errorf("canonical text is not stable:\nfirst:\n%s\nsecond:\n%s", out1, out2)
	}

	// Without two_person in the file, the canonical text leaves it out.
	src = `
roles {
  owners = ["gracie"]
}
settings {
  policy_approvers = ["ops"]
}
`
	f = mustParse(t, src)
	p, errs = Compile(f, agentCeilings())
	if len(errs) != 0 {
		t.Fatalf("expected no errors, got: %v", errs)
	}
	if out := string(Format(p)); strings.Contains(out, "two_person") {
		t.Errorf("expected no two_person in the canonical text, got:\n%s", out)
	}
}

// The policy editor's model (PolicyFromAST) keeps the roles and the
// two-person rule.
func TestRolesFromAST(t *testing.T) {
	f := mustParse(t, rolesExample)
	p := PolicyFromAST(f)
	if !p.HasRoles() {
		t.Fatal("expected the roles block in the model")
	}
	if !sameNames(p.Owners(), []string{"gracie"}) || !sameNames(p.Admins(), []string{"alice"}) {
		t.Errorf("expected the owners and the admins, got %v and %v", p.Owners(), p.Admins())
	}
	if !p.TwoPerson() {
		t.Error("expected the two-person rule to be on by default with a roles block")
	}
	out := string(Format(p))
	if !strings.Contains(out, "roles {") {
		t.Errorf("expected the roles block in the canonical text, got:\n%s", out)
	}
}

// The canonical text of a few shapes: the roles block always comes before
// the settings block, and the admins are left out when there are none.
func TestRolesCanonicalShapes(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want string
	}{
		{
			name: "roles only",
			src: `
roles {
  owners = ["gracie"]
}
`,
			want: "roles {\n  owners = [\"gracie\"]\n}\n",
		},
		{
			name: "roles then settings",
			src: `
settings {
  policy_approvers = ["ops"]
}
roles {
  owners = ["gracie"]
}
`,
			want: "roles {\n  owners = [\"gracie\"]\n}\n\nsettings {\n  policy_approvers = [\"ops\"]\n}\n",
		},
		{
			name: "roles with admins",
			src: `
roles {
  owners = ["gracie"]
  admins = ["alice", "bob"]
}
`,
			want: "roles {\n  owners = [\"gracie\"]\n  admins = [\"alice\", \"bob\"]\n}\n",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := mustParse(t, c.src)
			p, errs := Compile(f, agentCeilings())
			if len(errs) != 0 {
				t.Fatalf("expected no errors, got: %v", errs)
			}
			if got := string(Format(p)); got != c.want {
				t.Errorf("canonical text:\ngot:\n%s\nwant:\n%s", got, c.want)
			}
		})
	}
}

// The JSON model (the policy editor's model) keeps the roles and the
// two-person rule.
func TestRolesJSONRoundTrip(t *testing.T) {
	src := `
roles {
  owners = ["gracie"]
  admins = ["alice"]
}
settings {
  policy_approvers = ["ops"]
  two_person       = false
}
`
	f := mustParse(t, src)
	p, errs := Compile(f, agentCeilings())
	if len(errs) != 0 {
		t.Fatalf("expected no errors, got: %v", errs)
	}
	out1 := string(Format(p))

	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal("json marshal:", err)
	}
	var p2 Policy
	if err := json.Unmarshal(raw, &p2); err != nil {
		t.Fatal("json unmarshal:", err)
	}
	if !p2.HasRoles() || !sameNames(p2.Owners(), []string{"gracie"}) || !sameNames(p2.Admins(), []string{"alice"}) {
		t.Errorf("the roles did not survive the JSON round trip: %v %v", p2.Owners(), p2.Admins())
	}
	if p2.TwoPerson() {
		t.Error("expected the two-person rule to stay off after the JSON round trip")
	}
	if out2 := string(Format(&p2)); out1 != out2 {
		t.Errorf("JSON round trip is not stable:\nfirst:\n%s\nsecond:\n%s", out1, out2)
	}
}

// sameNames reports whether two name lists are the same.
func sameNames(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
