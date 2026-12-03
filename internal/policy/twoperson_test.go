package policy

import (
	"testing"
)

// The two-person rule (docs/policy.md):
// while the rule is on, the person who proposed a policy change cannot
// approve it (the server answers 403 own_proposal), so the policy
// approvers have to reach the quorum without the proposer: they need one
// more distinct member than the number of approvals the policy asks for.
// A policy that nobody can change again is refused where it is proposed
// (internal/server/roles.go, checkRoles) and not in the compiler.
//
// The tests below cover the arithmetic of TwoPersonShortfall and the fact
// that the compiler still accepts such a policy: the check belongs to the
// proposal, not to the compiler.

// twoPersonCeilings are the ceilings the two-person tests compile with: one
// host and one agent, nothing else.
func twoPersonCeilings() Ceilings {
	return Ceilings{
		Agents: []string{"assistant"},
		Hosts: []HostCeiling{
			{Name: "web1", Logins: []string{"deploy"}},
		},
		MaxTTL: 3600,
	}
}

// TestTwoPersonShortfall: the policy approvers must be able to reach the
// quorum without the proposer. The rule is on when the file writes
// two_person = true and when the policy has a roles block and writes
// nothing (the default, Policy.TwoPerson).
func TestTwoPersonShortfall(t *testing.T) {
	cases := []struct {
		name      string
		src       string
		wantNeed  int
		wantHave  int
		wantShort bool
	}{
		{
			name: "a roles block, no two_person and one approver: the rule is on by default",
			src: `
group "admins" {
  members = ["gracie"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["admins"]
}
`,
			wantNeed:  2,
			wantHave:  1,
			wantShort: true,
		},
		{
			name: "a roles block, two_person = true and one approver",
			src: `
group "admins" {
  members = ["gracie"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["admins"]
  two_person       = true
}
`,
			wantNeed:  2,
			wantHave:  1,
			wantShort: true,
		},
		{
			name: "two_person = false with one approver: the proposer may approve their own change",
			src: `
group "admins" {
  members = ["gracie"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["admins"]
  two_person       = false
}
`,
			wantNeed:  2,
			wantHave:  1,
			wantShort: false,
		},
		{
			name: "two approvers and one approval",
			src: `
group "admins" {
  members = ["gracie", "alice"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["admins"]
  policy_approvals = 1
}
`,
			wantNeed:  2,
			wantHave:  2,
			wantShort: false,
		},
		{
			name: "two approvers and two approvals: the quorum without the proposer needs three",
			src: `
group "admins" {
  members = ["gracie", "alice"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["admins"]
  policy_approvals = 2
}
`,
			wantNeed:  3,
			wantHave:  2,
			wantShort: true,
		},
		{
			name: "no roles block and no two_person: the rule is off",
			src: `
group "admins" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["admins"]
}
`,
			wantNeed:  2,
			wantHave:  1,
			wantShort: false,
		},
		{
			name: "the same person in two teams counts once",
			src: `
group "admins" {
  members = ["gracie"]
}

group "ops" {
  members = ["gracie"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["admins", "ops"]
}
`,
			wantNeed:  2,
			wantHave:  1,
			wantShort: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := mustParse(t, c.src)
			p, errs := Compile(f, twoPersonCeilings())
			if len(errs) != 0 {
				t.Fatalf("the policy does not compile: %v", errs)
			}
			need, have, short := TwoPersonShortfall(p)
			if need != c.wantNeed {
				t.Errorf("need = %d, want %d", need, c.wantNeed)
			}
			if have != c.wantHave {
				t.Errorf("have = %d, want %d", have, c.wantHave)
			}
			if short != c.wantShort {
				t.Errorf("short = %v, want %v", short, c.wantShort)
			}
		})
	}
}

// TestTwoPersonShortfallNil: a policy that is not there is not short.
func TestTwoPersonShortfallNil(t *testing.T) {
	need, have, short := TwoPersonShortfall(nil)
	if need != 0 || have != 0 || short {
		t.Errorf("TwoPersonShortfall(nil) = %d, %d, %v; want 0, 0, false", need, have, short)
	}
}

// TestTwoPersonStillCompiles: the two-person check is not a compiler
// check. A policy with a roles block, the two-person rule on and one
// policy approver is the policy of an installation nobody can change: the
// compiler accepts it (the operator's way out of it is the policy file)
// and the proposal that would leave such a policy in force is refused by
// the server (internal/server/roles.go).
func TestTwoPersonStillCompiles(t *testing.T) {
	cases := []struct {
		name string
		src  string
	}{
		{
			name: "a roles block, the two-person rule on and one approver",
			src: `
group "admins" {
  members = ["gracie"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["admins"]
  two_person       = true
}
`,
		},
		{
			name: "a roles block, the two-person rule at its default and one approver, with a rule",
			src: `
group "admins" {
  members = ["gracie"]
}

group "ops" {
  members = ["gracie"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["admins"]
  policy_approvals = 1
}

rule "web-restarts" {
  agents = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["sudo systemctl restart *"]
  }
  max_ttl   = "30m"
  approvers = ["ops"]
  approvals = 1
}
`,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := mustParse(t, c.src)
			_, errs := Compile(f, twoPersonCeilings())
			if len(errs) != 0 {
				t.Fatalf("the compiler refuses the policy: %v", errs)
			}
		})
	}
}
