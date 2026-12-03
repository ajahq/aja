// Package policy is the pure policy language of aja:
// a hand-written lexer and parser for .aja files, schema compilation against
// connector ceilings, the two glob kinds, request evaluation and the
// canonical Format/JSON/Summary models.
package policy

import (
	"sort"
	"strconv"
)

// nameRe is the pattern for names (groups, rules, people, agents, hosts,
// clusters, namespaces, resources, verbs): ^[a-z][a-z0-9-]{0,31}$.
func validName(s string) bool {
	if s == "" {
		return false
	}
	if r := rune(s[0]); r < 'a' || r > 'z' {
		return false
	}
	if len(s) > 32 {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		return false
	}
	return true
}

// durationRe is the pattern for durations: ^[1-9][0-9]{0,5}(s|m|h)$.
func validDuration(s string) bool {
	if len(s) < 2 || len(s) > 8 {
		return false
	}
	for i := 0; i < len(s)-1; i++ {
		c := s[i]
		if (c < '0' || c > '9') || (i == 0 && c == '0') {
			return false
		}
	}
	switch s[len(s)-1] {
	case 's', 'm', 'h':
	default:
		return false
	}
	return true
}

// durationSeconds converts a duration matching validDuration to seconds.
func durationSeconds(s string) int {
	n := 0
	for i := 0; i < len(s)-1; i++ {
		n = n*10 + int(s[i]-'0')
	}
	switch s[len(s)-1] {
	case 's':
		return n
	case 'm':
		return n * 60
	case 'h':
		return n * 3600
	}
	return 0
}

// ---------------------------------------------------------------------------
// Ceilings: what the server config allows, so the policy can only narrow.

// HostCeiling is a configured host and its configured logins.
type HostCeiling struct {
	Name   string
	Logins []string
}

// NSCeiling is one namespace of a cluster: resource name to allowed verbs.
type NSCeiling struct {
	Name      string
	Resources map[string][]string
}

// ClusterCeiling is a configured cluster and its allowed namespaces.
type ClusterCeiling struct {
	Name       string
	Namespaces []NSCeiling
}

// AWSRoleCeiling is one role of a configured AWS account and what the
// server config lets a rule grant through it. Actions and Resources are
// glob patterns (`*` matches any text): a rule's action or resource is
// within the ceiling when one of these patterns covers it. Empty Actions
// or Resources allow nothing. Regions, when set, are the only regions a
// rule may name (and a rule must then name regions); empty Regions allow
// any region. MaxTTL is the role's ceiling in seconds; 0 allows no
// approve rule.
type AWSRoleCeiling struct {
	Name      string
	Actions   []string
	Resources []string
	Regions   []string
	MaxTTL    int
}

// AWSAccountCeiling is a configured AWS account and its roles.
type AWSAccountCeiling struct {
	Name  string
	Roles []AWSRoleCeiling
}

// Ceilings are the connector ceilings from the server config. This package
// does not import the server config.
type Ceilings struct {
	Agents         []string
	ApproverAgents []string // configured agents that have an approver_key
	Hosts          []HostCeiling
	Clusters       []ClusterCeiling
	AWSAccounts    []AWSAccountCeiling
	MaxTTL         int // SSH max_ttl_seconds
	K8sMaxTTL      int // k8s_max_ttl_seconds

	// hard collects (or raises) the hardening refusals of one compile; nil
	// is strict (harden.go).
	hard *hardSink
}

// ---------------------------------------------------------------------------
// JSON model (snake_case field names, matching the .aja attribute names).

// SSHPolicy is the ssh connector block of a rule.
type SSHPolicy struct {
	Hosts     []string `json:"hosts,omitempty"`
	Logins    []string `json:"logins,omitempty"`
	Commands  []string `json:"commands,omitempty"`
	FullShell bool     `json:"full_shell,omitempty"`
}

// K8sPolicy is the k8s connector block of a rule.
type K8sPolicy struct {
	Cluster    string   `json:"cluster,omitempty"`
	Namespaces []string `json:"namespaces,omitempty"`
	Resources  []string `json:"resources,omitempty"`
	Verbs      []string `json:"verbs,omitempty"`
	Names      []string `json:"names,omitempty"`
}

// AWSPolicy is the aws connector block of a rule. Account and Role name
// a configured account and a role within it. Actions are
// "service:Action" patterns (the service never has a wildcard), Resources
// are ARN patterns or "*", Regions (optional) are AWS region names.
type AWSPolicy struct {
	Account   string   `json:"account,omitempty"`
	Role      string   `json:"role,omitempty"`
	Actions   []string `json:"actions,omitempty"`
	Resources []string `json:"resources,omitempty"`
	Regions   []string `json:"regions,omitempty"`
}

// Rule is one policy rule. Decision is "approve" (the default, omitted in
// text), "deny" or "allow". MaxTTLSeconds is 0 for deny rules and when the
// 24h cap default applies (omitted in text). Notify (default true) is an
// allow-rule-only flag: send an FYI notification on each use.
//
// ReasonPattern is the regular expression the request's reason must match
// for this rule to cover the request ("" when the rule sets none: the
// settings default then applies). ReasonHint is the hint that goes with
// the pattern ("" when there is none).
type Rule struct {
	Name          string     `json:"name"`
	Description   string     `json:"description,omitempty"`
	Decision      string     `json:"decision,omitempty"`
	Agents        []string   `json:"agents,omitempty"`
	SSH           *SSHPolicy `json:"ssh,omitempty"`
	K8s           *K8sPolicy `json:"k8s,omitempty"`
	AWS           *AWSPolicy `json:"aws,omitempty"`
	MaxTTLSeconds int        `json:"max_ttl,omitempty"`
	Approvers     []string   `json:"approvers,omitempty"`
	Approvals     int        `json:"approvals,omitempty"`
	Notify        *bool      `json:"notify,omitempty"`
	ReasonPattern string     `json:"reason_pattern,omitempty"`
	ReasonHint    string     `json:"reason_hint,omitempty"`
}

// Settings is the top-level settings block.
type Settings struct {
	PolicyApprovers []string `json:"policy_approvers"`
	PolicyApprovals int      `json:"policy_approvals,omitempty"`
	ApprovalWindow  string   `json:"approval_window,omitempty"`
	// TwoPerson is the explicit two-person rule: when it is
	// true, the person who proposed a policy change cannot approve it.
	// nil means "not written in the file": the default is then true when
	// the policy has a roles block and false when it has none (see
	// Policy.TwoPerson).
	TwoPerson *bool `json:"two_person,omitempty"`
	// ReasonPattern is the default reason pattern: every approve and
	// allow rule that sets no pattern of its own must match it ("" when
	// there is none). ReasonHint is the hint that goes with it.
	ReasonPattern string `json:"reason_pattern,omitempty"`
	ReasonHint    string `json:"reason_hint,omitempty"`
}

// Roles is the top-level roles block (docs/policy.md):
// the people who hold the owner role and the people who hold the admin
// role. An owner is an admin too, so the two lists never share a name.
type Roles struct {
	Owners []string `json:"owners"`
	Admins []string `json:"admins,omitempty"`
}

// Group is a named team.
type Group struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Members     []string `json:"members"`
	Agents      []string `json:"agents,omitempty"`
}

// Policy is the full compiled policy.
type Policy struct {
	Groups   []Group   `json:"groups"`
	Settings *Settings `json:"settings,omitempty"`
	Roles    *Roles    `json:"roles,omitempty"`
	Rules    []Rule    `json:"rules"`
	// Governance is who approves a change to each of the three texts (the
	// People text). Settings.PolicyApprovers is its rules_approvers.
	Governance *Governance `json:"governance,omitempty"`
}

// HasRoles reports whether the policy has a roles block. A policy without
// one has no owner and no admin (docs/policy.md).
func (p *Policy) HasRoles() bool {
	return p != nil && p.Roles != nil
}

// Owners returns the people who hold the owner role: the names in
// roles.owners. It is empty when the policy has no roles block.
func (p *Policy) Owners() []string {
	if !p.HasRoles() {
		return nil
	}
	return p.Roles.Owners
}

// Admins returns the people who hold the admin role: the names in
// roles.admins. An owner is an admin too, so this list does not repeat the
// owners. It is empty when the policy has no roles block.
func (p *Policy) Admins() []string {
	if !p.HasRoles() {
		return nil
	}
	return p.Roles.Admins
}

// TwoPerson reports whether the two-person rule applies: the
// explicit settings.two_person when the file writes one, otherwise true
// when the policy has a roles block and false when it has none.
func (p *Policy) TwoPerson() bool {
	if p == nil {
		return false
	}
	if p.Settings != nil && p.Settings.TwoPerson != nil {
		return *p.Settings.TwoPerson
	}
	return p.HasRoles()
}

// Error is one parse or schema error, with its 1-based line and column.
type Error struct {
	Line int
	Col  int
	Code string
	Msg  string
}

// ParseError stops parsing at the first error.
type ParseError struct {
	Line int
	Col  int
	Code string
	Msg  string
}

func (e *ParseError) Error() string {
	return "line " + strconv.Itoa(e.Line) + ":" + strconv.Itoa(e.Col) + ": " + e.Code + ": " + e.Msg
}

// PolicyFromAST builds a *Policy from a parsed *File without any schema
// validation. It is used by the `policy fmt` command, which only needs to
// reformat text and does not have ceilings. Attributes with parse errors
// are silently omitted.
func PolicyFromAST(f *File) *Policy {
	p := &Policy{}
	var settings *Settings
	var roles *Roles
	for _, b := range f.Blocks {
		switch b.Name {
		case "group":
			g := Group{Name: b.Label, Members: []string{}}
			for _, a := range b.Attrs {
				switch a.Name {
				case "description":
					if s, ok := stringValue(a.Val); ok {
						g.Description = s
					}
				case "members":
					if list, ok := stringListValue(a.Val); ok {
						g.Members = list
					}
				case "agents":
					if list, ok := stringListValue(a.Val); ok {
						g.Agents = list
					}
				}
			}
			p.Groups = append(p.Groups, g)
		case "settings":
			if settings != nil {
				continue
			}
			s := &Settings{PolicyApprovers: []string{}, PolicyApprovals: 1, ApprovalWindow: "10m"}
			for _, a := range b.Attrs {
				switch a.Name {
				case "policy_approvers":
					if list, ok := stringListValue(a.Val); ok {
						s.PolicyApprovers = list
					}
				case "policy_approvals":
					if n, ok := intValue(a.Val); ok {
						s.PolicyApprovals = n
					}
				case "approval_window":
					if sv, ok := stringValue(a.Val); ok {
						s.ApprovalWindow = sv
					}
				case "two_person":
					if bv, ok := boolValue(a.Val); ok {
						s.TwoPerson = &bv
					}
				case "reason_pattern":
					if sv, ok := stringValue(a.Val); ok {
						s.ReasonPattern = sv
					}
				case "reason_hint":
					if sv, ok := stringValue(a.Val); ok {
						s.ReasonHint = sv
					}
				}
			}
			settings = s
		case "roles":
			if roles != nil {
				continue
			}
			r := &Roles{Owners: []string{}, Admins: []string{}}
			for _, a := range b.Attrs {
				switch a.Name {
				case "owners":
					if list, ok := stringListValue(a.Val); ok {
						r.Owners = list
					}
				case "admins":
					if list, ok := stringListValue(a.Val); ok {
						r.Admins = list
					}
				}
			}
			roles = r
		case "rule":
			r := Rule{Name: b.Label, Decision: "approve", Agents: []string{"*"}, Approvals: 1}
			for _, a := range b.Attrs {
				switch a.Name {
				case "description":
					if s, ok := stringValue(a.Val); ok {
						r.Description = s
					}
				case "decision":
					if s, ok := stringValue(a.Val); ok {
						r.Decision = s
					}
				case "agents":
					if list, ok := stringListValue(a.Val); ok {
						r.Agents = list
					}
				case "max_ttl":
					if s, ok := stringValue(a.Val); ok {
						r.MaxTTLSeconds = durationSeconds(s)
					}
				case "approvers":
					if list, ok := stringListValue(a.Val); ok {
						r.Approvers = list
					}
				case "approvals":
					if n, ok := intValue(a.Val); ok {
						r.Approvals = n
					}
				case "notify":
					if b, ok := boolValue(a.Val); ok {
						r.Notify = &b
					}
				case "reason_pattern":
					if sv, ok := stringValue(a.Val); ok {
						r.ReasonPattern = sv
					}
				case "reason_hint":
					if sv, ok := stringValue(a.Val); ok {
						r.ReasonHint = sv
					}
				}
			}
			for _, sub := range b.Blocks {
				switch sub.Name {
				case "ssh":
					s := &SSHPolicy{}
					for _, a := range sub.Attrs {
						switch a.Name {
						case "hosts":
							if list, ok := stringListValue(a.Val); ok {
								s.Hosts = list
							}
						case "logins":
							if list, ok := stringListValue(a.Val); ok {
								s.Logins = list
							}
						case "commands":
							if list, ok := stringListValue(a.Val); ok {
								s.Commands = list
							}
						case "full_shell":
							if b, ok := boolValue(a.Val); ok {
								s.FullShell = b
							}
						}
					}
					r.SSH = s
				case "k8s":
					k := &K8sPolicy{}
					for _, a := range sub.Attrs {
						switch a.Name {
						case "cluster":
							if s, ok := stringValue(a.Val); ok {
								k.Cluster = s
							}
						case "namespaces":
							if list, ok := stringListValue(a.Val); ok {
								k.Namespaces = list
							}
						case "resources":
							if list, ok := stringListValue(a.Val); ok {
								k.Resources = list
							}
						case "verbs":
							if list, ok := stringListValue(a.Val); ok {
								k.Verbs = list
							}
						case "names":
							if list, ok := stringListValue(a.Val); ok {
								k.Names = list
							}
						}
					}
					r.K8s = k
				case "aws":
					w := &AWSPolicy{}
					for _, a := range sub.Attrs {
						switch a.Name {
						case "account":
							if s, ok := stringValue(a.Val); ok {
								w.Account = s
							}
						case "role":
							if s, ok := stringValue(a.Val); ok {
								w.Role = s
							}
						case "actions":
							if list, ok := stringListValue(a.Val); ok {
								w.Actions = list
							}
						case "resources":
							if list, ok := stringListValue(a.Val); ok {
								w.Resources = list
							}
						case "regions":
							if list, ok := stringListValue(a.Val); ok {
								w.Regions = list
							}
						}
					}
					r.AWS = w
				}
			}
			p.Rules = append(p.Rules, r)
		}
	}
	if settings != nil {
		p.Settings = settings
	}
	if roles != nil {
		p.Roles = roles
	}
	return p
}

func stringValue(v Value) (string, bool) {
	if v.Kind != "string" {
		return "", false
	}
	return v.Str, true
}

func stringListValue(v Value) ([]string, bool) {
	if v.Kind != "list" {
		return nil, false
	}
	out := make([]string, 0, len(v.Items))
	for _, item := range v.Items {
		if item.Kind != "string" {
			return nil, false
		}
		out = append(out, item.Str)
	}
	return out, true
}

func intValue(v Value) (int, bool) {
	if v.Kind != "integer" {
		return 0, false
	}
	return int(v.Int), true
}

func boolValue(v Value) (bool, bool) {
	if v.Kind != "bool" {
		return false, false
	}
	return v.Bool, true
}

// sortedErrors returns the errors sorted by line then col.
func sortedErrors(errs []Error) []Error {
	sort.SliceStable(errs, func(i, j int) bool {
		if errs[i].Line != errs[j].Line {
			return errs[i].Line < errs[j].Line
		}
		return errs[i].Col < errs[j].Col
	})
	return errs
}
