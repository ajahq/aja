package aws

import "github.com/ajahq/aja/internal/policy"

// RoleMaxTTLSeconds is the TTL ceiling of one role in seconds: the role's
// own max_ttl, else the connector's. It is 0 for an unknown role.
func (s *Settings) RoleMaxTTLSeconds(account, role string) int {
	a, ok := s.Accounts[account]
	if !ok {
		return 0
	}
	r, ok := a.Roles[role]
	if !ok {
		return 0
	}
	max, _ := s.maxTTLSeconds()
	if r.MaxTTL != "" {
		if n, err := parseTTL(r.MaxTTL); err == nil {
			max = n
		}
	}
	return max
}

// PolicyCeilings turns the configured accounts and roles into the policy
// compiler's ceilings (what a rule may grant): the role's allowed actions
// and resources and its TTL. The configuration has no per-role region
// limit, so Regions stays empty (any region). The lists are sorted, so the
// result is deterministic. A nil Settings yields nil.
func (s *Settings) PolicyCeilings() []policy.AWSAccountCeiling {
	if s == nil {
		return nil
	}
	var out []policy.AWSAccountCeiling
	for _, an := range sortedKeys(s.Accounts) {
		acct := policy.AWSAccountCeiling{Name: an}
		for _, rn := range sortedKeys(s.Accounts[an].Roles) {
			r := s.Accounts[an].Roles[rn]
			acct.Roles = append(acct.Roles, policy.AWSRoleCeiling{
				Name:      rn,
				Actions:   sortedCopy(r.AllowedActions),
				Resources: sortedCopy(r.AllowedResources),
				MaxTTL:    s.RoleMaxTTLSeconds(an, rn),
			})
		}
		out = append(out, acct)
	}
	return out
}
