package aws

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

// MaxPolicyBytes is the STS limit on the packed session policy size that the
// connector enforces on the generated JSON (which has no whitespace).
const MaxPolicyBytes = 2048

const (
	maxItems       = 32
	maxActionBytes = 128
	maxResBytes    = 1024
)

// deniedServices are the IAM service prefixes no request may name, whatever
// the ceiling says: a session credential must never assume another role,
// pass a role, or touch the control planes of IAM and Organizations.
var deniedServices = map[string]bool{"sts": true, "iam": true, "organizations": true}

var (
	actionRE   = regexp.MustCompile(`^([A-Za-z0-9-]+):([A-Za-z0-9*]+)$`)
	resourceRE = regexp.MustCompile(`^arn:[A-Za-z0-9*:/._+=,@-]+$`)
)

// ValidateAction reports whether an action may appear in a session policy.
// Its error is an *Error with CodeForbidden (deny list, wildcard service) or
// CodeInvalidParams (syntax). The service part of "service:Action" is
// a literal (no wildcard at all, so "*", "*:*", "i*:*" and "s*:x" are all
// refused, since they could expand to a denied service); the Action part may
// contain "*". The service is compared case-insensitively against the deny
// list. The action is used as given (IAM actions are case-insensitive; the
// case is preserved for the policy and the approver).
func ValidateAction(a string) error {
	if len(a) > maxActionBytes {
		return errf(CodeInvalidParams, "action too long")
	}
	m := actionRE.FindStringSubmatch(a)
	if m == nil {
		// A bare "*" or a wildcard service is a deny-list case, not a
		// syntax slip: it could expand to iam:*.
		if svc, _, ok := strings.Cut(a, ":"); (ok && strings.Contains(svc, "*")) || a == "*" {
			return errf(CodeForbidden, "wildcard service in action")
		}
		return errf(CodeInvalidParams, "action must be service:Action")
	}
	if strings.Contains(m[1], "*") { // unreachable: the regexp excludes it
		return errf(CodeForbidden, "wildcard service in action")
	}
	if deniedServices[strings.ToLower(m[1])] {
		return errf(CodeForbidden, "service "+strings.ToLower(m[1])+" is never allowed")
	}
	return nil
}

func validateResource(r string) error {
	if len(r) > maxResBytes {
		return errf(CodeInvalidParams, "resource too long")
	}
	if r == "*" || resourceRE.MatchString(r) {
		return nil
	}
	return errf(CodeInvalidParams, "resource must be an ARN or *")
}

// ValidateResource reports whether r is syntactically an ARN pattern or "*".
// Whether "*" is allowed for a role is a ceiling question.
func ValidateResource(r string) error { return validateResource(r) }

// PolicyInput is what a session policy is generated from.
type PolicyInput struct {
	Actions   []string
	Resources []string
	// Regions, when non-empty, adds an aws:RequestedRegion StringEquals
	// condition.
	Regions []string
	// SourceIPs, when non-empty, adds an aws:SourceIp IpAddress condition
	// (CIDRs).
	SourceIPs []string
}

func sortedUnique(in []string) []string {
	set := make(map[string]bool, len(in))
	for _, s := range in {
		set[s] = true
	}
	return sortedKeys(set)
}

func quoteList(in []string) string {
	// Every element passed validation: no quote, backslash or control
	// character can be present, so no escaping is needed.
	parts := make([]string, len(in))
	for i, s := range in {
		parts[i] = `"` + s + `"`
	}
	return strings.Join(parts, ",")
}

// BuildSessionPolicy generates the session policy JSON, deterministically and
// byte for byte (docs/connectors.md):
//
//	{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":[A],"Resource":[R]C}]}
//
// with A and R sorted and deduplicated, and C the optional Condition
// (IpAddress before StringEquals). It refuses denied or malformed actions,
// malformed resources, regions and CIDRs, 0 or more than 32 actions or
// resources, and a policy over MaxPolicyBytes.
func BuildSessionPolicy(in PolicyInput) (string, error) {
	if len(in.Actions) == 0 || len(in.Actions) > maxItems {
		return "", errf(CodeInvalidParams, fmt.Sprintf("actions: need 1 to %d items", maxItems))
	}
	if len(in.Resources) == 0 || len(in.Resources) > maxItems {
		return "", errf(CodeInvalidParams, fmt.Sprintf("resources: need 1 to %d items", maxItems))
	}
	if len(in.Regions) > maxItems {
		return "", errf(CodeInvalidParams, "too many regions")
	}
	for _, a := range in.Actions {
		if err := ValidateAction(a); err != nil {
			return "", err
		}
	}
	for _, r := range in.Resources {
		if err := validateResource(r); err != nil {
			return "", err
		}
	}
	for _, r := range in.Regions {
		if !regionRE.MatchString(r) {
			return "", errf(CodeInvalidParams, "invalid region")
		}
	}
	ips := make([]string, 0, len(in.SourceIPs))
	for _, c := range in.SourceIPs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return "", errf(CodeInvalidParams, "invalid source CIDR")
		}
		ips = append(ips, p.String())
	}

	var b strings.Builder
	b.WriteString(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":[`)
	b.WriteString(quoteList(sortedUnique(in.Actions)))
	b.WriteString(`],"Resource":[`)
	b.WriteString(quoteList(sortedUnique(in.Resources)))
	b.WriteString(`]`)
	var conds []string
	if len(ips) > 0 {
		conds = append(conds, `"IpAddress":{"aws:SourceIp":[`+quoteList(sortedUnique(ips))+`]}`)
	}
	if len(in.Regions) > 0 {
		conds = append(conds, `"StringEquals":{"aws:RequestedRegion":[`+quoteList(sortedUnique(in.Regions))+`]}`)
	}
	if len(conds) > 0 {
		b.WriteString(`,"Condition":{` + strings.Join(conds, ",") + `}`)
	}
	b.WriteString(`}]}`)
	if b.Len() > MaxPolicyBytes {
		return "", errf(CodeInvalidParams, fmt.Sprintf("session policy is %d bytes, the STS limit is %d", b.Len(), MaxPolicyBytes))
	}
	return b.String(), nil
}

// globMatch reports whether s matches pattern, where "*" in pattern matches
// any run of bytes (including none) and everything else matches literally
// and case-sensitively.
func globMatch(pattern, s string) bool {
	px, sx := 0, 0
	star, mark := -1, 0
	for sx < len(s) {
		switch {
		case px < len(pattern) && pattern[px] == '*':
			star, mark = px, sx
			px++
		case px < len(pattern) && pattern[px] == s[sx]:
			px++
			sx++
		case star >= 0:
			px = star + 1
			mark++
			sx = mark
		default:
			return false
		}
	}
	for px < len(pattern) && pattern[px] == '*' {
		px++
	}
	return px == len(pattern)
}

// covered reports whether every string the request pattern can match is
// matched by some ceiling pattern. The request's own "*" is treated as a
// literal character when matched against the ceiling: only a ceiling
// wildcard can absorb it, so a match proves the whole expansion is inside
// the ceiling. Actions are compared case-insensitively, resources exactly.
func covered(ceiling []string, req string, fold bool) bool {
	if fold {
		req = strings.ToLower(req)
	}
	for _, c := range ceiling {
		if fold {
			c = strings.ToLower(c)
		}
		if globMatch(c, req) {
			return true
		}
	}
	return false
}

// sortedCopy returns a sorted copy of in.
func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}
