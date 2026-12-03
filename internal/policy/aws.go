package policy

import (
	"regexp"
	"strings"
)

// The aws connector block of a rule:
//
//	aws {
//	  account   = "prod"
//	  role      = "deploy"
//	  actions   = ["s3:PutObject", "s3:Get*"]
//	  resources = ["arn:aws:s3:::example-site/*"]
//	  regions   = ["eu-west-2"]
//	}
//
// Error codes: aws_denied_service (an action in sts, iam or
// organizations), aws_wildcard_service (a wildcard in the service of an
// action), aws_bad_action, aws_bad_resource, aws_bad_region.

// awsDeniedServices are the services no rule may grant: they would let a
// session mint credentials, change identities or reach the organization.
var awsDeniedServices = map[string]bool{"sts": true, "iam": true, "organizations": true}

var (
	awsActionRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*:[A-Za-z0-9*]+$`)
	awsARNRe      = regexp.MustCompile(`^arn:aws[-a-z]*:[a-z0-9-]+:[a-z0-9-]*:([0-9]{12})?:[\x21-\x7e]+$`)
	awsRegionRe   = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)
	awsActionName = regexp.MustCompile(`^[A-Za-z0-9*]+$`)
)

// awsServiceOf returns the service part of an action (up to the first
// colon) and whether the action has a colon.
func awsServiceOf(action string) (string, bool) {
	i := strings.IndexByte(action, ':')
	if i < 0 {
		return "", false
	}
	return action[:i], true
}

// AWSActionDenied reports whether the action is in a service no rule may
// grant (sts, iam, organizations), in any letter case.
func AWSActionDenied(action string) bool {
	svc, ok := awsServiceOf(action)
	return ok && awsDeniedServices[strings.ToLower(strings.TrimSpace(svc))]
}

// checkAWSAction returns the error code and message for an invalid action
// pattern, or "" when it is valid.
func checkAWSAction(a string) (code, msg string) {
	svc, ok := awsServiceOf(a)
	if !ok {
		return "aws_bad_action", "action " + a + " must be service:Action"
	}
	if strings.Contains(svc, "*") {
		return "aws_wildcard_service", "action " + a + " has a wildcard in the service"
	}
	if AWSActionDenied(a) {
		return "aws_denied_service", "action " + a + " is in a service that can never be granted (sts, iam, organizations)"
	}
	if !awsActionRe.MatchString(a) || !awsActionName.MatchString(a[len(svc)+1:]) {
		return "aws_bad_action", "action " + a + " must be service:Action (lowercase service, Action may contain *)"
	}
	return "", ""
}

// compileAWS fills r.AWS and checks it against the ceilings.
func compileAWS(r *Rule, b *Block, ceil Ceilings, isDeny bool, add func(int, int, string, string)) {
	w := &AWSPolicy{}
	r.AWS = w

	nameAttr := func(name string, dst *string) (*Attr, bool) {
		a, ok := findAttr(b, name, add)
		if !ok {
			if a == nil && !isDeny {
				add(b.IdentLine, b.IdentCol, "missing", name+" is required")
			}
			return a, false
		}
		s, ok2 := stringScalar(a.Val, add)
		if !ok2 {
			return a, false
		}
		*dst = s
		if !validName(s) {
			add(a.Val.Line, a.Val.Col, "bad_name", "invalid "+name+" name "+s)
			return a, false
		}
		return a, true
	}
	nameAttr("account", &w.Account)
	nameAttr("role", &w.Role)

	var actAttr, resAttr, regAttr *Attr
	if a, ok := findAttr(b, "actions", add); ok {
		actAttr = a
		if list := stringList(a.Val, add); list != nil {
			w.Actions = nilIfEmpty(list)
			if len(list) == 0 && !isDeny {
				add(a.Val.Line, a.Val.Col, "missing", "actions must not be empty")
			}
			for _, x := range list {
				if code, msg := checkAWSAction(x); code != "" {
					// A deny rule may name a denied service: it takes
					// away, it never grants.
					if isDeny && code == "aws_denied_service" {
						continue
					}
					add(a.Val.Line, a.Val.Col, code, msg)
				}
			}
		}
	} else if !isDeny {
		add(b.IdentLine, b.IdentCol, "missing", "actions is required")
	}
	if a, ok := findAttr(b, "resources", add); ok {
		resAttr = a
		if list := stringList(a.Val, add); list != nil {
			w.Resources = nilIfEmpty(list)
			if len(list) == 0 && !isDeny {
				add(a.Val.Line, a.Val.Col, "missing", "resources must not be empty")
			}
			for _, x := range list {
				if x != "*" && !awsARNRe.MatchString(x) {
					add(a.Val.Line, a.Val.Col, "aws_bad_resource", "resource "+x+" must be an ARN (arn:aws:service:region:account:resource) or \"*\"")
				}
			}
		}
	} else if !isDeny {
		add(b.IdentLine, b.IdentCol, "missing", "resources is required")
	}
	if a, ok := findAttr(b, "regions", add); ok {
		regAttr = a
		if list := stringList(a.Val, add); list != nil {
			w.Regions = nilIfEmpty(list)
			for _, x := range list {
				if !awsRegionRe.MatchString(x) {
					add(a.Val.Line, a.Val.Col, "aws_bad_region", "region "+x+" is not an AWS region name")
				}
			}
		}
	}

	// Ceilings (approve rules only, as for ssh and k8s).
	if !isDeny && w.Account != "" && w.Role != "" {
		acct, role := awsRoleCeiling(w.Account, w.Role, ceil)
		switch {
		case acct == nil:
			add(b.IdentLine, b.IdentCol, "exceeds_connector", "aws account "+w.Account+" is not configured")
		case role == nil:
			add(b.IdentLine, b.IdentCol, "exceeds_connector", "role "+w.Role+" is not configured in aws account "+w.Account)
		default:
			if actAttr != nil {
				for _, x := range w.Actions {
					if !awsCoveredBy(role.Actions, x, true) {
						add(actAttr.Val.Line, actAttr.Val.Col, "exceeds_connector", "action "+x+" is outside the ceiling of role "+w.Role+" in aws account "+w.Account)
					}
				}
			}
			if resAttr != nil {
				for _, x := range w.Resources {
					if !awsCoveredBy(role.Resources, x, false) {
						add(resAttr.Val.Line, resAttr.Val.Col, "exceeds_connector", "resource "+x+" is outside the ceiling of role "+w.Role+" in aws account "+w.Account)
					}
				}
			}
			if len(role.Regions) > 0 {
				line, col := b.IdentLine, b.IdentCol
				if regAttr != nil {
					line, col = regAttr.Val.Line, regAttr.Val.Col
				}
				if len(w.Regions) == 0 {
					add(line, col, "exceeds_connector", "regions is required: role "+w.Role+" is limited to regions")
				}
				for _, x := range w.Regions {
					if !inList(role.Regions, x) {
						add(line, col, "exceeds_connector", "region "+x+" is outside the ceiling of role "+w.Role+" in aws account "+w.Account)
					}
				}
			}
		}
	}

	for _, a := range b.Attrs {
		switch a.Name {
		case "account", "role", "actions", "resources", "regions":
		default:
			add(a.IdentLine, a.IdentCol, "unknown_item", "unknown attribute "+a.Name)
		}
	}
	for _, bb := range b.Blocks {
		add(bb.IdentLine, bb.IdentCol, "unknown_item", "unknown block "+bb.Name)
	}
}

// awsRoleCeiling looks up the account and role in the ceilings; either is
// nil when not configured.
func awsRoleCeiling(account, role string, ceil Ceilings) (*AWSAccountCeiling, *AWSRoleCeiling) {
	for i := range ceil.AWSAccounts {
		a := &ceil.AWSAccounts[i]
		if a.Name != account {
			continue
		}
		for j := range a.Roles {
			if a.Roles[j].Name == role {
				return a, &a.Roles[j]
			}
		}
		return a, nil
	}
	return nil, nil
}

// ttlCeiling is the ceiling a rule's max_ttl is compared with, in seconds.
// known is false for an aws rule whose account or role is not configured
// (the compile already reported that).
func ttlCeiling(r *Rule, ceil Ceilings) (secs int, known bool) {
	switch {
	case r.AWS != nil:
		_, role := awsRoleCeiling(r.AWS.Account, r.AWS.Role, ceil)
		if role == nil {
			return 0, false
		}
		return role.MaxTTL, true
	case r.K8s != nil:
		return ceil.K8sMaxTTL, true
	}
	return ceil.MaxTTL, true
}

// ---------------------------------------------------------------------------
// Matching. In an AWS pattern `*` matches any run of characters (including
// none, and including ':' and '/'), as in IAM. Actions are compared
// without regard to letter case (IAM does the same); resources and
// regions exactly.

// awsGlobMatch matches s against the glob pattern, `*` matching any text.
func awsGlobMatch(pattern, s string) bool {
	return globMatch(pattern, s, func(byte) bool { return true }, false)
}

// awsCovered reports whether the glob covers the requested item. The item
// may itself hold `*`: it is then read as literal text, so the glob must
// cover every expansion of it (a glob that matches the item's text
// without needing its `*` to be literal does; one that does not is
// refused). This is conservative: it never covers more than the item
// permits.
func awsCovered(glob, item string, fold bool) bool {
	if fold {
		glob, item = strings.ToLower(glob), strings.ToLower(item)
	}
	return awsGlobMatch(glob, item)
}

func awsCoveredBy(globs []string, item string, fold bool) bool {
	for _, g := range globs {
		if awsCovered(g, item, fold) {
			return true
		}
	}
	return false
}

// awsOverlap reports whether two globs can match a common string.
func awsOverlap(a, b string, fold bool) bool {
	if fold {
		a, b = strings.ToLower(a), strings.ToLower(b)
	}
	memo := map[[2]int]bool{}
	var rec func(i, j int) bool
	rec = func(i, j int) bool {
		if i == len(a) && j == len(b) {
			return true
		}
		k := [2]int{i, j}
		if v, ok := memo[k]; ok {
			return v
		}
		res := false
		switch {
		case i < len(a) && a[i] == '*':
			res = rec(i+1, j) || (j < len(b) && rec(i, j+1))
		case j < len(b) && b[j] == '*':
			res = rec(i, j+1) || (i < len(a) && rec(i+1, j))
		case i < len(a) && j < len(b) && a[i] == b[j]:
			res = rec(i+1, j+1)
		}
		memo[k] = res
		return res
	}
	return rec(0, 0)
}

func awsAnyOverlap(globs []string, item string, fold bool) bool {
	for _, g := range globs {
		if awsOverlap(g, item, fold) {
			return true
		}
	}
	return false
}

// awsApplies reports whether the aws rule matches the request.
//
// An approve or allow rule covers the request when the account and role
// are the rule's, every requested action is covered by an action pattern,
// every requested resource by a resource pattern, and the requested
// regions are a subset of the rule's regions (a rule that lists regions
// does not cover a request that names none: it would be any region).
// A request for an action in sts, iam or organizations is never covered.
//
// A deny rule applies when the request overlaps it: omitted fields match
// anything, and a request for any region overlaps any region list.
func awsApplies(r Rule, req Request) bool {
	if r.AWS == nil {
		return false
	}
	if len(req.Actions) == 0 || len(req.Resources) == 0 {
		return false
	}
	w := r.AWS
	if r.Decision != "deny" {
		if w.Account != req.Account || w.Role != req.Role {
			return false
		}
		for _, a := range req.Actions {
			if AWSActionDenied(a) || !awsCoveredBy(w.Actions, a, true) {
				return false
			}
		}
		for _, x := range req.Resources {
			if !awsCoveredBy(w.Resources, x, false) {
				return false
			}
		}
		if len(w.Regions) > 0 {
			if len(req.Regions) == 0 {
				return false
			}
			for _, x := range req.Regions {
				if !inList(w.Regions, x) {
					return false
				}
			}
		}
		return true
	}
	if w.Account != "" && w.Account != req.Account {
		return false
	}
	if w.Role != "" && w.Role != req.Role {
		return false
	}
	if len(w.Actions) > 0 {
		hit := false
		for _, a := range req.Actions {
			if awsAnyOverlap(w.Actions, a, true) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	if len(w.Resources) > 0 {
		hit := false
		for _, x := range req.Resources {
			if awsAnyOverlap(w.Resources, x, false) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	if len(w.Regions) > 0 && len(req.Regions) > 0 {
		hit := false
		for _, x := range req.Regions {
			if inList(w.Regions, x) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

// awsScope renders the aws scope of an approve or allow rule.
func awsScope(r Rule) string {
	w := r.AWS
	s := "AWS access"
	if w.Account != "" {
		s += " to " + w.Account
		if w.Role != "" {
			s += "/" + w.Role
		}
	}
	if len(w.Actions) > 0 {
		s += " for " + strings.Join(w.Actions, ", ")
	}
	if len(w.Resources) > 0 {
		s += " on " + strings.Join(w.Resources, ", ")
	}
	if len(w.Regions) > 0 {
		s += " in " + strings.Join(w.Regions, ", ")
	}
	return s
}

func awsDenyScope(r Rule) string {
	w := r.AWS
	s := "AWS"
	if w.Account != "" {
		s += " on " + w.Account
		if w.Role != "" {
			s += "/" + w.Role
		}
	}
	if len(w.Actions) > 0 {
		s += " actions " + strings.Join(w.Actions, ", ")
	}
	if len(w.Resources) > 0 {
		s += " on " + strings.Join(w.Resources, ", ")
	}
	if len(w.Regions) > 0 {
		s += " in " + strings.Join(w.Regions, ", ")
	}
	s += agentDeny(r)
	return s
}

// awsRequestWellFormed reports whether an aws request names an account, a
// role, at least one action and one resource, and no action in a service
// that can never be granted (sts, iam, organizations).
func awsRequestWellFormed(req Request) bool {
	if req.Account == "" || req.Role == "" || len(req.Actions) == 0 || len(req.Resources) == 0 {
		return false
	}
	for _, a := range req.Actions {
		if AWSActionDenied(a) {
			return false
		}
	}
	return true
}

// AWSExplanation says what the policy rules say about an AWS request: the
// aws counterpart of K8sExplanation.
type AWSExplanation struct {
	Matched       bool
	Denied        bool
	MaxTTLSeconds int
	ReasonPattern string
	ReasonHint    string
}

// ExplainAWS explains what the policy says about an AWS request (Agent,
// Account, Role, Actions, Resources, Regions, TTLSeconds, Reason,
// AllowUses). It uses the matcher policy.Evaluate uses.
func ExplainAWS(p *Policy, req Request) AWSExplanation {
	var out AWSExplanation
	if p == nil {
		return out
	}
	req.Kind = "aws"
	m := matchRules(p, req)
	out.Denied = len(m.denies) > 0
	out.Matched = len(m.allows) > 0 || len(m.approves) > 0
	for _, r := range m.approves {
		if out.MaxTTLSeconds == 0 || r.MaxTTLSeconds < out.MaxTTLSeconds {
			out.MaxTTLSeconds = r.MaxTTLSeconds
		}
	}
	if m.reasonBlocked != nil {
		out.ReasonPattern = effectiveReasonPattern(p, *m.reasonBlocked)
		out.ReasonHint = effectiveReasonHint(p, *m.reasonBlocked)
	}
	return out
}
