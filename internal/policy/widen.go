package policy

import (
	"slices"
	"sort"
	"strconv"
	"strings"
)

// The "makes access easier" check of change control (docs/policy.md, "Policy changes").
//
// A change to any of the three texts that makes access easier needs the
// signature of an owner on top of the ordinary approvals. The check compares
// the WHOLE compiled model before and after. It does not read a diff of one
// text: a change to the Targets text can make a Rules text reach more, and a
// change to the People text can lower the bar of every approve rule.
//
// Each finding has a kind and a sentence in plain words. The proposal page
// lists the sentences. The comparisons follow the evaluator (eval.go) and
// the careful empty-list rules of owner.go: the functions of owner.go are
// reused for the rules, and this file adds what a Rules-only diff cannot
// see: the Targets text (reach of the patterns, ceilings, where a target
// points to) and the People text (roles, sign-in subjects, governance).

// Kinds of widening.
const (
	WidenRoles      = "roles"      // the owners or admins change
	WidenSSO        = "sso"        // a sign-in subject maps to a person
	WidenAllow      = "allow"      // a rule pre-approves more
	WidenDeny       = "deny"       // a deny rule is removed or changed
	WidenApprovers  = "approvers"  // who approves gets weaker (teams, rules)
	WidenGovernance = "governance" // who approves a change to a text gets weaker
	WidenReach      = "reach"      // an existing pattern now reaches a new target
	WidenScope      = "scope"      // an approve rule covers more than before
	WidenCeiling    = "ceiling"    // a ceiling of a target is wider
	WidenTarget     = "target"     // an existing target points to another place
)

// Widening is one way in which a model makes access easier than another.
type Widening struct {
	Kind string `json:"kind"`
	Text string `json:"text"`
}

// ModelWidenings returns every way in which the draft model makes access
// easier than the current model. A nil current model is the empty model. A
// nil draft model gives no finding (there is nothing to compare). The order
// is stable: by kind, then in the order of the texts.
func ModelWidenings(current, draft *Model) []Widening {
	return modelWidenings(current, draft, false)
}

// BaselineWidenings is ModelWidenings for the owner baseline:
// the last model an owner signed. The baseline catches a widening that is
// split across proposals, so it asks the questions that a split can hide:
// pre-approval, who approves, and what the patterns reach. A change of the
// roles, of a deny rule or of a sign-in subject is not split-able (each one
// needs an owner at once), so the baseline does not ask about them.
func BaselineWidenings(baseline, draft *Model) []Widening {
	return modelWidenings(baseline, draft, true)
}

func modelWidenings(cur, draft *Model, baseline bool) []Widening {
	if draft == nil {
		return nil
	}
	if cur == nil {
		cur = &Model{}
	}
	cp, dp := cur.Policy, draft.Policy
	if cp == nil {
		cp = &Policy{}
	}
	if dp == nil {
		dp = &Policy{}
	}
	var out []Widening
	add := func(kind string, texts []string) {
		for _, t := range texts {
			out = append(out, Widening{Kind: kind, Text: t})
		}
	}

	if !baseline {
		add(WidenRoles, rolesChanges(cp, dp))
		add(WidenSSO, ssoWidenings(cur.People, draft.People))
	}
	add(WidenAllow, allowWidenings(cp, dp))
	if !baseline {
		add(WidenDeny, denyWeakenings(cp, dp))
	}
	add(WidenApprovers, approverGroupsWeakenings(cp, dp))
	add(WidenApprovers, approvalsWeakenings(cp, dp))
	add(WidenGovernance, settingsWeakenings(cp, dp))
	add(WidenGovernance, governanceWeakenings(cp, dp))
	add(WidenReach, reachWidenings(cur.Targets, draft.Targets, dp))
	add(WidenScope, scopeWidenings(cp, dp))
	add(WidenCeiling, ceilingWidenings(cur, draft))
	if !baseline {
		add(WidenTarget, targetRedirects(cur.Targets, draft.Targets))
	}
	return out
}

// ---------------------------------------------------------------------------
// People.

// rolesChanges reports a change of the owners or of the admins: any name
// added or removed, or the block added or removed.
func rolesChanges(c, d *Policy) []string {
	var out []string
	var cr, dr Roles
	if c.Roles != nil {
		cr = *c.Roles
	}
	if d.Roles != nil {
		dr = *d.Roles
	}
	diff := func(role string, old, new []string) {
		var added, removed []string
		for _, n := range new {
			if !slices.Contains(old, n) {
				added = append(added, strconv.Quote(n))
			}
		}
		for _, o := range old {
			if !slices.Contains(new, o) {
				removed = append(removed, strconv.Quote(o))
			}
		}
		if len(added) == 0 && len(removed) == 0 {
			return
		}
		var parts []string
		if len(added) > 0 {
			parts = append(parts, "adds "+strings.Join(added, ", "))
		}
		if len(removed) > 0 {
			parts = append(parts, "removes "+strings.Join(removed, ", "))
		}
		out = append(out, "The "+role+" list changes: it "+strings.Join(parts, " and ")+".")
	}
	diff("owner", cr.Owners, dr.Owners)
	diff("admin", cr.Admins, dr.Admins)
	if (c.Roles == nil) != (d.Roles == nil) && len(out) == 0 {
		out = append(out, "The roles block is added or removed.")
	}
	return out
}

// ssoWidenings reports a sign-in subject that maps to a person it did not
// map to before: whoever holds that sign-in becomes that person.
func ssoWidenings(c, d *PeopleDoc) []string {
	var out []string
	had := map[string]string{}
	if c != nil {
		for _, e := range c.SSO {
			had[e.Subject] = e.Person
		}
	}
	if d == nil {
		return nil
	}
	for _, e := range d.SSO {
		if p, ok := had[e.Subject]; !ok || p != e.Person {
			out = append(out, "The company sign-in subject "+strconv.Quote(e.Subject)+" now signs in as the person "+strconv.Quote(e.Person)+".")
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Rules.

// allowWidenings reports each allow rule of the draft that pre-approves more
// than the rule of the same name in the current policy (or is new). It runs
// PreapprovalWidened on one rule at a time, so the answer for the whole
// policy and the list of rules agree by construction.
func allowWidenings(c, d *Policy) []string {
	var out []string
	had := map[string]Rule{}
	for _, r := range c.Rules {
		had[r.Name] = r
	}
	for _, r := range d.Rules {
		if r.Decision != "allow" {
			continue
		}
		cr, ok := had[r.Name]
		if !ok || cr.Decision != "allow" {
			out = append(out, "The rule \""+r.Name+"\" is new and pre-approves access without a person.")
			continue
		}
		one := &Policy{Rules: []Rule{r}, Settings: d.Settings}
		before := &Policy{Rules: []Rule{cr}, Settings: c.Settings}
		if PreapprovalWidened(before, one) {
			out = append(out, "The rule \""+r.Name+"\" pre-approves more than before.")
		}
	}
	return out
}

// denyWeakenings reports each deny rule of the current policy that the draft
// drops or changes.
func denyWeakenings(c, d *Policy) []string {
	var out []string
	for _, r := range c.Rules {
		if r.Decision != "deny" {
			continue
		}
		if DenyRulesWeakened(&Policy{Rules: []Rule{r}}, d) {
			out = append(out, "The deny rule \""+r.Name+"\" is removed or changed. It may refuse less than before.")
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Targets.

// ruleReach lists what a rule of the draft reaches in the targets: one line
// for each (host, login), (cluster, namespace, resource, verb) or (account,
// role) that the rule covers and that exists in the targets. A deny rule
// reaches nothing (it takes access away). The matching is the matching of the
// evaluator (eval.go): globs for hosts and logins, exact names for the
// Kubernetes lists, exact names for an AWS account and role.
func ruleReach(r Rule, t *TargetsDoc) map[string]bool {
	out := map[string]bool{}
	if t == nil || r.Decision == "deny" {
		return out
	}
	if r.SSH != nil {
		for _, h := range t.Hosts {
			if !anyGlob(r.SSH.Hosts, MatchName, h.Name) {
				continue
			}
			for _, l := range h.Logins {
				if anyGlob(r.SSH.Logins, MatchName, l) {
					out["ssh host "+h.Name+" as login "+l] = true
				}
			}
		}
	}
	if r.K8s != nil {
		for _, c := range t.Clusters {
			if c.Name != r.K8s.Cluster {
				continue
			}
			for _, ns := range c.Namespaces {
				if !slices.Contains(r.K8s.Namespaces, ns.Name) {
					continue
				}
				for _, res := range ns.Resources {
					if !slices.Contains(r.K8s.Resources, res.Name) {
						continue
					}
					for _, v := range res.Verbs {
						if slices.Contains(r.K8s.Verbs, v) {
							out["cluster "+c.Name+", namespace "+ns.Name+", resource "+res.Name+", verb "+v] = true
						}
					}
				}
			}
		}
	}
	if r.AWS != nil {
		for _, a := range t.Accounts {
			if a.Name != r.AWS.Account {
				continue
			}
			for _, ro := range a.Roles {
				if ro.Name == r.AWS.Role {
					out["aws role "+ro.Name+" in account "+a.Name] = true
				}
			}
		}
	}
	return out
}

// reachWidenings reports what the rules of the draft reach in the draft
// targets that they did not reach in the current targets: a new host that an
// existing host pattern matches, a new login on a host, a new namespace,
// resource or verb, a new role. It isolates the effect of the Targets text:
// the same rules are read against both sets of targets.
func reachWidenings(c, d *TargetsDoc, p *Policy) []string {
	var out []string
	for _, r := range p.Rules {
		if r.Decision == "deny" {
			continue
		}
		before := ruleReach(r, c)
		var fresh []string
		for k := range ruleReach(r, d) {
			if !before[k] {
				fresh = append(fresh, k)
			}
		}
		if len(fresh) == 0 {
			continue
		}
		sort.Strings(fresh)
		out = append(out, "The rule \""+r.Name+"\" now reaches: "+strings.Join(fresh, "; ")+".")
	}
	return out
}

// ceilingWidenings reports each ceiling of the draft Targets text that is
// wider than the one of the current text: a longer TTL limit, a new login of
// a host, a new namespace, resource or verb of a cluster, a longer TTL or a
// wider action or resource of an AWS role. A target that is new is not a wider
// ceiling by itself: it is a finding only when an existing pattern reaches it
// (reachWidenings).
func ceilingWidenings(cur, draft *Model) []string {
	var out []string
	c, d := cur.Ceilings, draft.Ceilings
	if cur.Targets == nil {
		// No current targets: the ceilings of the draft are all new.
		return nil
	}
	if d.MaxTTL > c.MaxTTL {
		out = append(out, "The TTL limit for ssh grows from "+secondsToDuration(c.MaxTTL)+" to "+secondsToDuration(d.MaxTTL)+".")
	}
	if d.K8sMaxTTL > c.K8sMaxTTL {
		out = append(out, "The TTL limit for Kubernetes grows from "+secondsToDuration(c.K8sMaxTTL)+" to "+secondsToDuration(d.K8sMaxTTL)+".")
	}
	for _, dh := range d.Hosts {
		for _, ch := range c.Hosts {
			if ch.Name != dh.Name {
				continue
			}
			for _, l := range dh.Logins {
				if !slices.Contains(ch.Logins, l) {
					out = append(out, "The host \""+dh.Name+"\" allows the new login \""+l+"\".")
				}
			}
		}
	}
	for _, dc := range d.Clusters {
		for _, cc := range c.Clusters {
			if cc.Name != dc.Name {
				continue
			}
			for _, dn := range dc.Namespaces {
				var cn *NSCeiling
				for i := range cc.Namespaces {
					if cc.Namespaces[i].Name == dn.Name {
						cn = &cc.Namespaces[i]
					}
				}
				if cn == nil {
					out = append(out, "The cluster \""+dc.Name+"\" allows the new namespace \""+dn.Name+"\".")
					continue
				}
				for _, res := range sortedKeys(dn.Resources) {
					old, ok := cn.Resources[res]
					if !ok {
						out = append(out, "The namespace \""+dn.Name+"\" of the cluster \""+dc.Name+"\" allows the new resource \""+res+"\".")
						continue
					}
					for _, v := range dn.Resources[res] {
						if !slices.Contains(old, v) {
							out = append(out, "The resource \""+res+"\" in the namespace \""+dn.Name+"\" of the cluster \""+dc.Name+"\" allows the new verb \""+v+"\".")
						}
					}
				}
			}
		}
	}
	for _, da := range d.AWSAccounts {
		for _, ca := range c.AWSAccounts {
			if ca.Name != da.Name {
				continue
			}
			for _, dr := range da.Roles {
				for _, cr := range ca.Roles {
					if cr.Name != dr.Name {
						continue
					}
					if dr.MaxTTL > cr.MaxTTL {
						out = append(out, "The AWS role \""+dr.Name+"\" in the account \""+da.Name+"\" allows a longer TTL: "+secondsToDuration(dr.MaxTTL)+" instead of "+secondsToDuration(cr.MaxTTL)+".")
					}
					for _, a := range dr.Actions {
						if !awsCoveredBy(cr.Actions, a, true) {
							out = append(out, "The AWS role \""+dr.Name+"\" in the account \""+da.Name+"\" allows the new action \""+a+"\".")
						}
					}
					for _, x := range dr.Resources {
						if !awsCoveredBy(cr.Resources, x, false) {
							out = append(out, "The AWS role \""+dr.Name+"\" in the account \""+da.Name+"\" allows the new resource \""+x+"\".")
						}
					}
				}
			}
		}
	}
	return out
}

func sortedKeys(m map[string][]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// targetRedirects reports a target that keeps its name and points to another
// place: another address, another host key, another API server, another CA
// or token file, another cluster mode, another AWS account, provider or role.
// Every rule that names the target now reaches the new place. Removing a host
// key is not a redirect (the host is trusted less).
func targetRedirects(c, d *TargetsDoc) []string {
	if c == nil || d == nil {
		return nil
	}
	var out []string
	for _, dh := range d.Hosts {
		for _, ch := range c.Hosts {
			if ch.Name != dh.Name {
				continue
			}
			if ch.Address != dh.Address {
				out = append(out, "The host \""+dh.Name+"\" has another address.")
			}
			for _, k := range dh.HostKeys {
				if !slices.Contains(ch.HostKeys, k) {
					out = append(out, "The host \""+dh.Name+"\" trusts a new host key.")
					break
				}
			}
		}
	}
	for _, dc := range d.Clusters {
		for _, cc := range c.Clusters {
			if cc.Name != dc.Name {
				continue
			}
			var what []string
			if cc.API != dc.API {
				what = append(what, "the API address")
			}
			if cc.Mode != dc.Mode {
				what = append(what, "the mode")
			}
			if cc.CAFile != dc.CAFile {
				what = append(what, "the CA file")
			}
			if cc.TokenFile != dc.TokenFile {
				what = append(what, "the token file")
			}
			if cc.IdentityNamespace != dc.IdentityNamespace {
				what = append(what, "the identity namespace")
			}
			if len(what) > 0 {
				out = append(out, "The cluster \""+dc.Name+"\" has another "+strings.Join(what, ", ")+".")
			}
		}
	}
	for _, da := range d.Accounts {
		for _, ca := range c.Accounts {
			if ca.Name != da.Name {
				continue
			}
			if ca.ID != da.ID {
				out = append(out, "The AWS account \""+da.Name+"\" has another account ID.")
			}
			if ca.SAMLProviderARN != da.SAMLProviderARN {
				out = append(out, "The AWS account \""+da.Name+"\" has another SAML provider.")
			}
			for _, dr := range da.Roles {
				for _, cr := range ca.Roles {
					if cr.Name == dr.Name && cr.ARN != dr.ARN {
						out = append(out, "The AWS role \""+dr.Name+"\" in the account \""+da.Name+"\" has another ARN.")
					}
				}
			}
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Scope of the approve rules.

// scopeWidenings reports each approve rule of the draft that covers more than
// before: a new rule, or a rule of the same name with a wider scope. The
// Targets path counts an approve rule that reaches a new target as a widening
// (reachWidenings), so the Rules path must too: the two paths agree on the
// strict side. Allow rules are judged by allowWidenings, deny rules take
// access away.
//
// The scope is every list that decides which requests the rule covers: the
// agents, and for ssh the hosts, logins, commands and full shell, for
// Kubernetes the cluster, namespaces, resources, verbs and names, for AWS the
// account, role, actions, resources and regions, and the longest TTL. Each
// list is compared with the matching of the evaluator (see owner.go).
func scopeWidenings(c, d *Policy) []string {
	var out []string
	had := map[string]Rule{}
	for _, r := range c.Rules {
		had[r.Name] = r
	}
	for _, r := range d.Rules {
		if r.Decision == "deny" || r.Decision == "allow" {
			continue
		}
		cr, ok := had[r.Name]
		if !ok || cr.Decision == "deny" || cr.Decision == "allow" {
			out = append(out, "The rule \""+r.Name+"\" is new: agents may now ask for access that it covers.")
			continue
		}
		if dims := scopeDimensionsWidened(cr, r); len(dims) > 0 {
			out = append(out, "The rule \""+r.Name+"\" covers more than before: "+strings.Join(dims, ", ")+".")
		}
	}
	return out
}

// scopeDimensionsWidened names the lists in which the draft rule d covers more
// than the rule c.
func scopeDimensionsWidened(c, d Rule) []string {
	var dims []string
	if !agentsNarrow(c.Agents, d.Agents) {
		dims = append(dims, "agents")
	}
	if d.MaxTTLSeconds > c.MaxTTLSeconds {
		dims = append(dims, "the longest TTL")
	}
	switch {
	case c.SSH == nil && d.SSH != nil:
		dims = append(dims, "ssh access")
	case c.SSH != nil && d.SSH != nil:
		if !namesNarrow(c.SSH.Hosts, d.SSH.Hosts) {
			dims = append(dims, "hosts")
		}
		if !namesNarrow(c.SSH.Logins, d.SSH.Logins) {
			dims = append(dims, "logins")
		}
		if !anyIfEmptyNarrows(c.SSH.Commands, d.SSH.Commands, MatchCommand) {
			dims = append(dims, "commands")
		}
		if d.SSH.FullShell && !c.SSH.FullShell {
			dims = append(dims, "full shell")
		}
	}
	switch {
	case c.K8s == nil && d.K8s != nil:
		dims = append(dims, "Kubernetes access")
	case c.K8s != nil && d.K8s != nil:
		if d.K8s.Cluster != c.K8s.Cluster {
			dims = append(dims, "the cluster")
		}
		if !setNarrows(c.K8s.Namespaces, d.K8s.Namespaces) {
			dims = append(dims, "namespaces")
		}
		if !setNarrows(c.K8s.Resources, d.K8s.Resources) {
			dims = append(dims, "resources")
		}
		if !setNarrows(c.K8s.Verbs, d.K8s.Verbs) {
			dims = append(dims, "verbs")
		}
		if !anyIfEmptyNarrows(c.K8s.Names, d.K8s.Names, MatchName) {
			dims = append(dims, "names")
		}
	}
	switch {
	case c.AWS == nil && d.AWS != nil:
		dims = append(dims, "AWS access")
	case c.AWS != nil && d.AWS != nil:
		if d.AWS.Account != c.AWS.Account || d.AWS.Role != c.AWS.Role {
			dims = append(dims, "the account or role")
		}
		for _, a := range d.AWS.Actions {
			if !awsCoveredBy(c.AWS.Actions, a, true) {
				dims = append(dims, "AWS actions")
				break
			}
		}
		for _, x := range d.AWS.Resources {
			if !awsCoveredBy(c.AWS.Resources, x, false) {
				dims = append(dims, "AWS resources")
				break
			}
		}
		// An empty regions list is every region: it covers more than a list.
		if len(c.AWS.Regions) > 0 && len(d.AWS.Regions) == 0 {
			dims = append(dims, "AWS regions")
		}
		for _, x := range d.AWS.Regions {
			if len(c.AWS.Regions) > 0 && !slices.Contains(c.AWS.Regions, x) {
				dims = append(dims, "AWS regions")
				break
			}
		}
	}
	return dims
}
