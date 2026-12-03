package aws

import (
	"sort"

	"github.com/ajahq/aja/internal/connector"
)

// The operations the ceiling answers for. A target is "<account>/<role>".
const (
	OpAction   = "action"
	OpResource = "resource"
)

type ceiling struct {
	roles  map[string]*roleInfo
	maxTTL int
}

func newCeiling(roles map[string]*roleInfo, maxTTL int) *ceiling {
	return &ceiling{roles: roles, maxTTL: maxTTL}
}

// Target returns the "<account>/<role>" target. Its Ops list the ceiling
// patterns for "action" and "resource".
func (c *ceiling) Target(name string) (connector.Target, bool) {
	r, ok := c.roles[name]
	if !ok {
		return connector.Target{}, false
	}
	return connector.Target{Name: name, Ops: map[string][]string{
		OpAction:   sortedCopy(r.AllowedActions),
		OpResource: sortedCopy(r.AllowedResources),
	}}, true
}

// Allowed reports whether the requested action or resource (which may itself
// contain "*") is entirely inside the target's ceiling patterns.
func (c *ceiling) Allowed(t connector.Target, op, value string) bool {
	r, ok := c.roles[t.Name]
	if !ok {
		return false
	}
	switch op {
	case OpAction:
		if ValidateAction(value) != nil {
			return false
		}
		return covered(r.AllowedActions, value, true)
	case OpResource:
		if ValidateResource(value) != nil {
			return false
		}
		return covered(r.AllowedResources, value, false)
	}
	return false
}

// MaxTTLSeconds is the connector's TTL ceiling.
func (c *ceiling) MaxTTLSeconds() int { return c.maxTTL }

// TargetNames returns the "<account>/<role>" targets, sorted.
func (c *Connector) TargetNames() []string {
	out := make([]string, 0, len(c.roles))
	for k := range c.roles {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
