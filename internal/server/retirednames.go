// Retired names. Rules and groups refer to agents and people by name, so a
// name that is reused would hand the new holder every rule that named the old
// one. A name, once used by an agent or a person, is therefore never used
// again: it goes on a permanent list in the state file. The list is never
// capped and nothing removes a name from it.

package server

import (
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/passkey"
)

const (
	retiredKindAgent  = "agent"
	retiredKindPerson = "person"
)

// retiredNameMessage is the text of the name_retired error.
const retiredNameMessage = "This name belonged to an agent or a person that was removed, and a removed name is never used again (rules and teams still refer to it). Choose another name."

// stateRetiredName is one name that is never used again.
type stateRetiredName struct {
	Name string `json:"name"`
	Kind string `json:"kind"` // "agent" or "person"
	At   int64  `json:"at"`
	By   string `json:"by,omitempty"`
}

// stateSeenNames are the live names the last run knew: the config agents and
// the people with a passkey. At start, a name that was seen and is gone has
// been removed (a config edit, a passkey file edit) and is retired.
type stateSeenNames struct {
	Agents []string `json:"agents,omitempty"`
	People []string `json:"people,omitempty"`
}

// anchorName reports whether the name is the bootstrap person or the
// recovery owner: they are never retired.
func anchorName(c *config.Config, name string) bool {
	return name != "" && (strings.EqualFold(name, c.BootstrapPerson) || strings.EqualFold(name, c.RecoveryOwner))
}

// retiredNameLocked reports whether the name (any case) is retired. Caller
// holds s.mu.
func (s *Server) retiredNameLocked(name string) bool {
	for _, r := range s.retiredNames {
		if r != nil && strings.EqualFold(r.Name, name) {
			return true
		}
	}
	return false
}

// retireNameLocked adds a name to the permanent list (once), except the
// anchor names. Caller holds s.mu and stores the state.
func (s *Server) retireNameLocked(name, kind, by string) {
	if name == "" || anchorName(s.cfg, name) || s.retiredNameLocked(name) {
		return
	}
	s.retiredNames = append(s.retiredNames, &stateRetiredName{Name: name, Kind: kind, At: s.Now().Unix(), By: by})
}

// seenNamesOf returns the live config agents and passkey people, sorted.
func seenNamesOf(c *config.Config, pf passkey.PasskeyFile, rekey map[string]int64) *stateSeenNames {
	out := &stateSeenNames{}
	for n := range c.Agents {
		out.Agents = append(out.Agents, n)
	}
	seen := map[string]bool{}
	for _, pk := range pf {
		if pk.Person != "" && !seen[pk.Person] {
			seen[pk.Person] = true
			out.People = append(out.People, pk.Person)
		}
	}
	// A person whose passkeys an owner removed to give them a new one
	// (re-key) has none for a while but is not removed.
	for n := range rekey {
		if !seen[n] {
			seen[n] = true
			out.People = append(out.People, n)
		}
	}
	sort.Strings(out.Agents)
	sort.Strings(out.People)
	return out
}

// seenNamesLocked returns the live config agents and passkey people.
func (s *Server) seenNamesLocked() *stateSeenNames {
	return seenNamesOf(s.cfg, s.passkeys, s.rekey)
}

// sameSeenNames reports whether two snapshots hold the same names.
func sameSeenNames(a, b *stateSeenNames) bool {
	if a == nil || b == nil {
		return a == b
	}
	return slices.Equal(a.Agents, b.Agents) && slices.Equal(a.People, b.People)
}

// reconcileRetiredNames runs at start, before the server exists. It returns
// the permanent list: the stored list, seeded on the first start of this
// version from the tombstones, plus every name seen last run and gone now. It
// refuses a config agent or an OIDC subject whose name is retired.
func reconcileRetiredNames(stored *stateDoc, c *config.Config, pf passkey.PasskeyFile, now int64, logger *slog.Logger) ([]*stateRetiredName, error) {
	var list []*stateRetiredName
	for _, r := range stored.RetiredNames {
		// A hand-edited state file may hold a null or a blank entry. An
		// anchor name that an earlier build retired is ignored too.
		if r == nil || strings.TrimSpace(r.Name) == "" {
			logger.Warn("retired names: an empty entry in the state file was skipped")
			continue
		}
		if anchorName(c, r.Name) {
			continue
		}
		list = append(list, r)
	}
	has := func(name string) bool {
		for _, r := range list {
			if strings.EqualFold(r.Name, name) {
				return true
			}
		}
		return false
	}
	add := func(name, kind, by string, at int64) {
		if name != "" && !anchorName(c, name) && !has(name) {
			list = append(list, &stateRetiredName{Name: name, Kind: kind, At: at, By: by})
		}
	}
	if !stored.NamesSeeded {
		for _, t := range stored.RemovedAgents {
			// Pool agents are not retired (see the top of this file).
			if t != nil && t.Pool == "" {
				add(t.Name, retiredKindAgent, t.RemovedBy, t.RemovedAt)
			}
		}
	}
	if stored.SeenNames != nil {
		livePeople := map[string]bool{}
		for _, pk := range pf {
			livePeople[strings.ToLower(pk.Person)] = true
		}
		for n := range stored.Rekey {
			livePeople[strings.ToLower(n)] = true
		}
		for _, n := range stored.SeenNames.Agents {
			if _, inCfg := c.Agents[n]; !inCfg {
				add(n, retiredKindAgent, "", now)
			}
		}
		for _, n := range stored.SeenNames.People {
			if !livePeople[strings.ToLower(n)] {
				add(n, retiredKindPerson, "", now)
			}
		}
	}
	for n := range c.Agents {
		for _, r := range list {
			if strings.EqualFold(r.Name, n) {
				return nil, fmt.Errorf("config: the agent %q uses a name that belonged to a removed %s, and a removed name is never used again (rules and teams still refer to it). Rename the agent in the config", n, r.Kind)
			}
		}
	}
	if c.OIDC != nil {
		for sub, person := range c.OIDC.Subjects {
			for _, r := range list {
				if strings.EqualFold(r.Name, person) {
					return nil, fmt.Errorf("config: oidc.subjects[%q] maps to the person %q, a name that belonged to a removed %s, and a removed name is never used again (rules and teams still refer to it). Map the subject to a new person", sub, person, r.Kind)
				}
			}
		}
	}
	return list, nil
}
