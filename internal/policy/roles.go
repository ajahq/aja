package policy

// The roles block (docs/policy.md): the people who hold
// the owner role and the people who hold the admin role. An agent is
// never a person: it can never hold either role.

// compileRoles compiles the top-level roles block. owners is required and
// must name at least one person; admins is optional and defaults to
// empty. agents are the names that can never hold a role: the configured
// agents and the agents the groups of the file list.
func compileRoles(b Block, agents map[string]bool) (*Roles, []Error) {
	errs := []Error{}
	add := func(line, col int, code, msg string) {
		errs = append(errs, Error{Line: line, Col: col, Code: code, Msg: msg})
	}

	r := &Roles{Owners: []string{}, Admins: []string{}}

	owners, hasOwners := findAttr(&b, "owners", add)
	if !hasOwners {
		add(b.IdentLine, b.IdentCol, "missing", "owners is required")
	}
	admins, hasAdmins := findAttr(&b, "admins", add)

	ownerSeen := map[string]bool{}
	if hasOwners {
		list := stringList(owners.Val, add)
		if list != nil {
			if len(list) == 0 {
				add(owners.Val.Line, owners.Val.Col, "no_owner", "owners must name at least one owner")
			}
			for _, n := range list {
				if !validName(n) {
					add(owners.Val.Line, owners.Val.Col, "bad_name", "invalid person name "+n)
				}
				if ownerSeen[n] {
					add(owners.Val.Line, owners.Val.Col, "duplicate_value", "duplicate owner "+n)
				}
				ownerSeen[n] = true
				if agents[n] {
					add(owners.Val.Line, owners.Val.Col, "agent_cannot_be_admin", "agent "+n+" cannot be an owner or an admin")
				}
			}
			r.Owners = list
		}
	}

	adminSeen := map[string]bool{}
	if hasAdmins {
		list := stringList(admins.Val, add)
		if list != nil {
			for _, n := range list {
				if !validName(n) {
					add(admins.Val.Line, admins.Val.Col, "bad_name", "invalid person name "+n)
				}
				if adminSeen[n] {
					add(admins.Val.Line, admins.Val.Col, "duplicate_value", "duplicate admin "+n)
				}
				adminSeen[n] = true
				// An owner implies an admin, so one name has one role.
				if ownerSeen[n] {
					add(admins.Val.Line, admins.Val.Col, "duplicate_value", "name "+n+" is both an owner and an admin")
				}
				if agents[n] {
					add(admins.Val.Line, admins.Val.Col, "agent_cannot_be_admin", "agent "+n+" cannot be an owner or an admin")
				}
			}
			r.Admins = list
		}
	}

	// Unknown attributes and blocks.
	for _, a := range b.Attrs {
		switch a.Name {
		case "owners", "admins":
		default:
			add(a.IdentLine, a.IdentCol, "unknown_item", "unknown attribute "+a.Name)
		}
	}
	for _, bb := range b.Blocks {
		add(bb.IdentLine, bb.IdentCol, "unknown_item", "unknown block "+bb.Name)
	}

	if len(errs) > 0 {
		return nil, errs
	}
	return r, nil
}

// groupAgentNames returns the agent names the groups of the file list in
// their agents attribute. An agent can never hold a role, so a name that a
// group lists is refused in the roles block too.
func groupAgentNames(f *File) map[string]bool {
	names := map[string]bool{}
	for i := range f.Blocks {
		b := &f.Blocks[i]
		if b.Name != "group" {
			continue
		}
		for j := range b.Attrs {
			if b.Attrs[j].Name != "agents" {
				continue
			}
			if list, ok := stringListValue(b.Attrs[j].Val); ok {
				for _, a := range list {
					names[a] = true
				}
			}
			break
		}
	}
	return names
}
