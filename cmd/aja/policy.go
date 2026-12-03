// Policy subcommands: check and fmt, for the three texts of the model
// (people.aja, targets.aja, rules.aja).
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/policy"
)

const policyUsage = "aja policy check --config CONFIG [people.aja] [targets.aja] [rules.aja]\n  aja policy fmt FILE [-w]"

func runPolicy(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: %s", policyUsage)
	}
	switch args[0] {
	case "check":
		return runPolicyCheck(args[1:])
	case "fmt":
		return runPolicyFmt(args[1:])
	default:
		return fmt.Errorf("unknown policy subcommand %q", args[0])
	}
}

// textNameOfFile returns the text a file holds, from its name: people.aja,
// targets.aja or rules.aja (a name that ends with one of them, such as
// rules-new.aja, also counts when it starts with the text name).
func textNameOfFile(file string) (string, error) {
	base := strings.TrimSuffix(filepath.Base(file), ".aja")
	for _, name := range []string{policy.TextPeople, policy.TextTargets, policy.TextRules} {
		if base == name || strings.HasPrefix(base, name+"-") || strings.HasPrefix(base, name+".") {
			return name, nil
		}
	}
	if base == "policy" {
		return "", fmt.Errorf("%s is a 0.3 policy file: aja 0.4 has three texts (people.aja, targets.aja, rules.aja). Start aja 0.4 once to migrate it", file)
	}
	return "", fmt.Errorf("%s: cannot tell which text this is: name the file people.aja, targets.aja or rules.aja", file)
}

// runPolicyCheck compiles the three texts together and prints "ok" plus the
// summary, or every error as TEXT FILE:line:col: code: message (exit 1 on
// errors). The texts come from the state directory of CONFIG; a file named
// on the command line replaces the text of its name.
func runPolicyCheck(args []string) error {
	var cfgPath string
	files := map[string]string{}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--config":
			if i+1 >= len(args) {
				return fmt.Errorf("--config requires a value")
			}
			cfgPath = args[i+1]
			i++
		default:
			name, err := textNameOfFile(args[i])
			if err != nil {
				return err
			}
			if _, dup := files[name]; dup {
				return fmt.Errorf("two files for the %s text", name)
			}
			files[name] = args[i]
		}
	}
	if cfgPath == "" {
		return fmt.Errorf("policy check requires --config CONFIG")
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	var texts policy.ModelTexts
	where := map[string]string{}
	for _, name := range []string{policy.TextPeople, policy.TextTargets, policy.TextRules} {
		path := files[name]
		if path == "" {
			path = cfg.ModelFile(name)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		texts = texts.With(name, string(raw))
		where[name] = path
	}
	agents, approvers := agentsFromState(cfg)
	m, errs := policy.CompileModel(texts, policy.ModelOptions{
		Agents: agents, ApproverAgents: approvers, AWSMaxTTL: cfg.AWS.ConnectorMaxTTLSeconds(),
		CheckSecretFile: cfg.SecretFileCheck(),
	})
	if len(errs) > 0 {
		for _, e := range errs {
			fmt.Printf("%s:%d:%d: %s: %s\n", where[e.Text], e.Line, e.Col, e.Code, e.Msg)
		}
		os.Exit(1)
	}
	fmt.Println("ok")
	for _, line := range policy.Summary(m.Policy) {
		fmt.Println(line)
	}
	return nil
}

// agentsFromState returns the names of the agents of the installation (the
// enrolled agents in the state file, and the agents a 0.3 config still has)
// and the ones with an approver key. A state file that cannot be read gives
// the agents of the config only.
func agentsFromState(cfg *config.Config) (agents, approvers []string) {
	seen := map[string]bool{}
	add := func(name string, approver bool) {
		if !seen[name] {
			seen[name] = true
			agents = append(agents, name)
		}
		if approver {
			approvers = append(approvers, name)
		}
	}
	for name, a := range cfg.Agents {
		add(name, a.ApproverKey != "")
	}
	if raw, err := os.ReadFile(cfg.StateFile); err == nil {
		var doc struct {
			Enrolled []struct {
				Name        string `json:"name"`
				ApproverKey string `json:"approver_key"`
			} `json:"enrolled_agents"`
		}
		if json.Unmarshal(raw, &doc) == nil {
			for _, ea := range doc.Enrolled {
				add(ea.Name, ea.ApproverKey != "")
			}
		}
	}
	sort.Strings(agents)
	sort.Strings(approvers)
	return agents, approvers
}

// runPolicyFmt prints the canonical text of FILE to stdout, or rewrites the
// file with -w. FILE is one of the three texts: the file name says which
// (people.aja, targets.aja, rules.aja).
func runPolicyFmt(args []string) error {
	var file string
	write := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-w", "--write":
			write = true
		default:
			if file == "" {
				file = args[i]
			} else {
				return fmt.Errorf("unknown flag %q", args[i])
			}
		}
	}
	if file == "" {
		return fmt.Errorf("policy fmt requires FILE")
	}
	name, err := textNameOfFile(file)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	out, err := formatText(name, raw)
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	if write {
		return os.WriteFile(file, out, 0600)
	}
	fmt.Print(string(out))
	return nil
}

// formatText writes the canonical text of one text. The People and Targets
// texts must be well formed on their own; the Rules text is formatted
// without the checks that need the other two texts (use policy check for
// them).
func formatText(name string, raw []byte) ([]byte, error) {
	f, perr := policy.Parse(raw)
	if perr != nil {
		return nil, perr
	}
	switch name {
	case policy.TextPeople:
		agents := teamAgents(f)
		doc, errs := policy.CompilePeople(f, policy.PeopleOptions{Agents: agents, ApproverAgents: agents})
		if len(errs) > 0 {
			return nil, firstError(errs)
		}
		return policy.FormatPeople(doc), nil
	case policy.TextTargets:
		doc, errs := policy.CompileTargets(f, policy.TargetsOptions{})
		if len(errs) > 0 {
			return nil, firstError(errs)
		}
		return policy.FormatTargets(doc), nil
	default:
		return policy.FormatRules(policy.PolicyFromAST(f)), nil
	}
}

func firstError(errs []policy.Error) error {
	e := errs[0]
	return fmt.Errorf("%d:%d: %s: %s", e.Line, e.Col, e.Code, e.Msg)
}

// teamAgents returns the agents the team blocks of a People text list: fmt
// does not know which agents exist, so it takes the ones the text names.
func teamAgents(f *policy.File) []string {
	var out []string
	for _, b := range f.Blocks {
		if b.Name != "team" {
			continue
		}
		for _, a := range b.Attrs {
			if a.Name != "agents" {
				continue
			}
			for _, it := range a.Val.Items {
				if it.Kind == "string" {
					out = append(out, it.Str)
				}
			}
		}
	}
	return out
}
