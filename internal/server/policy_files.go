package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/policy"
)

// ---------------------------------------------------------------------------
// Loading at startup.

// loadPolicy compiles the three texts of the model (People, Targets, Rules)
// together against the enrolled agents and the secret files, and refuses to
// start on any error (each error is logged with its text, line and column).
// It returns the initial policy state, with the current version read from
// policy_history_dir/history.json (the history of the Rules text). The
// enrolled agents are part of the compile: a rule or a team may name
// an agent that the owners enrolled.
func loadPolicy(c *config.Config, enrolled []*enrolledAgent, texts policy.ModelTexts, logger *slog.Logger) (*policyState, error) {
	m, errs := policy.CompileModel(texts, legacyModelOptions(c, enrolled))
	if len(errs) > 0 {
		return nil, modelErrorsLog(c, errs, logger)
	}
	logModelWarnings(c, m, logger)
	p := m.Policy
	raw := []byte(texts.Rules)

	sum := sha256.Sum256(raw)
	st := &policyState{
		version:   1,
		text:      string(raw),
		canon:     string(policy.FormatRules(p)),
		sha256:    hex.EncodeToString(sum[:]),
		model:     p,
		texts:     texts,
		people:    m.People,
		targets:   m.Targets,
		ceil:      m.Ceilings,
		appliedAt: time.Now().Unix(),
		appliedBy: []string{},
	}

	// Read the history (version counter and applied metadata) from the
	// history dir; NNNNNN.aja files are the kept versions. The history dir
	// is created here (a fresh server may not have it yet).
	if err := os.MkdirAll(c.PolicyHistoryDir, 0700); err != nil {
		return nil, fmt.Errorf("policy_history_dir: %w", err)
	}
	entries, err := readPolicyHistory(c.PolicyHistoryDir)
	if err != nil {
		return nil, fmt.Errorf("policy_history_dir: %w", err)
	}
	st.history = entries
	if n := len(entries); n > 0 {
		st.version = entries[n-1].Version
	}
	if st.version < 1 {
		st.version = 1
	}

	// The version label must be the version of the text in force:
	// a crash in the middle of an apply can leave the policy
	// file one version ahead of history.json, and the server must never
	// report a version whose text it does not enforce.
	recovered, err := recoverPolicyVersion(c, st)
	if err != nil {
		return nil, err
	}
	if recovered {
		st.recovered = true
		logger.Warn("policy: version recovered after restart (the policy file was written, the history entry was not)", "policy_version", st.version)
	}
	return st, nil
}

// recoverPolicyVersion checks that the three text files hold the texts of the
// latest history entry (and the integrity check of all three texts).
// applyProposal writes the version files NNNNNN.aja of the three texts, then
// the text file of the changed text, then history.json, so a crash leaves the
// files in one of these states:
//
//   - the three texts equal the version files of the latest entry N: no
//     apply was in flight (a stray N+1 version file is harmless);
//   - the three texts equal the version files of N+1 and history ends at
//     N: the crash came after the text file and before the history
//     entry. The missing entry is appended (summary "recovered after
//     restart") and history.json rewritten, and st becomes version N+1;
//   - anything else: a text file was replaced outside an apply (by hand, or
//     by a backup of one text). The server refuses to start, naming both
//     files, rather than enforce a text under a version label that does not
//     match it.
//
// A model without history (a fresh install, version 1) is checked only
// for the N+1 case: its own version files are written from the texts at
// startup and need not equal the files byte for byte.
// It returns whether a history entry was recovered.
func recoverPolicyVersion(c *config.Config, st *policyState) (bool, error) {
	if len(st.history) > 0 {
		if _, err := textsMatchVersion(c, st.texts, st.version, true); err == nil {
			return false, nil
		}
	}
	if ok, _ := textsMatchVersion(c, st.texts, st.version+1, true); ok {
		entry := policyHistoryEntry{
			Version:   st.version + 1,
			AppliedAt: time.Now().Unix(),
			AppliedBy: []string{},
			Summary:   "recovered after restart",
		}
		history := append(append([]policyHistoryEntry(nil), st.history...), entry)
		if err := writePolicyHistoryFile(c.PolicyHistoryDir, history); err != nil {
			return false, fmt.Errorf("policy_history_dir: %w", err)
		}
		st.history = history
		st.version = entry.Version
		st.appliedAt = entry.AppliedAt
		return true, nil
	}
	if len(st.history) == 0 {
		return false, nil
	}
	_, err := textsMatchVersion(c, st.texts, st.version, true)
	return false, err
}

// textsMatchVersion compares the three texts with the version files of one
// version. With strict, a version file that is missing is a mismatch (the
// N+1 files are always written by an apply); otherwise a missing People or
// Targets file cannot be judged and is not one (the Rules file is always
// read). The error names the text file and the version file that differ.
func textsMatchVersion(c *config.Config, texts policy.ModelTexts, version int, strict bool) (bool, error) {
	for _, name := range modelTextNames {
		path := policyVersionFilePath(c.ModelHistoryDir(name), version)
		b, err := os.ReadFile(path)
		if err != nil {
			if os.IsNotExist(err) && !strict && name != policy.TextRules {
				continue
			}
			if os.IsNotExist(err) {
				return false, fmt.Errorf("%s: the version file %s is missing", c.ModelFile(name), path)
			}
			return false, fmt.Errorf("policy_history_dir: %w", err)
		}
		if string(b) != texts.Get(name) {
			return false, fmt.Errorf("%s does not hold the text of version %d (%s); the file was changed outside an apply, or an apply crashed half-way: restore one of them",
				c.ModelFile(name), version, path)
		}
	}
	return true, nil
}

// buildCeilings builds policy.Ceilings from the config (3.1: kept as
// ceilings: policy.max_ttl_seconds, k8s_max_ttl_seconds, hosts.*.logins,
// clusters' namespaces) and from the agents the owners enrolled: an
// enrolled agent is named in a rule and in a group exactly like a
// configured agent. The lists are sorted, so the ceilings are
// deterministic.
func buildCeilings(c *config.Config, enrolled []*enrolledAgent) policy.Ceilings {
	ceil := policy.Ceilings{
		MaxTTL:    c.Policy.MaxTTLSeconds,
		K8sMaxTTL: c.Policy.K8sMaxTTLSeconds,
	}
	agents := make([]string, 0, len(c.Agents)+len(enrolled))
	for name := range c.Agents {
		agents = append(agents, name)
	}
	for _, ea := range enrolled {
		if ea == nil || ea.Name == "" {
			continue
		}
		agents = append(agents, ea.Name)
	}
	sort.Strings(agents)
	ceil.Agents = uniqueNames(agents)
	approverAgents := make([]string, 0, len(agents))
	for name, a := range c.Agents {
		if a.ApproverKey != "" {
			approverAgents = append(approverAgents, name)
		}
	}
	for _, ea := range enrolled {
		if ea == nil || ea.Name == "" || ea.ApproverKey == "" {
			continue
		}
		approverAgents = append(approverAgents, ea.Name)
	}
	sort.Strings(approverAgents)
	ceil.ApproverAgents = uniqueNames(approverAgents)
	for name, h := range c.Hosts {
		logins := append([]string(nil), h.Logins...)
		sort.Strings(logins)
		ceil.Hosts = append(ceil.Hosts, policy.HostCeiling{Name: name, Logins: logins})
	}
	sort.Slice(ceil.Hosts, func(i, j int) bool { return ceil.Hosts[i].Name < ceil.Hosts[j].Name })
	for name, cl := range c.Clusters {
		var namespaces []policy.NSCeiling
		for ns, res := range cl.Namespaces {
			resources := make(map[string][]string, len(res))
			for r, verbs := range res {
				resources[r] = append([]string(nil), verbs...)
			}
			namespaces = append(namespaces, policy.NSCeiling{Name: ns, Resources: resources})
		}
		sort.Slice(namespaces, func(i, j int) bool { return namespaces[i].Name < namespaces[j].Name })
		ceil.Clusters = append(ceil.Clusters, policy.ClusterCeiling{Name: name, Namespaces: namespaces})
	}
	sort.Slice(ceil.Clusters, func(i, j int) bool { return ceil.Clusters[i].Name < ceil.Clusters[j].Name })
	// The AWS accounts and roles the aws section configures (absent: none).
	ceil.AWSAccounts = c.AWS.PolicyCeilings()
	return ceil
}

// uniqueNames returns the names without duplicates, in the order they come
// (the callers sort them first).
func uniqueNames(names []string) []string {
	out := names[:0:0]
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out
}

// compileOptions returns the facts about the server that the policy file
// cannot state: the names of the configured agents, so the compiler can
// refuse an agent in the roles block (an
// agent can never hold owner or admin).
func compileOptions(c *config.Config) policy.CompileOptions {
	agents := make([]string, 0, len(c.Agents))
	for name := range c.Agents {
		agents = append(agents, name)
	}
	sort.Strings(agents)
	return policy.CompileOptions{Agents: agents, Legacy: true}
}

// readPolicyHistory reads policy_history_dir/history.json.
func readPolicyHistory(dir string) ([]policyHistoryEntry, error) {
	raw, err := os.ReadFile(filepath.Join(dir, policyHistoryFile))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	var entries []policyHistoryEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, err
	}
	return entries, nil
}

// writePolicyHistory rewrites policy_history_dir/history.json atomically
// (mode 0600) with entries.
func (s *Server) writePolicyHistory(entries []policyHistoryEntry) error {
	s.checkFence()
	return writePolicyHistoryFile(s.cfg.PolicyHistoryDir, entries)
}

// writePolicyHistoryFile rewrites dir/history.json atomically (mode 0600)
// with entries; loadPolicy calls it too, when it recovers a history entry
// after a crash.
func writePolicyHistoryFile(dir string, entries []policyHistoryEntry) error {
	b, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	return writeBytesAtomic(filepath.Join(dir, policyHistoryFile), append(b, '\n'))
}

// policyVersionFilePath returns the path of the version file of a policy
// version in the history dir (NNNNNN.aja, the version number with 6
// digits).
func policyVersionFilePath(dir string, version int) string {
	return filepath.Join(dir, fmt.Sprintf("%06d.aja", version))
}

// ensurePolicyVersionFile writes the policy in force as the version file of
// its version when the history dir has none: the owner
// baseline is read from that file, and a fresh install (or a policy that
// was replaced by hand) has no version file yet. A version file that is
// there is never overwritten: it is the history of that version.
//
// It returns nil when the file is there.
func ensurePolicyVersionFile(dir string, version int, text string) error {
	path := policyVersionFilePath(dir, version)
	if _, err := os.Stat(path); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	return writeBytesAtomic(path, []byte(text))
}

// writeBytesAtomic writes b to path by writing a temp file in the same
// directory, fsyncing it, and renaming it over path (mode 0600): the file
// at path is either the old content or the new one, never a part of it.
// writeFileAtomic is the same for a value marshalled to JSON.
func writeBytesAtomic(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}
