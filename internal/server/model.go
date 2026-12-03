package server

// The 0.4 model: three texts (People, Targets, Rules), compiled together,
// with one version counter. This file loads them, seeds a fresh install,
// migrates a 0.3 installation once, and builds the config view the
// connectors read.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/policy"
)

// modelTextNames is the order the texts are read, written and reported in.
var modelTextNames = []string{policy.TextPeople, policy.TextTargets, policy.TextRules}

// modelOptions are the facts about the server that no text states: the
// agents (enrolled, with the ones that may approve), the AWS connector
// limit and the secrets directory the Targets text names files in.
func modelOptions(c *config.Config, enrolled []*enrolledAgent) policy.ModelOptions {
	ceil := buildCeilings(c, enrolled)
	return policy.ModelOptions{
		Agents:          ceil.Agents,
		ApproverAgents:  ceil.ApproverAgents,
		AWSMaxTTL:       c.AWS.ConnectorMaxTTLSeconds(),
		CheckSecretFile: c.SecretFileCheck(),
	}
}

// legacyModelOptions is modelOptions for a model that is already running or
// has been (start, baseline, recompile after an agent is removed): what an
// older aja let in is a warning, not an error (policy.CompileProposal).
func legacyModelOptions(c *config.Config, enrolled []*enrolledAgent) policy.ModelOptions {
	o := modelOptions(c, enrolled)
	o.Legacy = true
	return o
}

// policyWarningsLocked is the list of refused items that the texts in force
// still hold (they run, and a proposal cannot rely on them). Caller holds s.mu.
func (s *Server) policyWarningsLocked() []policyCheckError {
	m, errs := policy.CompileModel(s.ps.texts, legacyModelOptions(s.cfg, s.enrolledAgentsLocked()))
	if m == nil || len(errs) > 0 {
		return []policyCheckError{}
	}
	return textCheckErrors(m.Warnings)
}

// logModelWarnings logs one WARN per hardening refusal that the model in
// force still holds: the rule or target, its text and the position.
func logModelWarnings(c *config.Config, m *policy.Model, logger *slog.Logger) {
	if m == nil {
		return
	}
	for _, w := range m.Warnings {
		logger.Warn("model: this is refused in a new proposal and still works here; change it in a proposal",
			"text", w.Text, "file", c.ModelFile(w.Text), "line", w.Line, "col", w.Col, "code", w.Code, "detail", w.Msg)
	}
}

// readModelTexts reads the three texts from the state directory. present is
// how many of the files exist.
func readModelTexts(c *config.Config) (texts policy.ModelTexts, present int, err error) {
	for _, name := range modelTextNames {
		raw, rerr := os.ReadFile(c.ModelFile(name))
		if rerr != nil {
			if os.IsNotExist(rerr) {
				continue
			}
			return texts, 0, fmt.Errorf("%s: %w", c.ModelFile(name), rerr)
		}
		present++
		texts = texts.With(name, string(raw))
	}
	return texts, present, nil
}

// modelErrorsLog logs every error of a model compile and returns the one
// error that stops the start.
func modelErrorsLog(c *config.Config, errs []policy.TextError, logger *slog.Logger) error {
	for _, e := range errs {
		logger.Error("model: compile error", "text", e.Text, "file", c.ModelFile(e.Text), "line", e.Line, "col", e.Col, "code", e.Code, "detail", e.Msg)
	}
	first := errs[0]
	pos := ""
	if first.Line > 0 {
		pos = fmt.Sprintf(":%d:%d", first.Line, first.Col)
	}
	return fmt.Errorf("%s%s: %s: %s (%d error(s) in all; the texts are in %s)", c.ModelFile(first.Text), pos, first.Code, first.Msg, len(errs), c.StateDir())
}

// ensureModel makes sure the three texts exist in the state directory and
// returns them. It is the one place that decides between the three starts:
//
//   - the texts exist: a config that still has a moved key is refused;
//   - they do not exist and the 0.3 policy file does: the migration runs;
//   - they do not exist, no policy file, and seed_dir has them: seeded.
//
// stored is the state document, changed in memory by the migration (the
// migration saves it).
func ensureModel(c *config.Config, stored *stateDoc, audit *Audit, logger *slog.Logger, fence func() error) (policy.ModelTexts, error) {
	texts, present, err := readModelTexts(c)
	if err != nil {
		return texts, err
	}
	switch {
	case present == len(modelTextNames):
		ignored, err := c.MovedKeysAgainst(stored.MigratedConfig)
		if err != nil {
			return texts, err
		}
		for _, k := range ignored {
			logger.Warn("config key already migrated: aja ignores it. Remove it from the config", "key", k, "now_in", config.MovedKeyTarget(k))
		}
		return texts, nil
	case present != 0:
		// A start that crashed between the writes of the texts leaves some of
		// them. While the 0.3 policy file is there, the migration did not
		// finish (it removes that file after the texts): the partial texts
		// are removed and the migration runs again. It is idempotent.
		if _, serr := os.Stat(c.PolicyFile); serr == nil {
			logger.Warn("model: a migration did not finish; its partial texts are removed and it runs again", "state_dir", c.StateDir())
			if err := fence(); err != nil {
				return texts, fmt.Errorf("state lock: %w", err)
			}
			for _, name := range modelTextNames {
				if rerr := os.Remove(c.ModelFile(name)); rerr != nil && !os.IsNotExist(rerr) {
					return texts, fmt.Errorf("remove %s: %w", c.ModelFile(name), rerr)
				}
			}
			return migrateToModel(c, stored, audit, logger, fence)
		}
		var missing []string
		for _, name := range modelTextNames {
			if _, serr := os.Stat(c.ModelFile(name)); serr != nil {
				missing = append(missing, c.ModelFile(name))
			}
		}
		return texts, fmt.Errorf("the model is incomplete: %s missing. Restore the file (or all three texts from a backup)", strings.Join(missing, ", "))
	}
	// No text yet.
	if _, serr := os.Stat(c.PolicyFile); serr == nil {
		return migrateToModel(c, stored, audit, logger, fence)
	}
	if c.SeedDir != "" {
		return seedModel(c, stored, logger, fence)
	}
	return texts, fmt.Errorf("no policy: %s has no people.aja, targets.aja and rules.aja, and there is no 0.3 policy file (%s) to migrate. Put the three texts there, or set seed_dir in the config", c.StateDir(), c.PolicyFile)
}

// seedModel copies the three texts of seed_dir into the state directory for a
// fresh install. The texts must compile together with the agents the state
// has (none, on a fresh install). Nothing is written when they do not.
func seedModel(c *config.Config, stored *stateDoc, logger *slog.Logger, fence func() error) (policy.ModelTexts, error) {
	var texts policy.ModelTexts
	// A config that still holds a moved key is refused here too, not at the
	// next start: the seed would drop the key without a word.
	if err := c.MovedKeysError(); err != nil {
		return texts, err
	}
	for _, name := range modelTextNames {
		raw, err := os.ReadFile(filepath.Join(c.SeedDir, name+".aja"))
		if err != nil {
			return texts, fmt.Errorf("seed_dir: %w", err)
		}
		texts = texts.With(name, string(raw))
	}
	_, enrolled := loadEnrollments(stored.Enrollments, stored.EnrolledAgents, logger)
	if _, errs := policy.CompileModel(texts, legacyModelOptions(c, enrolledAgentsSorted(enrolled))); len(errs) > 0 {
		return texts, fmt.Errorf("seed_dir: %w", modelErrorsLog(c, errs, logger))
	}
	if err := fence(); err != nil {
		return texts, fmt.Errorf("state lock: %w", err)
	}
	if err := writeModelFiles(c, texts); err != nil {
		return texts, err
	}
	logger.Info("model: the texts were copied from seed_dir (a fresh install)", "seed_dir", c.SeedDir)
	return texts, nil
}

// writeModelFiles writes the three texts into the state directory. Rules is
// written last: a start that finds all three texts treats the model as
// complete, so the last file is the commit of the whole write.
func writeModelFiles(c *config.Config, texts policy.ModelTexts) error {
	if err := os.MkdirAll(c.StateDir(), 0700); err != nil {
		return err
	}
	for _, name := range []string{policy.TextPeople, policy.TextTargets, policy.TextRules} {
		if err := writeBytesAtomic(c.ModelFile(name), []byte(texts.Get(name))); err != nil {
			return fmt.Errorf("%s: %w", c.ModelFile(name), err)
		}
	}
	return nil
}

// copyFileOnce copies src to dst unless dst exists. A missing src is not an
// error (there is nothing to keep).
func copyFileOnce(src, dst string) error {
	if _, err := os.Stat(dst); err == nil {
		return nil
	}
	raw, err := os.ReadFile(src)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	return writeBytesAtomic(dst, raw)
}

// migrationSummary counts what the migration moved, for the audit event.
type migrationSummary struct {
	Version int
	Hosts   int
	Clusters,
	Accounts,
	Agents,
	Teams,
	Subjects,
	Rules,
	Files int
}

func (m migrationSummary) String() string {
	return fmt.Sprintf("v%d: %d hosts, %d clusters, %d aws accounts, %d agents enrolled, %d teams, %d sso subjects, %d rules, %d secret files copied",
		m.Version, m.Hosts, m.Clusters, m.Accounts, m.Agents, m.Teams, m.Subjects, m.Rules, m.Files)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// migrateToModel is the migration of the first start of 0.4 (docs/policy.md):
//
//	policy.aja   -> people.aja (roles, groups as teams, settings as governance)
//	                and rules.aja (rules, reason settings)
//	config hosts, clusters, aws.accounts, policy ttl limits -> targets.aja
//	                (the secret files of the clusters are copied into
//	                <secrets dir>/targets under plain names)
//	config oidc.subjects -> people.aja (sso blocks)
//	config agents -> enrolled agents (same name, token hash, labels)
//
// The old files are kept as *.pre-0.4 backups. The migration refuses to
// write anything unless the three texts compile to the same policy and the
// same ceilings as the old files did (policy.EquivalentPolicies), so every
// request gets the same answer after it. It is idempotent: the writes go in
// an order that a crash at any point leaves a start that finishes the job
// (the agents are enrolled once; the model files, written last, are the
// commit).
//
// The model version does not move: the migration changes no rule, so the
// requests, standing approvals and charters that carry the version stay valid.
// The proposals of the 0.3 server are kept in memory only, so every one of
// them ended when that server stopped; the audit event says so. The owner
// baseline is kept: the version file of the old baseline is converted to the
// three texts, so a weakening that is split across the upgrade is still
// found.
func migrateToModel(c *config.Config, stored *stateDoc, audit *Audit, logger *slog.Logger, fence func() error) (policy.ModelTexts, error) {
	var none policy.ModelTexts
	raw, err := os.ReadFile(c.PolicyFile)
	if err != nil {
		return none, fmt.Errorf("policy_file: %w", err)
	}

	// The 0.3 view of the config: the TTL limits default as they did.
	lc := *c
	if lc.Policy.MaxTTLSeconds <= 0 {
		lc.Policy.MaxTTLSeconds = policy.DefaultSSHMaxTTL
	}
	if lc.Policy.K8sMaxTTLSeconds <= 0 {
		lc.Policy.K8sMaxTTLSeconds = policy.DefaultK8sMaxTTL
	}

	_, enrolled := loadEnrollments(stored.Enrollments, stored.EnrolledAgents, logger)
	oldCeil := buildCeilings(&lc, enrolledAgentsSorted(enrolled))
	parsed, perr := policy.Parse(raw)
	if perr != nil {
		return none, fmt.Errorf("policy_file: %s:%d:%d: %s: %s", c.PolicyFile, perr.Line, perr.Col, perr.Code, perr.Msg)
	}
	old, errs := policy.CompileWithOptions(parsed, oldCeil, compileOptions(&lc))
	if len(errs) > 0 {
		for _, e := range errs {
			logger.Error("migration: the 0.3 policy does not compile", "file", c.PolicyFile, "line", e.Line, "col", e.Col, "code", e.Code, "detail", e.Msg)
		}
		return none, fmt.Errorf("policy_file: %d error(s): the 0.3 policy must compile before it can move to 0.4", len(errs))
	}

	targets, secretsDir, copies, err := lc.LegacyTargets()
	if err != nil {
		return none, fmt.Errorf("migration: %w", err)
	}
	var sso []policy.SSOEntry
	if c.OIDC != nil {
		for sub, person := range c.OIDC.Subjects {
			sso = append(sso, policy.SSOEntry{Subject: sub, Person: person})
		}
		sort.Slice(sso, func(i, j int) bool { return sso[i].Subject < sso[j].Subject })
	}
	texts := policy.SplitLegacy(old, sso, targets)

	// The proof: the new texts compile to the policy and the ceilings that
	// ran before.
	mo := policy.ModelOptions{Agents: oldCeil.Agents, ApproverAgents: oldCeil.ApproverAgents, AWSMaxTTL: c.AWS.ConnectorMaxTTLSeconds(), Legacy: true}
	m, merrs := policy.CompileModel(texts, mo)
	if len(merrs) > 0 {
		for _, e := range merrs {
			logger.Error("migration: the new texts do not compile", "text", e.Text, "line", e.Line, "col", e.Col, "code", e.Code, "detail", e.Msg)
		}
		return none, fmt.Errorf("migration: the new texts do not compile (%s); nothing was changed", merrs[0].Error())
	}
	if err := policy.EquivalentPolicies(old, m.Policy); err != nil {
		return none, fmt.Errorf("migration: the new texts do not give the policy of the old file; nothing was changed: %w", err)
	}
	if !policy.EquivalentCeilings(oldCeil, m.Ceilings) {
		return none, errors.New("migration: the new Targets text does not give the ceilings of the old config; nothing was changed")
	}

	now := time.Now().Unix()
	hist, _ := readPolicyHistory(c.PolicyHistoryDir)
	version := 1
	if n := len(hist); n > 0 {
		version = hist[n-1].Version
	}
	if version < 1 {
		version = 1
	}
	oldVersion := version

	// The owner baseline of the old server: the stored one, or the latest
	// version an owner signed, or the version in force.
	baseV := stored.OwnerBaselineVersion
	for _, h := range hist {
		if h.OwnerSigned && h.Version > baseV && h.Version <= oldVersion {
			baseV = h.Version
		}
	}
	if baseV <= 0 || baseV > oldVersion {
		baseV = oldVersion
	}
	baseline, baseOK := convertBaseline(c, &lc, baseV, oldVersion, texts, oldCeil, sso, targets, mo, logger)

	// Every write below is fenced: the state lock must still be ours.
	// A failed write ends the start (nothing is served yet, so memory and
	// disk cannot drift).
	if err := fence(); err != nil {
		return none, fmt.Errorf("state lock: %w", err)
	}
	// 1. Backups of the old files (the config backup is made when the
	// config is rewritten, below).
	if err := copyFileOnce(c.PolicyFile, c.PolicyFile+".pre-0.4"); err != nil {
		return none, fmt.Errorf("backup %s.pre-0.4: %w", c.PolicyFile, err)
	}

	// 2. The secret files of the clusters move into the targets directory.
	if err := copyTargetSecrets(c.TargetsSecretsDir(), copies); err != nil {
		return none, err
	}
	for _, cp := range copies {
		logger.Info("migration: a cluster file was copied into the targets directory; it is a copy: change the copy when the original changes", "from", cp.Src, "name", cp.Name, "dir", c.TargetsSecretsDir())
	}

	// 3. The agents become enrolled agents (idempotent: an agent that is
	// already enrolled with the same token is left alone). The retired-name
	// rules of 0.3 apply: a config agent with a retired name stops the
	// migration, and a config agent that was seen and is gone is retired.
	summary := migrationSummary{Version: version, Hosts: len(targets.Hosts), Clusters: len(targets.Clusters),
		Accounts: len(targets.Accounts), Teams: len(old.Groups), Subjects: len(sso), Rules: len(old.Rules), Files: len(copies)}
	enrolledNow, err := enrollConfigAgents(c, stored, now)
	if err != nil {
		return none, err
	}
	summary.Agents = len(enrolledNow)
	stored.ModelVersion = version
	stored.MigratedConfig = c.MovedFingerprints()
	// The owner baseline is kept (converted below). It restarts at the
	// version in force only when the old baseline cannot be converted.
	stored.OwnerBaselineVersion = baseV
	if !baseOK {
		stored.OwnerBaselineVersion = version
		logger.Warn("migration: the version file of the owner baseline could not be converted; the owner baseline restarts at the version in force", "baseline_version", baseV)
	}
	if err := fence(); err != nil {
		return none, fmt.Errorf("state lock: %w", err)
	}
	if err := saveStateDoc(c.StateFile, stored); err != nil {
		return none, fmt.Errorf("state_file: %w", err)
	}

	if err := fence(); err != nil {
		return none, fmt.Errorf("state lock: %w", err)
	}
	// 4. The history. Every version file that matters is rewritten as the
	// three texts.
	if err := migrateHistory(c, version, texts, baseV, baseline, baseOK); err != nil {
		return none, err
	}

	if err := fence(); err != nil {
		return none, fmt.Errorf("state lock: %w", err)
	}
	// 5. The three texts. Rules is written last: it is the commit.
	if err := writeModelFiles(c, texts); err != nil {
		return none, err
	}
	if err := os.Remove(c.PolicyFile); err != nil && !os.IsNotExist(err) {
		logger.Warn("migration: the old policy file was not removed (its backup is "+c.PolicyFile+".pre-0.4)", "err", err)
	}

	// 6. The audit records: one for the migration with the hashes that link
	// the old files to the new ones, and one for each agent.
	hashes := []string{
		"people " + sha256Hex([]byte(texts.People)),
		"targets " + sha256Hex([]byte(texts.Targets)),
		"rules " + sha256Hex([]byte(texts.Rules)),
		"policy.aja.pre-0.4 " + sha256Hex(raw),
	}
	_ = audit.Append(AuditEvent{
		Event:          "model_migrated",
		ID:             "migration",
		Agent:          fmt.Sprintf("v%d", version),
		CredentialName: strPtr(summary.String() + "; sha256: " + strings.Join(hashes, ", ") + "; secrets dir " + secretsDir + "; owner baseline v" + strconv.Itoa(stored.OwnerBaselineVersion) + "; the proposals of 0.3 were in memory only and ended with that server; the model version stays"),
	})
	for _, ea := range enrolledNow {
		keySum := "none"
		if ea.ApproverKey != "" {
			keySum = sha256Hex([]byte(ea.ApproverKey))[:16]
		}
		_ = audit.Append(AuditEvent{
			Event:          "agent_migrated",
			ID:             ea.EnrollmentID,
			Agent:          ea.Name,
			AgentInst:      ea.Inst,
			CredentialName: strPtr("migration"),
			Reason:         strPtr("moved from the config; labels: " + strings.Join(ea.Labels, ",") + "; approver key sha256: " + keySum),
		})
	}
	logger.Info("model: migrated the 0.3 policy and config to the three 0.4 texts", "summary", summary.String(), "secrets_dir", secretsDir, "people", c.ModelFile("people"), "targets", c.ModelFile("targets"), "rules", c.ModelFile("rules"))

	// 7. The config file loses the moved keys, and a copy of it is kept as
	// <config>.pre-0.4. The config of this process is marked as migrated, so
	// a second start with the same object is not refused. A config file that
	// cannot be rewritten (a read-only ConfigMap, say) does not undo the
	// migration: the model is in force and this start goes on. Later starts
	// ignore a moved key that still equals what was migrated (a warning) and
	// refuse only one that was edited since.
	keys := c.MovedKeys()
	c.Migrated = true
	if c.Path != "" && fence() == nil {
		if rerr := c.RewriteWithoutMoved(c.SecretsDir); rerr != nil {
			logger.Warn("migration: the config file is read-only, so the moved keys stay in it: aja ignores them while they equal what was migrated; remove them from the config (or the Helm values) when convenient",
				"config", c.Path, "keys", strings.Join(keys, ", "), "secrets_dir", secretsDir, "err", rerr)
		}
	}
	return texts, nil
}

// convertBaseline converts the version file of the old owner baseline (a 0.3
// policy text) to the three texts. ok is false when the file is missing or
// does not compile: the caller then restarts the baseline at the migrated
// version. A run that already converted the file reads its .pre-0.4 copy.
func convertBaseline(c, lc *config.Config, baseV, oldVersion int, current policy.ModelTexts, ceil policy.Ceilings, sso []policy.SSOEntry, targets *policy.TargetsDoc, mo policy.ModelOptions, logger *slog.Logger) (policy.ModelTexts, bool) {
	if baseV == oldVersion {
		return current, true
	}
	path := policyVersionFilePath(c.PolicyHistoryDir, baseV)
	raw, err := os.ReadFile(path + ".pre-0.4")
	if err != nil {
		raw, err = os.ReadFile(path)
	}
	if err != nil {
		logger.Warn("migration: the version file of the owner baseline is missing", "file", path)
		return policy.ModelTexts{}, false
	}
	parsed, perr := policy.Parse(raw)
	if perr != nil {
		logger.Warn("migration: the version file of the owner baseline does not parse", "file", path)
		return policy.ModelTexts{}, false
	}
	p, errs := policy.CompileWithOptions(parsed, ceil, compileOptions(lc))
	if len(errs) > 0 {
		logger.Warn("migration: the version file of the owner baseline does not compile", "file", path)
		return policy.ModelTexts{}, false
	}
	texts := policy.SplitLegacy(p, sso, targets)
	if _, merrs := policy.CompileModel(texts, mo); len(merrs) > 0 {
		logger.Warn("migration: the owner baseline does not compile as three texts", "file", path)
		return policy.ModelTexts{}, false
	}
	return texts, true
}

// copyTargetSecrets copies the secret files of the clusters into the targets
// directory, mode 0600. A file that is there with the same content is left
// alone; one with other content is an error (nothing is overwritten). A file
// that is there while its source cannot be read is left alone too: the
// operator put it there (the Helm chart mounts the targets directory from a
// Secret, and the secrets directory is read-only).
func copyTargetSecrets(dir string, copies []config.SecretCopy) error {
	if len(copies) == 0 {
		return nil
	}
	_ = os.MkdirAll(dir, 0700)
	for _, cp := range copies {
		dst := filepath.Join(dir, cp.Name)
		have, haveErr := os.ReadFile(dst)
		src, err := os.ReadFile(cp.Src)
		if err != nil {
			if haveErr == nil {
				continue
			}
			return fmt.Errorf("migration: the cluster file %s: %w", cp.Src, err)
		}
		if haveErr == nil {
			if string(have) != string(src) {
				return fmt.Errorf("migration: %s exists in the targets directory with other content than %s", dst, cp.Src)
			}
			continue
		}
		if err := writeBytesAtomic(dst, src); err != nil {
			return fmt.Errorf("migration: copy %s to %s: %w (the directory must be writable, or put the file there under this name before the upgrade)", cp.Src, dst, err)
		}
	}
	return nil
}

// enrollConfigAgents turns the agents of the config into enrolled agents in
// the state document: the same name, token hash and approver key, the labels
// the agent had, the incarnation it had (so its requests, charters and
// standing approvals keep belonging to it), and its suspension. It returns
// the agents it enrolled now.
//
// Names are permanent, so the rules of the retired names of 0.3 hold here: a
// config agent whose name is retired (in the list, or a tombstone of a
// removed agent) stops the migration; a config agent the last run saw and
// this config no longer has is retired now (the migration would otherwise
// clear the snapshot that finds it). An enrolled agent with the name of a
// config agent (in any case) or with its token, under another identity, is an
// error. Nothing is written to the state document before every check holds.
func enrollConfigAgents(c *config.Config, stored *stateDoc, now int64) ([]*stateEnrolledAgent, error) {
	have := map[string]*stateEnrolledAgent{}
	for _, ea := range stored.EnrolledAgents {
		if ea != nil {
			have[ea.Name] = ea
		}
	}
	names := make([]string, 0, len(c.Agents))
	for name := range c.Agents {
		names = append(names, name)
	}
	sort.Strings(names)

	var retired []string
	for _, r := range stored.RetiredNames {
		if r != nil && strings.TrimSpace(r.Name) != "" && !anchorName(c, r.Name) {
			retired = append(retired, r.Name+"\x00"+r.Kind)
		}
	}
	if !stored.NamesSeeded {
		for _, t := range stored.RemovedAgents {
			if t != nil && t.Pool == "" && !anchorName(c, t.Name) {
				retired = append(retired, t.Name+"\x00"+retiredKindAgent)
			}
		}
	}
	for _, name := range names {
		if ea, ok := have[name]; ok && ea.TokenSHA256 == c.Agents[name].TokenSHA256 {
			continue // already migrated: a run that stopped half-way
		}
		for _, r := range retired {
			n, kind, _ := strings.Cut(r, "\x00")
			if strings.EqualFold(n, name) {
				return nil, fmt.Errorf("migration: the config agent %q uses a name that belonged to a removed %s, and a removed name is never used again (rules and teams still refer to it). Rename the agent in the config; nothing was changed", name, kind)
			}
		}
	}
	for _, name := range names {
		a := c.Agents[name]
		for _, ea := range stored.EnrolledAgents {
			if ea == nil {
				continue
			}
			if ea.Name == name {
				if ea.TokenSHA256 != a.TokenSHA256 {
					return nil, fmt.Errorf("migration: the config agent %q has the name of an enrolled agent with another token", name)
				}
				continue
			}
			if strings.EqualFold(ea.Name, name) {
				return nil, fmt.Errorf("migration: the config agent %q has the same name as the enrolled agent %q (names differ only in case)", name, ea.Name)
			}
			if ea.TokenSHA256 == a.TokenSHA256 {
				return nil, fmt.Errorf("migration: the config agent %q has the same token as the enrolled agent %q", name, ea.Name)
			}
		}
	}

	var out []*stateEnrolledAgent
	for _, name := range names {
		a := c.Agents[name]
		if _, ok := have[name]; ok {
			continue
		}
		sum := sha256.Sum256([]byte("aja-migrated-agent\x00" + name + "\x00" + a.TokenSHA256))
		ea := &stateEnrolledAgent{
			Name:         name,
			Description:  "moved from the config when aja 0.4 started",
			TokenSHA256:  a.TokenSHA256,
			ApproverKey:  a.ApproverKey,
			ApprovedBy:   "migration",
			ApprovedAt:   now,
			EnrollmentID: "mig_" + hex.EncodeToString(sum[:])[:24],
			Labels:       config.NormalizeLabels(a.Labels),
			LabelsSource: labelSourceOwner,
			Inst:         configAgentInst(a.TokenSHA256),
		}
		for _, susp := range stored.SuspendedConfigAgents {
			if susp != nil && susp.Name == name {
				ea.Suspended = &stateSuspension{By: susp.By, At: susp.At, Reason: susp.Reason, ID: susp.ID}
			}
		}
		stored.EnrolledAgents = append(stored.EnrolledAgents, ea)
		have[name] = ea
		out = append(out, ea)
	}
	// A config agent the last run saw and this config does not have was
	// removed before the upgrade: its name is retired (reconcileRetiredNames
	// would find it, but not after the snapshot is cleared).
	if stored.SeenNames != nil {
		for _, n := range stored.SeenNames.Agents {
			if _, inCfg := c.Agents[n]; inCfg || anchorName(c, n) {
				continue
			}
			already := false
			for _, r := range stored.RetiredNames {
				if r != nil && strings.EqualFold(r.Name, n) {
					already = true
				}
			}
			if !already {
				stored.RetiredNames = append(stored.RetiredNames, &stateRetiredName{Name: n, Kind: retiredKindAgent, At: now})
			}
		}
		stored.SeenNames.Agents = nil
	}
	// A suspension record of a config agent is now part of the enrolled
	// agent; the names of the config agents are not "seen config agents"
	// any more (they are enrolled), so nobody retires them.
	stored.SuspendedConfigAgents = nil
	return out, nil
}

// migrateHistory prepares the histories for the new texts. history.json and
// the version files that matter (the version in force and the owner baseline)
// are kept as *.pre-0.4; the version file of each is rewritten as the Rules
// text, and the People and Targets histories get a copy of their text for it.
// The history keeps its entries: a policy that never had an applied change
// still has none, and the migration itself is in the audit log
// (model_migrated).
func migrateHistory(c *config.Config, version int, texts policy.ModelTexts, baseV int, baseline policy.ModelTexts, baseOK bool) error {
	dir := c.PolicyHistoryDir
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("policy_history_dir: %w", err)
	}
	if err := copyFileOnce(filepath.Join(dir, policyHistoryFile), filepath.Join(dir, policyHistoryFile+".pre-0.4")); err != nil {
		return fmt.Errorf("policy_history_dir: %w", err)
	}
	write := func(v int, t policy.ModelTexts) error {
		cur := policyVersionFilePath(dir, v)
		if err := copyFileOnce(cur, cur+".pre-0.4"); err != nil {
			return fmt.Errorf("policy_history_dir: %w", err)
		}
		if err := writeBytesAtomic(cur, []byte(t.Rules)); err != nil {
			return fmt.Errorf("policy_history_dir: %w", err)
		}
		for _, name := range []string{policy.TextPeople, policy.TextTargets} {
			d := c.ModelHistoryDir(name)
			if err := os.MkdirAll(d, 0700); err != nil {
				return fmt.Errorf("%s: %w", d, err)
			}
			if err := writeBytesAtomic(policyVersionFilePath(d, v), []byte(t.Get(name))); err != nil {
				return fmt.Errorf("%s: %w", d, err)
			}
		}
		return nil
	}
	if err := write(version, texts); err != nil {
		return err
	}
	if baseOK && baseV != version {
		if err := write(baseV, baseline); err != nil {
			return err
		}
	}
	return nil
}

// ssoPersonLocked returns the person an SSO subject is linked to in the
// People text. Caller holds s.mu.
func (s *Server) ssoPersonLocked(sub string) (string, bool) {
	if s.ps == nil || s.ps.people == nil {
		return "", false
	}
	for _, e := range s.ps.people.SSO {
		if e.Subject == sub {
			return e.Person, true
		}
	}
	return "", false
}
