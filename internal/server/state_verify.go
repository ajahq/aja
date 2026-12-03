package server

// `aja state verify`: an offline check of a state directory, for the
// operator after a restore (and before a restart). It reads the files and
// writes nothing: it takes no lock, makes no key and touches no file.

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/keystore"
	"github.com/ajahq/aja/internal/passkey"

	"golang.org/x/crypto/ssh"
)

// Levels of a VerifyLine.
const (
	VerifyOK   = "ok"   // checked, fine
	VerifyInfo = "info" // a fact for the post-restore checklist
	VerifyWarn = "warn" // the server copes with it, the operator should know
	VerifyFail = "fail" // the server will not start, or will not be right
)

// VerifyLine is one result of VerifyState.
type VerifyLine struct {
	Level string
	Msg   string
}

// VerifyReport is the result of VerifyState.
type VerifyReport struct {
	Lines []VerifyLine
}

func (r *VerifyReport) add(level, format string, args ...any) {
	r.Lines = append(r.Lines, VerifyLine{level, fmt.Sprintf(format, args...)})
}

// Failed reports whether any line is a failure.
func (r *VerifyReport) Failed() bool {
	return slices.ContainsFunc(r.Lines, func(l VerifyLine) bool { return l.Level == VerifyFail })
}

// VerifyState checks the state directory of c. It reads files only. A
// non-empty newerAudit names a later copy of the audit log (the log of the
// volume before the restore, or the shipped copy in WORM storage): the report
// then lists the events that are in it and not in the restored log.
func VerifyState(c *config.Config, newerAudit string) *VerifyReport {
	r := &VerifyReport{}
	dir := c.StateDir()
	r.add(VerifyInfo, "state directory %s", dir)

	stored := verifyStateFile(r, c)
	verifyPasskeys(r, c)
	if stored != nil {
		verifyPins(r, c, stored)
		verifyModel(r, c, stored)
		verifyContent(r, stored)
	}
	last := verifyAudit(r, c)
	if newerAudit != "" {
		verifyNewerAudit(r, newerAudit, last)
	}
	if _, err := os.Stat(filepath.Join(dir, "sessions.json")); err == nil {
		r.add(VerifyWarn, "sessions.json is present: it may hold sessions that ended after the backup. Delete it while the server is stopped")
	}
	if fi, err := newestMtime(dir); err == nil && !fi.IsZero() {
		r.add(VerifyInfo, "newest file change in the state directory: %s", fi.UTC().Format(time.RFC3339))
	}
	return r
}

func verifyStateFile(r *VerifyReport, c *config.Config) *stateDoc {
	if _, err := os.Stat(c.StateFile); err != nil {
		if os.IsNotExist(err) {
			r.add(VerifyFail, "state_file %s does not exist", c.StateFile)
		} else {
			r.add(VerifyFail, "state_file: %v", err)
		}
		return nil
	}
	stored, err := loadStateDoc(c.StateFile)
	if err != nil {
		r.add(VerifyFail, "state_file %s does not parse: %v", c.StateFile, err)
		return nil
	}
	r.add(VerifyOK, "state_file parses (%d requests)", len(stored.Requests))
	return stored
}

func verifyPasskeys(r *VerifyReport, c *config.Config) {
	raw, err := os.ReadFile(c.PasskeysFile)
	if err != nil {
		if os.IsNotExist(err) {
			r.add(VerifyWarn, "passkeys_file %s does not exist: nobody can sign in, and aja prints a setup link at start", c.PasskeysFile)
			return
		}
		r.add(VerifyFail, "passkeys_file: %v", err)
		return
	}
	var pks passkey.PasskeyFile
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &pks); err != nil {
			r.add(VerifyFail, "passkeys_file %s does not parse: %v", c.PasskeysFile, err)
			return
		}
	}
	per := map[string]int{}
	for _, p := range pks {
		per[p.Person]++
	}
	var parts []string
	for _, p := range sortedKeys(per) {
		parts = append(parts, fmt.Sprintf("%s:%d", p, per[p]))
	}
	r.add(VerifyOK, "passkeys_file parses (%d passkeys)", len(pks))
	r.add(VerifyInfo, "passkeys per person: %s", strings.Join(parts, " "))
}

func verifyPins(r *VerifyReport, c *config.Config, stored *stateDoc) {
	if stored.CAFingerprint == "" {
		r.add(VerifyInfo, "no SSH CA pin in the state file (the first start pins the key)")
	} else if ca, err := loadCAKeys(c, stored, slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		// The server's own loader: it accepts exactly the key files that the
		// server would start with, in each phase of a rotation (steady,
		// staged, switched), and refuses the rest with the same message.
		r.add(VerifyFail, "the SSH CA keys do not match the state file (the server will not start): %v", err)
	} else if fp := ssh.FingerprintSHA256(ca.current.PublicKey()); fp != stored.CAFingerprint {
		r.add(VerifyFail, "the SSH CA key in use has fingerprint %s, but this installation pinned %s: the server will not start", fp, stored.CAFingerprint)
	} else if rot := stored.CARotation; rot.phase() == caPhaseStaged {
		r.add(VerifyOK, "SSH CA key matches the pin (%s); a rotation is staged and the next key %s is in place", fp, rot.Next)
	} else if rot.phase() == caPhaseSwitched {
		r.add(VerifyOK, "SSH CA key matches the pin (%s); a rotation switched and is retiring %s", fp, rot.Prev)
	} else {
		r.add(VerifyOK, "SSH CA key matches the pin (%s)", fp)
	}
	if c.AWS != nil && stored.SAMLFingerprint != "" {
		if fp, err := keystore.CertFingerprint(c.AWS.SAML.CertificateFile); err != nil {
			r.add(VerifyFail, "the SAML certificate %s cannot be read: %v", c.AWS.SAML.CertificateFile, err)
		} else if fp != stored.SAMLFingerprint {
			r.add(VerifyFail, "the SAML certificate has fingerprint %s, but this installation pinned %s: the server will not start", fp, stored.SAMLFingerprint)
		} else {
			r.add(VerifyOK, "SAML certificate matches the pin (%s)", fp)
		}
	}
}

func verifyModel(r *VerifyReport, c *config.Config, stored *stateDoc) {
	texts, present, err := readModelTexts(c)
	if err != nil {
		r.add(VerifyFail, "%v", err)
		return
	}
	if present != len(modelTextNames) {
		r.add(VerifyFail, "%d of the 3 policy texts (people.aja, targets.aja, rules.aja) are in %s", present, c.StateDir())
		return
	}
	r.add(VerifyOK, "the 3 policy texts are present")
	v := stored.ModelVersion
	if v == 0 {
		return
	}
	r.add(VerifyInfo, "policy version in the state file: %d", v)
	for _, name := range modelTextNames {
		hist := c.ModelHistoryDir(name)
		if hist == "" {
			continue
		}
		raw, err := os.ReadFile(policyVersionFilePath(hist, v))
		switch {
		case os.IsNotExist(err):
			r.add(VerifyWarn, "%s has no version file %06d.aja (the server writes it at start)", hist, v)
		case err != nil:
			r.add(VerifyFail, "%v", err)
		case string(raw) != texts.Get(name):
			r.add(VerifyWarn, "%s/%06d.aja differs from %s.aja (a copy taken during a policy change; the server repairs it at start)", hist, v, name)
		default:
			r.add(VerifyOK, "%s matches its version file %06d.aja", name+".aja", v)
		}
	}
	if c.PolicyHistoryDir == "" {
		return
	}
	if _, err := readPolicyHistory(c.PolicyHistoryDir); err != nil {
		r.add(VerifyFail, "%s/%s does not parse: %v", c.PolicyHistoryDir, policyHistoryFile, err)
	}
}

// verifyContent reports what the restored state holds that a person may have
// removed after the backup: the post-restore checklist, as numbers.
func verifyContent(r *VerifyReport, stored *stateDoc) {
	now := time.Now().Unix()
	active := 0
	for _, st := range stored.Standing {
		if st != nil && st.ExpiresAt > now {
			active++
		}
	}
	susp := len(stored.SuspendedConfigAgents)
	for _, ea := range stored.EnrolledAgents {
		if ea != nil && ea.Suspended != nil {
			susp++
		}
	}
	interrupted := 0
	for _, sr := range stored.Requests {
		if sr != nil && sr.State == "issuing" {
			interrupted++
		}
	}
	r.add(VerifyInfo, "active standing approvals: %d; suspended agents: %d; agents: %d; pools: %d; charters: %d",
		active, susp, len(stored.EnrolledAgents), len(stored.Pools), len(stored.Charters))
	if stored.Pause != nil {
		r.add(VerifyInfo, "the site is paused (by %s)", stored.Pause.By)
	} else {
		r.add(VerifyInfo, "the site is not paused")
	}
	if interrupted > 0 {
		r.add(VerifyWarn, "%d request(s) stored as issuing: the server fails them at start (the agent asks again)", interrupted)
	}
}

// eachAuditLine calls fn for every non-blank line of an audit log: with the
// decoded event, or with nil when the line does not parse.
func eachAuditLine(raw []byte, fn func(lineNo int, ev *AuditEvent)) {
	for i, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ev AuditEvent
		if json.Unmarshal([]byte(line), &ev) != nil {
			fn(i+1, nil)
			continue
		}
		fn(i+1, &ev)
	}
}

func verifyAudit(r *VerifyReport, c *config.Config) time.Time {
	raw, err := os.ReadFile(c.AuditFile)
	if err != nil {
		if os.IsNotExist(err) {
			r.add(VerifyWarn, "audit_file %s does not exist", c.AuditFile)
		} else {
			r.add(VerifyFail, "audit_file: %v", err)
		}
		return time.Time{}
	}
	var events, skipped int
	var badLines []int
	var last AuditEvent
	eachAuditLine(raw, func(lineNo int, ev *AuditEvent) {
		if ev == nil {
			skipped++
			if len(badLines) < 5 {
				badLines = append(badLines, lineNo)
			}
			return
		}
		events++
		last = *ev
	})
	r.add(VerifyOK, "audit_file is readable (%d events)", events)
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		r.add(VerifyWarn, "the last audit line has no newline: a torn write. The server ends it with a newline at start, and the reader skips it")
	}
	if skipped > 0 {
		r.add(VerifyWarn, "%d audit line(s) do not parse and are skipped (lines %v)", skipped, badLines)
	}
	if events > 0 {
		r.add(VerifyInfo, "last audit event: %s %s at %s", last.Event, last.ID, last.Time.UTC().Format(time.RFC3339))
	}
	return last.Time
}

// revertedByRestore are the events whose effect a restore undoes: what a
// person removed, ended, suspended or changed after the backup comes back.
var revertedByRestore = map[string]bool{
	"passkey_removed": true, "standing_revoked": true, "agent_suspended": true,
	"agent_removed": true, "policy_applied": true, "site_paused": true,
	"pool_deleted": true, "pool_revoked": true, "pool_removed": true,
}

// verifyNewerAudit lists the events of the file newer than the restored log's
// last event: they are what the restore lost.
func verifyNewerAudit(r *VerifyReport, path string, after time.Time) {
	raw, err := os.ReadFile(path)
	if err != nil {
		r.add(VerifyFail, "--newer-audit: %v", err)
		return
	}
	var lost []AuditEvent
	eachAuditLine(raw, func(_ int, ev *AuditEvent) {
		if ev != nil && ev.Time.After(after) {
			lost = append(lost, *ev)
		}
	})
	if len(lost) == 0 {
		r.add(VerifyOK, "the newer audit log %s has no event after the restored log", path)
		return
	}
	// The events that undo something come first and are all listed; the
	// rest (requests, approvals) follow, up to a limit.
	var important, rest []AuditEvent
	for _, ev := range lost {
		if revertedByRestore[ev.Event] || strings.HasPrefix(ev.Event, "pool_") || strings.HasPrefix(ev.Event, "charter_") {
			important = append(important, ev)
		} else {
			rest = append(rest, ev)
		}
	}
	level := VerifyInfo
	if len(important) > 0 {
		level = VerifyWarn
	}
	r.add(level, "%d event(s) in %s are not in the restored log (%d change access or people). Their effects are lost: do them again if needed", len(lost), path, len(important))
	line := func(ev AuditEvent) {
		who := ""
		if ev.Person != nil {
			who = " by " + *ev.Person
		}
		r.add(VerifyInfo, "  %s %s agent=%q id=%s%s", ev.Time.UTC().Format(time.RFC3339), ev.Event, ev.Agent, ev.ID, who)
	}
	for _, ev := range important {
		line(ev)
	}
	const show = 50
	for i, ev := range rest {
		if i == show {
			r.add(VerifyInfo, "  ... and %d more", len(rest)-show)
			break
		}
		line(ev)
	}
}

// newestMtime is the newest modification time of a file in dir (and below).
func newestMtime(dir string) (time.Time, error) {
	var newest time.Time
	err := filepath.Walk(dir, func(path string, fi os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if !fi.IsDir() && fi.ModTime().After(newest) {
			newest = fi.ModTime()
		}
		return nil
	})
	return newest, err
}
