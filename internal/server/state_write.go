package server

import (
	"encoding/json"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/passkey"

	"golang.org/x/crypto/ssh"
)

// writeFileAtomic writes v as JSON (and a newline) to path with
// writeBytesAtomic: mode 0600, fsynced, renamed over path.
func writeFileAtomic(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeBytesAtomic(path, append(b, '\n'))
}

// writePasskeysLocked replaces the passkeys in memory and rewrites the file
// atomically. Caller holds s.mu.
func (s *Server) writePasskeysLocked(pk passkey.PasskeyFile) error {
	s.checkFence()
	prev := s.passkeys
	if err := writeFileAtomic(s.cfg.PasskeysFile, pk); err != nil {
		return err
	}
	s.passkeys = pk
	// A new person is noted in the state file now, so a later removal of
	// that person (an edit of the passkeys file) is found at the next start.
	known := map[string]bool{}
	for _, p := range prev {
		known[strings.ToLower(p.Person)] = true
	}
	for _, p := range pk {
		if p.Person != "" && !known[strings.ToLower(p.Person)] {
			if err := s.writeState(); err != nil {
				// Fail the operation: put the old file back.
				s.passkeys = prev
				if rerr := writeFileAtomic(s.cfg.PasskeysFile, prev); rerr != nil {
					s.logger().Error("passkeys: restoring the file after a failed state write failed", "err", rerr)
				}
				return err
			}
			break
		}
	}
	return nil
}

// writeState saves the whole request set to the state file atomically
// (caller holds s.mu). K8s tokens are never written: only the grant bytes,
// state, decision and valid_before. The agent enrollments are
// written with them: the enrollment requests and the enrolled agents.
func (s *Server) writeState() error {
	s.checkFence()
	doc := &stateDoc{Requests: make(map[string]*stateRequest, len(s.requests))}
	for id, rec := range s.requests {
		sr := &stateRequest{
			GrantJSON:     rec.grantJSON,
			AgentName:     rec.agentName,
			CharterID:     rec.charterID,
			AgentInst:     rec.agentInst,
			SourceIP:      rec.caller.IP,
			Client:        rec.caller.Client,
			SourcePeer:    rec.caller.Peer,
			Labels:        rec.labels,
			State:         string(rec.state),
			DecidedBy:     rec.decidedBy,
			DecidedAt:     rec.decidedAt,
			PolicyVersion: rec.policyVersion,
			CancelReason:  rec.cancelReason,
		}
		if len(rec.requirements) > 0 {
			qs := make([]stateRequirement, len(rec.requirements))
			for i, q := range rec.requirements {
				qs[i] = stateRequirement{Rule: q.Rule, Approvers: q.Approvers, Approvals: q.Approvals}
			}
			sr.Requirements = &qs
		}
		if len(rec.approvals) > 0 {
			st := make([]stateApproval, len(rec.approvals))
			for i, a := range rec.approvals {
				st[i] = stateApproval(a)
			}
			sr.Approvals = &st
		}
		if len(rec.assertions) > 0 {
			sr.Assertions = &rec.assertions
		}
		if rec.state == stateFailed && rec.failError != nil {
			sr.FailError = rec.failError
			sr.FailDetail = rec.failDetail
		}
		if rec.awsGrant != nil {
			// AWS: no SSH key; only the sealed credentials are stored.
			sr.AgentPub = k8sMarker
			if rec.state == stateApproved {
				vb := rec.validBefore.Format(time.RFC3339)
				sr.ValidBefore = &vb
			}
			sr.Cleaned = &rec.k8sCleaned
			if rec.awsSealed != "" {
				sr.SealedCredentials = strPtr(rec.awsSealed)
			}
		} else if rec.k8sGrant != nil {
			// K8s: there is no SSH public key; the token is never stored.
			sr.AgentPub = k8sMarker
			sr.Cluster = rec.k8sCluster
			if rec.state == stateApproved {
				vb := rec.validBefore.Format(time.RFC3339)
				sr.ValidBefore = &vb
			}
			sr.Cleaned = &rec.k8sCleaned
			if rec.opIssued {
				sr.OpIssued = &rec.opIssued
			}
			if !rec.opGrantCreatedAt.IsZero() {
				sr.OpGrantCreatedAt = strPtr(rec.opGrantCreatedAt.Format(time.RFC3339))
			}
			if rec.k8sSealedToken != "" {
				sr.SealedToken = strPtr(rec.k8sSealedToken)
			}
		} else if rec.legacy() {
			// Legacy (old-format): the stored grant document is kept as-is;
			// there is no parsed grant to re-derive fields from.
			sr.AgentPub = k8sMarker
			if rec.state == stateApproved {
				vb := rec.validBefore.Format(time.RFC3339)
				sr.ValidBefore = &vb
			}
		} else {
			sr.AgentPub = string(ssh.MarshalAuthorizedKey(rec.agentPub))
			if rec.state == stateApproved {
				sr.Certificate = strPtr(rec.certificate)
				sr.KnownHosts = strPtrSlice(rec.knownHosts)
				sr.Address = strPtr(rec.address)
				sr.Principal = strPtr(rec.principal)
				vb := rec.validBefore.Format(time.RFC3339)
				sr.ValidBefore = &vb
			}
		}
		doc.Requests[id] = sr
	}
	var standingList []*stateStanding
	for _, st := range s.standings {
		if st.revoked {
			continue
		}
		standingList = append(standingList, &stateStanding{
			ID:            st.ID,
			Agent:         st.Agent,
			AgentInst:     st.AgentInst,
			Kind:          st.Kind,
			Scope:         st.Scope,
			MaxTTLSeconds: st.MaxTTLSeconds,
			Rules:         st.Rules,
			PolicyVersion: st.PolicyVersion,
			ApprovedBy:    st.ApprovedBy,
			CreatedAt:     st.CreatedAt,
			ExpiresAt:     st.ExpiresAt,
			Uses:          st.Uses,
		})
	}
	doc.Standing = standingList
	var charterList []*stateCharter
	for _, ch := range s.charters {
		charterList = append(charterList, &stateCharter{
			ID:             ch.ID,
			Supervisor:     ch.Supervisor,
			SupervisorInst: ch.SupervisorInst,
			Rules:          ch.Rules,
			MaxWorkers:     ch.MaxWorkers,
			CreatedAt:      ch.CreatedAt,
			ExpiresAt:      ch.ExpiresAt,
			PolicyVersion:  ch.PolicyVersion,
			Reason:         ch.Reason,
			State:          string(ch.State),
			RevokedBy:      ch.RevokedBy,
			ApprovedBy:     ch.ApprovedBy,
			DeniedBy:       ch.DeniedBy,
			Bytes:          ch.Bytes,
			Workers:        ch.Workers,
		})
	}
	doc.Charters = charterList
	doc.Notify = s.notifyDoc()
	// The owner baseline: the version of the last policy an
	// owner signed.
	doc.OwnerBaselineVersion = s.ownerBaselineVersion
	doc.MigratedConfig = s.migratedConfig
	doc.ReportLastWeek = s.reportLastWeek
	// The version counter of the model: one integer for the three texts.
	if s.ps != nil {
		doc.ModelVersion = s.ps.version
	}
	doc.Pause = copyPause(s.pause)
	doc.PauseRev = s.pauseRev
	doc.PauseUsed = copyInt64Map(s.pauseUsed)
	doc.Rekey = copyInt64Map(s.rekey)
	// The agent enrollments: the enrollment requests with their
	// decisions, and the agents the owners enrolled.
	doc.Enrollments = s.enrollmentDocsLocked()
	doc.EnrolledAgents = s.enrolledAgentDocsLocked()
	// The suspended config agents: the config is not edited by a
	// suspend, so the suspension records are kept in the state file.
	if len(s.suspendedConfigAgents) > 0 {
		list := make([]*stateConfigAgentSuspension, 0, len(s.suspendedConfigAgents))
		for name, susp := range s.suspendedConfigAgents {
			list = append(list, &stateConfigAgentSuspension{Name: name, By: susp.By, At: susp.At, Reason: susp.Reason, ID: susp.ID})
		}
		sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
		doc.SuspendedConfigAgents = list
	}
	// The tombstones of the removed agents.
	doc.RemovedAgents = s.removedAgents
	doc.RetiredNames = s.retiredNames
	doc.SeenNames = s.seenNamesLocked()
	doc.NamesSeeded = true
	doc.CAFingerprint = s.caFingerprint
	doc.SAMLFingerprint = s.samlFingerprint
	doc.InstallID = s.installID
	doc.CARotation = copyCARotation(s.caRot)
	doc.CAMaxExpiry = s.caMaxExpiry
	doc.Pools = s.pools
	doc.DeletedPools = s.deletedPools
	// The last-seen times: the state file is written while s.mu is
	// held, so the map cannot change mid-copy.
	if len(s.lastSeen) > 0 {
		ls := make(map[string]string, len(s.lastSeen))
		for name, t := range s.lastSeen {
			ls[name] = t.Format(time.RFC3339Nano)
		}
		doc.LastSeen = ls
	}
	err := saveStateDoc(s.cfg.StateFile, doc)
	if s.stateWritten != nil {
		s.stateWritten()
	}
	return err
}

// configAgentSuspendedFromState builds the in-memory suspended-config-agent
// map from the state file records; only suspensions of agents the
// current config actually defines are restored.
func configAgentSuspendedFromState(stored []*stateConfigAgentSuspension, cfgAgents config.AgentConfig) map[string]*stateSuspension {
	out := map[string]*stateSuspension{}
	for _, sc := range stored {
		if sc == nil || sc.Name == "" {
			continue
		}
		if _, ok := cfgAgents[sc.Name]; !ok {
			continue
		}
		out[sc.Name] = &stateSuspension{By: sc.By, At: sc.At, Reason: sc.Reason, ID: sc.ID}
		ensureSuspensionID(out[sc.Name])
	}
	return out
}

// lastSeenFromState builds the in-memory last-seen map from the state file
// records; unparseable times are dropped.
func lastSeenFromState(stored map[string]string) map[string]time.Time {
	if len(stored) == 0 {
		return nil
	}
	out := make(map[string]time.Time, len(stored))
	for name, ts := range stored {
		if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
			out[name] = t
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// recordAgentSeenLocked stores the time of the agent's most recent
// authenticated call. Caller holds s.mu.
func (s *Server) recordAgentSeenLocked(agent string) {
	if s.lastSeen == nil {
		s.lastSeen = make(map[string]time.Time)
	}
	s.lastSeen[agent] = s.Now()
}

// agentLastSeen returns the time of the agent's most recent authenticated
// call (nil when the agent has not called yet). Caller holds s.mu.
func (s *Server) agentLastSeen(agent string) *time.Time {
	t, ok := s.lastSeen[agent]
	if !ok {
		return nil
	}
	return &t
}

// strPtrSlice returns a pointer to a copy of s.
func strPtrSlice(s []string) *[]string {
	c := append([]string(nil), s...)
	return &c
}

// defaultExit ends the process on a fatal state write. The package tests
// replace it (export_test.go): many of them break the state file on purpose
// to test the error paths, and a test of the fatal exit sets exitFn.
var defaultExit = os.Exit

// fatalState logs a failed write of the state, passkeys or policy file that
// memory has already moved ahead of, and stops the process (exit 1): the
// orchestrator restarts it and it loads what is on disk, so memory and disk
// never stay apart. The arguments are the log message and its attributes;
// they never hold a secret.
func (s *Server) fatalState(msg string, args ...any) {
	s.logger().Error("FATAL: "+msg+"; stopping so the restart loads the saved state", args...)
	exit := s.exitFn
	if exit == nil {
		exit = defaultExit
	}
	exit(1)
}

// mustWriteState writes the state file and stops the process when it fails.
// Caller holds s.mu.
func (s *Server) mustWriteState(what string) {
	if err := s.writeState(); err != nil {
		s.fatalState(what, "err", err)
	}
}

// mustWritePasskeysLocked rewrites the passkeys file and stops the process
// when it fails. Caller holds s.mu.
func (s *Server) mustWritePasskeysLocked(what string) {
	if err := s.writePasskeysLocked(s.passkeys); err != nil {
		s.fatalState(what, "err", err)
	}
}

// checkFence stops the process when another instance took over the state
// directory (the fencing token in the lock file is no longer ours). It runs
// before every write of the state, the passkeys, the policy files, the audit
// log and the outbox. With no lock (a Server built by a test) it does
// nothing.
func (s *Server) checkFence() {
	if err := s.lock.check(); err != nil {
		s.fatalState("the state lock fence failed", "err", err)
	}
}
