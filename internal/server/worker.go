// Delegated workers: a supervisor with an active
// charter can mint worker tokens under its own name. The kill switch
// runs when a charter becomes revoked or expired.

package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/ajahq/aja/internal/par"
	"github.com/ajahq/aja/internal/policy"
)

// workerEntry is one worker on a charter's worker list; only the SHA-256 of
// the worker's token is stored.
type workerEntry struct {
	Name        string `json:"name"`
	TokenSHA256 string `json:"token_sha256"`
	CreatedAt   int64  `json:"created_at"`
}

// handleCreateWorker: POST /api/charters/{id}/workers. The supervisor's agent
// token; the charter must be active and its supervisor this agent.
func (s *Server) handleCreateWorker(w http.ResponseWriter, r *http.Request) {
	caller := s.callerOf(r)
	agent, ok, suspended := s.authenticate(r)
	if !ok {
		if suspended {
			writeError(w, http.StatusUnauthorized, agentSuspended)
			return
		}
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if s.refuseIfPaused(w, agent, "", caller) {
		return
	}
	if s.refuseIfOverRate(w, agent, "worker", caller) {
		return
	}
	// refuse answers a refused worker and audits it (L2), coalesced like
	// every refusal. It is called with s.mu released.
	refuse := func(status int, code string) {
		s.auditRefusal(AuditEvent{
			Event:     AuditEventWorkerRefused,
			Agent:     agent,
			AgentInst: s.agentIdentity(agent),
			ID:        r.PathValue("id"),
			IP:        caller.ipPtr(),
			Peer:      caller.peerPtr(),
			Client:    caller.Client,
			Error:     strPtr(code),
		}, code)
		writeError(w, status, code)
	}
	// Workers can never create workers, and only an agent that has an
	// approver key may mint them. The key of an enrolled agent
	// counts exactly like the key of a configured agent.
	s.mu.Lock()
	hasApproverKey := s.agentApproverKey(agent) != ""
	s.mu.Unlock()
	if isWorkerName(agent) || !hasApproverKey {
		refuse(http.StatusForbidden, "not_a_supervisor")
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		refuse(http.StatusBadRequest, "bad_request")
		return
	}
	var wb struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(body, &wb); err != nil {
		refuse(http.StatusBadRequest, "bad_request")
		return
	}
	if !policy.ValidName(wb.Name) {
		refuse(http.StatusBadRequest, "bad_request")
		return
	}

	id := r.PathValue("id")

	s.mu.Lock()
	ch, exists := s.charters[id]
	if !exists {
		s.mu.Unlock()
		refuse(http.StatusNotFound, "not_found")
		return
	}
	if ch.Supervisor != agent {
		s.mu.Unlock()
		refuse(http.StatusForbidden, "not_a_supervisor")
		return
	}
	if !s.charterLive(ch, s.Now().Unix()) {
		s.mu.Unlock()
		refuse(http.StatusConflict, "not_active")
		return
	}
	for _, wkr := range ch.Workers {
		if wkr.Name == wb.Name {
			s.mu.Unlock()
			refuse(http.StatusConflict, "worker_exists")
			return
		}
	}
	for oid, oc := range s.charters {
		if oid == id || oc.Supervisor != agent || !s.charterLive(oc, s.Now().Unix()) {
			continue
		}
		for _, wkr := range oc.Workers {
			if wkr.Name == wb.Name {
				s.mu.Unlock()
				refuse(http.StatusConflict, "worker_name_taken")
				return
			}
		}
	}
	if len(ch.Workers) >= ch.MaxWorkers {
		s.mu.Unlock()
		refuse(http.StatusConflict, "too_many_workers")
		return
	}

	if s.refusePausedLocked(w) {
		s.mu.Unlock()
		return
	}
	token := randomToken()
	sum := sha256.Sum256([]byte(token))

	ch.Workers = append(ch.Workers, workerEntry{
		Name:        wb.Name,
		TokenSHA256: hex.EncodeToString(sum[:]),
		CreatedAt:   s.Now().Unix(),
	})
	if err := s.writeState(); err != nil {
		s.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	_ = s.audit.Append(AuditEvent{
		Event:     "worker_created",
		ID:        ch.ID,
		Agent:     agent,
		AgentInst: s.agentIdentityLocked(agent),
		IP:        caller.ipPtr(),
		Peer:      caller.peerPtr(),
		Client:    caller.Client,
	})
	s.mu.Unlock()

	writeJSON(w, http.StatusCreated, map[string]any{
		"agent":      agent + "/" + wb.Name,
		"token":      token,
		"expires_at": ch.ExpiresAt,
	})
}

// workerForToken resolves a delegated worker token to the agent name
// "<supervisor>/<name>". It returns false when the token matches no live
// worker: the token is unknown, or its charter is not active, or the charter
// is past its expiry.
func (s *Server) workerForToken(token string) (string, bool) {
	sum := sha256.Sum256([]byte(token))
	key := hex.EncodeToString(sum[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now().Unix()
	for _, ch := range s.charters {
		if !s.charterLive(ch, now) {
			continue
		}
		for i := range ch.Workers {
			wkr := &ch.Workers[i]
			if constantTimeEqual(wkr.TokenSHA256, key) {
				return ch.Supervisor + "/" + wkr.Name, true
			}
		}
	}
	return "", false
}

// workerOf returns the supervisor name and worker name for a worker agent
// name ("<supervisor>/<name>"), or ("", "", false) when the name is not a
// worker. A worker name has exactly one slash; both halves must be valid
// names.
func workerOf(agent string) (supervisor, name string, ok bool) {
	i := 0
	for i < len(agent) && agent[i] != '/' {
		i++
	}
	if i == len(agent) {
		return "", "", false
	}
	supervisor = agent[:i]
	name = agent[i+1:]
	// No second slash: a worker cannot be a worker of a worker.
	for j := i + 1; j < len(agent); j++ {
		if agent[j] == '/' {
			return "", "", false
		}
	}
	if !policy.ValidName(supervisor) || !policy.ValidName(name) {
		return "", "", false
	}
	return supervisor, name, true
}

// isWorkerName reports whether an agent name is a worker.
func isWorkerName(agent string) bool {
	_, _, ok := workerOf(agent)
	return ok
}

// endCharterLocked applies the kill switch to a
// charter that has just become revoked or expired: pending requests from its
// workers are cancelled, and every issued Kubernetes request from its workers
// is swept immediately (the existing per-request cleanup). The caller holds
// s.mu, and it is never released here: the callers iterate the
// charters and hold policy state, so no other locked code may run between
// the charter's state change and the end of its workers' requests.
//
// operator-mode requests of the charter's workers that are approved
// (issuing, or issued by the operator) are failed under s.mu with the
// charter's end reason (revokeOperatorGrantLocked), so the operator can no
// longer issue after the revoke and the agent is never handed the sealed
// token. Their AccessGrant is deleted at once when the cluster answers, and
// by the periodic cleanup otherwise.
func (s *Server) endCharterLocked(ch *charter, reason string) {
	// Collect this charter's worker names ("<supervisor>/<name>").
	workers := make(map[string]bool, len(ch.Workers))
	for i := range ch.Workers {
		workers[ch.Supervisor+"/"+ch.Workers[i].Name] = true
	}
	for _, rec := range s.requests {
		if rec.agentName == ch.Supervisor || !workers[rec.agentName] {
			continue
		}
		s.cancelRequestAsLocked(rec, reason, charterCancelReason(reason))
	}
	// Kubernetes requests that were already issued get the per-request
	// cleanup now, instead of waiting for the TTL. SSH certificates cannot
	// be recalled; they simply run out at their TTL.
	for _, rec := range s.requests {
		if rec.awsGrant != nil && ((rec.state == stateApproved && !rec.k8sCleaned) || rec.state == stateIssuing) &&
			rec.agentName != ch.Supervisor && workers[rec.agentName] {
			s.revokeAWSLocked(rec, reason)
			continue
		}
		if rec.k8sGrant != nil && !rec.operatorMode && rec.state == stateIssuing &&
			rec.agentName != ch.Supervisor && workers[rec.agentName] {
			s.discardIssuingK8sLocked(rec, reason)
			continue
		}
		if rec.k8sGrant == nil || rec.state != stateApproved || rec.k8sCleaned {
			continue
		}
		if rec.agentName == ch.Supervisor || !workers[rec.agentName] {
			continue
		}
		if rec.operatorMode {
			s.revokeOperatorGrantLocked(rec, reason)
			continue
		}
		s.cleanupK8sRequestLocked(rec, reason)
	}
}

// revokeOperatorGrantLocked takes the access of an approved operator-mode
// request away: a charter that ended, or an agent that was
// suspended. The request becomes failed with the given reason and the
// sealed token is dropped, so the operator can no longer issue it and the
// agent can no longer fetch it; this is decided under s.mu and does not
// depend on the cluster. The AccessGrant, which holds the access on the
// cluster, is queued for deletion (queueRevokeCleanupLocked) and deleted by
// flushRevokeCleanup once s.mu is released; when that fails the record
// stays failed and not cleaned, and sweepFailedOperatorGrants retries the
// delete on every tick until the access is gone. The revoke is audited
// as "revoked" when the operator had issued the grant and as "issue_failed"
// when it had not. The caller holds s.mu; it is not released.
func (s *Server) revokeOperatorGrantLocked(rec *request, reason string) {
	event := "issue_failed"
	if rec.opIssued {
		event = "revoked"
	}
	rec.state = stateFailed
	rec.failError = strPtr(reason)
	rec.k8sSealedToken = ""
	rec.k8sToken = ""
	_ = s.audit.Append(AuditEvent{
		Event:     event,
		ID:        rec.k8sGrant.ID,
		Agent:     rec.k8sGrant.Agent,
		AgentInst: rec.agentInst,
		Kind:      "k8s",
		Cluster:   rec.k8sGrant.Cluster,
		Namespace: rec.k8sGrant.Namespace,
		Rules:     rec.k8sGrant.Rules,
		Error:     strPtr(reason),
	})
	s.queueRevokeCleanupLocked(rec)
}

// auditWorkersRevokedLocked appends the audit event "workers_revoked" with
// the number of workers the ended charter had. The caller holds s.mu.
func (s *Server) auditWorkersRevokedLocked(ch *charter) {
	if len(ch.Workers) == 0 {
		return
	}
	_ = s.audit.Append(AuditEvent{
		Event:     "workers_revoked",
		ID:        ch.ID,
		Agent:     ch.Supervisor,
		AgentInst: ch.SupervisorInst,
		Count:     intPtr(len(ch.Workers)),
	})
}

// cleanupK8sRequestLocked revokes the access of an approved K8s request
// when its agent is suspended or its charter ended: reason is the stored
// failure code (agent_suspended, charter_ended). The access is taken away
// under s.mu: the request becomes failed with the reason, the token is
// dropped, so the agent can no longer fetch it, the state is written and the
// revoke is audited as "revoked" with the reason. "revoked" means the access
// is revoked in aja's state. The cluster objects are not deleted here: the
// request is queued, and flushRevokeCleanup deletes the objects after s.mu is
// released (404 counts as success), marks the request cleaned and audits
// "cleaned". When a delete fails the request stays not cleaned and the
// periodic sweep deletes the objects as orphans on every tick until they are
// gone.
//
// The caller holds s.mu and calls flushRevokeCleanup after it releases it.
func (s *Server) cleanupK8sRequestLocked(rec *request, reason string) {
	rec.state = stateFailed
	rec.failError = strPtr(reason)
	rec.k8sToken = ""
	rec.k8sSealedToken = ""
	_ = s.audit.Append(AuditEvent{
		Event:     "revoked",
		ID:        rec.k8sGrant.ID,
		Agent:     rec.k8sGrant.Agent,
		AgentInst: rec.agentInst,
		Kind:      "k8s",
		Cluster:   rec.k8sGrant.Cluster,
		Namespace: rec.k8sGrant.Namespace,
		Rules:     rec.k8sGrant.Rules,
		Error:     strPtr(reason),
	})
	s.queueRevokeCleanupLocked(rec)
	if werr := s.writeState(); werr != nil {
		s.fatalState("k8s revoke: state write failed", "request_id", rec.k8sGrant.ID, "err", werr)
	}
}

// queueRevokeCleanupLocked records that the cluster objects of a revoked
// request are to be deleted once s.mu is released. The caller holds s.mu.
func (s *Server) queueRevokeCleanupLocked(rec *request) {
	rec.revokeInFlight = true
	s.revokeQueue = append(s.revokeQueue, rec)
}

// revokeCleanupGrace is how long flushRevokeCleanup waits for the deletes
// before it lets them go on in the background.
var revokeCleanupGrace = 2 * time.Second

// flushRevokeCleanup deletes the cluster objects of the queued revoked
// requests. It must run without s.mu. The deletes run in a goroutine, and the
// caller waits for them for at most revokeCleanupGrace: when the API server
// does not answer, the caller (a request handler) goes on and the deletes
// finish, or time out, in the background. Stop waits for them.
func (s *Server) flushRevokeCleanup() {
	s.mu.Lock()
	queue := s.revokeQueue
	s.revokeQueue = nil
	if len(queue) > 0 {
		// No new revoke work once Stop has begun (it waits on revokeWG);
		// the next start's sweep deletes what is left.
		s.loopMu.Lock()
		select {
		case <-s.done:
			queue = nil
		default:
			s.revokeWG.Add(1)
		}
		s.loopMu.Unlock()
	}
	s.mu.Unlock()
	if len(queue) == 0 {
		return
	}
	done := make(chan struct{})
	go func() {
		defer s.revokeWG.Done()
		defer close(done)
		s.deleteRevokedObjects(queue)
	}()
	timer := time.NewTimer(revokeCleanupGrace)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

// deleteRevokedObjects deletes the cluster objects of each request in queue,
// with k8sDeleteTimeout for each request. When all deletes of a request
// succeed, the request is marked cleaned (under s.mu) and "cleaned" is
// audited; when one fails, the request stays not cleaned and the periodic
// sweep tries again. It must run without s.mu.
func (s *Server) deleteRevokedObjects(queue []*request) {
	par.Each(len(queue), k8sSweepParallel, func(i int) {
		rec := queue[i]
		var ok bool
		if rec.operatorMode {
			ok = s.deleteOperatorGrant(rec)
		} else {
			ok = s.deleteRequestObjects(rec) == nil
		}
		if !ok {
			// The request stays not cleaned: the sweep may try again.
			s.mu.Lock()
			rec.revokeInFlight = false
			s.mu.Unlock()
			return
		}
		s.mu.Lock()
		rec.revokeInFlight = false
		if rec.k8sCleaned || (rec.operatorMode && rec.opCreating) {
			// An in-flight create makes an operator 404 meaningless; the
			// issue path or the failed-sweep finishes the cleanup.
			s.mu.Unlock()
			return
		}
		rec.k8sCleaned = true
		rec.k8sToken = ""
		rec.k8sSealedToken = ""
		werr := s.writeState()
		s.mu.Unlock()
		if werr != nil {
			s.fatalState("k8s revoke: state write failed", "request_id", rec.k8sGrant.ID, "err", werr)
		}
		_ = s.audit.Append(AuditEvent{
			Event:     "cleaned",
			ID:        rec.k8sGrant.ID,
			Agent:     rec.k8sGrant.Agent,
			AgentInst: rec.agentInst,
			Kind:      "k8s",
			Cluster:   rec.k8sGrant.Cluster,
			Namespace: rec.k8sGrant.Namespace,
			Rules:     rec.k8sGrant.Rules,
		})
	})
}

// discardIssuingK8sLocked takes a direct-mode request that is still issuing
// away from its issue: the state becomes failed with the reason, so the issue
// finds the change when its cluster calls return, deletes the objects and
// audits "issue_discarded". The caller holds s.mu.
func (s *Server) discardIssuingK8sLocked(rec *request, reason string) {
	rec.state = stateFailed
	rec.failError = strPtr(reason)
	rec.k8sToken = ""
	if werr := s.writeState(); werr != nil {
		s.fatalState("k8s revoke: state write failed", "request_id", rec.k8sGrant.ID, "err", werr)
	}
}
