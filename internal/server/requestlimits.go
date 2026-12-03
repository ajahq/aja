// Per-agent limits on creating requests (0.3.20), and the one audit helper
// for a request that ends without a decision.
//
//   - A cap on the requests one agent incarnation holds open at once
//     (policy.max_open_requests_per_agent): refused with 429
//     too_many_open_requests.
//   - A token bucket on request creation per agent incarnation
//     (policy.max_requests_per_minute_per_agent, policy.request_burst_per_agent):
//     refused with 429 rate_limited and Retry-After.
//
// Both count per incarnation (agent_inst), not per name, so an agent that is
// removed and enrolled again starts fresh. A worker is its own agent and
// counts apart from its supervisor.
package server

import (
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

const (
	tooManyOpenCode = "too_many_open_requests"
	rateLimitedCode = "rate_limited"

	tooManyOpenMessage = "This agent has too many requests open. Wait for them to end, or cancel some, then try again."
	agentRateMessage   = "This agent is creating requests too fast. Stop and wait before you try again."

	// agentRateMax is the most agent incarnations the limiter remembers.
	agentRateMax = 4096
)

// agentRateEntry is the bucket of one agent incarnation.
type agentRateEntry struct {
	lim  *rate.Limiter
	last time.Time
}

// agentRates holds the buckets, under its own lock (never s.mu).
type agentRates struct {
	mu sync.Mutex
	m  map[string]*agentRateEntry
}

// writeTooMany answers 429 with a plain message and Retry-After in seconds.
func writeTooMany(w http.ResponseWriter, code, message string, retryAfter int) {
	if retryAfter < 1 {
		retryAfter = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
	writeErrorMsg(w, http.StatusTooManyRequests, code, message)
}

// takeRequestToken spends one token of the agent incarnation's bucket. It
// returns 0 when the request may go on, else the seconds to wait. The limit
// is off when policy.max_requests_per_minute_per_agent is 0.
func (s *Server) takeRequestToken(agent, inst string) int {
	perMin := s.cfg.Policy.MaxRequestsPerMinutePerAgent
	if perMin <= 0 {
		return 0
	}
	burst := s.cfg.Policy.RequestBurstPerAgent
	if burst < 1 {
		burst = 1
	}
	now := s.Now()
	key := agent + "\x00" + inst
	ar := &s.agentRate
	ar.mu.Lock()
	defer ar.mu.Unlock()
	if ar.m == nil {
		ar.m = make(map[string]*agentRateEntry)
	}
	e, ok := ar.m[key]
	if !ok {
		if len(ar.m) >= agentRateMax {
			sweepAgentRatesLocked(ar, now, perMin, burst)
		}
		e = &agentRateEntry{lim: rate.NewLimiter(rate.Limit(float64(perMin)/60), burst)}
		ar.m[key] = e
	}
	e.last = now
	res := e.lim.ReserveN(now, 1)
	if d := res.DelayFrom(now); !res.OK() || d > 0 {
		res.CancelAt(now)
		if !res.OK() {
			return 60
		}
		return int(math.Ceil(d.Seconds()))
	}
	return 0
}

// sweepAgentRatesLocked drops the entries that have been idle long enough to
// have a full bucket again (nothing is lost by forgetting them); when that is
// not enough it drops the least recently used until there is room.
func sweepAgentRatesLocked(ar *agentRates, now time.Time, perMin, burst int) {
	idle := time.Duration(float64(burst)/float64(perMin)*float64(time.Minute)) + time.Minute
	for k, e := range ar.m {
		if now.Sub(e.last) > idle {
			delete(ar.m, k)
		}
	}
	for len(ar.m) >= agentRateMax {
		oldest, first := "", true
		var ot time.Time
		for k, e := range ar.m {
			if first || e.last.Before(ot) {
				oldest, ot, first = k, e.last, false
			}
		}
		delete(ar.m, oldest)
	}
}

// openRequestsLocked counts the requests the agent incarnation holds open:
// pending, being issued, or approved and still in use (valid_before in the
// future). Caller holds s.mu.
func (s *Server) openRequestsLocked(name, inst string) int {
	now := s.Now()
	n := 0
	for _, rec := range s.requests {
		if rec.agentName != name || rec.agentInst != inst || rec.legacy() {
			continue
		}
		switch s.effectiveState(rec) {
		case statePending, stateIssuing:
			n++
		case stateApproved:
			if rec.validBefore.After(now) {
				n++
			}
		}
	}
	return n
}

// overOpenCapLocked reports whether the agent incarnation is at the cap.
func (s *Server) overOpenCapLocked(name, inst string) bool {
	max := s.cfg.Policy.MaxOpenRequestsPerAgent
	return max > 0 && s.openRequestsLocked(name, inst) >= max
}

// refuseIfOverRate is the early check of every path that creates a request
// or a charter: right after refuseIfPaused. It answers 429 rate_limited and
// returns true when the agent incarnation is over its rate. Caller does not
// hold s.mu.
func (s *Server) refuseIfOverRate(w http.ResponseWriter, agent, kind string, caller callerInfo) bool {
	s.mu.Lock()
	inst := s.agentIdentityLocked(agent)
	s.mu.Unlock()
	wait := s.takeRequestToken(agent, inst)
	if wait == 0 {
		return false
	}
	s.auditRefusal(AuditEvent{
		Event:     AuditEventRefused,
		Agent:     agent,
		AgentInst: inst,
		Kind:      kind,
		Error:     strPtr(rateLimitedCode),
		IP:        caller.ipPtr(),
		Peer:      caller.peerPtr(),
		Client:    caller.Client,
	}, rateLimitedCode)
	writeTooMany(w, rateLimitedCode, agentRateMessage, wait)
	return true
}

// refuseIfOverCap is the early cap check of the SSH, K8s and AWS request
// paths. Caller does not hold s.mu.
func (s *Server) refuseIfOverCap(w http.ResponseWriter, agent, kind string, caller callerInfo) bool {
	s.mu.Lock()
	inst := s.agentIdentityLocked(agent)
	over := s.overOpenCapLocked(agent, inst)
	s.mu.Unlock()
	if !over {
		return false
	}
	s.auditRefusal(AuditEvent{
		Event:     AuditEventRefused,
		Agent:     agent,
		AgentInst: inst,
		Kind:      kind,
		Error:     strPtr(tooManyOpenCode),
		IP:        caller.ipPtr(),
		Peer:      caller.peerPtr(),
		Client:    caller.Client,
	}, tooManyOpenCode)
	writeTooMany(w, tooManyOpenCode, tooManyOpenMessage, 60)
	return true
}

// refuseOverCapLocked is the same check under s.mu, at the point where the
// request is stored: requests that arrived meanwhile still count. It writes
// the 429 and returns true; the caller then releases s.mu and returns.
// Caller holds s.mu.
func (s *Server) refuseOverCapLocked(w http.ResponseWriter, rec *request) bool {
	if !s.overOpenCapLocked(rec.agentName, rec.agentInst) {
		return false
	}
	s.auditRefusalLocked(AuditEvent{
		Event:     AuditEventRefused,
		Agent:     rec.agentName,
		AgentInst: rec.agentInst,
		Kind:      s.auditEventBase(rec).Kind,
		Error:     strPtr(tooManyOpenCode),
		IP:        rec.caller.ipPtr(),
		Peer:      rec.caller.peerPtr(),
		Client:    rec.caller.Client,
	}, tooManyOpenCode)
	writeTooMany(w, tooManyOpenCode, tooManyOpenMessage, 60)
	return true
}

// cancelRequestLocked ends a pending request without a decision: state
// cancelled, cancel reason stored, and one `cancelled` audit event (agent,
// agent_inst, pool, labels, error = reason), which reaches the webhooks like
// every audit event. It does nothing, and writes no event, for a request that
// is not pending, so two paths that fire for one request audit it once.
// Returns whether it cancelled. The caller writes the state. Caller holds
// s.mu.
func (s *Server) cancelRequestLocked(rec *request, reason string) bool {
	return s.cancelRequestAsLocked(rec, reason, reason)
}

// cancelRequestAsLocked is cancelRequestLocked where the stored cancel reason
// and the error of the audit event differ (a charter that ended: the stored
// reason says how, the event says charter_ended).
func (s *Server) cancelRequestAsLocked(rec *request, reason, auditReason string) bool {
	if s.effectiveState(rec) != statePending {
		return false
	}
	rec.state = stateCancelled
	rec.cancelReason = strPtr(reason)
	s.auditCancelledLocked(rec, auditReason)
	return true
}

// auditCancelledLocked appends the `cancelled` event of a request. Caller
// holds s.mu.
func (s *Server) auditCancelledLocked(rec *request, reason string) {
	ev := AuditEvent{ID: requestIDOf(rec), Agent: rec.agentName, AgentInst: rec.agentInst}
	if !rec.legacy() || rec.k8sGrant != nil || rec.awsGrant != nil {
		ev = s.auditEventBase(rec)
	}
	ev.Event = "cancelled"
	ev.Error = strPtr(reason)
	ev.Labels = labelsPtr(rec.labels)
	_ = s.audit.Append(ev)
}

// charterCancelReason is the audit reason of a worker request cancelled when
// its charter ends: charter_ended, except when the charter ended because its
// supervisor was suspended or removed.
func charterCancelReason(endReason string) string {
	switch endReason {
	case "agent_suspended", "agent_removed":
		return endReason
	}
	return "charter_ended"
}
