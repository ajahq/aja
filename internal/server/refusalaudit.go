package server

import (
	"encoding/json"
	"net/netip"
	"time"
)

// Refusal audit (since 0.4.5). A refused request, a refused agent decision,
// a refused charter or worker and a failed bearer token are audited, so a
// person can see an agent that probes. Writing one event per refusal would
// let a looping agent flood the log, so:
//
//   - per agent, incarnation, event, code and target there is one event per
//     minute (the target is the host, login, command, cluster, namespace,
//     rules or AWS scope the agent asked for), so probing 20 different hosts
//     leaves 20 events, not one;
//   - every refusal that is left out is counted, and when its minute ends
//     aja writes one refusals_coalesced event with the count and the same
//     key (agent, incarnation, event name in reason, code in error, target);
//   - the number of live keys is capped. Beyond the cap an agent's refusals
//     go into one overflow bucket for that agent and code: it keeps no target,
//     so its summary says only what is true of every refusal it counts. A
//     failed token is keyed by the client network (IPv6 /64, IPv4 address),
//     at most 60 new networks a minute; the rest are counted in one global
//     bucket.
//
// Nothing disappears: every refusal is an event or a count in a summary.

// AuditEventRefusalsCoalesced is the summary event of the refusals that a
// minute left out (Count is how many; Reason is the event that was
// coalesced; Error is its code).
const AuditEventRefusalsCoalesced = "refusals_coalesced"

// Audit events of refusals that are not a refused request.
const (
	AuditEventAgentDecisionRefused = "agent_decision_refused"
	AuditEventCharterRefused       = "charter_refused"
	AuditEventWorkerRefused        = "worker_refused"
	AuditEventAuthFailed           = "auth_failed"
)

const (
	refusalWindowLen = time.Minute
	refusalKeyCap    = 2048
)

// refusalWindow is one key: the event that opened the minute and the number
// of refusals left out since. An overflow window is the bucket of one agent
// (or of all failed tokens) once the number of keys or of new windows is over
// its cap: it keeps no target, so its summary is true for every refusal it
// counts (suppressed counts all of them, the first included).
type refusalWindow struct {
	start      time.Time
	first      AuditEvent
	suppressed int
	overflow   bool
}

// authFailedNewPerMinute is how many new auth_failed windows (one per client
// network) may open in a minute. The rest go into one global bucket.
const authFailedNewPerMinute = 60

// refusalKey is the coalescing key. The target part reads the fields of the
// event that say what was asked for.
func refusalKey(ev AuditEvent, code string) string {
	k := ev.Event + "\x00" + ev.Agent + "\x00" + ev.AgentInst + "\x00" + code
	t := []any{ev.Kind, ev.Host, ev.Login, ev.Command, ev.Cluster, ev.Namespace, ev.Rules, ev.AWS, ev.ID}
	b, _ := json.Marshal(t)
	return k + "\x00" + string(b)
}

// overflowKey is the key of the agent's overflow bucket: no target.
func overflowKey(ev AuditEvent, code string) string {
	return ev.Event + "\x00" + ev.Agent + "\x00" + ev.AgentInst + "\x00" + code + "\x00overflow"
}

// refusalCap is the cap of live keys (a test may lower it).
func (s *Server) refusalCap() int {
	if s.refusalCapTest > 0 {
		return s.refusalCapTest
	}
	return refusalKeyCap
}

// authFailedKey keys a failed token by the client network: the IPv6 /64 or
// the IPv4 address (a /64 is one customer, and rotating inside it must not
// open a window for each address).
func authFailedKey(ev AuditEvent, code string) string {
	ip := ""
	if ev.IP != nil {
		ip = *ev.IP
	}
	if a, err := netip.ParseAddr(ip); err == nil {
		a = a.Unmap()
		if a.Is6() {
			pfx, _ := a.Prefix(64)
			ip = pfx.String()
		} else {
			ip = a.String()
		}
	}
	return ev.Event + "\x00" + code + "\x00" + ip
}

// auditRefusal appends a refusal event, coalesced as described above.
func (s *Server) auditRefusal(ev AuditEvent, code string) {
	s.mu.Lock()
	s.auditRefusalLocked(ev, code)
	s.mu.Unlock()
}

// auditRefusalLocked is auditRefusal for a caller that holds s.mu.
func (s *Server) auditRefusalLocked(ev AuditEvent, code string) {
	now := s.Now()
	if s.refusedAt == nil {
		s.refusedAt = make(map[string]*refusalWindow)
	}
	isAuth := ev.Event == AuditEventAuthFailed
	key := refusalKey(ev, code)
	if isAuth {
		key = authFailedKey(ev, code)
	}
	// live reports the window of key when its minute is still running; an
	// expired one is summarised and forgotten, so the key is free.
	live := func(k string) *refusalWindow {
		w, ok := s.refusedAt[k]
		if !ok {
			return nil
		}
		if now.Sub(w.start) < refusalWindowLen {
			return w
		}
		s.appendRefusalSummaryLocked(w)
		delete(s.refusedAt, k)
		return nil
	}
	if w := live(key); w != nil {
		w.suppressed++
		return
	}
	overflow := false
	if isAuth {
		if now.Sub(s.authFailStart) >= refusalWindowLen {
			s.authFailStart, s.authFailNew = now, 0
		}
		if s.authFailNew >= authFailedNewPerMinute {
			key, overflow = ev.Event+"\x00"+code+"\x00global", true
		} else {
			s.authFailNew++
		}
	} else if len(s.refusedAt) >= s.refusalCap() {
		s.flushRefusalWindowsLocked(now)
		if len(s.refusedAt) >= s.refusalCap() {
			key, overflow = overflowKey(ev, code), true
		}
	}
	if overflow {
		if w := live(key); w != nil {
			w.suppressed++
			return
		}
		s.refusedAt[key] = &refusalWindow{start: now, first: ev, suppressed: 1, overflow: true}
		s.logger().Warn("refusals counted in an overflow bucket", "agent", ev.Agent, "event", ev.Event, "code", code)
		return
	}
	s.refusedAt[key] = &refusalWindow{start: now, first: ev}
	_ = s.audit.Append(ev)
	s.logger().Warn("request refused", "agent", ev.Agent, "kind", ev.Kind, "cluster", ev.Cluster, "code", code, "event", ev.Event)
}

// appendRefusalSummaryLocked writes the count of the refusals that the
// window left out, if there are any. An overflow window's summary has no
// target and no address: it counts refusals of many.
func (s *Server) appendRefusalSummaryLocked(w *refusalWindow) {
	if w.suppressed == 0 {
		return
	}
	sum := w.first
	sum.Time = time.Time{}
	sum.Event = AuditEventRefusalsCoalesced
	if w.overflow {
		sum.Kind, sum.Host, sum.Login, sum.Principal, sum.Command = "", "", "", "", ""
		sum.Cluster, sum.Namespace, sum.Rules, sum.AWS, sum.ID = "", "", nil, nil, ""
		sum.IP, sum.Peer, sum.Client, sum.TTLSeconds = nil, nil, "", 0
	}
	n := w.suppressed
	sum.Count = &n
	sum.Reason = strPtr(w.first.Event)
	_ = s.audit.Append(sum)
	w.suppressed = 0
}

// flushRefusalWindows writes the summaries of the windows that are over and
// forgets them. The sweep calls it, so a quiet agent's summary is written
// too.
func (s *Server) flushRefusalWindows() {
	s.mu.Lock()
	s.flushRefusalWindowsLocked(s.Now())
	s.mu.Unlock()
}

func (s *Server) flushRefusalWindowsLocked(now time.Time) {
	for k, w := range s.refusedAt {
		if now.Sub(w.start) >= refusalWindowLen {
			s.appendRefusalSummaryLocked(w)
			delete(s.refusedAt, k)
		}
	}
}

// agentIdentity is agentIdentityLocked for a caller that does not hold s.mu.
func (s *Server) agentIdentity(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.agentIdentityLocked(name)
}
