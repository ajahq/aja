package server

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// auditFilter holds the parsed, validated filter parameters shared by
// GET /api/audit and GET /api/audit/export.
type auditFilter struct {
	events    map[string]bool // ?event= (exact, repeated)
	agent     string
	inst      string // ?inst= (an agent incarnation)
	pool      string // ?pool= (an agent pool)
	person    string
	kind      string
	cluster   string
	id        string
	q         string
	since     time.Time
	sinceSet  bool
	until     time.Time
	untilSet  bool
	limit     int
	before    int
	beforeSet bool
	format    string // export only: "jsonl" (default) or "csv"
}

// parseAuditFilter parses the query parameters of the audit endpoints.
// ok is false (and the 400 already written) when a parameter is malformed.
func (s *Server) parseAuditFilter(w http.ResponseWriter, r *http.Request, forExport bool) (*auditFilter, bool) {
	q := r.URL.Query()
	f := &auditFilter{events: map[string]bool{}, limit: 100, format: "jsonl"}

	for _, v := range q["event"] {
		f.events[v] = true
	}
	if v := q.Get("agent"); v != "" {
		f.agent = v
	}
	if v := q.Get("inst"); v != "" {
		f.inst = v
	}
	if v := q.Get("pool"); v != "" {
		f.pool = v
	}
	if v := q.Get("person"); v != "" {
		f.person = v
	}
	if v := q.Get("kind"); v != "" {
		f.kind = v
	}
	if v := q.Get("cluster"); v != "" {
		f.cluster = v
	}
	if v := q.Get("id"); v != "" {
		f.id = v
	}
	f.q = q.Get("q")

	if v := q.Get("since"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request")
			return nil, false
		}
		f.since, f.sinceSet = t, true
	}
	if v := q.Get("until"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request")
			return nil, false
		}
		f.until, f.untilSet = t, true
	}
	if !forExport {
		if v := q.Get("limit"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				writeError(w, http.StatusBadRequest, "bad_request")
				return nil, false
			}
			f.limit = n
		}
		if v := q.Get("before"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				writeError(w, http.StatusBadRequest, "bad_request")
				return nil, false
			}
			f.before, f.beforeSet = n, true
		}
	}
	if forExport {
		switch v := q.Get("format"); v {
		case "":
			f.format = "jsonl"
		case "jsonl", "csv":
			f.format = v
		default:
			writeError(w, http.StatusBadRequest, "bad_request")
			return nil, false
		}
	}
	return f, true
}

// matchAuditFilter reports whether ev (at seq s) matches all filters.
func (f *auditFilter) match(ev AuditEvent, s int) bool {
	if f.beforeSet && s >= f.before {
		return false
	}
	if len(f.events) > 0 && !f.events[ev.Event] {
		return false
	}
	if f.agent != "" && ev.Agent != f.agent {
		return false
	}
	if f.inst != "" && !instMatches(f.inst, ev.AgentInst) {
		return false
	}
	if f.pool != "" && ev.Pool != f.pool {
		return false
	}
	if f.person != "" {
		if ev.Person == nil || *ev.Person != f.person {
			return false
		}
	}
	if f.kind != "" && ev.Kind != f.kind {
		return false
	}
	if f.cluster != "" && ev.Cluster != f.cluster {
		return false
	}
	if f.id != "" && ev.ID != f.id {
		return false
	}
	if f.sinceSet && ev.Time.Before(f.since) {
		return false
	}
	if f.untilSet && ev.Time.After(f.until) {
		return false
	}
	if f.q != "" {
		b, _ := json.Marshal(ev)
		if !strings.Contains(strings.ToLower(string(b)), strings.ToLower(f.q)) {
			return false
		}
	}
	return true
}

// viewerIsAdmin reports whether the signed-in person is an admin or owner.
func (s *Server) viewerIsAdmin(person string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.isAdmin(person)
}

// redactSource drops the source IP, peer and client of an event unless the
// viewer is an admin.
func redactSource(ev AuditEvent, admin bool) AuditEvent {
	if !admin {
		ev.IP, ev.Peer, ev.Client = nil, nil, ""
	}
	return ev
}

// redactLabels drops the labels of an event (the labels a request was made
// with, the old and new set of a label change, the labels a join asked for)
// unless the viewer may see who has which label (canSeeLabelsLocked): else the
// audit log would give a member the mapping the catalog hides.
func redactLabels(ev AuditEvent, seeLabels bool) AuditEvent {
	if !seeLabels {
		ev.Labels, ev.LabelsOld = nil, nil
	}
	return ev
}

// viewerSeesLabels is canSeeLabelsLocked for a caller that does not hold s.mu.
func (s *Server) viewerSeesLabels(person string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.canSeeLabelsLocked(person)
}

// auditEventOut is the JSON output of one event: the AuditEvent plus its seq.
type auditEventOut struct {
	AuditEvent
	Seq int `json:"seq"`
}

// handleAudit: GET /api/audit (session auth). Returns the matching events
// newest first with before/next_before paging and the count of skipped
// (undecodable) lines.
func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	admin := s.viewerIsAdmin(person)
	seeLabels := s.viewerSeesLabels(person)
	f, ok := s.parseAuditFilter(w, r, false)
	if !ok {
		return
	}
	if f.limit > 500 {
		f.limit = 500
	}

	events, err := s.audit.ReadAll()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	skipped := s.audit.skipped
	// A member reads only the events about requests and proposals they
	// decided or may decide.
	scope := s.auditScopeFor(person, events)

	// Matching events oldest first, each with its stable seq (line number
	// in the audit file).
	var matched []auditEventOut
	for _, ev := range events {
		if scope != nil && !scope(ev.AuditEvent) {
			continue
		}
		// The source IP and client are for admins: a member neither sees
		// them nor can find an event by searching for them.
		ev.AuditEvent = redactLabels(redactSource(ev.AuditEvent, admin), seeLabels)
		if f.match(ev.AuditEvent, ev.Seq) {
			matched = append(matched, ev)
		}
	}
	// Newest first: reverse.
	for i, j := 0, len(matched)-1; i < j; i, j = i+1, j-1 {
		matched[i], matched[j] = matched[j], matched[i]
	}

	nextBefore := (*int)(nil)
	if len(matched) > f.limit {
		nb := matched[f.limit-1].Seq
		nextBefore = &nb
	}
	page := matched
	if len(page) > f.limit {
		page = page[:f.limit]
	}
	if page == nil {
		page = []auditEventOut{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"events":      page,
		"next_before": nextBefore,
		"skipped":     skipped,
	})
}

// csvSafe neutralizes spreadsheet formula injection: if s is non-empty and
// starts with one of =, +, -, @, a tab or a carriage return, it is prefixed
// with a single quote; otherwise s is returned unchanged.
func csvSafe(s string) string {
	if s != "" {
		switch s[0] {
		case '=', '+', '-', '@', '\t', '\r':
			return "'" + s
		}
	}
	return s
}

// handleAuditExport: GET /api/audit/export (session auth). Same filters as
// GET /api/audit, oldest first, at most 10000 events, no paging.
func (s *Server) handleAuditExport(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	admin := s.viewerIsAdmin(person)
	seeLabels := s.viewerSeesLabels(person)
	f, ok := s.parseAuditFilter(w, r, true)
	if !ok {
		return
	}

	events, err := s.audit.ReadAll()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	const maxExport = 10000
	scope := s.auditScopeFor(person, events)
	var out []AuditEvent
	for _, evo := range events {
		if scope != nil && !scope(evo.AuditEvent) {
			continue
		}
		ev := redactLabels(redactSource(evo.AuditEvent, admin), seeLabels)
		if !f.match(ev, 0) {
			continue
		}
		out = append(out, ev)
		if len(out) == maxExport {
			break
		}
	}

	switch f.format {
	case "csv":
		w.Header().Set("Content-Type", "text/csv")
		w.Header().Set("Content-Disposition", `attachment; filename="aja-audit.csv"`)
		w.WriteHeader(http.StatusOK)
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"time", "event", "id", "agent", "kind", "cluster", "namespace", "host", "login", "command", "ttl_seconds", "person", "error", "agent_inst", "ip", "client", "peer"})
		for _, ev := range out {
			person, perr := "", ""
			if ev.Person != nil {
				person = *ev.Person
			}
			if ev.Error != nil {
				perr = *ev.Error
			}
			cell := func(v string) string { return csvSafe(v) }
			ip, peer := "", ""
			if ev.IP != nil {
				ip = *ev.IP
			}
			if ev.Peer != nil {
				peer = *ev.Peer
			}
			_ = cw.Write([]string{
				cell(ev.Time.Format(time.RFC3339)), cell(ev.Event), cell(ev.ID), cell(ev.Agent), cell(ev.Kind),
				cell(ev.Cluster), cell(ev.Namespace), cell(ev.Host), cell(ev.Login), cell(ev.Command),
				strconv.Itoa(ev.TTLSeconds), cell(person), cell(perr), cell(ev.AgentInst), cell(ip), cell(ev.Client), cell(peer),
			})
		}
		cw.Flush()
	default: // jsonl
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("Content-Disposition", `attachment; filename="aja-audit.jsonl"`)
		w.WriteHeader(http.StatusOK)
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		for _, ev := range out {
			_ = enc.Encode(ev)
		}
	}
}
