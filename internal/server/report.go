// The weekly access report (0.5.0): the digest a security team asks for
// first. It is built from the audit log and the current state only, and it
// stores nothing. The audit log is read as a stream, one line at a time, so
// a large log costs time and not memory: the memory that is held is the
// report itself, which has one row per agent and target, not one per event.
//
// A window is [from, to): from is included, to is not. The default is the
// last 7 days. A date without a time is the start of that day, in the server's
// local time zone; a `to` that is a date means the start of the day after it
// (the whole day is in the window).
package server

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// reportDefaultDays is the window when no from and to are given.
	reportDefaultDays = 7
	// reportMaxDays is the longest window the report accepts.
	reportMaxDays = 366
	// reportMaxLine is the longest audit line the report reads. A longer line
	// (never written by aja) is skipped and counted.
	reportMaxLine = 1 << 20
	// reportMaxChanges is the most "changes" rows in one report.
	reportMaxChanges = 1000
	// reportApprovalLookback is how far before the window an approval is kept
	// for a grant inside the window: a request is approved within its
	// approval window, which is far shorter.
	reportApprovalLookback = 24 * time.Hour
	// reportMaxPending caps the approvals held for grants not yet seen.
	reportMaxPending = 50000
)

// Output types. The JSON shape of GET /api/report.

type reportWindowOut struct {
	From string `json:"from"`
	To   string `json:"to"`
	Days int    `json:"days"`
}

// reportGrantRow is one agent and target: how many grants, how long in all
// and who approved them.
type reportGrantRow struct {
	Agent     string   `json:"agent"`
	Kind      string   `json:"kind"`
	Target    string   `json:"target"`
	Count     int      `json:"count"`
	Seconds   int64    `json:"seconds"`
	Approvers []string `json:"approvers"`
}

type reportGranted struct {
	Total        int              `json:"total"`
	TotalSeconds int64            `json:"total_seconds"`
	Rows         []reportGrantRow `json:"rows"`
}

type reportApproverRow struct {
	Person    string `json:"person"`
	Approvals int    `json:"approvals"`
	Denials   int    `json:"denials"`
}

type reportAliveGrant struct {
	ID        string   `json:"id"`
	Agent     string   `json:"agent"`
	Kind      string   `json:"kind"`
	Target    string   `json:"target"`
	Approvers []string `json:"approvers"`
	ExpiresAt string   `json:"expires_at"`
}

type reportAliveStanding struct {
	ID         string `json:"id"`
	Agent      string `json:"agent"`
	Kind       string `json:"kind"`
	Target     string `json:"target"`
	ApprovedBy string `json:"approved_by"`
	Uses       int    `json:"uses"`
	ExpiresAt  string `json:"expires_at"`
}

type reportAliveCharter struct {
	ID         string   `json:"id"`
	Supervisor string   `json:"supervisor"`
	Rules      []string `json:"rules"`
	MaxWorkers int      `json:"max_workers"`
	Workers    int      `json:"workers"`
	ExpiresAt  string   `json:"expires_at"`
}

// reportAlive is the state now, not in the window.
type reportAlive struct {
	Grants   []reportAliveGrant    `json:"grants"`
	Standing []reportAliveStanding `json:"standing"`
	Charters []reportAliveCharter  `json:"charters"`
}

type reportRefusalRow struct {
	Code  string `json:"code"`
	Agent string `json:"agent"`
	Count int    `json:"count"`
}

type reportRefusals struct {
	Total int                `json:"total"`
	Rows  []reportRefusalRow `json:"rows"`
}

type reportChange struct {
	Time     string `json:"time"`
	Category string `json:"category"`
	Event    string `json:"event"`
	Label    string `json:"label"`
	Subject  string `json:"subject"`
	By       string `json:"by,omitempty"`
	Detail   string `json:"detail,omitempty"`
	// OwnerSigned is set on a policy change that an owner signed.
	OwnerSigned bool `json:"owner_signed,omitempty"`
}

type reportChanges struct {
	Counts    map[string]int `json:"counts"`
	Items     []reportChange `json:"items"`
	Truncated bool           `json:"truncated"`
}

type reportFirstTime struct {
	Agent   string `json:"agent"`
	Kind    string `json:"kind"`
	Target  string `json:"target"`
	FirstAt string `json:"first_at"`
}

type reportScan struct {
	// Lines is the number of audit lines read; Skipped the number that were
	// too long or did not decode.
	Lines   int `json:"lines"`
	Skipped int `json:"skipped"`
}

// reportOut is the whole report.
type reportOut struct {
	GeneratedAt string              `json:"generated_at"`
	Window      reportWindowOut     `json:"window"`
	Granted     reportGranted       `json:"granted"`
	Approvers   []reportApproverRow `json:"approvers"`
	Alive       reportAlive         `json:"alive"`
	Refusals    reportRefusals      `json:"refusals"`
	Changes     reportChanges       `json:"changes"`
	FirstTime   []reportFirstTime   `json:"first_time"`
	Scan        reportScan          `json:"scan"`
}

// The builder.

type reportPair struct{ agent, kind, target string }

type reportAgg struct {
	count     int
	seconds   int64
	approvers map[string]bool
}

type reportBuilder struct {
	from, to time.Time
	lookback time.Time

	grants    map[reportPair]*reportAgg
	approvers map[string]*reportApproverRow
	refusals  map[[2]string]int
	refTotal  int
	changes   []reportChange
	counts    map[string]int
	truncated bool
	seen      map[reportPair]bool
	firstAt   map[reportPair]time.Time
	pending   map[string][]string

	lines, skipped int
}

func newReportBuilder(from, to time.Time) *reportBuilder {
	return &reportBuilder{
		from:      from,
		to:        to,
		lookback:  from.Add(-reportApprovalLookback),
		grants:    map[reportPair]*reportAgg{},
		approvers: map[string]*reportApproverRow{},
		refusals:  map[[2]string]int{},
		counts:    map[string]int{},
		seen:      map[reportPair]bool{},
		firstAt:   map[reportPair]time.Time{},
		pending:   map[string][]string{},
	}
}

var (
	reportTimePrefix = []byte(`{"time":"`)
	// The events that give access. A line with none of these in front of
	// the window is not decoded.
	reportGrantNeedles = [][]byte{
		[]byte(`"event":"approved"`), []byte(`"event":"auto_approved"`), []byte(`"event":"standing_used"`),
	}
	reportApprovalNeedle = []byte(`"event":"approval_recorded"`)
)

// lineTime reads the time of a line without decoding it. aja writes the
// time first. ok is false for a line that does not start that way.
func reportLineTime(line []byte) (time.Time, bool) {
	if !bytes.HasPrefix(line, reportTimePrefix) {
		return time.Time{}, false
	}
	rest := line[len(reportTimePrefix):]
	end := bytes.IndexByte(rest, '"')
	if end < 20 || end > 40 {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, string(rest[:end]))
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

func hasAny(line []byte, needles ...[]byte) bool {
	for _, n := range needles {
		if bytes.Contains(line, n) {
			return true
		}
	}
	return false
}

// feed takes one audit line.
func (b *reportBuilder) feed(line []byte) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return
	}
	b.lines++
	if t, ok := reportLineTime(line); ok {
		if !t.Before(b.to) {
			return
		}
		if t.Before(b.from) {
			// Before the window the report needs only the pairs that
			// were granted (for "first time") and the approvals of grants
			// that may fall in the window.
			if hasAny(line, reportGrantNeedles...) || (!t.Before(b.lookback) && bytes.Contains(line, reportApprovalNeedle)) {
				b.decodeAndHandle(line)
			}
			return
		}
	}
	b.decodeAndHandle(line)
}

func (b *reportBuilder) decodeAndHandle(line []byte) {
	var ev AuditEvent
	if err := json.Unmarshal(line, &ev); err != nil {
		b.skipped++
		return
	}
	b.handle(&ev)
}

func personOf(ev *AuditEvent) string {
	if ev.Person == nil {
		return ""
	}
	return *ev.Person
}

func codeOf(ev *AuditEvent) string {
	if ev.Error == nil || *ev.Error == "" {
		return "unknown"
	}
	return *ev.Error
}

// reportTarget names what a grant is for.
func reportTarget(ev *AuditEvent) (kind, target string) {
	switch {
	case ev.AWS != nil || ev.Kind == "aws":
		kind = "aws"
		if ev.AWS != nil {
			target = ev.AWS.Account + "/" + ev.AWS.Role
		}
	case ev.Kind == "k8s" || ev.Cluster != "":
		kind = "k8s"
		target = ev.Cluster + "/" + ev.Namespace
	default:
		kind = "ssh"
		target = ev.Login + "@" + ev.Host
	}
	return kind, target
}

func (b *reportBuilder) handle(ev *AuditEvent) {
	t := ev.Time
	if !t.Before(b.to) {
		return
	}
	before := t.Before(b.from)
	switch ev.Event {
	case "approved", "auto_approved", "standing_used":
		kind, target := reportTarget(ev)
		pair := reportPair{ev.Agent, kind, target}
		if before {
			b.seen[pair] = true
			return
		}
		agg := b.grants[pair]
		if agg == nil {
			agg = &reportAgg{approvers: map[string]bool{}}
			b.grants[pair] = agg
		}
		agg.count++
		agg.seconds += int64(ev.TTLSeconds)
		switch ev.Event {
		case "approved":
			for _, p := range b.pending[ev.ID] {
				agg.approvers[p] = true
			}
			delete(b.pending, ev.ID)
			if p := personOf(ev); p != "" {
				agg.approvers[p] = true
				b.addApproval(p)
			}
		case "auto_approved":
			rule := "rule"
			if ev.Rule != nil && *ev.Rule != "" {
				rule = "rule " + *ev.Rule
			}
			agg.approvers[rule] = true
		case "standing_used":
			if p := personOf(ev); p != "" {
				agg.approvers[p+" (standing)"] = true
			}
		}
		if !b.seen[pair] {
			b.seen[pair] = true
			b.firstAt[pair] = t
		}
	case "approval_recorded":
		p := personOf(ev)
		if p == "" || ev.ID == "" {
			return
		}
		if !before {
			b.addApproval(p)
		}
		if len(b.pending) < reportMaxPending {
			b.pending[ev.ID] = append(b.pending[ev.ID], p)
		}
	case "denied":
		if before {
			return
		}
		if p := personOf(ev); p != "" {
			b.person(p).Denials++
		}
	default:
		if before {
			return
		}
		b.other(ev)
	}
}

func (b *reportBuilder) person(p string) *reportApproverRow {
	r := b.approvers[p]
	if r == nil {
		r = &reportApproverRow{Person: p}
		b.approvers[p] = r
	}
	return r
}

func (b *reportBuilder) addApproval(p string) { b.person(p).Approvals++ }

// reportChangeKinds: the events "Changes worth a look" lists, with the group
// and the words for each.
var reportChangeKinds = map[string][2]string{
	"agent_enrolled":            {"agents", "Agent joined"},
	"agent_suspended":           {"agents", "Agent suspended"},
	"agent_removed":             {"agents", "Agent removed"},
	"pool_created":              {"pools", "Pool created"},
	"pool_revoked":              {"pools", "Pool revoked"},
	"pool_key_rotated":          {"pools", "Pool key rotated"},
	"pool_key_exported":         {"pools", "Pool key exported"},
	"pool_agents_removed":       {"pools", "Pool agents removed"},
	"policy_applied":            {"policy", "Policy changed"},
	"passkey_registered":        {"passkeys", "Passkey registered"},
	"passkey_added":             {"passkeys", "Passkey added"},
	"passkey_removed":           {"passkeys", "Passkey removed"},
	"person_rekeyed":            {"passkeys", "Person re-keyed"},
	"passkey_counter_regressed": {"passkeys", "Passkey counter went back"},
	"passkey_counter_replayed":  {"passkeys", "Passkey counter replayed"},
	"ca_pinned":                 {"keys", "SSH CA pinned"},
	"key_repinned":              {"keys", "Key re-pinned (CA rotation)"},
	"saml_pinned":               {"keys", "SAML key pinned"},
	"key_generated":             {"keys", "Key generated"},
	"site_paused":               {"pause", "Emergency pause"},
	"site_resumed":              {"pause", "Pause lifted"},
}

func (b *reportBuilder) other(ev *AuditEvent) {
	switch ev.Event {
	case "request_refused", AuditEventAgentDecisionRefused, AuditEventCharterRefused, AuditEventWorkerRefused, AuditEventAuthFailed, AuditEventRefusalsCoalesced:
		n := 1
		if ev.Event == AuditEventRefusalsCoalesced {
			n = 0
			if ev.Count != nil {
				n = *ev.Count
			}
		}
		b.refusals[[2]string{codeOf(ev), cmp.Or(ev.Agent, "(unknown)")}] += n
		b.refTotal += n
		return
	}
	kind, ok := reportChangeKinds[ev.Event]
	if !ok {
		return
	}
	b.counts[kind[0]]++
	if len(b.changes) >= reportMaxChanges {
		b.truncated = true
		return
	}
	c := reportChange{
		Time: ev.Time.UTC().Format(time.RFC3339), Category: kind[0], Event: ev.Event, Label: kind[1],
		By: personOf(ev),
	}
	switch ev.Event {
	case "agent_enrolled":
		c.Subject = ev.Agent
		if ev.Via == "pool" || ev.Pool != "" {
			c.Label = "Agent joined a pool"
			c.Detail = "pool " + ev.Pool
		}
	case "agent_suspended", "agent_removed":
		c.Subject = ev.Agent
		if ev.CredentialName != nil && ev.Event == "agent_suspended" {
			c.Detail = *ev.CredentialName
		}
	case "pool_created", "pool_revoked", "pool_key_rotated", "pool_key_exported", "pool_agents_removed":
		c.Subject = ev.Pool
	case "policy_applied":
		c.Subject = ev.Agent
		if ev.CredentialName != nil {
			c.By = *ev.CredentialName
		}
		if ev.OwnerSigned != nil && *ev.OwnerSigned {
			c.OwnerSigned = true
			c.Detail = "an owner signed it"
		}
	case "passkey_registered", "passkey_added", "passkey_removed", "person_rekeyed", "passkey_counter_regressed", "passkey_counter_replayed":
		c.Subject = personOf(ev)
		c.By = ""
		if ev.CredentialName != nil {
			c.Detail = *ev.CredentialName
		}
	case "ca_pinned", "key_repinned", "saml_pinned", "key_generated":
		c.Subject = ev.Kind
		c.Detail = ev.Fingerprint
	case "site_paused", "site_resumed":
		c.Subject = "aja"
		if ev.Reason != nil {
			c.Detail = *ev.Reason
		}
	}
	b.changes = append(b.changes, c)
}

// scanReportLog reads the audit log from r line by line and builds the
// report of the window. Memory does not grow with the size of the log.
func scanReportLog(r io.Reader, from, to time.Time) (*reportBuilder, error) {
	b := newReportBuilder(from, to)
	br := bufio.NewReaderSize(r, 64<<10)
	var long bool
	var acc []byte
	for {
		chunk, err := br.ReadSlice('\n')
		switch {
		case err == nil:
			if long || len(acc)+len(chunk) > reportMaxLine {
				long = false
				acc = acc[:0]
				b.skipped++
				continue
			}
			if len(acc) > 0 {
				acc = append(acc, chunk...)
				b.feed(acc)
				acc = acc[:0]
			} else {
				b.feed(chunk)
			}
		case errors.Is(err, bufio.ErrBufferFull):
			if !long {
				if len(acc)+len(chunk) > reportMaxLine {
					long = true
					acc = acc[:0]
				} else {
					acc = append(acc, chunk...)
				}
			}
		case errors.Is(err, io.EOF):
			// A last line with no newline may be a write in progress: it is
			// not read.
			return b, nil
		default:
			return nil, err
		}
	}
}

// finish turns the builder into the sorted output (without the live state).
func (b *reportBuilder) finish() *reportOut {
	out := &reportOut{
		Granted:   reportGranted{Rows: []reportGrantRow{}},
		Approvers: []reportApproverRow{},
		Refusals:  reportRefusals{Total: b.refTotal, Rows: []reportRefusalRow{}},
		Changes:   reportChanges{Counts: b.counts, Items: b.changes, Truncated: b.truncated},
		FirstTime: []reportFirstTime{},
		Alive:     reportAlive{Grants: []reportAliveGrant{}, Standing: []reportAliveStanding{}, Charters: []reportAliveCharter{}},
		Scan:      reportScan{Lines: b.lines, Skipped: b.skipped},
	}
	if out.Changes.Items == nil {
		out.Changes.Items = []reportChange{}
	}
	for pair, agg := range b.grants {
		row := reportGrantRow{Agent: pair.agent, Kind: pair.kind, Target: pair.target, Count: agg.count, Seconds: agg.seconds, Approvers: sortedKeys(agg.approvers)}
		out.Granted.Rows = append(out.Granted.Rows, row)
		out.Granted.Total += agg.count
		out.Granted.TotalSeconds += agg.seconds
	}
	slices.SortFunc(out.Granted.Rows, func(a, c reportGrantRow) int {
		return cmp.Or(cmp.Compare(c.Count, a.Count), cmp.Compare(c.Seconds, a.Seconds), cmp.Compare(a.Agent, c.Agent), cmp.Compare(a.Target, c.Target))
	})
	for _, r := range b.approvers {
		out.Approvers = append(out.Approvers, *r)
	}
	slices.SortFunc(out.Approvers, func(a, c reportApproverRow) int {
		return cmp.Or(cmp.Compare(c.Approvals+c.Denials, a.Approvals+a.Denials), cmp.Compare(a.Person, c.Person))
	})
	for k, n := range b.refusals {
		if n > 0 {
			out.Refusals.Rows = append(out.Refusals.Rows, reportRefusalRow{Code: k[0], Agent: k[1], Count: n})
		}
	}
	slices.SortFunc(out.Refusals.Rows, func(a, c reportRefusalRow) int {
		return cmp.Or(cmp.Compare(c.Count, a.Count), cmp.Compare(a.Code, c.Code), cmp.Compare(a.Agent, c.Agent))
	})
	for pair, t := range b.firstAt {
		out.FirstTime = append(out.FirstTime, reportFirstTime{Agent: pair.agent, Kind: pair.kind, Target: pair.target, FirstAt: t.UTC().Format(time.RFC3339)})
	}
	slices.SortFunc(out.FirstTime, func(a, c reportFirstTime) int {
		return cmp.Or(cmp.Compare(a.FirstAt, c.FirstAt), cmp.Compare(a.Agent, c.Agent), cmp.Compare(a.Target, c.Target))
	})
	return out
}

// reportLog scans the audit file for the window. The file is read up to the
// size it had when the scan began, so a line that is being written is not
// half read, and the audit lock is not held: aja keeps writing meanwhile.
func (a *Audit) reportLog(from, to time.Time) (*reportBuilder, error) {
	f, err := os.Open(a.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return newReportBuilder(from, to), nil
		}
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	return scanReportLog(io.LimitReader(f, st.Size()), from, to)
}

// The live state.

func reportScopeTarget(kind string, scope json.RawMessage) string {
	if kind == "k8s" {
		var sc struct {
			Cluster   string `json:"cluster"`
			Namespace string `json:"namespace"`
		}
		_ = json.Unmarshal(scope, &sc)
		return sc.Cluster + "/" + sc.Namespace
	}
	var sc struct {
		Host  string `json:"host"`
		Login string `json:"login"`
	}
	_ = json.Unmarshal(scope, &sc)
	return sc.Login + "@" + sc.Host
}

func reportTime(unix int64) string { return time.Unix(unix, 0).UTC().Format(time.RFC3339) }

// reportAliveNow lists what is alive now: grants in use, standing approvals
// and active charters, soonest expiry first.
func (s *Server) reportAliveNow() reportAlive {
	now := s.Now()
	al := reportAlive{Grants: []reportAliveGrant{}, Standing: []reportAliveStanding{}, Charters: []reportAliveCharter{}}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, rec := range s.requests {
		if rec.state != stateApproved || rec.validBefore.IsZero() || !rec.validBefore.After(now) {
			continue
		}
		g := reportAliveGrant{ID: id, Agent: rec.agentName, Approvers: []string{}, ExpiresAt: rec.validBefore.UTC().Format(time.RFC3339)}
		switch {
		case rec.awsGrant != nil:
			g.Kind, g.Target = "aws", rec.awsGrant.Account+"/"+rec.awsGrant.Role
		case rec.k8sGrant != nil:
			g.Kind, g.Target = "k8s", rec.k8sGrant.Cluster+"/"+rec.k8sGrant.Namespace
		default:
			g.Kind, g.Target = "ssh", rec.grant.Login+"@"+rec.grant.Host
		}
		for _, ap := range rec.approvals {
			g.Approvers = append(g.Approvers, ap.Person)
		}
		if len(g.Approvers) == 0 {
			switch {
			case rec.allowRule != "":
				g.Approvers = append(g.Approvers, "rule "+rec.allowRule)
			case rec.decidedBy != nil:
				g.Approvers = append(g.Approvers, *rec.decidedBy)
			}
		}
		slices.Sort(g.Approvers)
		al.Grants = append(al.Grants, g)
	}
	byExpiry := func(a, b, aID, bID string) int { return cmp.Or(cmp.Compare(a, b), cmp.Compare(aID, bID)) }
	slices.SortFunc(al.Grants, func(a, b reportAliveGrant) int { return byExpiry(a.ExpiresAt, b.ExpiresAt, a.ID, b.ID) })
	for _, st := range s.standings {
		if st.ExpiresAt <= now.Unix() {
			continue
		}
		by := ""
		if st.ApprovedBy != nil {
			by = st.ApprovedBy.Person
		}
		al.Standing = append(al.Standing, reportAliveStanding{
			ID: st.ID, Agent: st.Agent, Kind: st.Kind, Target: reportScopeTarget(st.Kind, st.Scope),
			ApprovedBy: by, Uses: st.Uses, ExpiresAt: reportTime(st.ExpiresAt),
		})
	}
	slices.SortFunc(al.Standing, func(a, b reportAliveStanding) int { return byExpiry(a.ExpiresAt, b.ExpiresAt, a.ID, b.ID) })
	for _, c := range s.charters {
		if c.State != charterActive || c.ExpiresAt <= now.Unix() {
			continue
		}
		al.Charters = append(al.Charters, reportAliveCharter{
			ID: c.ID, Supervisor: c.Supervisor, Rules: append([]string{}, c.Rules...), MaxWorkers: c.MaxWorkers,
			Workers: len(c.Workers), ExpiresAt: reportTime(c.ExpiresAt),
		})
	}
	slices.SortFunc(al.Charters, func(a, b reportAliveCharter) int { return byExpiry(a.ExpiresAt, b.ExpiresAt, a.ID, b.ID) })
	return al
}

// buildReport makes the report of [from, to) with the state as it is now.
func (s *Server) buildReport(from, to time.Time) (*reportOut, error) {
	b, err := s.audit.reportLog(from, to)
	if err != nil {
		return nil, err
	}
	out := b.finish()
	out.GeneratedAt = s.Now().UTC().Format(time.RFC3339)
	out.Window = reportWindowOut{
		From: from.UTC().Format(time.RFC3339), To: to.UTC().Format(time.RFC3339),
		Days: int((to.Sub(from) + 12*time.Hour) / (24 * time.Hour)),
	}
	out.Alive = s.reportAliveNow()
	return out, nil
}

// parseReportTime reads a date (YYYY-MM-DD, local) or an RFC 3339 time.
// dateOnly says it was a date.
func parseReportTime(v string, loc *time.Location) (t time.Time, dateOnly bool, err error) {
	if len(v) == 10 {
		t, err = time.ParseInLocation("2006-01-02", v, loc)
		return t, true, err
	}
	t, err = time.Parse(time.RFC3339, v)
	return t, false, err
}

// parseReportWindow reads ?from= and ?to=. Neither: the last 7 days. Only
// from: from until now. Only to: the 7 days before it.
func (s *Server) parseReportWindow(r *http.Request) (from, to time.Time, ok bool) {
	now := s.Now()
	q := r.URL.Query()
	fv, tv := q.Get("from"), q.Get("to")
	to = now
	if tv != "" {
		t, dateOnly, err := parseReportTime(tv, now.Location())
		if err != nil {
			return from, to, false
		}
		if dateOnly {
			t = t.AddDate(0, 0, 1)
		}
		to = t
	}
	from = to.AddDate(0, 0, -reportDefaultDays)
	if fv != "" {
		t, _, err := parseReportTime(fv, now.Location())
		if err != nil {
			return from, to, false
		}
		from = t
	}
	if !from.Before(to) || to.Sub(from) > reportMaxDays*24*time.Hour {
		return from, to, false
	}
	return from, to, true
}

// reportViewer checks the session and the role: owners and admins only.
// On failure the answer is written.
func (s *Server) reportViewer(w http.ResponseWriter, r *http.Request) bool {
	person, ok := s.requireSession(w, r)
	if !ok {
		return false
	}
	s.mu.Lock()
	allowed := s.canManageEnrollmentsLocked(person)
	s.mu.Unlock()
	if !allowed {
		writeError(w, http.StatusForbidden, "not_an_admin")
		return false
	}
	return true
}

// handleReportAPI: GET /api/report?from=&to= (session; owners and admins).
func (s *Server) handleReportAPI(w http.ResponseWriter, r *http.Request) {
	if !s.reportViewer(w, r) {
		return
	}
	from, to, ok := s.parseReportWindow(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "bad_window")
		return
	}
	out, err := s.buildReport(from, to)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// handleReportExport: GET /api/report/export?from=&to=&format=csv|json. The
// same data as the page, as a download.
func (s *Server) handleReportExport(w http.ResponseWriter, r *http.Request) {
	if !s.reportViewer(w, r) {
		return
	}
	from, to, ok := s.parseReportWindow(r)
	format := r.URL.Query().Get("format")
	if !ok || (format != "" && format != "csv" && format != "json") {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	out, err := s.buildReport(from, to)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	name := "aja-report-" + from.Format("2006-01-02") + "-to-" + to.Format("2006-01-02")
	if format == "json" {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.json"`)
		w.WriteHeader(http.StatusOK)
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return
	}
	w.Header().Set("Content-Type", "text/csv")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.csv"`)
	w.WriteHeader(http.StatusOK)
	writeReportCSV(w, out)
}

// reportCSVHeader is the one table all sections go into: the first column
// says which section a row belongs to.
var reportCSVHeader = []string{"section", "time", "agent", "kind", "target", "person", "code", "count", "seconds", "detail"}

func writeReportCSV(w io.Writer, out *reportOut) {
	cw := csv.NewWriter(w)
	row := func(section, tm, agent, kind, target, person, code string, count int, seconds int64, detail string) {
		_ = cw.Write([]string{
			csvSafe(section), csvSafe(tm), csvSafe(agent), csvSafe(kind), csvSafe(target), csvSafe(person), csvSafe(code),
			strconv.Itoa(count), strconv.FormatInt(seconds, 10), csvSafe(detail),
		})
	}
	_ = cw.Write(reportCSVHeader)
	for _, g := range out.Granted.Rows {
		row("granted", "", g.Agent, g.Kind, g.Target, "", "", g.Count, g.Seconds, "approvers: "+strings.Join(g.Approvers, "; "))
	}
	for _, a := range out.Approvers {
		row("approvals", "", "", "", "", a.Person, "", a.Approvals, 0, "")
		row("denials", "", "", "", "", a.Person, "", a.Denials, 0, "")
	}
	for _, g := range out.Alive.Grants {
		row("alive_grant", g.ExpiresAt, g.Agent, g.Kind, g.Target, "", "", 1, 0, "approvers: "+strings.Join(g.Approvers, "; "))
	}
	for _, g := range out.Alive.Standing {
		row("alive_standing", g.ExpiresAt, g.Agent, g.Kind, g.Target, g.ApprovedBy, "", g.Uses, 0, "uses")
	}
	for _, c := range out.Alive.Charters {
		row("alive_charter", c.ExpiresAt, c.Supervisor, "charter", c.ID, "", "", c.Workers, 0, "rules: "+strings.Join(c.Rules, "; "))
	}
	for _, f := range out.Refusals.Rows {
		row("refusals", "", f.Agent, "", "", "", f.Code, f.Count, 0, "")
	}
	for _, c := range out.Changes.Items {
		detail := c.Label
		if c.Detail != "" {
			detail += ": " + c.Detail
		}
		row("change_"+c.Category, c.Time, "", "", c.Subject, c.By, c.Event, 1, 0, detail)
	}
	for _, f := range out.FirstTime {
		row("first_time", f.FirstAt, f.Agent, f.Kind, f.Target, "", "", 1, 0, "")
	}
	cw.Flush()
}

// The page.

// handleReportPage: GET /report. Signed out: /signin?next=/report. A member
// gets 403.
func (s *Server) handleReportPage(w http.ResponseWriter, r *http.Request) {
	name := s.sessionName(r)
	if name == "" {
		http.Redirect(w, r, "/signin?next=/report", http.StatusFound)
		return
	}
	person := s.sessionPerson(r)
	s.mu.Lock()
	allowed := s.canManageEnrollmentsLocked(person)
	s.mu.Unlock()
	data := &pageData{
		Title:         "Report",
		RPID:          s.cfg.RPID,
		CredentialIDs: s.credIDs(),
		SignedIn:      true,
		Name:          name,
		Page:          "report",
		PageScript:    "report.js",
		Meta2Key:      "person",
		Meta2Value:    person,
		PendingCount:  s.pendingCount(),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if !allowed {
		data.Title = "Not allowed"
		data.Page = "notallowed"
		data.PageScript = ""
		w.WriteHeader(http.StatusForbidden)
	}
	s.renderPageTo(w, data, person)
}

// The weekly push.

// reportSlot returns the last Monday at hour:minute (in now's zone) that is
// not after now, and its date as YYYY-MM-DD: the key of the week.
func reportSlot(now time.Time, hour, minute int) (time.Time, string) {
	days := (int(now.Weekday()) + 6) % 7 // days since Monday
	slot := time.Date(now.Year(), now.Month(), now.Day()-days, hour, minute, 0, 0, now.Location())
	if slot.After(now) {
		slot = time.Date(now.Year(), now.Month(), now.Day()-days-7, hour, minute, 0, 0, now.Location())
	}
	return slot, slot.Format("2006-01-02")
}

// sendReportPush is the default sender: one ntfy push each, through the
// outbox.
func (s *Server) sendReportPush(persons []string, title, click, body string) {
	// The Slack channels that take the weekly report get it too.
	s.slack.postPlain("report", title, click, body)
	s.mu.Lock()
	targets := s.ntfyRecipients("weekly_report", persons)
	s.mu.Unlock()
	if len(targets) == 0 {
		return
	}
	go s.ntfyPost(targets, title, click, "default", body)
}

// sweepWeeklyReport sends the weekly push when this week's slot has passed
// and the week has not been sent. The week is written to the state file
// first, so a restart (or a crash) after that never sends it again. The first
// time the push runs it only records the current week: a push switched on
// on Wednesday starts the next Monday.
func (s *Server) sweepWeeklyReport() {
	if !s.cfg.Reports.WeeklyPush {
		return
	}
	hour, minute, ok := s.cfg.Reports.ParseWeeklyAt()
	if !ok {
		return
	}
	now := s.Now()
	slot, week := reportSlot(now, hour, minute)
	s.mu.Lock()
	if s.reportLastWeek >= week {
		s.mu.Unlock()
		return
	}
	first := s.reportLastWeek == ""
	prev := s.reportLastWeek
	s.reportLastWeek = week
	if err := s.writeState(); err != nil {
		s.reportLastWeek = prev
		s.mu.Unlock()
		s.logger().Warn("weekly report: state not written, will retry", "err", err)
		return
	}
	persons := s.ownerPersonsLocked() // the weekly push goes to the owners
	s.mu.Unlock()
	if first {
		return
	}
	// The report covers the 7 days to the slot.
	out, err := s.buildReport(slot.AddDate(0, 0, -7), slot)
	if err != nil {
		s.logger().Warn("weekly report: cannot read the audit log", "err", err)
		return
	}
	s.mu.Lock()
	send := s.reportPush
	s.mu.Unlock()
	if send == nil {
		send = s.sendReportPush
	}
	send(persons, "aja: weekly access report", s.cfg.PublicURL+"/report", reportSummary(out))
}

// reportSummary is the short text of the push.
func reportSummary(out *reportOut) string {
	agents := map[string]bool{}
	for _, g := range out.Granted.Rows {
		agents[g.Agent] = true
	}
	approvals, denials := 0, 0
	for _, a := range out.Approvers {
		approvals += a.Approvals
		denials += a.Denials
	}
	changes := 0
	for _, n := range out.Changes.Counts {
		changes += n
	}
	return fmt.Sprintf("Last 7 days: %d grants to %d agents, %d approvals, %d denials, %d refusals, %d changes, %d new agent-target pairs. Alive now: %d grants, %d standing, %d charters.",
		out.Granted.Total, len(agents), approvals, denials, out.Refusals.Total, changes, len(out.FirstTime),
		len(out.Alive.Grants), len(out.Alive.Standing), len(out.Alive.Charters))
}
