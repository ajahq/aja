// The weekly access report: the counts of each section, the window bounds,
// the reading of the audit log and its memory.

package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	rpFrom = time.Date(2026, 3, 9, 0, 0, 0, 0, time.UTC)
	rpTo   = time.Date(2026, 3, 16, 0, 0, 0, 0, time.UTC)
	rpMid  = time.Date(2026, 3, 12, 10, 0, 0, 0, time.UTC)
)

// rpLine is one audit line: the event with its time first, as aja writes it.
func rpLine(t *testing.T, at time.Time, ev AuditEvent) string {
	t.Helper()
	ev.Time = at
	b, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func rpScan(t *testing.T, from, to time.Time, lines ...string) *reportOut {
	t.Helper()
	b, err := scanReportLog(strings.NewReader(strings.Join(lines, "\n")+"\n"), from, to)
	if err != nil {
		t.Fatal(err)
	}
	return b.finish()
}

func rpSSH(id, agent, host, login string, ttl int, person string) AuditEvent {
	ev := AuditEvent{ID: id, Agent: agent, Kind: "ssh", Host: host, Login: login, TTLSeconds: ttl}
	if person != "" {
		ev.Person = strPtr(person)
	}
	return ev
}

func rpWith(ev AuditEvent, name string) AuditEvent {
	ev.Event = name
	return ev
}

func TestReportGrantedCounts(t *testing.T) {
	t.Parallel()
	ssh := rpSSH("r1", "bot", "web1", "deploy", 600, "alice")
	ssh2 := rpSSH("r2", "bot", "web1", "deploy", 1800, "alice")
	multi := rpSSH("r3", "bot", "web1", "deploy", 600, "carol")
	k8s := AuditEvent{ID: "r4", Agent: "bot", Kind: "k8s", Cluster: "prod", Namespace: "apps", TTLSeconds: 300, Person: strPtr("bob")}
	aws := AuditEvent{ID: "r5", Agent: "robot", Kind: "aws", TTLSeconds: 900, Person: strPtr("bob"),
		AWS: &auditAWS{Account: "1234", Role: "ReadOnly"}}
	auto := AuditEvent{ID: "r6", Agent: "robot", Kind: "ssh", Host: "web2", Login: "deploy", TTLSeconds: 60, Rule: strPtr("read-only")}
	standing := AuditEvent{ID: "st1", Agent: "bot", Kind: "ssh", Host: "web1", Login: "deploy", TTLSeconds: 600, Person: strPtr("dave")}

	out := rpScan(t, rpFrom, rpTo,
		rpLine(t, rpMid, rpWith(ssh, "approved")),
		rpLine(t, rpMid.Add(time.Hour), rpWith(ssh2, "approved")),
		// A request with two approvals: the first is "approval_recorded".
		rpLine(t, rpMid.Add(2*time.Hour), rpWith(multi, "approval_recorded")),
		rpLine(t, rpMid.Add(3*time.Hour), rpWith(rpSSH("r3", "bot", "web1", "deploy", 600, "erin"), "approved")),
		rpLine(t, rpMid.Add(4*time.Hour), rpWith(k8s, "approved")),
		rpLine(t, rpMid.Add(5*time.Hour), rpWith(aws, "approved")),
		rpLine(t, rpMid.Add(6*time.Hour), rpWith(auto, "auto_approved")),
		rpLine(t, rpMid.Add(7*time.Hour), rpWith(standing, "standing_used")),
		// Not grants.
		rpLine(t, rpMid.Add(8*time.Hour), rpWith(ssh, "requested")),
		rpLine(t, rpMid.Add(9*time.Hour), rpWith(ssh, "issued")),
	)
	if out.Granted.Total != 7 {
		t.Errorf("total grants = %d, want 7", out.Granted.Total)
	}
	if want := int64(600 + 1800 + 600 + 300 + 900 + 60 + 600); out.Granted.TotalSeconds != want {
		t.Errorf("total seconds = %d, want %d", out.Granted.TotalSeconds, want)
	}
	rows := map[string]reportGrantRow{}
	for _, r := range out.Granted.Rows {
		rows[r.Agent+"|"+r.Kind+"|"+r.Target] = r
	}
	if len(rows) != 4 {
		t.Fatalf("%d rows, want 4: %+v", len(rows), out.Granted.Rows)
	}
	web := rows["bot|ssh|deploy@web1"]
	if web.Count != 4 || web.Seconds != 600+1800+600+600 {
		t.Errorf("bot ssh row = %+v, want 4 grants and 3600 s", web)
	}
	if got := strings.Join(web.Approvers, ","); got != "alice,carol,dave (standing),erin" {
		t.Errorf("approvers = %q", got)
	}
	if r := rows["bot|k8s|prod/apps"]; r.Count != 1 || r.Seconds != 300 || strings.Join(r.Approvers, ",") != "bob" {
		t.Errorf("k8s row = %+v", r)
	}
	if r := rows["robot|aws|1234/ReadOnly"]; r.Count != 1 || r.Seconds != 900 {
		t.Errorf("aws row = %+v", r)
	}
	if r := rows["robot|ssh|deploy@web2"]; r.Count != 1 || strings.Join(r.Approvers, ",") != "rule read-only" {
		t.Errorf("auto row = %+v", r)
	}
	// Sorted: the row with the most grants is first.
	if out.Granted.Rows[0].Target != "deploy@web1" {
		t.Errorf("first row = %+v, want the one with 4 grants", out.Granted.Rows[0])
	}
}

func TestReportApproversAndDenials(t *testing.T) {
	t.Parallel()
	ev := rpSSH("r1", "bot", "web1", "deploy", 600, "")
	line := func(name, person string, at time.Time) string {
		e := rpWith(ev, name)
		e.Person = strPtr(person)
		return rpLine(t, at, e)
	}
	out := rpScan(t, rpFrom, rpTo,
		line("approval_recorded", "alice", rpMid),
		line("approved", "bob", rpMid.Add(time.Minute)),
		line("approved", "alice", rpMid.Add(2*time.Minute)),
		line("denied", "alice", rpMid.Add(3*time.Minute)),
		line("denied", "carol", rpMid.Add(4*time.Minute)),
		line("approved", "agent:lead", rpMid.Add(5*time.Minute)),
		// Outside the window: not counted.
		line("denied", "carol", rpFrom.Add(-time.Second)),
		line("approved", "carol", rpTo),
	)
	got := map[string][2]int{}
	for _, a := range out.Approvers {
		got[a.Person] = [2]int{a.Approvals, a.Denials}
	}
	want := map[string][2]int{"alice": {2, 1}, "bob": {1, 0}, "carol": {0, 1}, "agent:lead": {1, 0}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("approvers = %v, want %v", got, want)
	}
}

func TestReportWindowBounds(t *testing.T) {
	t.Parallel()
	ev := rpSSH("r", "bot", "web1", "deploy", 100, "alice")
	ref := AuditEvent{Agent: "bot", Error: strPtr("denied_by_policy")}
	out := rpScan(t, rpFrom, rpTo,
		rpLine(t, rpFrom.Add(-time.Nanosecond), rpWith(ev, "approved")),
		rpLine(t, rpFrom, rpWith(ev, "approved")),
		rpLine(t, rpTo.Add(-time.Nanosecond), rpWith(ev, "approved")),
		rpLine(t, rpTo, rpWith(ev, "approved")),
		rpLine(t, rpFrom.Add(-time.Nanosecond), rpWith(ref, "request_refused")),
		rpLine(t, rpFrom, rpWith(ref, "request_refused")),
		rpLine(t, rpTo, rpWith(ref, "request_refused")),
	)
	if out.Granted.Total != 2 {
		t.Errorf("grants = %d, want 2 (from is in the window, to is not)", out.Granted.Total)
	}
	if out.Refusals.Total != 1 {
		t.Errorf("refusals = %d, want 1", out.Refusals.Total)
	}
	if out.Scan.Lines != 7 {
		t.Errorf("lines = %d, want 7", out.Scan.Lines)
	}
}

func TestReportRefusals(t *testing.T) {
	t.Parallel()
	cnt := 5
	out := rpScan(t, rpFrom, rpTo,
		rpLine(t, rpMid, AuditEvent{Event: "request_refused", Agent: "bot", Error: strPtr("denied_by_policy")}),
		rpLine(t, rpMid, AuditEvent{Event: "request_refused", Agent: "bot", Error: strPtr("denied_by_policy")}),
		// A coalesced summary adds the refusals it left out.
		rpLine(t, rpMid, AuditEvent{Event: AuditEventRefusalsCoalesced, Agent: "bot", Error: strPtr("denied_by_policy"), Count: &cnt, Reason: strPtr("request_refused")}),
		rpLine(t, rpMid, AuditEvent{Event: "request_refused", Agent: "robot", Error: strPtr("host_unknown")}),
		rpLine(t, rpMid, AuditEvent{Event: AuditEventAgentDecisionRefused, Agent: "robot", Error: strPtr("not_eligible")}),
		rpLine(t, rpMid, AuditEvent{Event: AuditEventCharterRefused, Agent: "robot", Error: strPtr("too_many")}),
		rpLine(t, rpMid, AuditEvent{Event: AuditEventWorkerRefused, Agent: "robot", Error: strPtr("too_many")}),
		rpLine(t, rpMid, AuditEvent{Event: AuditEventAuthFailed, Error: strPtr("bad_token")}),
	)
	if out.Refusals.Total != 12 {
		t.Errorf("total = %d, want 12", out.Refusals.Total)
	}
	got := map[string]int{}
	for _, r := range out.Refusals.Rows {
		got[r.Code+"|"+r.Agent] = r.Count
	}
	want := map[string]int{
		"denied_by_policy|bot": 7, "host_unknown|robot": 1, "not_eligible|robot": 1,
		"too_many|robot": 2, "bad_token|(unknown)": 1,
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("rows = %v, want %v", got, want)
	}
	if out.Refusals.Rows[0].Count != 7 {
		t.Errorf("rows are not sorted by count: %+v", out.Refusals.Rows)
	}
}

func TestReportChanges(t *testing.T) {
	t.Parallel()
	yes := true
	at := func(i int) time.Time { return rpMid.Add(time.Duration(i) * time.Minute) }
	out := rpScan(t, rpFrom, rpTo,
		rpLine(t, at(0), AuditEvent{Event: "agent_enrolled", Agent: "newbot", Person: strPtr("alice")}),
		rpLine(t, at(1), AuditEvent{Event: "agent_enrolled", Agent: "poolbot", Pool: "ci", Via: "pool"}),
		rpLine(t, at(2), AuditEvent{Event: "pool_created", Pool: "ci", Person: strPtr("alice")}),
		rpLine(t, at(3), AuditEvent{Event: "agent_suspended", Agent: "newbot", Person: strPtr("alice"), CredentialName: strPtr("looks odd")}),
		rpLine(t, at(4), AuditEvent{Event: "agent_removed", Agent: "oldbot", Person: strPtr("alice")}),
		rpLine(t, at(5), AuditEvent{Event: "policy_applied", Agent: "v7", CredentialName: strPtr("alice (rules)"), OwnerSigned: &yes}),
		rpLine(t, at(6), AuditEvent{Event: "policy_applied", Agent: "v8", CredentialName: strPtr("bob (rules)")}),
		rpLine(t, at(7), AuditEvent{Event: "passkey_added", Person: strPtr("alice"), CredentialName: strPtr("phone")}),
		rpLine(t, at(8), AuditEvent{Event: "person_rekeyed", Person: strPtr("bob")}),
		rpLine(t, at(9), AuditEvent{Event: "key_repinned", Kind: "ssh-ca", Fingerprint: "SHA256:abc"}),
		rpLine(t, at(10), AuditEvent{Event: "site_paused", Person: strPtr("alice"), Reason: strPtr("incident")}),
		// Not worth a look.
		rpLine(t, at(11), AuditEvent{Event: "signed_in", Person: strPtr("alice")}),
		// Outside the window.
		rpLine(t, rpFrom.Add(-time.Hour), AuditEvent{Event: "agent_removed", Agent: "ancient"}),
	)
	if len(out.Changes.Items) != 11 {
		t.Fatalf("%d changes, want 11: %+v", len(out.Changes.Items), out.Changes.Items)
	}
	wantCounts := map[string]int{"agents": 4, "pools": 1, "policy": 2, "passkeys": 2, "keys": 1, "pause": 1}
	if fmt.Sprint(out.Changes.Counts) != fmt.Sprint(wantCounts) {
		t.Errorf("counts = %v, want %v", out.Changes.Counts, wantCounts)
	}
	var signed, unsigned int
	for _, c := range out.Changes.Items {
		if c.Category == "policy" {
			if c.OwnerSigned {
				signed++
			} else {
				unsigned++
			}
		}
	}
	if signed != 1 || unsigned != 1 {
		t.Errorf("policy changes: %d owner-signed, %d not, want 1 and 1", signed, unsigned)
	}
	if got := out.Changes.Items[1]; got.Label != "Agent joined a pool" || got.Detail != "pool ci" {
		t.Errorf("pool join = %+v", got)
	}
	if got := out.Changes.Items[3]; got.Detail != "looks odd" || got.Subject != "newbot" {
		t.Errorf("suspension = %+v", got)
	}
	if out.Changes.Truncated {
		t.Error("changes truncated")
	}
}

func TestReportChangesTruncate(t *testing.T) {
	t.Parallel()
	var lines []string
	for i := 0; i < reportMaxChanges+5; i++ {
		lines = append(lines, rpLine(t, rpMid.Add(time.Duration(i)*time.Second), AuditEvent{Event: "passkey_added", Person: strPtr("alice")}))
	}
	out := rpScan(t, rpFrom, rpTo, lines...)
	if len(out.Changes.Items) != reportMaxChanges || !out.Changes.Truncated {
		t.Errorf("items = %d truncated = %v", len(out.Changes.Items), out.Changes.Truncated)
	}
	if out.Changes.Counts["passkeys"] != reportMaxChanges+5 {
		t.Errorf("count = %d, want every change counted", out.Changes.Counts["passkeys"])
	}
}

func TestReportFirstTimePairs(t *testing.T) {
	t.Parallel()
	old := rpSSH("o", "bot", "web1", "deploy", 60, "alice")
	fresh := rpSSH("f", "bot", "web9", "root", 60, "alice")
	otherAgent := rpSSH("g", "robot", "web1", "deploy", 60, "alice")
	out := rpScan(t, rpFrom, rpTo,
		// bot has used web1 before the window.
		rpLine(t, rpFrom.Add(-72*time.Hour), rpWith(old, "approved")),
		rpLine(t, rpMid, rpWith(old, "approved")),
		// A new target for bot, used twice: listed once, with the first time.
		rpLine(t, rpMid.Add(time.Hour), rpWith(fresh, "approved")),
		rpLine(t, rpMid.Add(2*time.Hour), rpWith(fresh, "approved")),
		// The same target, a different agent.
		rpLine(t, rpMid.Add(3*time.Hour), rpWith(otherAgent, "auto_approved")),
	)
	if len(out.FirstTime) != 2 {
		t.Fatalf("first-time pairs = %+v, want 2", out.FirstTime)
	}
	if f := out.FirstTime[0]; f.Agent != "bot" || f.Target != "root@web9" || f.FirstAt != rpMid.Add(time.Hour).Format(time.RFC3339) {
		t.Errorf("first pair = %+v", f)
	}
	if f := out.FirstTime[1]; f.Agent != "robot" || f.Target != "deploy@web1" {
		t.Errorf("second pair = %+v", f)
	}
}

// A grant later than the window never makes a pair "seen": the log after the
// window is not read.
func TestReportIgnoresAfterWindow(t *testing.T) {
	t.Parallel()
	ev := rpSSH("o", "bot", "web1", "deploy", 60, "alice")
	out := rpScan(t, rpFrom, rpTo,
		rpLine(t, rpMid, rpWith(ev, "approved")),
		rpLine(t, rpTo.Add(time.Hour), rpWith(ev, "approved")),
	)
	if len(out.FirstTime) != 1 || out.Granted.Total != 1 {
		t.Errorf("first = %+v total = %d", out.FirstTime, out.Granted.Total)
	}
}

func TestReportScanRobustness(t *testing.T) {
	t.Parallel()
	ev := rpSSH("o", "bot", "web1", "deploy", 60, "alice")
	good := rpLine(t, rpMid, rpWith(ev, "approved"))
	long := `{"time":"` + rpMid.Format(time.RFC3339Nano) + `","event":"approved","command":"` + strings.Repeat("x", reportMaxLine+10) + `"}`
	in := strings.Join([]string{
		"not json at all",
		good,
		"",
		long,
		good,
		// A last line with no newline is a write in progress: not read.
		good[:len(good)-5],
	}, "\n")
	b, err := scanReportLog(strings.NewReader(in), rpFrom, rpTo)
	if err != nil {
		t.Fatal(err)
	}
	out := b.finish()
	if out.Granted.Total != 2 {
		t.Errorf("grants = %d, want 2", out.Granted.Total)
	}
	if out.Scan.Skipped != 2 {
		t.Errorf("skipped = %d, want 2 (junk and the long line)", out.Scan.Skipped)
	}
}

// A line without the time first is still read, by a full decode.
func TestReportLineWithTimeNotFirst(t *testing.T) {
	t.Parallel()
	line := `{"event":"approved","time":"` + rpMid.Format(time.RFC3339Nano) + `","agent":"bot","kind":"ssh","host":"h","login":"l","ttl_seconds":5}`
	out := rpScan(t, rpFrom, rpTo, line)
	if out.Granted.Total != 1 {
		t.Errorf("grants = %d, want 1", out.Granted.Total)
	}
}

func TestReportEmptyShape(t *testing.T) {
	t.Parallel()
	out := rpScan(t, rpFrom, rpTo)
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	// Every list is [] and not null, so a script can loop without a check.
	if bytes.Contains(raw, []byte("null")) {
		t.Errorf("an empty report has a null: %s", raw)
	}
}

func TestReportSlot(t *testing.T) {
	t.Parallel()
	loc := time.FixedZone("x", 3600)
	cases := []struct {
		now  time.Time
		want string
	}{
		{time.Date(2026, 11, 16, 8, 0, 0, 0, loc), "2026-11-16"},  // Monday 08:00
		{time.Date(2026, 11, 16, 7, 59, 0, 0, loc), "2026-11-09"}, // before the slot
		{time.Date(2026, 11, 18, 12, 0, 0, 0, loc), "2026-11-16"}, // Wednesday
		{time.Date(2026, 11, 22, 23, 0, 0, 0, loc), "2026-11-16"}, // Sunday
		{time.Date(2026, 11, 23, 8, 0, 1, 0, loc), "2026-11-23"},
	}
	for _, c := range cases {
		_, got := reportSlot(c.now, 8, 0)
		if got != c.want {
			t.Errorf("reportSlot(%s) = %s, want %s", c.now, got, c.want)
		}
	}
}

// synthLog is a log that is made while it is read: it never exists in
// memory or on disk, so the test can read far more than the heap it allows.
type synthLog struct {
	n, i     int
	base     time.Time
	step     time.Duration
	buf      []byte
	from, to time.Time
	approved int // grants made inside the window
}

func (s *synthLog) Read(p []byte) (int, error) {
	for len(s.buf) < len(p) && s.i < s.n {
		at := s.base.Add(time.Duration(s.i) * s.step)
		event := "requested"
		if s.i%10 == 0 {
			event = "approved"
			if !at.Before(s.from) && at.Before(s.to) {
				s.approved++
			}
		}
		s.buf = append(s.buf, `{"time":"`...)
		s.buf = at.AppendFormat(s.buf, time.RFC3339Nano)
		s.buf = fmt.Appendf(s.buf, `","event":"%s","id":"req_%d","agent":"agent%d","kind":"ssh","host":"host%d","login":"deploy","principal":"deploy@host%d","command":"echo hello from a synthetic log line","ttl_seconds":600,"person":"alice"}`+"\n",
			event, s.i, (s.i/10)%20, (s.i/10)%7, (s.i/10)%7)
		s.i++
	}
	if len(s.buf) == 0 {
		return 0, io.EOF
	}
	n := copy(p, s.buf)
	s.buf = s.buf[n:]
	return n, nil
}

// TestReportLargeLogBoundedMemory reads about 150 MB of audit log and checks
// that the heap does not grow with it. Not parallel: the heap is the whole
// process's, so no other test may run beside it.
func TestReportLargeLogBoundedMemory(t *testing.T) {
	const lines = 650000
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	src := &synthLog{n: lines, base: base, step: 10 * time.Second,
		from: base.Add(20 * 24 * time.Hour), to: base.Add(27 * 24 * time.Hour)}

	old := debug.SetGCPercent(20)
	defer debug.SetGCPercent(old)
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	start := ms.HeapAlloc

	var (
		mu   sync.Mutex
		peak uint64
	)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Millisecond):
			}
			runtime.ReadMemStats(&m)
			mu.Lock()
			if m.HeapAlloc > peak {
				peak = m.HeapAlloc
			}
			mu.Unlock()
		}
	}()
	b, err := scanReportLog(src, src.from, src.to)
	close(stop)
	<-done
	if err != nil {
		t.Fatal(err)
	}
	out := b.finish()

	if out.Scan.Lines != lines {
		t.Errorf("lines = %d, want %d", out.Scan.Lines, lines)
	}
	if src.approved == 0 || out.Granted.Total != src.approved {
		t.Errorf("grants = %d, want %d", out.Granted.Total, src.approved)
	}
	// 20 agents and 7 targets: at most 20 distinct pairs here (agent and
	// target move together), and none of them is new if it was seen before.
	if n := len(out.Granted.Rows); n == 0 || n > 140 {
		t.Errorf("%d rows", n)
	}
	mu.Lock()
	growth := int64(peak) - int64(start)
	mu.Unlock()
	const limit = 48 << 20
	if growth > limit {
		t.Errorf("the heap grew by %d MB reading a log of about 150 MB, want less than %d MB", growth>>20, limit>>20)
	}
	t.Logf("read %d lines, heap growth %d MB", lines, growth>>20)
}
