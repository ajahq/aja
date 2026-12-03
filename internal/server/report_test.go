// The weekly access report over HTTP: who may read it, the window
// parameters, the JSON shape, the downloads, the live state and the weekly
// push.

package server_test

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func reportGet(t *testing.T, h http.Handler, path, cookie string) (int, http.Header, []byte) {
	t.Helper()
	req := httptest.NewRequest("GET", path, nil)
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Result().Header, rec.Body.Bytes()
}

// reportLog writes the events as the whole audit log.
func reportLog(t *testing.T, env *testEnv, evs ...map[string]any) {
	t.Helper()
	var lines []string
	for _, ev := range evs {
		b, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(b))
	}
	writeAuditFile(t, env, lines...)
}

func reportEv(hoursAgo float64, event string, extra map[string]any) map[string]any {
	at := time.Now().UTC().Add(-time.Duration(hoursAgo * float64(time.Hour)))
	ev := map[string]any{"time": at.Format(time.RFC3339Nano), "event": event}
	for k, v := range extra {
		ev[k] = v
	}
	return ev
}

func reportGrantEv(hoursAgo float64, agent, host string, ttl int, person string) map[string]any {
	return reportEv(hoursAgo, "approved", map[string]any{
		"id": "r-" + host, "agent": agent, "kind": "ssh", "host": host, "login": "deploy", "ttl_seconds": ttl, "person": person,
	})
}

// reportOwnerAndMember sets up an owner and a member.
func reportOwnerAndMember(t *testing.T) (*testEnv, http.Handler, string, string) {
	t.Helper()
	env := setupServer(t)
	h := env.srv.Routes()
	_, owner := enrollOwner(t, env, h, "report-owner-cd-")
	_, member := enrollMember(t, env, h, owner, "mia", "report-member-c-")
	return env, h, owner, member
}

func TestReportMembersAndSignedOutAreRefused(t *testing.T) {
	t.Parallel()
	_, h, owner, member := reportOwnerAndMember(t)
	for _, path := range []string{"/api/report", "/api/report/export?format=csv", "/api/report/export?format=json"} {
		if code, _, _ := reportGet(t, h, path, member); code != http.StatusForbidden {
			t.Errorf("member GET %s = %d, want 403", path, code)
		}
		if code, _, _ := reportGet(t, h, path, ""); code != http.StatusUnauthorized {
			t.Errorf("signed-out GET %s = %d, want 401", path, code)
		}
		if code, _, _ := reportGet(t, h, path, owner); code != http.StatusOK {
			t.Errorf("owner GET %s = %d, want 200", path, code)
		}
	}
	// The page: 403 for a member (and no report script), the page for an
	// owner, a redirect to sign in when signed out.
	code, _, body := reportGet(t, h, "/report", member)
	if code != http.StatusForbidden || strings.Contains(string(body), "report.js") || strings.Contains(string(body), "report-body") {
		t.Errorf("member GET /report = %d, want 403 and no report page", code)
	}
	code, _, body = reportGet(t, h, "/report", owner)
	if code != http.StatusOK || !strings.Contains(string(body), "/static/report.js") || !strings.Contains(string(body), `id="report-body"`) {
		t.Errorf("owner GET /report = %d, want the report page", code)
	}
	if !strings.Contains(string(body), `href="/report"`) {
		t.Error("the account menu of an owner has no link to /report")
	}
	code, hdr, _ := reportGet(t, h, "/report", "")
	if code != http.StatusFound || hdr.Get("Location") != "/signin?next=/report" {
		t.Errorf("signed-out GET /report = %d %q, want a redirect to sign in", code, hdr.Get("Location"))
	}
	// A member's page has no menu link.
	code, _, body = reportGet(t, h, "/history", member)
	if code != http.StatusOK || strings.Contains(string(body), `href="/report"`) {
		t.Errorf("a member's menu links to /report (status %d)", code)
	}
}

func TestReportJSONShapeAndCounts(t *testing.T) {
	t.Parallel()
	env, h, owner, _ := reportOwnerAndMember(t)
	reportLog(t, env,
		reportGrantEv(30, "assistant", "web1", 600, "gracie"),
		reportGrantEv(20, "assistant", "web1", 300, "gracie"),
		reportEv(10, "denied", map[string]any{"id": "x", "agent": "worker", "person": "gracie"}),
		reportEv(9, "request_refused", map[string]any{"agent": "worker", "error": "denied_by_policy"}),
		reportEv(8, "agent_removed", map[string]any{"agent": "old", "person": "gracie"}),
	)
	code, hdr, body := reportGet(t, h, "/api/report", owner)
	if code != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "application/json") {
		t.Fatalf("GET /api/report: %d %v %s", code, hdr, body)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"generated_at", "window", "granted", "approvers", "alive", "refusals", "changes", "first_time", "scan"} {
		if _, ok := top[k]; !ok {
			t.Errorf("the report has no %q", k)
		}
	}
	var rep struct {
		Window struct {
			From string `json:"from"`
			To   string `json:"to"`
			Days int    `json:"days"`
		} `json:"window"`
		Granted struct {
			Total        int   `json:"total"`
			TotalSeconds int64 `json:"total_seconds"`
			Rows         []struct {
				Agent     string   `json:"agent"`
				Kind      string   `json:"kind"`
				Target    string   `json:"target"`
				Count     int      `json:"count"`
				Seconds   int64    `json:"seconds"`
				Approvers []string `json:"approvers"`
			} `json:"rows"`
		} `json:"granted"`
		Approvers []struct {
			Person    string `json:"person"`
			Approvals int    `json:"approvals"`
			Denials   int    `json:"denials"`
		} `json:"approvers"`
		Alive struct {
			Grants   []json.RawMessage `json:"grants"`
			Standing []json.RawMessage `json:"standing"`
			Charters []json.RawMessage `json:"charters"`
		} `json:"alive"`
		Refusals struct {
			Total int `json:"total"`
			Rows  []struct {
				Code  string `json:"code"`
				Agent string `json:"agent"`
				Count int    `json:"count"`
			} `json:"rows"`
		} `json:"refusals"`
		Changes struct {
			Counts map[string]int `json:"counts"`
			Items  []struct {
				Category string `json:"category"`
				Label    string `json:"label"`
				Subject  string `json:"subject"`
			} `json:"items"`
		} `json:"changes"`
		FirstTime []struct {
			Agent  string `json:"agent"`
			Target string `json:"target"`
		} `json:"first_time"`
	}
	if err := json.Unmarshal(body, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Window.Days != 7 {
		t.Errorf("default window = %d days, want 7", rep.Window.Days)
	}
	if rep.Granted.Total != 2 || rep.Granted.TotalSeconds != 900 || len(rep.Granted.Rows) != 1 {
		t.Fatalf("granted = %+v", rep.Granted)
	}
	if r := rep.Granted.Rows[0]; r.Agent != "assistant" || r.Kind != "ssh" || r.Target != "deploy@web1" || r.Count != 2 || strings.Join(r.Approvers, ",") != "gracie" {
		t.Errorf("row = %+v", r)
	}
	if len(rep.Approvers) != 1 || rep.Approvers[0].Person != "gracie" || rep.Approvers[0].Approvals != 2 || rep.Approvers[0].Denials != 1 {
		t.Errorf("approvers = %+v", rep.Approvers)
	}
	if rep.Refusals.Total != 1 || len(rep.Refusals.Rows) != 1 || rep.Refusals.Rows[0].Code != "denied_by_policy" {
		t.Errorf("refusals = %+v", rep.Refusals)
	}
	if rep.Changes.Counts["agents"] != 1 || len(rep.Changes.Items) != 1 || rep.Changes.Items[0].Subject != "old" {
		t.Errorf("changes = %+v", rep.Changes)
	}
	if len(rep.FirstTime) != 1 || rep.FirstTime[0].Agent != "assistant" {
		t.Errorf("first_time = %+v", rep.FirstTime)
	}
	if rep.Alive.Grants == nil || rep.Alive.Standing == nil || rep.Alive.Charters == nil {
		t.Error("the alive lists are null, want []")
	}
}

func TestReportWindowParameters(t *testing.T) {
	t.Parallel()
	env, h, owner, _ := reportOwnerAndMember(t)
	reportLog(t, env,
		reportGrantEv(24*40, "assistant", "old40", 60, "gracie"), // 40 days ago
		reportGrantEv(24*20, "assistant", "old20", 60, "gracie"), // 20 days ago
		reportGrantEv(24*3, "assistant", "new3", 60, "gracie"),   // 3 days ago
		reportGrantEv(1, "assistant", "new1", 60, "gracie"),      // an hour ago
	)
	targets := func(path string) []string {
		t.Helper()
		code, _, body := reportGet(t, h, path, owner)
		if code != 200 {
			t.Fatalf("GET %s = %d %s", path, code, body)
		}
		var rep struct {
			Granted struct {
				Rows []struct {
					Target string `json:"target"`
				} `json:"rows"`
			} `json:"granted"`
		}
		if err := json.Unmarshal(body, &rep); err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range rep.Granted.Rows {
			out = append(out, strings.TrimPrefix(r.Target, "deploy@"))
		}
		return out
	}
	has := func(got []string, want ...string) bool {
		if len(got) != len(want) {
			return false
		}
		set := map[string]bool{}
		for _, g := range got {
			set[g] = true
		}
		for _, w := range want {
			if !set[w] {
				return false
			}
		}
		return true
	}
	now := time.Now()
	day := func(d time.Time) string { return d.Format("2006-01-02") }
	if got := targets("/api/report"); !has(got, "new3", "new1") {
		t.Errorf("default window = %v, want the last 7 days", got)
	}
	from30 := now.AddDate(0, 0, -30).UTC().Format(time.RFC3339)
	if got := targets("/api/report?from=" + from30); !has(got, "old20", "new3", "new1") {
		t.Errorf("30 days = %v", got)
	}
	// Dates: both days are whole, so the last day is in the window.
	from, to := now.AddDate(0, 0, -21), now.AddDate(0, 0, -19)
	if got := targets("/api/report?from=" + day(from) + "&to=" + day(to)); !has(got, "old20") {
		t.Errorf("date range = %v, want only old20", got)
	}
	// Today as the last day: the grant of an hour ago is in the window.
	if got := targets("/api/report?from=" + day(now.AddDate(0, 0, -1)) + "&to=" + day(now)); !has(got, "new1") {
		t.Errorf("up to today = %v, want new1", got)
	}
	// Only to: the 7 days before it.
	if got := targets("/api/report?to=" + day(now.AddDate(0, 0, -19))); !has(got, "old20") {
		t.Errorf("only to = %v, want old20", got)
	}
	for _, bad := range []string{
		"?from=yesterday", "?to=2026-13-40", "?from=2026-03-02&to=2026-03-01",
		"?from=2024-01-01&to=2026-01-01", "?from=" + from30 + "&to=" + from30,
	} {
		if code, _, _ := reportGet(t, h, "/api/report"+bad, owner); code != http.StatusBadRequest {
			t.Errorf("GET /api/report%s = %d, want 400", bad, code)
		}
	}
}

func TestReportExports(t *testing.T) {
	t.Parallel()
	env, h, owner, _ := reportOwnerAndMember(t)
	reportLog(t, env,
		reportGrantEv(5, "=cmd", "web1", 600, "gracie"),
		reportEv(4, "request_refused", map[string]any{"agent": "worker", "error": "denied_by_policy"}),
		reportEv(3, "policy_applied", map[string]any{"agent": "v3", "credential_name": "gracie (rules)", "owner_signed": true}),
	)
	code, hdr, body := reportGet(t, h, "/api/report/export?format=csv", owner)
	if code != 200 || hdr.Get("Content-Type") != "text/csv" || !strings.Contains(hdr.Get("Content-Disposition"), "attachment") || !strings.Contains(hdr.Get("Content-Disposition"), ".csv") {
		t.Fatalf("csv: %d %v", code, hdr)
	}
	rows, err := csv.NewReader(strings.NewReader(string(body))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(rows[0], ",") != "section,time,agent,kind,target,person,code,count,seconds,detail" {
		t.Errorf("csv header = %v", rows[0])
	}
	sections := map[string]int{}
	for _, r := range rows[1:] {
		sections[r[0]]++
		if r[0] == "granted" && (r[2] != "'=cmd" || r[7] != "1" || r[8] != "600") {
			t.Errorf("granted row = %v: want the agent name made safe for a spreadsheet, 1 grant, 600 s", r)
		}
	}
	for _, s := range []string{"granted", "approvals", "denials", "refusals", "change_policy", "first_time"} {
		if sections[s] == 0 {
			t.Errorf("csv has no %q row: %v", s, sections)
		}
	}
	code, hdr, body = reportGet(t, h, "/api/report/export?format=json", owner)
	if code != 200 || hdr.Get("Content-Type") != "application/json" || !strings.Contains(hdr.Get("Content-Disposition"), ".json") {
		t.Fatalf("json: %d %v", code, hdr)
	}
	var rep map[string]any
	if err := json.Unmarshal(body, &rep); err != nil || rep["granted"] == nil {
		t.Errorf("json export: %v %s", err, body)
	}
	// The default is CSV; an unknown format is refused.
	if code, hdr, _ := reportGet(t, h, "/api/report/export", owner); code != 200 || hdr.Get("Content-Type") != "text/csv" {
		t.Errorf("default export = %d %v", code, hdr.Get("Content-Type"))
	}
	if code, _, _ := reportGet(t, h, "/api/report/export?format=xml", owner); code != 400 {
		t.Errorf("format=xml = %d, want 400", code)
	}
}

// TestReportAliveFromRealGrant: a real approved request is in the report as a
// grant and as alive, with its expiry; the standing approval is alive too.
func TestReportAliveFromRealGrant(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	reg := registerSoftPasskey(t, env, h, "report-alive-cd-")
	grantBytes, _ := getGrant(t, env, h, id)
	if code, out := postAssertion(t, env, h, id, "/approve", buildAssertion(t, reg, reg.credID, grantBytes)); code != 200 {
		t.Fatalf("approve: %d %v", code, out)
	}
	cookie := signinSoftPasskey(t, env, h, reg)
	code, _, body := reportGet(t, h, "/api/report", cookie)
	if code != 200 {
		t.Fatalf("report: %d %s", code, body)
	}
	var rep struct {
		Granted struct {
			Total int `json:"total"`
			Rows  []struct {
				Agent   string `json:"agent"`
				Target  string `json:"target"`
				Seconds int64  `json:"seconds"`
			} `json:"rows"`
		} `json:"granted"`
		Alive struct {
			Grants []struct {
				ID        string   `json:"id"`
				Agent     string   `json:"agent"`
				Target    string   `json:"target"`
				Approvers []string `json:"approvers"`
				ExpiresAt string   `json:"expires_at"`
			} `json:"grants"`
		} `json:"alive"`
	}
	if err := json.Unmarshal(body, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Granted.Total != 1 || rep.Granted.Rows[0].Agent != "assistant" || rep.Granted.Rows[0].Target != "deploy@web1" || rep.Granted.Rows[0].Seconds != 600 {
		t.Errorf("granted = %+v", rep.Granted)
	}
	if len(rep.Alive.Grants) != 1 {
		t.Fatalf("alive grants = %+v", rep.Alive.Grants)
	}
	g := rep.Alive.Grants[0]
	exp, err := time.Parse(time.RFC3339, g.ExpiresAt)
	if g.ID != id || g.Agent != "assistant" || g.Target != "deploy@web1" || len(g.Approvers) != 1 || err != nil || !exp.After(time.Now()) {
		t.Errorf("alive grant = %+v", g)
	}
}

// The weekly push.

type pushRecorder struct {
	mu    sync.Mutex
	calls []string
}

func (p *pushRecorder) send(persons []string, title, click, body string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, title+"|"+click+"|"+body)
}

func (p *pushRecorder) n() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.calls)
}

func reportPushEnv(t *testing.T, dir string, on bool, at string) *testEnv {
	t.Helper()
	return setupServerInDir(t, dir, func(cfg map[string]any) {
		r := map[string]any{"weekly_push": on}
		if at != "" {
			r["weekly_at"] = at
		}
		cfg["reports"] = r
	})
}

func TestReportWeeklyPushOncePerWeekAcrossRestart(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	loc := time.Local
	at := func(day, hour, min int) time.Time { return time.Date(2026, 11, day, hour, min, 0, 0, loc) }
	// 2026-11-16 is a Monday.
	start := func() (*testEnv, *pushRecorder) {
		env := reportPushEnv(t, dir, true, "")
		rec := &pushRecorder{}
		env.srv.SetReportPushForTest(rec.send)
		return env, rec
	}
	env, rec := start()
	tick := func(env *testEnv, now time.Time) {
		env.srv.SetNow(func() time.Time { return now })
		env.srv.SweepWeeklyReportForTest()
	}
	// Switched on during the week of Monday 9 November: nothing is sent, the
	// week is only recorded, so the first push is on the next Monday.
	tick(env, at(11, 12, 0))
	if rec.n() != 0 || env.srv.ReportLastWeekForTest() != "2026-11-09" {
		t.Fatalf("first run: %d sent, week %q", rec.n(), env.srv.ReportLastWeekForTest())
	}
	// Monday 16 November, before 08:00: not yet.
	tick(env, at(16, 7, 59))
	if rec.n() != 0 {
		t.Fatalf("before 08:00: %d sent", rec.n())
	}
	// At 08:00 it is sent once, with a link to the report.
	tick(env, at(16, 8, 0))
	if rec.n() != 1 {
		t.Fatalf("at 08:00: %d sent, want 1", rec.n())
	}
	if c := rec.calls[0]; !strings.Contains(c, "/report|") || !strings.Contains(c, "Last 7 days:") {
		t.Errorf("push = %q, want a link to /report and a summary", c)
	}
	tick(env, at(16, 8, 1))
	tick(env, at(18, 12, 0))
	if rec.n() != 1 {
		t.Fatalf("later the same week: %d sent, want still 1", rec.n())
	}
	// A restart in the same week sends nothing.
	env.srv.Stop()
	env2, rec2 := start()
	if env2.srv.ReportLastWeekForTest() != "2026-11-16" {
		t.Fatalf("the week was not kept over a restart: %q", env2.srv.ReportLastWeekForTest())
	}
	tick(env2, at(16, 9, 0))
	tick(env2, at(20, 9, 0))
	if rec2.n() != 0 {
		t.Fatalf("after a restart in the same week: %d sent, want 0", rec2.n())
	}
	// The next Monday it is sent again, once.
	tick(env2, at(23, 8, 30))
	tick(env2, at(23, 8, 31))
	if rec2.n() != 1 {
		t.Fatalf("next Monday: %d sent, want 1", rec2.n())
	}
	tick(env2, at(26, 10, 0))
	if rec2.n() != 1 {
		t.Fatalf("Thursday of a week already sent: %d, want 1", rec2.n())
	}
	// A server that was down on Monday 30 November sends on Wednesday, once.
	tick(env2, at(32, 10, 0))
	tick(env2, at(33, 10, 0))
	if rec2.n() != 2 {
		t.Fatalf("a late send in a week that had none: %d, want 2", rec2.n())
	}
}

func TestReportWeeklyPushOffAndAtSetting(t *testing.T) {
	t.Parallel()
	loc := time.Local
	// Off by default: nothing is sent and nothing is recorded.
	env := setupServer(t)
	rec := &pushRecorder{}
	env.srv.SetReportPushForTest(rec.send)
	env.srv.SetNow(func() time.Time { return time.Date(2026, 11, 16, 9, 0, 0, 0, loc) })
	env.srv.SweepWeeklyReportForTest()
	if rec.n() != 0 || env.srv.ReportLastWeekForTest() != "" {
		t.Errorf("push off: %d sent, week %q", rec.n(), env.srv.ReportLastWeekForTest())
	}
	// reports.weekly_at moves the time of day.
	env2 := reportPushEnv(t, t.TempDir(), true, "18:30")
	rec2 := &pushRecorder{}
	env2.srv.SetReportPushForTest(rec2.send)
	run := func(day, hour, min int) {
		env2.srv.SetNow(func() time.Time { return time.Date(2026, 11, day, hour, min, 0, 0, loc) })
		env2.srv.SweepWeeklyReportForTest()
	}
	run(11, 12, 0) // records the week
	run(16, 18, 29)
	run(16, 18, 30)
	if rec2.n() != 1 {
		t.Errorf("weekly_at 18:30: %d sent, want 1 at 18:30 and none at 18:29", rec2.n())
	}
}

// TestPolicyAppliedAuditSaysWhenAnOwnerSigned: the report marks the policy
// changes an owner signed, so the audit event of a change says so, and the
// event of a change that no owner signed does not.
func TestPolicyAppliedAuditSaysWhenAnOwnerSigned(t *testing.T) {
	t.Parallel()
	weak := blPolicy(`"mallory"`, blWebRule(`"web1", "web2"`, `"devs"`, 1, ""))
	strong := blPolicy(`"mallory"`, blWebRule(`"web1", "web2"`, `"sec"`, 2, ""))
	e := blSetupWithPolicy(t, weak)
	h := e.env.srv.Routes()
	alice := e.blCookie(t, h, "alice")

	id := e.blPropose(t, h, alice, strong, "strengthen the rule")
	code, out := e.blApprove(t, h, id, "gracie") // gracie is an owner
	blExpectApplied(t, code, out, "the owner's signature")
	id = e.blPropose(t, h, alice, blPolicy(`"mallory"`), "delete the rule")
	code, out = e.blApprove(t, h, id, "bob") // bob is not
	blExpectApplied(t, code, out, "the deletion")

	applied := map[string]map[string]any{}
	for _, ev := range readAuditEvents(t, e.env) {
		if ev["event"] == "policy_applied" {
			applied[ev["agent"].(string)] = ev
		}
	}
	if applied["v2"]["owner_signed"] != true {
		t.Errorf("the change an owner signed: owner_signed = %v, want true", applied["v2"]["owner_signed"])
	}
	if _, has := applied["v3"]["owner_signed"]; has {
		t.Errorf("the change no owner signed has owner_signed = %v", applied["v3"]["owner_signed"])
	}
	// And the report lists the first one as owner-signed.
	cookie := e.blCookie(t, h, "gracie")
	code, _, body := reportGet(t, h, "/api/report", cookie)
	if code != 200 {
		t.Fatalf("report: %d %s", code, body)
	}
	var rep struct {
		Changes struct {
			Items []struct {
				Category    string `json:"category"`
				Subject     string `json:"subject"`
				OwnerSigned bool   `json:"owner_signed"`
			} `json:"items"`
		} `json:"changes"`
	}
	if err := json.Unmarshal(body, &rep); err != nil {
		t.Fatal(err)
	}
	signed := map[string]bool{}
	for _, c := range rep.Changes.Items {
		if c.Category == "policy" {
			signed[c.Subject] = c.OwnerSigned
		}
	}
	if !signed["v2"] || signed["v3"] {
		t.Errorf("report policy changes = %v, want v2 owner-signed and v3 not", signed)
	}
}
