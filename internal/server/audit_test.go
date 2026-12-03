package server_test

import (
	_ "embed"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// auditEvent is the subset of server.AuditEvent used by these tests.
type auditEvent struct {
	Time    string  `json:"time"`
	Event   string  `json:"event"`
	ID      string  `json:"id"`
	Agent   string  `json:"agent"`
	Kind    string  `json:"kind"`
	Cluster string  `json:"cluster"`
	Host    string  `json:"host"`
	Login   string  `json:"login"`
	Command string  `json:"command"`
	Person  *string `json:"person"`
	Error   *string `json:"error"`
	Seq     int     `json:"seq"`
}

// writeAuditFile rewrites the audit file of env's server with exactly the
// given lines (already-JSON-encoded event lines), truncating any events
// written earlier (e.g. passkey_registered or signed_in from the test
// setup's registration and sign-in). It uses os.WriteFile directly (the
// server's Audit.Append keeps its own path handle open, so rewriting
// through a fresh handle would not be visible to the server).
func writeAuditFile(t *testing.T, env *testEnv, lines ...string) {
	t.Helper()
	var buf strings.Builder
	for _, l := range lines {
		buf.WriteString(l)
		buf.WriteString("\n")
	}
	if err := os.WriteFile(env.auditFile, []byte(buf.String()), 0600); err != nil {
		t.Fatal(err)
	}
}

// auditGet performs GET path with the given session cookie and returns the
// status code and body bytes.
func auditGet(t *testing.T, env *testEnv, h http.Handler, path, session string) (int, []byte) {
	t.Helper()
	req := httptest.NewRequest("GET", path, nil)
	if session != "" {
		req.AddCookie(&http.Cookie{Name: "aja_session", Value: session})
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

// auditEnv sets up a server with a signed-in session and a small audit file:
// seq 0: approved, agent assistant, host web1, person gracie, command "echo HELLO"
// seq 1: denied,   agent worker,   host web1, person sara,   command "echo Goodbye"
// seq 2: submitted, agent assistant, host web2 (no person)
func auditEnv(t *testing.T) (*testEnv, string, http.Handler) {
	t.Helper()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "audit-test-cred-")
	session := signinSoftPasskey(t, env, h, reg)

	writeAuditFile(t, env,
		`{"time":"2026-01-01T10:00:00Z","event":"approved","id":"r1","agent":"assistant","host":"web1","login":"deploy","command":"echo HELLO","person":"gracie"}`,
		`{"time":"2026-01-02T11:00:00Z","event":"denied","id":"r2","agent":"worker","host":"web1","login":"deploy","command":"echo Goodbye","person":"sara"}`,
		`{"time":"2026-01-03T12:00:00Z","event":"submitted","id":"r3","agent":"assistant","kind":"ssh","cluster":"c1","host":"web2","login":"deploy","command":"true"}`,
	)
	return env, session, h
}

// decodeEvents decodes a GET /api/audit response.
func decodeAuditResp(t *testing.T, b []byte) ([]auditEvent, int, int) {
	t.Helper()
	var resp struct {
		Events     []auditEvent `json:"events"`
		NextBefore *int         `json:"next_before"`
		Skipped    int          `json:"skipped"`
	}
	if err := json.Unmarshal(b, &resp); err != nil {
		t.Fatalf("bad audit JSON: %v: %s", err, b)
	}
	nb := -1
	if resp.NextBefore != nil {
		nb = *resp.NextBefore
	}
	return resp.Events, nb, resp.Skipped
}

func TestAuditAPI_401WithoutSession(t *testing.T) {
	t.Parallel()
	env, _, h := auditEnv(t)
	if code, body := auditGet(t, env, h, "/api/audit", ""); code != 401 {
		t.Fatalf("GET /api/audit: status %d, want 401 (%s)", code, body)
	}
	if code, body := auditGet(t, env, h, "/api/audit/export", ""); code != 401 {
		t.Fatalf("GET /api/audit/export: status %d, want 401 (%s)", code, body)
	}
}

func TestAuditAPI_Filters(t *testing.T) {
	t.Parallel()
	env, session, h := auditEnv(t)

	cases := []struct {
		name string
		qs   string
		want []int // expected seqs, newest first
	}{
		{"event", "?event=approved", []int{0}},
		{"event_multi", "?event=approved&event=denied", []int{1, 0}},
		{"agent", "?agent=worker", []int{1}},
		{"person", "?person=gracie", []int{0}},
		{"kind", "?kind=ssh", []int{2}},
		{"cluster", "?cluster=c1", []int{2}},
		{"id", "?id=r2", []int{1}},
		{"since", "?since=2026-01-02T00:00:00Z", []int{2, 1}},
		{"until", "?until=2026-01-02T11:00:00Z", []int{1, 0}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, body := auditGet(t, env, h, "/api/audit"+tc.qs, session)
			if code != 200 {
				t.Fatalf("status %d: %s", code, body)
			}
			evs, _, _ := decodeAuditResp(t, body)
			var got []int
			for _, e := range evs {
				got = append(got, e.Seq)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("seqs %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("seqs %v, want %v", got, tc.want)
				}
			}
		})
	}
}

func TestAuditAPI_QueryCaseInsensitive(t *testing.T) {
	t.Parallel()
	env, session, h := auditEnv(t)
	for _, q := range []string{"?q=hello", "?q=HELLO", "?q=hElLo"} {
		code, body := auditGet(t, env, h, "/api/audit"+q, session)
		if code != 200 {
			t.Fatalf("%s: status %d: %s", q, code, body)
		}
		evs, _, _ := decodeAuditResp(t, body)
		if len(evs) != 1 || evs[0].Seq != 0 {
			t.Fatalf("%s: got seqs %v, want [0]", q, seqs(evs))
		}
	}
}

func seqs(evs []auditEvent) []int {
	out := make([]int, len(evs))
	for i, e := range evs {
		out[i] = e.Seq
	}
	return out
}

func TestAuditAPI_NewestFirstAndLimitClamp(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, nil)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "limit-cred_-")
	session := signinSoftPasskey(t, env, h, reg)

	var lines []string
	for i := 0; i < 7; i++ {
		lines = append(lines, `{"time":"2026-01-01T00:00:0`+string(rune('0'+i%10))+`Z","event":"submitted","id":"n`+string(rune('0'+i))+`","agent":"a"}`)
	}
	writeAuditFile(t, env, lines...)

	// Default limit 100: all 7, newest first.
	code, body := auditGet(t, env, h, "/api/audit", session)
	if code != 200 {
		t.Fatalf("status %d: %s", code, body)
	}
	evs, nb, _ := decodeAuditResp(t, body)
	if len(evs) != 7 {
		t.Fatalf("got %d events, want 7", len(evs))
	}
	for i, e := range evs {
		if e.Seq != 6-i {
			t.Fatalf("event %d has seq %d, want %d", i, e.Seq, 6-i)
		}
	}
	if nb != -1 {
		t.Fatalf("next_before %d, want null", nb)
	}

	// limit=2: newest 2.
	code, body = auditGet(t, env, h, "/api/audit?limit=2", session)
	if code != 200 {
		t.Fatalf("status %d: %s", code, body)
	}
	evs, nb, _ = decodeAuditResp(t, body)
	if len(evs) != 2 || evs[0].Seq != 6 || evs[1].Seq != 5 {
		t.Fatalf("seqs %v, want [6 5]", seqs(evs))
	}
	if nb != 5 {
		t.Fatalf("next_before %d, want 5", nb)
	}

	// limit=10000 is clamped to 500: all 7 events, no paging.
	code, body = auditGet(t, env, h, "/api/audit?limit=10000", session)
	if code != 200 {
		t.Fatalf("status %d: %s", code, body)
	}
	evs, nb, _ = decodeAuditResp(t, body)
	if len(evs) != 7 || nb != -1 {
		t.Fatalf("limit clamped: got %d events, next_before %d", len(evs), nb)
	}

	// Malformed limit is a 400.
	if code, _ = auditGet(t, env, h, "/api/audit?limit=abc", session); code != 400 {
		t.Fatalf("limit=abc: status %d, want 400", code)
	}
}

func TestAuditAPI_PagingThreePages(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, nil)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "page-cred-_-")
	session := signinSoftPasskey(t, env, h, reg)

	var lines []string
	for i := 0; i < 7; i++ {
		lines = append(lines, `{"time":"2026-01-01T00:00:0`+string(rune('0'+i))+`Z","event":"submitted","id":"p`+string(rune('0'+i))+`","agent":"a"}`)
	}
	writeAuditFile(t, env, lines...)

	// Page 1: limit=3 -> seqs 6,5,4, next_before=4.
	code, body := auditGet(t, env, h, "/api/audit?limit=3", session)
	if code != 200 {
		t.Fatalf("page1: status %d: %s", code, body)
	}
	p1, nb1, _ := decodeAuditResp(t, body)
	if got := seqs(p1); len(got) != 3 || got[0] != 6 || got[1] != 5 || got[2] != 4 {
		t.Fatalf("page1 seqs %v, want [6 5 4]", got)
	}
	if nb1 != 4 {
		t.Fatalf("page1 next_before %d, want 4", nb1)
	}

	// Page 2: before=4 -> seqs 3,2,1, next_before=1.
	code, body = auditGet(t, env, h, "/api/audit?limit=3&before=4", session)
	if code != 200 {
		t.Fatalf("page2: status %d: %s", code, body)
	}
	p2, nb2, _ := decodeAuditResp(t, body)
	if got := seqs(p2); len(got) != 3 || got[0] != 3 || got[1] != 2 || got[2] != 1 {
		t.Fatalf("page2 seqs %v, want [3 2 1]", got)
	}
	if nb2 != 1 {
		t.Fatalf("page2 next_before %d, want 1", nb2)
	}

	// Page 3: before=1 -> seq 0, next_before null.
	code, body = auditGet(t, env, h, "/api/audit?limit=3&before=1", session)
	if code != 200 {
		t.Fatalf("page3: status %d: %s", code, body)
	}
	p3, nb3, _ := decodeAuditResp(t, body)
	if got := seqs(p3); len(got) != 1 || got[0] != 0 {
		t.Fatalf("page3 seqs %v, want [0]", got)
	}
	if nb3 != -1 {
		t.Fatalf("page3 next_before %d, want null", nb3)
	}
}

func TestAuditAPI_CorruptLineSkippedAndCounted(t *testing.T) {
	t.Parallel()
	env, session, h := auditEnv(t)
	// Rewrite the audit file so it contains exactly the three setup events
	// followed by the two corrupt lines. The truncate-and-rewrite of
	// writeAuditFile replaces the passkey_registered/signed_in events from
	// the test setup, so the file holds exactly these five lines and the
	// three valid events keep their original seqs 0, 1 and 2 (the corrupt
	// lines are skipped and do not shift the seqs of later events — there
	// are none here).
	writeAuditFile(t, env,
		`{"time":"2026-01-01T10:00:00Z","event":"approved","id":"r1","agent":"assistant","host":"web1","login":"deploy","command":"echo HELLO","person":"gracie"}`,
		`{"time":"2026-01-02T11:00:00Z","event":"denied","id":"r2","agent":"worker","host":"web1","login":"deploy","command":"echo Goodbye","person":"sara"}`,
		`{"time":"2026-01-03T12:00:00Z","event":"submitted","id":"r3","agent":"assistant","kind":"ssh","cluster":"c1","host":"web2","login":"deploy","command":"true"}`,
		`this is not json`,
		`{also: broken`,
	)
	code, body := auditGet(t, env, h, "/api/audit", session)
	if code != 200 {
		t.Fatalf("status %d: %s", code, body)
	}
	evs, _, skipped := decodeAuditResp(t, body)
	if skipped != 2 {
		t.Fatalf("skipped %d, want 2", skipped)
	}
	// The 3 original events are still returned with their original seqs.
	if got := seqs(evs); len(got) != 3 || got[0] != 2 || got[1] != 1 || got[2] != 0 {
		t.Fatalf("seqs %v, want [2 1 0]", got)
	}
}

func TestAuditAPI_ExportJSONL(t *testing.T) {
	t.Parallel()
	env, session, h := auditEnv(t)
	code, body := auditGet(t, env, h, "/api/audit/export", session)
	if code != 200 {
		t.Fatalf("status %d: %s", code, body)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/audit/export", nil)
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: session})
	h.ServeHTTP(rec, req)
	if ct := rec.Header().Get("Content-Type"); ct != "application/x-ndjson" {
		t.Fatalf("Content-Type %q, want application/x-ndjson", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); cd != `attachment; filename="aja-audit.jsonl"` {
		t.Fatalf("Content-Disposition %q", cd)
	}
	lines := strings.Split(strings.TrimSpace(string(body)), "\n")
	if len(lines) != 3 {
		t.Fatalf("got %d lines, want 3", len(lines))
	}
	// Oldest first.
	var ev struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &ev); err != nil {
		t.Fatalf("bad jsonl line: %v", err)
	}
	if ev.ID != "r1" {
		t.Fatalf("first line id %q, want r1 (oldest first)", ev.ID)
	}
}

func TestAuditAPI_ExportCSV(t *testing.T) {
	t.Parallel()
	_, session, h := auditEnv(t)
	req := httptest.NewRequest("GET", "/api/audit/export?format=csv", nil)
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: session})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/csv" {
		t.Fatalf("Content-Type %q, want text/csv", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); cd != `attachment; filename="aja-audit.csv"` {
		t.Fatalf("Content-Disposition %q", cd)
	}
	r := csv.NewReader(strings.NewReader(rec.Body.String()))
	recs, err := r.ReadAll()
	if err != nil {
		t.Fatalf("csv: %v", err)
	}
	wantHeader := []string{"time", "event", "id", "agent", "kind", "cluster", "namespace", "host", "login", "command", "ttl_seconds", "person", "error"}
	if len(recs) != 4 {
		t.Fatalf("got %d rows, want 4 (header + 3)", len(recs))
	}
	for i, c := range wantHeader {
		if recs[0][i] != c {
			t.Fatalf("header col %d %q, want %q", i, recs[0][i], c)
		}
	}
	// First data row = seq 0 (approved, gracie, no error).
	row := recs[1]
	if row[0] != "2026-01-01T10:00:00Z" || row[1] != "approved" || row[2] != "r1" ||
		row[3] != "assistant" || row[4] != "" || row[5] != "" || row[6] != "" ||
		row[7] != "web1" || row[8] != "deploy" || row[9] != "echo HELLO" ||
		row[10] != "0" || row[11] != "gracie" || row[12] != "" {
		t.Fatalf("first row %v", row)
	}
	// Third data row (submitted, no person) has an empty person cell.
	if row3 := recs[3]; row3[2] != "r3" || row3[11] != "" || row3[12] != "" {
		t.Fatalf("third row %v", row3)
	}

	// A filter applies to the export too.
	req = httptest.NewRequest("GET", "/api/audit/export?format=csv&event=approved", nil)
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: session})
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req)
	r2 := csv.NewReader(strings.NewReader(rec2.Body.String()))
	recs2, err := r2.ReadAll()
	if err != nil {
		t.Fatalf("csv: %v", err)
	}
	if len(recs2) != 2 {
		t.Fatalf("filtered export got %d rows, want 2", len(recs2))
	}
}

func TestAuditAPI_ExportBadFormat(t *testing.T) {
	t.Parallel()
	env, session, h := auditEnv(t)
	if code, _ := auditGet(t, env, h, "/api/audit/export?format=xml", session); code != 400 {
		t.Fatalf("format=xml: status %d, want 400", code)
	}
}

func TestAuditAPI_ExportCSVFormulaInjection(t *testing.T) {
	t.Parallel()
	env := setupServerInDir(t, t.TempDir(), nil)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "csvsafe-cred")
	session := signinSoftPasskey(t, env, h, reg)

	writeAuditFile(t, env,
		`{"time":"2026-01-01T10:00:00Z","event":"submitted","id":"r1","agent":"assistant","command":"=1+1"}`,
		`{"time":"2026-01-01T11:00:00Z","event":"submitted","id":"r2","agent":"assistant","command":"-rf"}`,
		`{"time":"2026-01-01T12:00:00Z","event":"submitted","id":"r3","agent":"assistant","command":"echo ok"}`,
	)

	req := httptest.NewRequest("GET", "/api/audit/export?format=csv", nil)
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: session})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	r := csv.NewReader(strings.NewReader(rec.Body.String()))
	recs, err := r.ReadAll()
	if err != nil {
		t.Fatalf("csv: %v", err)
	}
	// Header + 3 rows.
	if len(recs) != 4 {
		t.Fatalf("got %d rows, want 4", len(recs))
	}
	// Command is column 9 (0-based).
	if got := recs[1][9]; got != "'=1+1" {
		t.Fatalf("command cell %q, want \"'=1+1\"", got)
	}
	if got := recs[2][9]; got != "'-rf" {
		t.Fatalf("command cell %q, want \"'-rf\"", got)
	}
	if got := recs[3][9]; got != "echo ok" {
		t.Fatalf("command cell %q, want \"echo ok\" (unchanged)", got)
	}
}

func TestAuditAPI_BadSinceUntilBefore(t *testing.T) {
	t.Parallel()
	env, session, h := auditEnv(t)
	for _, q := range []string{
		"?since=not-a-time",
		"?until=not-a-time",
		"?before=-1",
		"?before=x",
	} {
		code, body := auditGet(t, env, h, "/api/audit"+q, session)
		if code != 400 {
			t.Fatalf("%s: status %d, want 400 (%s)", q, code, body)
		}
	}
}

// TestAuditTextFiltersApplyOnInput: typing in the Agent, Person or Search
// field loads the log 300 ms after the last key; one fetch for a burst of
// keys, and Enter or blur (change) applies at once without a second fetch.
func TestAuditTextFiltersApplyOnInput(t *testing.T) {
	t.Parallel()
	runNode(t, `
function mk() {
  return { textContent: "", value: "", hidden: false, disabled: false, href: "", children: [], options: [{}], _l: {},
    classList: { add() {}, remove() {} },
    get firstChild() { return this.children[0] || null; },
    appendChild(c) { this.children.push(c); return c; },
    removeChild() {}, remove() {}, setAttribute() {},
    addEventListener(e, f) { this._l[e] = f; },
    fire(e) { if (this._l[e]) this._l[e](); } };
}
const els = {};
for (const id of ["audit-event","audit-agent","audit-person","audit-q","audit-more","audit-more-row","audit-list","audit-error","audit-export-jsonl","audit-export-csv","audit-agent-list","audit-person-list"]) { els[id] = mk(); }
globalThis.aja = { el: (id) => els[id] || null };
globalThis.document = { createElement: () => mk(), createTextNode: (t) => ({ textContent: t }), addEventListener: (e, f) => { if (e === "DOMContentLoaded") globalThis.__ready = f; } };
const winL = {};
globalThis.window = { location: { search: "" }, addEventListener: (e, f) => { winL[e] = f; }, ajaShow() {} };
globalThis.fmtWhenFull = (s) => s;
const urls = [];
globalThis.fetch = (u) => { urls.push(String(u)); return Promise.resolve({ status: 200, json: () => Promise.resolve({ events: [], next_before: null }) }); };
`+srcAuditJS+`
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
__ready();
await wait(20);
const base = urls.length;

// A burst of keys: nothing yet, then one fetch with the final text.
for (const text of ["a", "al", "ali"]) { els["audit-agent"].value = text; els["audit-agent"].fire("input"); await wait(50); }
if (urls.length !== base) throw new Error("fetched before the pause: " + urls.slice(base));
await wait(350);
if (urls.length !== base + 1 || urls[base].indexOf("agent=ali") < 0) throw new Error("no debounced fetch: " + urls.slice(base));

// Blur or Enter after the same text: no second fetch.
els["audit-agent"].fire("change");
await wait(30);
if (urls.length !== base + 1) throw new Error("a second fetch for the same text");

// Enter before the pause ends: applies at once, and only once.
els["audit-q"].value = "deny"; els["audit-q"].fire("input");
els["audit-q"].fire("change");
await wait(30);
if (urls.length !== base + 2 || urls[base + 1].indexOf("q=deny") < 0) throw new Error("change did not apply at once: " + urls.slice(base));
await wait(350);
if (urls.length !== base + 2) throw new Error("the timer fetched again after the change");

// Person works too.
els["audit-person"].value = "bob"; els["audit-person"].fire("input");
await wait(350);
if (urls.length !== base + 3 || urls[base + 2].indexOf("person=bob") < 0) throw new Error("person did not filter on input: " + urls.slice(base));
`)
}

// TestHistoryRowShowsTheWorkerChain: a decided request from a helper agent
// shows "worker, delegated by supervisor (team-lead permission chr_…)" with
// the supervisor named as the permission's owner, and the "via team-lead
// permission" marker next to who decided it; a plain agent shows its name.
func TestHistoryRowShowsTheWorkerChain(t *testing.T) {
	t.Parallel()
	runNode(t, uidatesDom+uidatesPage+harnessHistoryJS+`
globalThis.decidedWhenSpan = () => null;
const row = (id, agent, extra) => Object.assign({
  id: id, agent: agent, agent_name: agent, kind: "ssh", host: "web1", login: "deploy",
  command: "uptime", ttl_seconds: 600, state: "approved", decided_by: "gracie", decided_at: 1700000000,
  approvals: [],
}, extra || {});
const realFetch = globalThis.fetch;
globalThis.fetch = (url, o) => String(url).indexOf("/api/inbox") === 0
  ? Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ pending: [], recent: [
      row("req_1", "worker-3", { agent_name: "architect/worker-3", via_charter: "chr_12345678", approvals: [{ person: "gracie", via_charter: "chr_12345678" }] }),
      row("req_2", "builder"),
    ] }) })
  : realFetch(url, o);
for (const fn of globalThis.__domReady) { fn(); }
await wait();

const rows = rowsOf(document.getElementById("history-list"));
if (rows.length !== 2) { throw new Error("rows: " + rows.length); }
const chain = rows[0].textContent;
if (chain.indexOf("worker-3, delegated by architect (team-lead permission chr_12345678…)") === -1) { throw new Error("no worker chain: " + chain); }
if (chain.indexOf("(team-lead permission of architect)") === -1) { throw new Error("no supervisor named: " + chain); }
if (chain.indexOf("via") === -1) { throw new Error("no via-permission marker on the decider: " + chain); }
const plain = rows[1].textContent;
if (plain.indexOf("builder") === -1 || plain.indexOf("delegated by") !== -1 || plain.indexOf("via") !== -1) { throw new Error("plain agent row: " + plain); }
`)
}

// TestAuditRowShowsPasskeyNameNotCredentialID: a sign-in row shows the person
// and the passkey's name; the credential id is never in the row text and
// sits in the row's title only.
func TestAuditRowShowsPasskeyNameNotCredentialID(t *testing.T) {
	t.Parallel()
	runNode(t, uidatesDom+uidatesPage+harnessHistoryJS+harnessAuditJS+`
globalThis.__auditEvents = [{
  time: "2026-10-31T09:00:00Z", event: "signed_in", id: "cred-ABCDEF123456-_-",
  person: "gracie", credential_name: "phone",
}];
for (const fn of globalThis.__domReady) { fn(); }
await wait();

const rows = rowsOf(document.getElementById("audit-list"));
if (rows.length !== 1) { throw new Error("rows: " + rows.length); }
const text = rows[0].textContent;
if (text.indexOf("gracie") === -1 || text.indexOf("phone") === -1) { throw new Error("no person or passkey name: " + text); }
if (text.indexOf("cred-ABCDEF123456-_-") !== -1) { throw new Error("the credential id is in the row text: " + text); }
if (rows[0].title !== "cred-ABCDEF123456-_-") { throw new Error("the id is not in the title: " + rows[0].title); }
`)
}

// TestAuditAPITimeWindow: the audit API accepts a time range and
// cuts the log to it, and refuses a bad since.
func TestAuditAPITimeWindow(t *testing.T) {
	e := setupAgentAdminServer(t)
	if code, out := navGet(t, e.h, e.ownerCookie, "/api/audit?agent=helper&since=2026-01-01T00:00:00Z&until=2026-01-02T00:00:00Z"); code != 200 {
		t.Errorf("audit with a window: %d %v", code, out)
	}
	if code, _ := navGet(t, e.h, e.ownerCookie, "/api/audit?since=yesterday"); code != 400 {
		t.Errorf("audit with a bad since: %d, want 400", code)
	}
}

// TestAuditRowsShowTheSourceForAdmins: events that carry ip, peer and client
// get a Source column and a Source cell (with the data-label the phone
// layout shows); a member's events carry none, so the table is as before.
func TestAuditRowsShowTheSourceForAdmins(t *testing.T) {
	t.Parallel()
	runNode(t, tablesDom+tablesAuditPage+harnessAuditJS+`
globalThis.meta = (name) => (name === "role" ? "admin" : "");
globalThis.__events[0].ip = "192.0.2.226";
globalThis.__events[0].peer = "10.42.1.0";
globalThis.__events[0].client = "aja/0.3.18 (linux/amd64)";
__domReady();
await wait();
const table = document.getElementById("audit-list").querySelector("table");
const headers = headersOf(table);
const want = ["When", "Event", "Agent", "Scope", "Who", "Source"];
for (let i = 0; i < want.length; i++) {
  if (headers[i] !== want[i]) { throw new Error("header " + i + ": " + headers[i] + ", want " + want[i]); }
}
const rows = rowsOf(table);
const first = cellsOf(rows[0]);
const src = first[5];
if (src.getAttribute("data-label") !== "Source") { throw new Error("no data-label: " + JSON.stringify(src.attrs)); }
if (textOf(src) !== "192.0.2.226 (via 10.42.1.0)aja/0.3.18 (linux/amd64)") { throw new Error("source cell: " + textOf(src)); }
// A row with no source fields still has the cell, so the columns line up.
const second = cellsOf(rows[1]);
if (second.length !== first.length || second[5].getAttribute("data-label") !== "Source" || textOf(second[5]) !== "") {
  throw new Error("second row: " + second.length + " cells");
}
`)
	// An admin whose first page carries no source fields still gets the
	// column, so a later page with them lines up.
	runNode(t, tablesDom+tablesAuditPage+harnessAuditJS+`
globalThis.meta = (name) => (name === "role" ? "owner" : "");
__domReady();
await wait();
const headers = headersOf(document.getElementById("audit-list").querySelector("table"));
if (headers.indexOf("Source") === -1) { throw new Error("owner headers: " + headers.join(",")); }
`)
	runNode(t, tablesDom+tablesAuditPage+harnessAuditJS+`
globalThis.meta = (name) => (name === "role" ? "member" : "");
__domReady();
await wait();
const table = document.getElementById("audit-list").querySelector("table");
const headers = headersOf(table);
if (headers.join(",") !== "When,Event,Agent,Scope,Who,View") { throw new Error("member headers: " + headers.join(",")); }
for (const row of rowsOf(table)) {
  if (cellsOf(row).length !== 6) { throw new Error("member row has " + cellsOf(row).length + " cells"); }
}
if (document.getElementById("audit-list").textContent.indexOf("Source") !== -1) { throw new Error("a member sees Source"); }
`)
}
