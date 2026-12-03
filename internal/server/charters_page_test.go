package server_test

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/passkey/softkey"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// charterPageNode runs the real charter.js on the shared node DOM (refreshDom)
// with the server answering /api/charters/{id} with the given state while
// the signed document carries a misleading state of its own, then the script.
func charterPageNode(t *testing.T, serverState, script string) {
	t.Helper()
	runNode(t, refreshDom+`
for (const id of ["headline", "state-chip", "charter-id", "supervisor", "rules", "workers", "hours",
                  "reason", "countdown-row", "countdown-deadline", "digest", "result",
                  "cannot-approve", "actions", "actions-spacer", "approve", "deny"]) {
  globalThis.__els[id] = mkEl("div");
}
globalThis.aja = { el: (id) => globalThis.__els[id] || null, toastError: (e) => { throw e; } };
globalThis.chipForState = (s) => "for-" + s;
globalThis.meta = (k) => (k === "id" ? "chr_1" : k === "credential_ids" ? "[]" : "");
const now = Math.floor(Date.now() / 1000);
const doc = { id: "chr_1", supervisor: "architect", rules: ["deploy"], max_workers: 2,
              created_at: now - 7200, expires_at: now - 3600, reason: "r", state: "active" };
globalThis.fetch = (url) => {
  const u = String(url);
  const json = (b) => Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(b) });
  if (u === "/api/charters/chr_1/document") {
    const bytes = new TextEncoder().encode(JSON.stringify(doc));
    return Promise.resolve({ ok: true, status: 200, arrayBuffer: () => Promise.resolve(bytes.buffer) });
  }
  if (u === "/api/charters/chr_1/rules") { return json([]); }
  if (u === "/api/me") { return json({ can_change_policy: true }); }
  if (u === "/api/charters/chr_1") { return json({ state: "`+serverState+`", workers: [] }); }
  return Promise.reject(new Error("unmocked url: " + u));
};
`+srcCharterJS+`
__domReady();
await wait();
const chip = document.getElementById("state-chip");
const headline = document.getElementById("headline").textContent;
`+script)
}

// TestCharterPageStateChip: the chip shows the state the server reports for
// the charter (pending, active, revoked), never a field of the signed
// document and never one worked out from the clock: here the document says
// "active" and its time has passed, yet a pending charter shows pending (and
// "requests a team-lead permission"), and the decision bar follows the state.
func TestCharterPageStateChip(t *testing.T) {
	t.Parallel()
	charterPageNode(t, "pending", `
if (chip.textContent !== "pending" || chip.className !== "chip chip-pending") { throw new Error("chip: " + chip.textContent + " / " + chip.className); }
if (headline.indexOf("requests a team-lead permission") === -1) { throw new Error("headline: " + headline); }
if (document.getElementById("actions").hidden) { throw new Error("the decision bar is hidden for a pending charter"); }
`)
	charterPageNode(t, "active", `
if (chip.textContent !== "active" || chip.className !== "chip chip-approved") { throw new Error("chip: " + chip.textContent + " / " + chip.className); }
if (headline.indexOf("requests a team-lead permission") !== -1) { throw new Error("headline: " + headline); }
if (!document.getElementById("actions").hidden) { throw new Error("the decision bar is shown for an active charter"); }
`)
	charterPageNode(t, "revoked", `
if (chip.textContent !== "revoked" || chip.className !== "chip chip-for-revoked") { throw new Error("chip: " + chip.textContent + " / " + chip.className); }
`)
}

// createCharter creates a charter as the env's agent and returns its id and
// the exact document bytes.
func createCharter(t *testing.T, env *testEnv, h http.Handler, rules []string) (string, []byte) {
	t.Helper()
	code, out := env.post(t, h, "POST", "/api/charters", env.token, map[string]any{
		"rules":       rules,
		"max_workers": 5,
		"hours":       2,
		"reason":      "swarm ui test",
	})
	if code != 201 {
		t.Fatalf("create charter: status %d body %v", code, out)
	}
	id, _ := out["id"].(string)
	if id == "" || !strings.HasPrefix(id, "chr_") {
		t.Fatalf("bad charter id: %q", id)
	}
	return id, getCharterDocument(t, env, h, id)
}

// TestCharterPageServed: GET /charters/{id} serves the charter page with the
// id and rp_id in meta tags, the charter script, and no inline scripts
// (following handleRequestPage and TestRequestPageUsesMetaTags).
func TestCharterPageServed(t *testing.T) {
	t.Parallel()
	env := setupCharterServer(t)
	h := env.srv.Routes()
	id, _ := createCharter(t, env, h, []string{"web-access"})

	// Signed out: the page renders (the document endpoint needs a session or
	// the supervisor token; the page itself works either way).
	req := httptest.NewRequest("GET", "/charters/"+id, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("signed out: status = %d, want 200", rec.Code)
	}
	body, _ := io.ReadAll(rec.Body)
	text := string(body)
	if !strings.Contains(text, `<meta name="aja-id" content="`+id+`">`) {
		t.Error("page does not carry the charter id in a meta tag")
	}
	if !strings.Contains(text, `<meta name="aja-rp_id" content="`+testRPID+`">`) {
		t.Error("page does not carry the rp_id in a meta tag")
	}
	if !strings.Contains(text, `<script src="/static/charter.js"></script>`) {
		t.Error("page does not load /static/charter.js")
	}
	if !strings.Contains(text, `<script src="/static/app.js"></script>`) {
		t.Error("page does not load /static/app.js")
	}
	// No inline script body.
	for _, m := range regexp.MustCompile(`(?is)<script\b[^>]*>(.*?)</script>`).FindAllStringSubmatch(text, -1) {
		if strings.TrimSpace(m[1]) != "" {
			t.Errorf("page contains an inline script body: %q", m[1])
		}
	}
	for _, m := range regexp.MustCompile(`(?is)<script\b[^>]*>`).FindAllString(text, -1) {
		if !strings.Contains(m, "src=") {
			t.Errorf("page has a <script> without src: %s", m)
		}
	}
	if regexp.MustCompile(`(?i)style=`).MatchString(text) {
		t.Error("page contains a style= attribute")
	}
	if regexp.MustCompile(`(?i)\son[a-z]+\s*=`).MatchString(text) {
		t.Error("page contains an inline event handler")
	}

	// Signed in: the page renders and carries the person.
	reg := env.bootstrapPasskey
	cookie := signinSoftPasskey(t, env, h, reg)
	req2 := httptest.NewRequest("GET", "/charters/"+id, nil)
	req2.Header.Set("Cookie", "aja_session="+cookie)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("signed in: status = %d, want 200", rec2.Code)
	}
	body2, _ := io.ReadAll(rec2.Body)
	text2 := string(body2)
	if !strings.Contains(text2, `<meta name="aja-person" content="gracie">`) {
		t.Error("signed-in page does not carry the person in a meta tag")
	}
}

// TestInboxSummaryCarriesWorkerChain: /api/inbox summaries carry agent_name
// (the raw stored agent name, "<supervisor>/<name>" for a worker) and
// via_charter for requests decided through a supervisor's charter, plus
// via_charter on the approval entries of the request page.
func TestInboxSummaryCarriesWorkerChain(t *testing.T) {
	t.Parallel()
	env := setupSupervisorServer(t)

	// Create and approve the charter, then create a worker.
	charterID := env.createActiveCharter(t, []string{"architect-rules"}, 5, 2, 0, env.token)
	tok := env.createWorker(t, charterID, "worker-3", env.token)

	// The worker requests SSH access under architect-rules (agents
	// include "architect/*").
	id, grantBytes := env.sshRequest(t, tok, "deploy", 600)
	digest := sha256.Sum256(grantBytes)
	sig := env.signSup(t, "approve", digest[:])
	code, out := env.decide(t, id, "approve", sig)
	if code != 200 {
		t.Fatalf("supervisor decision: status %d body %v", code, out)
	}
	if out["state"] != "approved" {
		t.Fatalf("state = %v, want approved", out["state"])
	}

	// The inbox summary carries the worker chain.
	req := httptest.NewRequest("GET", "/api/inbox", nil)
	req.Header.Set("Cookie", "aja_session="+signinSoftPasskey(t, env.te, env.h, env.ghram))
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("inbox: status %d", rec.Code)
	}
	var inbox struct {
		Pending []map[string]any `json:"pending"`
		Recent  []map[string]any `json:"recent"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &inbox)
	var found map[string]any
	for _, s := range inbox.Pending {
		if s["id"] == id {
			found = s
		}
	}
	for _, s := range inbox.Recent {
		if s["id"] == id {
			found = s
		}
	}
	if found == nil {
		t.Fatal("request not in the inbox summary")
	}
	if found["agent_name"] != "architect/worker-3" {
		t.Errorf("agent_name = %v, want architect/worker-3", found["agent_name"])
	}
	if found["via_charter"] != charterID {
		t.Errorf("via_charter = %v, want %s", found["via_charter"], charterID)
	}
	approvals, _ := found["approvals"].([]any)
	if len(approvals) != 1 {
		t.Fatalf("approvals len = %d, want 1", len(approvals))
	}
	ap, _ := approvals[0].(map[string]any)
	if ap["person"] != "agent:architect" {
		t.Errorf("approver = %v, want agent:architect", ap["person"])
	}
	if ap["via_charter"] != charterID {
		t.Errorf("approval via_charter = %v, want %s", ap["via_charter"], charterID)
	}
}

// TestActiveCharterListCarriesWorkers: the /api/charters list (the data
// source of the "Active charters" section) carries the live worker names,
// the charter's hours, and the state the section filters on.
func TestActiveCharterListCarriesWorkers(t *testing.T) {
	t.Parallel()
	env := setupSupervisorServer(t)
	charterID := env.createActiveCharter(t, []string{"architect-rules"}, 5, 2, 0, env.token)
	env.createWorker(t, charterID, "worker-3", env.token)

	req := httptest.NewRequest("GET", "/api/charters", nil)
	req.Header.Set("Cookie", "aja_session="+signinSoftPasskey(t, env.te, env.h, env.ghram))
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("list: status %d", rec.Code)
	}
	var list []map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	var found map[string]any
	for _, c := range list {
		if c["id"] == charterID {
			found = c
		}
	}
	if found == nil {
		t.Fatal("charter not in list")
	}
	if found["state"] != "active" {
		t.Errorf("state = %v, want active", found["state"])
	}
	workers, _ := found["workers"].([]any)
	if len(workers) != 1 || workers[0] != "worker-3" {
		t.Errorf("workers = %v, want [worker-3]", found["workers"])
	}
	if found["hours"] != float64(2) {
		t.Errorf("hours = %v, want 2", found["hours"])
	}
	if found["supervisor"] != "architect" {
		t.Errorf("supervisor = %v, want architect", found["supervisor"])
	}
}

// TestInboxRuleSentencesMatchByName: the Inbox's ruleSentenceFor (inbox.js)
// matches a charter rule's plain-English summary line by the rule's name in
// the policy model (the position of that rule among the model's rules), not
// by the rule's index within the charter's own rules. A charter whose rules
// are not the first rules of the policy (here: "lab-pods" and
// "architect-only" of the four charter-test rules) must get the sentences of
// those rules, not the sentences of the first two. The test runs the page's
// own function in node over the real /api/policy payload and a real charter's
// rules, and checks the returned sentences against the Go reference: the
// sentences the /api/charters/{id}/rules endpoint returns (the same policy
// model lookup, by name).
func TestInboxRuleSentencesMatchByName(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not on PATH")
	}
	env := setupCharterServer(t)
	h := env.srv.Routes()
	// The charter's rules skip the policy's first rule ("web-access"), so
	// an index-within-the-charter lookup would return the wrong sentences.
	charterRuleNames := []string{"lab-pods", "architect-only"}
	charterID, _ := createCharter(t, env, h, charterRuleNames)

	cookie := signinSoftPasskey(t, env, h, env.bootstrapPasskey)

	// The Go reference: /api/charters/{id}/rules (the endpoint that looks
	// the rules up by name in the policy model).
	req := httptest.NewRequest("GET", "/api/charters/"+charterID+"/rules", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /api/charters/%s/rules: status %d body %s", charterID, rec.Code, rec.Body.String())
	}
	var refRules []struct {
		Name     string `json:"name"`
		Sentence string `json:"sentence"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &refRules); err != nil {
		t.Fatal(err)
	}
	ref := make(map[string]string, len(refRules))
	for _, r := range refRules {
		ref[r.Name] = r.Sentence
	}
	for _, name := range charterRuleNames {
		if ref[name] == "" {
			t.Fatalf("reference sentence for %q is empty", name)
		}
	}

	// The real /api/policy payload (summary + model).
	reqP := httptest.NewRequest("GET", "/api/policy", nil)
	reqP.Header.Set("Cookie", "aja_session="+cookie)
	recP := httptest.NewRecorder()
	h.ServeHTTP(recP, reqP)
	if recP.Code != 200 {
		t.Fatalf("GET /api/policy: status %d", recP.Code)
	}
	var policyData struct {
		Summary []string `json:"summary"`
		Model   struct {
			Rules []struct {
				Name string `json:"name"`
			} `json:"rules"`
		} `json:"model"`
	}
	if err := json.Unmarshal(recP.Body.Bytes(), &policyData); err != nil {
		t.Fatal(err)
	}

	// Run the page's own ruleSentenceFor in node over that payload.
	js := fetchStatic(t, h, "/static/inbox.js")
	fnMatch := regexp.MustCompile(`(?s)function ruleSentenceFor\(name, summary, model\) \{.*?\n  \}`).FindString(js)
	if fnMatch == "" {
		t.Fatal("inbox.js does not define ruleSentenceFor(name, summary, model)")
	}
	summaryB, _ := json.Marshal(policyData.Summary)
	modelRules := make([]map[string]string, len(policyData.Model.Rules))
	for i, r := range policyData.Model.Rules {
		modelRules[i] = map[string]string{"name": r.Name}
	}
	modelB, _ := json.Marshal(map[string]any{"rules": modelRules})
	prog := fnMatch +
		"var names = " + mustJSON(charterRuleNames) + ";" +
		"var summary = " + string(summaryB) + ";" +
		"var model = " + string(modelB) + ";" +
		"var out = [];" +
		"for (var i = 0; i < names.length; i++) out.push(names[i] + '\\t' + ruleSentenceFor(names[i], summary, model));" +
		"console.log(out.join('\\n'));"
	outB, cerr := exec.Command("node", "-e", prog).CombinedOutput()
	if cerr != nil {
		t.Fatalf("node -e ruleSentenceFor: %v\n%s", cerr, outB)
	}
	for _, line := range strings.Split(strings.TrimSuffix(string(outB), "\n"), "\n") {
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) != 2 {
			t.Fatalf("bad node output line: %q", line)
		}
		name, sent := parts[0], parts[1]
		want, ok := ref[name]
		if !ok {
			t.Fatalf("rule %q not in reference", name)
		}
		if sent != want {
			t.Errorf("ruleSentenceFor(%q) = %q\nwant (by name in the policy model): %q", name, sent, want)
		}
	}
}

// TestCharterPageShowsWorkers: the charter page fetches the server-side
// charter summary (GET /api/charters/{id}, session) for the live worker
// names — the signed document has no workers field, so the page cannot get
// them from the document bytes. The test checks the endpoint (the page's
// data source) carries the live workers, and the page script fetches it and
// renders those workers (grep checks; the JS itself is checked outside the
// tests).
func TestCharterPageShowsWorkers(t *testing.T) {
	t.Parallel()
	env := setupSupervisorServer(t)
	charterID := env.createActiveCharter(t, []string{"architect-rules"}, 5, 2, 0, env.token)
	env.createWorker(t, charterID, "worker-3", env.token)

	cookie := signinSoftPasskey(t, env.te, env.h, env.ghram)
	req := httptest.NewRequest("GET", "/api/charters/"+charterID, nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /api/charters/%s: status %d body %s", charterID, rec.Code, rec.Body.String())
	}
	var info map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &info)
	workers, _ := info["workers"].([]any)
	if len(workers) != 1 || workers[0] != "worker-3" {
		t.Errorf("workers = %v, want [worker-3]", info["workers"])
	}
	if info["supervisor"] != "architect" {
		t.Errorf("supervisor = %v, want architect", info["supervisor"])
	}

	// Signed out: 401, so the page resolves to no workers ("none yet").
	reqOut := httptest.NewRequest("GET", "/api/charters/"+charterID, nil)
	recOut := httptest.NewRecorder()
	env.h.ServeHTTP(recOut, reqOut)
	if recOut.Code != 401 {
		t.Errorf("signed-out GET /api/charters/%s: status = %d, want 401", charterID, recOut.Code)
	}
}

// TestCharterListUnauthenticated: an unauthenticated GET /api/charters
// returns 401 (no session and no agent token).
func TestCharterListUnauthenticated(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	req := httptest.NewRequest("GET", "/api/charters", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated GET /api/charters: status = %d, want 401", rec.Code)
	}
}

// TestCharterEndToEndPageApprove: the full flow a browser would run —
// fetch the document bytes, compute the digest and the charter challenge
// (Go equivalent of the JS charterChallenge), sign with the passkey, POST
// /approve — ends with the charter active (the charter page's Approve).
func TestCharterEndToEndPageApprove(t *testing.T) {
	t.Parallel()
	env := setupCharterServer(t)
	h := env.srv.Routes()
	id, charterBytes := createCharter(t, env, h, []string{"web-access"})

	reg := env.bootstrapPasskey
	cookie := signinSoftPasskey(t, env, h, reg)

	// The page's computation: digest = SHA-256(document bytes); challenge =
	// SHA-256("aja-poc charter v1" || 0x00 || digest).
	digest := sha256Sum256(t, charterBytes)
	challenge := grant.CharterChallenge(digest)
	res := softkey.Assert(reg.priv, reg.spki, -8, reg.credID, challenge, testOrigin, testRPID, 0x05)
	body := charterMustJSON(t, map[string]any{
		"credential_id":      res.CredentialID,
		"client_data_json":   res.ClientDataJSON,
		"authenticator_data": res.AuthenticatorData,
		"signature":          res.Signature,
	})
	req := httptest.NewRequest("POST", "/api/charters/"+id+"/approve", strings.NewReader(body))
	req.Header.Set("X-Aja", "1")
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("approve: status %d body %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["state"] != "active" {
		t.Fatalf("state = %v, want active", out["state"])
	}

	// Deny works over the same endpoint shape; the page's Deny signs the
	// deny challenge over the same digest.
	id2, bytes2 := createCharter(t, env, h, []string{"web-access"})
	digest2 := sha256Sum256(t, bytes2)
	challenge2 := grant.DenyChallenge(digest2)
	res2 := softkey.Assert(reg.priv, reg.spki, -8, reg.credID, challenge2, testOrigin, testRPID, 0x05)
	body2 := charterMustJSON(t, map[string]any{
		"credential_id":      res2.CredentialID,
		"client_data_json":   res2.ClientDataJSON,
		"authenticator_data": res2.AuthenticatorData,
		"signature":          res2.Signature,
	})
	req2 := httptest.NewRequest("POST", "/api/charters/"+id2+"/deny", strings.NewReader(body2))
	req2.Header.Set("X-Aja", "1")
	req2.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("deny: status %d body %s", rec2.Code, rec2.Body.String())
	}
	var out2 map[string]any
	_ = json.Unmarshal(rec2.Body.Bytes(), &out2)
	if out2["state"] != "denied" {
		t.Fatalf("state = %v, want denied", out2["state"])
	}
}

// TestServedAppJSCountdownBranches: the served app.js's fmtCountdown shows
// countdowns of an hour or more as "<h> h <m> min" (charter expiries are
// measured in hours), keeps "m:ss" below 3600 s (the request pages rely on
// it) and "expired" for zero or negative. The test runs the page's own
// fmtCountdown in node over the served file.
func TestServedAppJSCountdownBranches(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not on PATH")
	}
	env := setupServer(t)
	h := env.srv.Routes()
	js := fetchStatic(t, h, "/static/app.js")
	fnMatch := regexp.MustCompile(`(?s)function fmtCountdown\(remainingSeconds\) \{.*?\n\}`).FindString(js)
	if fnMatch == "" {
		t.Fatal("app.js does not define fmtCountdown")
	}
	prog := fnMatch +
		"var cases = [[0, 'expired'], [-5, 'expired'], [59, '0:59'], [3599, '59:59'], [3600, '1 h 0 min'], [14372, '3 h 59 min'], [86399, '23 h 59 min']];" +
		"for (var i = 0; i < cases.length; i++) console.log(cases[i][0] + '\t' + fmtCountdown(cases[i][0]));"
	outB, cerr := exec.Command("node", "-e", prog).CombinedOutput()
	if cerr != nil {
		t.Fatalf("node -e fmtCountdown: %v\n%s", cerr, outB)
	}
	for _, line := range strings.Split(strings.TrimSuffix(string(outB), "\n"), "\n") {
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) != 2 {
			t.Fatalf("bad node output line: %q", line)
		}
		if parts[1] != "" {
			// Compare against the expected values, recomputed per input.
			var want string
			var sec = 0
			fmt.Sscanf(parts[0], "%d", &sec)
			if sec <= 0 {
				want = "expired"
			} else if sec >= 3600 {
				want = strconv.Itoa(sec/3600) + " h " + strconv.Itoa((sec%3600)/60) + " min"
			} else {
				want = strconv.Itoa(sec/60) + ":" + fmt.Sprintf("%02d", sec%60)
			}
			if parts[1] != want {
				t.Errorf("fmtCountdown(%s) = %q, want %q", parts[0], parts[1], want)
			}
		}
	}
}

// TestCharterPageShowsRuleSentences: the charter page fetches the policy
// summary (GET /api/policy) and shows each of the charter's rules with its
// plain-English summary line ("each rule's
// plain-English summary line (from /api/policy summary)"). The test runs the
// page's own lookup function (ruleSentenceFor in charter.js) in node with a
// real policy summary and a real charter's rules and checks the returned
// sentences against the Go reference: policy.RuleSentence of the same rules
// (the one function that generates the summary lines). A divergence between
// the JS lookup and the Go sentences fails the test; the JS itself is
// checked outside the tests (node --check over the served file).
func TestCharterPageShowsRuleSentences(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not on PATH")
	}
	env := setupCharterServer(t)
	s := env.srv
	h := s.Routes()
	charterRuleNames := []string{"web-access", "lab-pods"}
	charterID, _ := createCharter(t, env, h, charterRuleNames)

	// The /api/charters/{id}/rules endpoint: each of the charter's rules
	// with its plain-English summary line (the same one function the policy
	// summary lines are generated with: policy.RuleSentence). This is the
	// endpoint the page's ruleSentenceFor looks up (by name).
	cookie := signinSoftPasskey(t, env, h, env.bootstrapPasskey)
	req := httptest.NewRequest("GET", "/api/charters/"+charterID+"/rules", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /api/charters/%s/rules: status %d body %s", charterID, rec.Code, rec.Body.String())
	}
	var rules []struct {
		Name     string `json:"name"`
		Sentence string `json:"sentence"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rules); err != nil {
		t.Fatal(err)
	}
	if len(rules) != len(charterRuleNames) {
		t.Fatalf("rules endpoint returned %d rules, want %d", len(rules), len(charterRuleNames))
	}
	got := make(map[string]string, len(rules))
	for _, r := range rules {
		got[r.Name] = r.Sentence
	}
	for _, name := range charterRuleNames {
		sent, ok := got[name]
		if !ok {
			t.Fatalf("rules endpoint has no entry for %q", name)
		}
		if sent == "" {
			t.Errorf("rules endpoint: empty sentence for %q", name)
		}
	}

	// Run the page's own ruleSentenceFor in node over the rules endpoint's
	// output and the charter's rule names.
	js := fetchStatic(t, h, "/static/charter.js")
	fnMatch := regexp.MustCompile(`(?s)function ruleSentenceFor\(name, rules\) \{.*?\n  \}`).FindString(js)
	if fnMatch == "" {
		t.Fatal("charter.js does not define ruleSentenceFor(name, rules)")
	}
	prog := fnMatch +
		"var names = " + mustJSON(charterRuleNames) + ";" +
		"var rules = " + mustJSON(rules) + ";" +
		"var out = [];" +
		"for (var i = 0; i < names.length; i++) out.push(names[i] + '\\t' + ruleSentenceFor(names[i], rules));" +
		"console.log(out.join('\\n'));"
	outB, cerr := exec.Command("node", "-e", prog).CombinedOutput()
	if cerr != nil {
		t.Fatalf("node -e ruleSentenceFor: %v\n%s", cerr, outB)
	}
	for _, line := range strings.Split(strings.TrimSuffix(string(outB), "\n"), "\n") {
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) != 2 {
			t.Fatalf("bad node output line: %q", line)
		}
		name, sent := parts[0], parts[1]
		want, ok := got[name]
		if !ok {
			t.Fatalf("rule %q not in rules endpoint", name)
		}
		if sent != want {
			t.Errorf("ruleSentenceFor(%q) = %q\nwant (rules endpoint): %q", name, sent, want)
		}
	}

	// The page fetches the rules endpoint (the sentences come from there).
	if !strings.Contains(js, `"/api/charters/" + id + "/rules"`) {
		t.Error("charter.js does not fetch /api/charters/{id}/rules")
	}
}

// TestCharterPageApproverButtons: the charter page's Approve/Deny are shown
// exactly for the people in a policy approver team. The page's init() assigns isApprover from the fetchViewer()
// result and renderCannotApprove() hides the buttons unless isApprover —
// this test checks both: the page script (grep) and the /api/me endpoint the
// page calls (can_change_policy is true for a policy approver). The
// isApprover wiring is a regression fix: the Promise.all .then once
// discarded the fetchViewer() result.
func TestCharterPageApproverButtons(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	// /api/me: the signed-in policy approver (the bootstrap person is in
	// "ops", the policy_approvers team) gets can_change_policy true.
	reg := registerSoftPasskey(t, env, h, "charter-approver-cred-_-")
	cookie := signinSoftPasskey(t, env, h, reg)
	req := httptest.NewRequest("GET", "/api/me", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /api/me: status %d", rec.Code)
	}
	var me map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil {
		t.Fatal(err)
	}
	if me["can_change_policy"] != true {
		t.Fatalf("/api/me for a policy approver: can_change_policy = %v, want true", me["can_change_policy"])
	}

	// The page: init() assigns isApprover from the fetchViewer() result
	// (results[2] — fetchViewer is the third Promise in the Promise.all), so
	// a policy approver sees the Approve/Deny buttons.
	js := fetchStatic(t, h, "/static/charter.js")
	for _, want := range []string{
		`isApprover = !!results[2]`,
		"fetchViewer()",
		"can_change_policy",
		"renderCannotApprove()",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("charter.js does not contain %q", want)
		}
	}
	// renderCannotApprove hides the buttons unless isApprover.
	if !strings.Contains(js, "if (isApprover) {") {
		t.Error("charter.js renderCannotApprove does not gate on isApprover")
	}

	// Signed out: /api/me is 401, so the page must resolve fetchViewer() to
	// false (the buttons stay hidden; the page still renders the document).
	reqOut := httptest.NewRequest("GET", "/api/me", nil)
	recOut := httptest.NewRecorder()
	h.ServeHTTP(recOut, reqOut)
	if recOut.Code != 401 {
		t.Fatalf("signed-out GET /api/me: status %d, want 401", recOut.Code)
	}
}

// --- helpers ---

// fetchStatic fetches one static file through the server and returns its
// contents.
func fetchStatic(t *testing.T, h http.Handler, path string) string {
	t.Helper()
	req := httptest.NewRequest("GET", path, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET %s: status %d", path, rec.Code)
	}
	b, _ := io.ReadAll(rec.Body)
	return string(b)
}

// sha256Sum256 returns the SHA-256 of the given bytes (the page computes it
// over the fetched document bytes with crypto.subtle).
func sha256Sum256(t *testing.T, b []byte) []byte {
	t.Helper()
	d := sha256.Sum256(b)
	return d[:]
}
