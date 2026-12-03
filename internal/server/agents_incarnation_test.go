package server_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Tests of agent incarnations (0.3.12): a name can be used again, so the
// requests, the audit trail and the webhooks say which incarnation of the
// name acted; and where an agent call came from (IP and client version) is
// recorded as evidence for admins.

// incCall is one agent call with a chosen peer address and extra headers.
func incCall(t *testing.T, h http.Handler, method, path, token, remote string, hdr map[string]string, body any) (int, map[string]any) {
	t.Helper()
	var rd *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(raw)
	} else {
		rd = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rd)
	req.Header.Set("Authorization", "Bearer "+token)
	if remote != "" {
		req.RemoteAddr = remote
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out
}

// incSSHBody is the body of an SSH request of the environment.
func incSSHBody() map[string]any {
	return map[string]any{
		"host": "web1", "login": "deploy", "public_key": agentsAgentPubLine,
		"ttl_seconds": 600, "command": "echo hi", "reason": "testing",
	}
}

// incAudit reads every event of the audit file.
func incAudit(t *testing.T, file string) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var ev map[string]any
		if err := json.Unmarshal(line, &ev); err != nil {
			t.Fatalf("audit line: %v", err)
		}
		out = append(out, ev)
	}
	return out
}

// incInbox returns the summaries of GET /api/inbox?<query> as one list
// (pending, recent and active).
func incInbox(t *testing.T, h http.Handler, cookie, query string) []map[string]any {
	t.Helper()
	code, out := navGet(t, h, cookie, "/api/inbox"+query)
	if code != 200 {
		t.Fatalf("inbox: %d %v", code, out)
	}
	var all []map[string]any
	for _, k := range []string{"pending", "recent", "active"} {
		l, _ := out[k].([]any)
		for _, v := range l {
			all = append(all, v.(map[string]any))
		}
	}
	return all
}

var incConfigInstRe = regexp.MustCompile(`^config:[0-9a-f]{16}$`)

// TestLegacyConfigOfAnotherNameIsLeftAlone: a record with "config" whose name
// is not a config agent now is not stamped.
func TestLegacyConfigOfAnotherNameIsLeftAlone(t *testing.T) {
	e := setupInactiveServer(t, "", nil)
	if code, _ := e.sshReq(t, "assistant-9"); code != 201 {
		t.Fatal("request")
	}
	raw, _ := os.ReadFile(e.srv.StateFile())
	raw = regexp.MustCompile(`"agent_inst":"config:[0-9a-f]{16}"`).ReplaceAll(raw, []byte(`"agent_inst":"config"`))
	raw = bytes.Replace(raw, []byte(`"agent_name":"assistant"`), []byte(`"agent_name":"gone"`), 1)
	if err := os.WriteFile(e.srv.StateFile(), raw, 0600); err != nil {
		t.Fatal(err)
	}
	e2 := navRestart(t, e)
	_ = e2
	after, _ := os.ReadFile(e.srv.StateFile())
	if !bytes.Contains(after, []byte(`"agent_inst":"config"`)) {
		t.Errorf("a record of a name that is not a config agent was stamped: %s", after)
	}
}

// incApproveStanding approves the request with the owner's passkey and a
// standing window.
func incApproveStanding(t *testing.T, e *inactiveEnv, id string) {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/requests/"+id+"/grant", nil)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	a := standingAssertion(t, e.owner, "agt9-owner-cred-", rec.Body.Bytes(), 3600)
	a["standing_seconds"] = 3600
	code, out, _ := enrollSessionReq(t, e.h, e.ownerCookie, "POST", "/api/requests/"+id+"/approve", a)
	if code != 200 {
		t.Fatalf("approve with standing: %d %v", code, out)
	}
}

// TestPeerAndCSVForAdminsOnly: the audit event and the request carry the proxy
// peer next to the IP, the CSV export has ip, client and peer columns, and a
// member gets neither in JSON nor in CSV (the cells are empty).
func TestPeerAndCSVForAdminsOnly(t *testing.T) {
	e := setupAgentsServer(t)
	code, out := incCall(t, e.h, "POST", "/api/requests", "assistant-6", "198.51.100.7:4444",
		map[string]string{"X-Aja-Client": "aja/2 (linux/amd64)"}, incSSHBody())
	if code != 201 {
		t.Fatalf("request: %d %v", code, out)
	}
	id := stringOf(out["id"])
	for _, ev := range incAudit(t, e.auditFile) {
		if ev["event"] == "requested" && ev["id"] == id && ev["peer"] != "198.51.100.7" {
			t.Errorf("requested event peer = %v", ev["peer"])
		}
	}
	for who, cookie := range map[string]string{"owner": e.ownerCookie, "member": e.memberCookie} {
		_, _, raw := enrollSessionReq(t, e.h, cookie, "GET", "/api/audit/export?format=csv&id="+id, nil)
		rows, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
		if err != nil || len(rows) < 2 {
			t.Fatalf("%s csv: %v %q", who, err, raw)
		}
		col := map[string]int{}
		for i, h := range rows[0] {
			col[h] = i
		}
		for _, h := range []string{"ip", "client", "peer"} {
			if _, ok := col[h]; !ok {
				t.Fatalf("csv has no %s column: %v", h, rows[0])
			}
		}
		row := rows[1]
		got := row[col["ip"]] + "|" + row[col["client"]] + "|" + row[col["peer"]]
		want := "198.51.100.7|aja/2 (linux/amd64)|198.51.100.7"
		if who == "member" {
			want = "||"
		}
		if got != want {
			t.Errorf("%s csv ip|client|peer = %q, want %q", who, got, want)
		}
	}
	for _, s := range incInbox(t, e.h, e.memberCookie, "") {
		if s["source_peer"] != nil {
			t.Errorf("member sees source_peer %v", s["source_peer"])
		}
	}
	_, _, raw := enrollSessionReq(t, e.h, e.memberCookie, "GET", "/api/audit?id="+id, nil)
	if strings.Contains(string(raw), `"peer"`) {
		t.Errorf("member sees the peer in the audit log")
	}
}

// TestEnrolledIncarnationsSeparateInTheAuditTrail: an agent removed and
// enrolled again under the same name is another incarnation; every audit
// event of the name carries its incarnation, and /api/audit?inst= separates
// them.
func TestEnrolledIncarnationsSeparateInTheAuditTrail(t *testing.T) {
	e := setupAgentsServer(t)
	e.enrollAgent(t, "helper", "helper-old")
	e.setPolicyNoAgent(t, "helper")
	if code, _ := e.sshReq(t, "helper-old"); code != 201 {
		t.Fatalf("request of the old helper: %d", code)
	}
	if code, out := navRemove(t, e, "helper", ""); code != 200 {
		t.Fatalf("remove: %d %v", code, out)
	}
	e.enrollAgent(t, "helper", "helper-new")
	if code, _ := e.sshReq(t, "helper-new"); code != 201 {
		t.Fatalf("request of the new helper: %d", code)
	}

	byInst := map[string][]string{}
	for _, ev := range incAudit(t, e.auditFile) {
		if ev["agent"] != "helper" {
			continue
		}
		inst, _ := ev["agent_inst"].(string)
		if !strings.HasPrefix(inst, "enrolled:") {
			t.Errorf("event %v of helper has agent_inst %q", ev["event"], inst)
		}
		byInst[inst] = append(byInst[inst], ev["event"].(string))
	}
	if len(byInst) != 2 {
		t.Fatalf("incarnations in the audit trail: %v, want 2", byInst)
	}
	for inst, evs := range byInst {
		joined := strings.Join(evs, ",")
		code, out := navGet(t, e.h, e.ownerCookie, "/api/audit?agent=helper&inst="+inst)
		if code != 200 {
			t.Fatalf("audit: %d", code)
		}
		list, _ := out["events"].([]any)
		if len(list) != len(evs) {
			t.Errorf("audit?inst=%s: %d events, want %d (%s)", inst, len(list), len(evs), joined)
		}
		for _, v := range list {
			if v.(map[string]any)["agent_inst"] != inst {
				t.Errorf("an event of another incarnation in audit?inst=%s: %v", inst, v)
			}
		}
	}
	// The page of the removed incarnation names it, for the audit link.
	for inst, evs := range byInst {
		if !strings.Contains(strings.Join(evs, ","), "agent_removed") {
			continue
		}
		code, out := navGet(t, e.h, e.ownerCookie, "/api/agents/helper?inst="+inst)
		if code != 200 || out["agent_inst"] != inst {
			t.Errorf("removed page: %d agent_inst=%v, want %s", code, out["agent_inst"], inst)
		}
	}
}

// TestEveryAuditEventWithAnAgentNamesItsIncarnation drives the lifecycle of
// an agent (join, request, decision, suspend, resume, charter, worker,
// remove) and checks that no event of an agent lacks agent_inst.
func TestEveryAuditEventWithAnAgentNamesItsIncarnation(t *testing.T) {
	e := setupAgentsServer(t)
	e.enrollAgent(t, "helper", "helper-1")
	e.setPolicyNoAgent(t, "helper")
	code, id := e.sshReq(t, "helper-1")
	if code != 201 {
		t.Fatalf("request: %d", code)
	}
	_ = id

	// A charter and a worker of the config supervisor.
	code, chOut := incCall(t, e.h, "POST", "/api/charters", "sup-6", "", nil, map[string]any{
		"rules": []string{"web-access"}, "max_workers": 2, "hours": 1, "reason": "t",
	})
	if code != 201 {
		t.Fatalf("charter: %d %v", code, chOut)
	}
	chID := stringOf(chOut["id"])
	e.charterApprove(t, chID)
	if code, out := incCall(t, e.h, "POST", "/api/charters/"+chID+"/workers", "sup-6", "", nil, map[string]any{"name": "w1"}); code != 201 {
		t.Fatalf("worker: %d %v", code, out)
	}
	// Suspend, resume and remove.
	if code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/sup/suspend", map[string]any{"reason": "t"}); code != 200 {
		t.Fatalf("suspend: %d %v", code, out)
	}
	e.resumeAgent(t, "sup")
	if code, out := navRemove(t, e, "helper", ""); code != 200 {
		t.Fatalf("remove: %d %v", code, out)
	}

	seen := map[string]bool{}
	for _, ev := range incAudit(t, e.auditFile) {
		agent, _ := ev["agent"].(string)
		name, _ := ev["event"].(string)
		if agent == "" || name == "policy_applied" || name == "model_migrated" {
			continue
		}
		seen[name] = true
		if ev["agent_inst"] == nil || ev["agent_inst"] == "" {
			t.Errorf("event %s of agent %s has no agent_inst: %v", name, agent, ev)
		}
	}
	for _, want := range []string{"agent_enroll_requested", "agent_enrolled", "requested", "charter_requested", "charter_approved", "worker_created", "agent_suspended", "agent_resumed", "agent_removed"} {
		if !seen[want] {
			t.Errorf("the lifecycle did not write %s (seen %v)", want, seen)
		}
	}
}

// resumeAgent resumes a suspended agent with the owner's passkey.
func (e *agentsEnv) resumeAgent(t *testing.T, name string) {
	t.Helper()
	code, out := e.resume(t, name, signDoc(t, e.owner, e.resumeDoc(t, name)))
	if code != 200 {
		t.Fatalf("resume %s: %d %v", name, code, out)
	}
}

// TestAuditLiteralsNameTheIncarnation reads the source: every AuditEvent
// literal that sets Agent also sets AgentInst, so a new event cannot leave
// an incarnation out, and every one that sets IP sets Peer too. The policy_applied events use Agent for the policy
// version and are exempt.
func TestAuditLiteralsNameTheIncarnation(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	checked := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			if id, ok := lit.Type.(*ast.Ident); !ok || id.Name != "AuditEvent" {
				return true
			}
			keys := map[string]ast.Expr{}
			for _, el := range lit.Elts {
				if kv, ok := el.(*ast.KeyValueExpr); ok {
					if k, ok := kv.Key.(*ast.Ident); ok {
						keys[k.Name] = kv.Value
					}
				}
			}
			if _, hasIP := keys["IP"]; hasIP {
				if _, ok := keys["Peer"]; !ok {
					t.Errorf("%s: an AuditEvent with IP has no Peer", fset.Position(lit.Pos()))
				}
			}
			if _, hasAgent := keys["Agent"]; !hasAgent {
				return true
			}
			if ev, ok := keys["Event"].(*ast.BasicLit); ok && (ev.Value == `"policy_applied"` || ev.Value == `"model_migrated"`) {
				return true
			}
			checked++
			if _, ok := keys["AgentInst"]; !ok {
				t.Errorf("%s: an AuditEvent with Agent has no AgentInst", fset.Position(lit.Pos()))
			}
			return true
		})
	}
	if checked < 30 {
		t.Errorf("only %d AuditEvent literals with Agent were checked; the scan lost its way", checked)
	}
}

// TestSourceIPAndClientAreEvidenceForAdmins: an agent call records the peer
// IP and the cleaned client version on the request (kept in the state file)
// and on the audit event; admins see them, members do not (API, audit,
// audit search and export).
func TestSourceIPAndClientAreEvidenceForAdmins(t *testing.T) {
	e := setupAgentsServer(t)
	dirty := "aja/0.3.12 (linux/amd64)\x01\x7fé " + strings.Repeat("x", 200)
	code, out := incCall(t, e.h, "POST", "/api/requests", "assistant-6", "198.51.100.7:4444",
		map[string]string{"X-Aja-Client": dirty}, incSSHBody())
	if code != 201 {
		t.Fatalf("request: %d %v", code, out)
	}
	id := stringOf(out["id"])
	wantClient := ("aja/0.3.12 (linux/amd64) " + strings.Repeat("x", 200))[:80]

	find := func(cookie string) map[string]any {
		for _, s := range incInbox(t, e.h, cookie, "") {
			if s["id"] == id {
				return s
			}
		}
		t.Fatalf("request %s not in the inbox", id)
		return nil
	}
	if s := find(e.ownerCookie); s["source_ip"] != "198.51.100.7" || s["client"] != wantClient {
		t.Errorf("owner sees ip %v client %q, want 198.51.100.7 and %q", s["source_ip"], s["client"], wantClient)
	}
	if s := find(e.memberCookie); s["source_ip"] != nil || s["client"] != nil || s["agent_inst"] == nil {
		t.Errorf("member sees ip %v client %v agent_inst %v: no ip or client, but the incarnation", s["source_ip"], s["client"], s["agent_inst"])
	}

	// The audit event has them; the owner reads them, the member does not.
	var ev map[string]any
	for _, x := range incAudit(t, e.auditFile) {
		if x["event"] == "requested" && x["id"] == id {
			ev = x
		}
	}
	if ev == nil || ev["ip"] != "198.51.100.7" || ev["client"] != wantClient {
		t.Fatalf("the requested event: %v", ev)
	}
	for who, cookie := range map[string]string{"owner": e.ownerCookie, "member": e.memberCookie} {
		for _, path := range []string{"/api/audit?q=198.51.100.7", "/api/audit/export?q=198.51.100.7", "/api/audit/export?format=jsonl&id=" + id} {
			_, _, raw := enrollSessionReq(t, e.h, cookie, "GET", path, nil)
			has := strings.Contains(string(raw), "198.51.100.7")
			if (who == "owner") != has {
				t.Errorf("%s GET %s: contains the IP = %v", who, path, has)
			}
			if who == "member" && strings.Contains(string(raw), `"client"`) {
				t.Errorf("member GET %s shows the client", path)
			}
		}
	}

	// The record is persisted: after a restart the owner still sees them.
	raw, err := os.ReadFile(e.srv.StateFile())
	if err != nil || !bytes.Contains(raw, []byte("198.51.100.7")) {
		t.Errorf("the state file does not keep the source IP (err %v)", err)
	}
}

// TestSourceIPIsKeptAcrossARestart: the source IP and client of a stored
// request survive a restart.
func TestSourceIPIsKeptAcrossARestart(t *testing.T) {
	e := setupInactiveServer(t, "", nil)
	code, out := incCall(t, e.h, "POST", "/api/requests", "assistant-9", "198.51.100.9:1",
		map[string]string{"X-Aja-Client": "aja/1 (linux/arm64)"}, incSSHBody())
	if code != 201 {
		t.Fatalf("request: %d %v", code, out)
	}
	e2 := navRestart(t, e)
	l := incInbox(t, e2.h, e2.ownerCookie, "")
	if len(l) != 1 || l[0]["source_ip"] != "198.51.100.9" || l[0]["client"] != "aja/1 (linux/arm64)" {
		t.Errorf("after a restart: %v", l)
	}
}

// TestNoClientHeaderIsEmpty: a call with no client header records no client.
func TestNoClientHeaderIsEmpty(t *testing.T) {
	e := setupAgentsServer(t)
	code, out := incCall(t, e.h, "POST", "/api/requests", "assistant-6", "198.51.100.7:1", nil, incSSHBody())
	if code != 201 {
		t.Fatalf("request: %d %v", code, out)
	}
	for _, s := range incInbox(t, e.h, e.ownerCookie, "") {
		if s["client"] != nil {
			t.Errorf("client = %v, want none", s["client"])
		}
	}
}

// TestSourceIPBehindTrustedProxy: the IP on a request follows clientIP. The
// peer is the proxy; X-Forwarded-For is believed only from a trusted peer,
// and then only the part the proxy added (the last address that is not a
// trusted proxy). With no trusted_proxies, or from an untrusted peer, the
// header is ignored.
func TestSourceIPBehindTrustedProxy(t *testing.T) {
	cases := []struct {
		name    string
		trusted []string
		hops    int
		remote  string
		xff     string
		want    string
	}{
		{"envoy appends the client, pod CIDR trusted", []string{"10.42.0.0/16"}, 0, "10.42.3.4:5555", "203.0.113.9", "203.0.113.9"},
		{"a client-supplied entry before the one Envoy added is ignored", []string{"10.42.0.0/16"}, 0, "10.42.3.4:5555", "1.2.3.4, 203.0.113.9", "203.0.113.9"},
		{"no trusted_proxies: the peer, the header is ignored", nil, 0, "10.42.3.4:5555", "203.0.113.9", "10.42.3.4"},
		{"an untrusted peer cannot set the header", []string{"10.42.0.0/16"}, 0, "192.0.2.50:1", "203.0.113.9", "192.0.2.50"},
		{"proxy_hops 1: the client-supplied entry is never reached", []string{"10.42.0.0/16"}, 1, "10.42.3.4:5555", "203.0.113.77, 198.51.100.5", "198.51.100.5"},
		{"proxy_hops 2 takes the second entry from the right", []string{"10.42.0.0/16"}, 2, "10.42.3.4:5555", "9.9.9.9, 198.51.100.5, 10.42.9.9", "198.51.100.5"},
		{"proxy_hops 1 with the header missing: the peer", []string{"10.42.0.0/16"}, 1, "10.42.3.4:5555", "", "10.42.3.4"},
		{"proxy_hops 2 with one entry: the peer, no further left", []string{"10.42.0.0/16"}, 2, "10.42.3.4:5555", "203.0.113.77", "10.42.3.4"},
		{"proxy_hops 1 with garbage: the peer", []string{"10.42.0.0/16"}, 1, "10.42.3.4:5555", "not-an-ip", "10.42.3.4"},
		{"proxy_hops 1 from an untrusted peer: the peer", []string{"10.42.0.0/16"}, 1, "192.0.2.50:1", "203.0.113.77", "192.0.2.50"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := setupInactiveServer(t, "", func(cfg map[string]any) {
				if c.trusted != nil {
					cfg["trusted_proxies"] = c.trusted
				}
				if c.hops > 0 {
					cfg["proxy_hops"] = c.hops
				}
			})
			code, out := incCall(t, e.h, "POST", "/api/requests", "assistant-9", c.remote,
				map[string]string{"X-Forwarded-For": c.xff}, incSSHBody())
			if code != 201 {
				t.Fatalf("request: %d %v", code, out)
			}
			l := incInbox(t, e.h, e.ownerCookie, "")
			if len(l) != 1 || l[0]["source_ip"] != c.want {
				t.Fatalf("source_ip = %v, want %s", l[0]["source_ip"], c.want)
			}
			// The peer is kept next to it, so an admin can judge the claim.
			if peer := strings.Split(c.remote, ":")[0]; l[0]["source_peer"] != peer {
				t.Errorf("source_peer = %v, want %s", l[0]["source_peer"], peer)
			}
		})
	}
}

// TestCharterWorkerAndRefusalCarrySource: charter create, worker mint and a
// refusal record the IP and client on the audit event.
func TestCharterWorkerAndRefusalCarrySource(t *testing.T) {
	e := setupAgentsServer(t)
	hdr := map[string]string{"X-Aja-Client": "aja/9 (linux/amd64)"}
	code, chOut := incCall(t, e.h, "POST", "/api/charters", "sup-6", "198.51.100.20:1", hdr, map[string]any{
		"rules": []string{"web-access"}, "max_workers": 2, "hours": 1, "reason": "t",
	})
	if code != 201 {
		t.Fatalf("charter: %d %v", code, chOut)
	}
	chID := stringOf(chOut["id"])
	e.charterApprove(t, chID)
	if code, out := incCall(t, e.h, "POST", "/api/charters/"+chID+"/workers", "sup-6", "198.51.100.21:1", hdr, map[string]any{"name": "w1"}); code != 201 {
		t.Fatalf("worker: %d %v", code, out)
	}
	bad := incSSHBody()
	bad["command"] = "" // a full shell: no rule allows it, so the policy refuses
	if code, out := incCall(t, e.h, "POST", "/api/requests", "assistant-6", "198.51.100.22:1", hdr, bad); code == 201 {
		t.Fatalf("a full shell was accepted: %v", out)
	}
	want := map[string]string{"charter_requested": "198.51.100.20", "worker_created": "198.51.100.21", "request_refused": "198.51.100.22"}
	got := map[string]bool{}
	for _, ev := range incAudit(t, e.auditFile) {
		name, _ := ev["event"].(string)
		if ip, ok := want[name]; ok {
			got[name] = true
			if ev["ip"] != ip || ev["client"] != "aja/9 (linux/amd64)" {
				t.Errorf("%s: ip %v client %v, want %s and the client", name, ev["ip"], ev["client"], ip)
			}
		}
	}
	for name := range want {
		if !got[name] {
			t.Errorf("no %s event", name)
		}
	}
}

// TestAgentDecisionCarriesDeciderSource: an agent's decision records the
// deciding agent's IP, client and incarnation on the decision event, and the
// event keeps the requesting agent's incarnation.
func TestAgentDecisionCarriesDeciderSource(t *testing.T) {
	env := newAgentDecisionEnv(t, "")
	id, grantBytes := env.createRequest(t, "assistant-token", "deploy")
	digest := sha256.Sum256(grantBytes)
	sig := signDecision(t, env.edPriv, "approve", digest[:])
	code, out := incCall(t, env.srv.Routes(), "POST", "/api/requests/"+id+"/agent-decision", "reviewer-token",
		"198.51.100.30:1", map[string]string{"X-Aja-Client": "aja/7 (linux/amd64)"},
		map[string]any{"decision": "approve", "signature": sig})
	if code != 200 {
		t.Fatalf("decision: %d %v", code, out)
	}
	var approved map[string]any
	for _, ev := range env.auditEvents(t) {
		if ev["event"] == "approved" && ev["id"] == id {
			approved = ev
		}
	}
	if approved == nil {
		t.Fatal("no approved event")
	}
	if approved["ip"] != "198.51.100.30" || approved["client"] != "aja/7 (linux/amd64)" {
		t.Errorf("approved: ip %v client %v", approved["ip"], approved["client"])
	}
	if pi, _ := approved["person_inst"].(string); !incConfigInstRe.MatchString(pi) {
		t.Errorf("person_inst = %v, want the reviewer's config incarnation", approved["person_inst"])
	}
	if ai, _ := approved["agent_inst"].(string); !incConfigInstRe.MatchString(ai) || ai == approved["person_inst"] {
		t.Errorf("agent_inst = %v, want the requester's own incarnation", approved["agent_inst"])
	}
}

// TestInstTagInTheBrowserMatchesTheServer: aja.instTag in util.js gives the
// same short tag as instTag in incarnation.go for the same values, and
// aja.instChip puts the full incarnation in the title.
func TestInstTagInTheBrowserMatchesTheServer(t *testing.T) {
	source := srcUtilJS + `
const el = { attrs: {}, setAttribute(k, v) { this.attrs[k] = v; }, appendChild() {}, };
globalThis.document = { createElement: () => Object.assign({}, el, { attrs: {} }), createTextNode: (x) => ({ textContent: x }), getElementById: () => null };
const cases = {
  "": "",
  "config": "legacy",
  "enrolled:enr_abcdef3f9k": "3f9k",
  "config:0123456789abcdef": "cdef",
  "charter:chr_1": "chr_1".slice(1),
  "enrolled:": "",
  "nonsense": "",
  "config:fc331dcb96d0d616xyz": "6xyz",
  "enrolled:ab": "ab",
};
for (const [inst, want] of Object.entries(cases)) {
  const got = aja.instTag(inst);
  if (got !== want) { throw new Error("instTag(" + JSON.stringify(inst) + ") = " + JSON.stringify(got) + ", want " + JSON.stringify(want)); }
}
if (aja.instChip("") !== null || aja.instChip(undefined) !== null) { throw new Error("instChip of nothing is not null"); }
const chip = aja.instChip("enrolled:enr_abcdef3f9k");
if (!chip.attrs.title || chip.attrs.title.indexOf("enrolled:enr_abcdef3f9k") < 0) { throw new Error("the title lacks the full incarnation: " + JSON.stringify(chip.attrs)); }
if (chip.textContent.indexOf("3f9k") < 0) { throw new Error("the chip lacks the tag: " + chip.textContent); }
`
	runNode(t, source)
}
