// Tests for the supervisor MCP tools:
// aja_request_charter, aja_create_worker, aja_revoke_charter and the
// charter field in aja_pending_approvals, against a fake server that records
// each request's method, path and body.

package mcp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ajahq/aja/internal/client"

	"golang.org/x/crypto/ssh/agent"
)

// ---------------------------------------------------------------------------
// Fake server

type charterCall struct {
	Method string
	Path   string
	Body   []byte
}

type fakeCharterServer struct {
	calls []charterCall

	// charter response
	charterID   string
	charterResp int
	charterOut  map[string]any

	// worker response
	workerResp int
	workerOut  map[string]any

	// revoke response
	revokeResp int
	revokeOut  map[string]any

	// pending response
	pendingOut []byte
}

func (f *fakeCharterServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/charters", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.calls = append(f.calls, charterCall{r.Method, r.URL.Path, body})
		if f.charterResp != 0 {
			w.WriteHeader(f.charterResp)
			out, _ := json.Marshal(f.charterOut)
			w.Write(out)
			return
		}
		w.WriteHeader(201)
		fmt.Fprintf(w, `{"id":"%s","state":"pending"}`, f.charterID)
	})
	mux.HandleFunc("POST /api/charters/{id}/workers", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.calls = append(f.calls, charterCall{r.Method, r.URL.Path, body})
		if f.workerResp != 0 {
			w.WriteHeader(f.workerResp)
			out, _ := json.Marshal(f.workerOut)
			w.Write(out)
			return
		}
		w.WriteHeader(201)
		fmt.Fprintf(w, `{"agent":"architect/w1","token":"tok-abc","expires_at":1700003600}`)
	})
	mux.HandleFunc("POST /api/charters/{id}/revoke", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.calls = append(f.calls, charterCall{r.Method, r.URL.Path, body})
		if f.revokeResp != 0 {
			w.WriteHeader(f.revokeResp)
			out, _ := json.Marshal(f.revokeOut)
			w.Write(out)
			return
		}
		w.Write([]byte(`{"state":"revoked"}`))
	})
	mux.HandleFunc("GET /api/agent/pending", func(w http.ResponseWriter, r *http.Request) {
		f.calls = append(f.calls, charterCall{r.Method, r.URL.Path, nil})
		w.Write(f.pendingOut)
	})
	return mux
}

// newCharterTest builds an Approver with an ed25519 key and a fake server
// for the charter endpoints.
func newCharterTest(t *testing.T, f *fakeCharterServer) *Approver {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	line := ed25519KeyLine(t, priv)
	kr := agent.NewKeyring()
	_ = kr.Add(agent.AddedKey{PrivateKey: priv})
	sock := testAgent(t, kr)

	ts := httptest.NewServer(f.handler())
	t.Cleanup(ts.Close)
	c, err := client.New(ts.URL, "token")
	if err != nil {
		t.Fatal(err)
	}
	app, err := NewApprover(line, sock, c)
	if err != nil {
		t.Fatal(err)
	}
	app.Dial = func(ctx context.Context) (io.ReadWriter, error) {
		conn, err := net.Dial("unix", sock)
		if err != nil {
			return nil, err
		}
		return conn, nil
	}
	return app
}

// ---------------------------------------------------------------------------
// aja_request_charter

func TestRequestCharter(t *testing.T) {
	f := &fakeCharterServer{charterID: "chr_test123"}
	app := newCharterTest(t, f)

	res := toolCallRequestCharter(app, mustJSON(map[string]any{
		"rules":       []string{"web-access", "lab-pods"},
		"max_workers": 5,
		"hours":       2,
		"reason":      "need to delegate web work",
	}))
	if res.IsError {
		t.Fatalf("tool error: %v", res)
	}
	text := resultText(t, res)
	want := "charter chr_test123 pending (waiting for a human to approve)"
	if text != want {
		t.Fatalf("text = %q, want %q", text, want)
	}

	// Check the recorded call.
	if len(f.calls) != 1 {
		t.Fatalf("got %d calls, want 1", len(f.calls))
	}
	call := f.calls[0]
	if call.Method != "POST" {
		t.Fatalf("method = %q, want POST", call.Method)
	}
	if call.Path != "/api/charters" {
		t.Fatalf("path = %q, want /api/charters", call.Path)
	}
	var body map[string]any
	if err := json.Unmarshal(call.Body, &body); err != nil {
		t.Fatal(err)
	}
	if body["max_workers"] != float64(5) {
		t.Fatalf("max_workers = %v, want 5", body["max_workers"])
	}
	if body["hours"] != float64(2) {
		t.Fatalf("hours = %v, want 2", body["hours"])
	}
	if body["reason"] != "need to delegate web work" {
		t.Fatalf("reason = %v", body["reason"])
	}
	rules, _ := body["rules"].([]any)
	if len(rules) != 2 || rules[0] != "web-access" || rules[1] != "lab-pods" {
		t.Fatalf("rules = %v", rules)
	}
}

// ---------------------------------------------------------------------------
// aja_create_worker

func TestCreateWorker(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	f := &fakeCharterServer{}
	app := newCharterTest(t, f)

	res := toolCallCreateWorker(app, mustJSON(map[string]any{
		"charter_id": "chr_test123",
		"name":       "w1",
	}))
	if res.IsError {
		t.Fatalf("tool error: %v", res)
	}
	text := resultText(t, res)

	// The output carries agent, expires_at and the path of the token file,
	// never the token.
	if !strings.Contains(text, "agent: architect/w1") {
		t.Fatalf("missing agent line: %s", text)
	}
	if !strings.Contains(text, "expires_at: 1700003600") {
		t.Fatalf("missing expires_at: %s", text)
	}
	if strings.Contains(text, "tok-abc") {
		t.Fatalf("the token is in the tool result: %s", text)
	}
	var path string
	for _, l := range strings.Split(text, "\n") {
		if p, ok := strings.CutPrefix(l, "token_file: "); ok {
			path = p
		}
	}
	if path == "" {
		t.Fatalf("no token_file line: %s", text)
	}
	st, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
		t.Fatalf("token file mode %v, want a regular 0600 file", st.Mode())
	}
	if got, _ := os.ReadFile(path); strings.TrimSpace(string(got)) != "tok-abc" {
		t.Fatalf("token file holds %q", got)
	}
	if dst, _ := os.Stat(filepath.Dir(path)); dst.Mode().Perm()&0077 != 0 {
		t.Fatalf("token dir mode %v", dst.Mode())
	}

	// Check the recorded call.
	if len(f.calls) != 1 {
		t.Fatalf("got %d calls, want 1", len(f.calls))
	}
	call := f.calls[0]
	if call.Method != "POST" {
		t.Fatalf("method = %q, want POST", call.Method)
	}
	if call.Path != "/api/charters/chr_test123/workers" {
		t.Fatalf("path = %q, want /api/charters/chr_test123/workers", call.Path)
	}
	var body map[string]any
	if err := json.Unmarshal(call.Body, &body); err != nil {
		t.Fatal(err)
	}
	if body["name"] != "w1" {
		t.Fatalf("name = %v, want w1", body["name"])
	}
}

// ---------------------------------------------------------------------------
// aja_revoke_charter

func TestRevokeCharter(t *testing.T) {
	f := &fakeCharterServer{}
	app := newCharterTest(t, f)

	res := toolCallRevokeCharter(app, mustJSON(map[string]any{
		"charter_id": "chr_test123",
	}))
	if res.IsError {
		t.Fatalf("tool error: %v", res)
	}
	text := resultText(t, res)
	if text != "state: revoked" {
		t.Fatalf("text = %q, want state: revoked", text)
	}

	// Check the recorded call.
	if len(f.calls) != 1 {
		t.Fatalf("got %d calls, want 1", len(f.calls))
	}
	call := f.calls[0]
	if call.Method != "POST" {
		t.Fatalf("method = %q, want POST", call.Method)
	}
	if call.Path != "/api/charters/chr_test123/revoke" {
		t.Fatalf("path = %q, want /api/charters/chr_test123/revoke", call.Path)
	}
}

// TestCharterToolErrors: the server's refusal of aja_request_charter,
// aja_create_worker and aja_revoke_charter reaches the agent as an error
// result whose text is the server's error code.
func TestCharterToolErrors(t *testing.T) {
	reqArgs := func(rule string, hours int) map[string]any {
		return map[string]any{"rules": []string{rule}, "max_workers": 1, "hours": hours, "reason": "test"}
	}
	workerArgs := func(charter, name string) map[string]any {
		return map[string]any{"charter_id": charter, "name": name}
	}
	for _, tc := range []struct {
		tool   string
		status int
		code   string
		args   map[string]any
	}{
		{"request", 403, "not_a_supervisor", reqArgs("web-access", 1)},
		{"request", 400, "bad_request", reqArgs("web-access", 999)},
		{"request", 400, "unknown_rule", reqArgs("nonexistent", 1)},
		{"worker", 404, "not_found", workerArgs("chr_nonexistent", "w1")},
		{"worker", 409, "worker_exists", workerArgs("chr_test123", "w1")},
		{"worker", 403, "too_many_workers", workerArgs("chr_test123", "w6")},
		{"worker", 403, "not_active", workerArgs("chr_test123", "w1")},
		{"revoke", 404, "not_found", map[string]any{"charter_id": "chr_nonexistent"}},
		{"revoke", 409, "already_revoked", map[string]any{"charter_id": "chr_test123"}},
	} {
		t.Run(tc.tool+"/"+tc.code, func(t *testing.T) {
			out := map[string]any{"error": tc.code}
			f := &fakeCharterServer{}
			var call func(*Approver, json.RawMessage) toolResult
			switch tc.tool {
			case "request":
				f.charterResp, f.charterOut, call = tc.status, out, toolCallRequestCharter
			case "worker":
				f.workerResp, f.workerOut, call = tc.status, out, toolCallCreateWorker
			default:
				f.revokeResp, f.revokeOut, call = tc.status, out, toolCallRevokeCharter
			}
			res := call(newCharterTest(t, f), mustJSON(tc.args))
			if !res.IsError {
				t.Fatalf("expected error, got %v", res)
			}
			if text := resultText(t, res); text != tc.code {
				t.Fatalf("text = %q, want %s", text, tc.code)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// aja_pending_approvals charter field

func TestPendingApprovalsCharterField(t *testing.T) {
	// Build a pending item with a charter field.
	sshGrant, _ := json.Marshal(map[string]any{
		"version": "aja-poc/2", "id": "req_1", "agent": "architect/w1",
		"host": "web1", "login": "deploy", "command": "uptime",
		"ttl_seconds": 600, "reason": "check the disk",
		"approval_expires_at": 1700000600,
	})
	item := client.PendingItem{
		ID: "req_1", Agent: "architect/w1", Kind: "ssh",
		CreatedAt: 1700000000, ApprovalExpiresAt: 1700000600,
		Requirements: []client.AgentRequirement{{Rule: "web-access", Approvals: 1, Have: 0}},
		GrantB64:     base64.StdEncoding.EncodeToString(sshGrant),
		Charter:      "chr_test123",
	}
	text := pendingItemText(item)
	if !strings.Contains(text, "charter: chr_test123") {
		t.Fatalf("missing charter line: %s", text)
	}
	// The charter line should be present.
	found := false
	for _, l := range strings.Split(text, "\n") {
		if l == "charter: chr_test123" {
			found = true
		}
	}
	if !found {
		t.Fatalf("charter line not on its own line: %s", text)
	}
}

func TestPendingApprovalsNoCharterField(t *testing.T) {
	// Build a pending item without a charter field.
	sshGrant, _ := json.Marshal(map[string]any{
		"version": "aja-poc/2", "id": "req_1", "agent": "assistant",
		"host": "web1", "login": "deploy", "command": "uptime",
		"ttl_seconds": 600, "reason": "check the disk",
		"approval_expires_at": 1700000600,
	})
	item := client.PendingItem{
		ID: "req_1", Agent: "assistant", Kind: "ssh",
		CreatedAt: 1700000000, ApprovalExpiresAt: 1700000600,
		Requirements: []client.AgentRequirement{{Rule: "web-access", Approvals: 1, Have: 0}},
		GrantB64:     base64.StdEncoding.EncodeToString(sshGrant),
	}
	text := pendingItemText(item)
	if strings.Contains(text, "charter:") {
		t.Fatalf("unexpected charter line: %s", text)
	}
}

// ---------------------------------------------------------------------------
// Tool listing gated on approver config

func TestSupervisorToolsListedWithApprover(t *testing.T) {
	f := &fakeCharterServer{}
	app := newCharterTest(t, f)

	cs := newTestSession(t, nil, nil, app)
	names := map[string]bool{}
	for _, tool := range listTools(t, cs) {
		names[tool.Name] = true
	}
	for _, want := range []string{"aja_request_charter", "aja_create_worker", "aja_revoke_charter", "aja_pending_approvals", "aja_decide"} {
		if !names[want] {
			t.Fatalf("tool %q not listed", want)
		}
	}
}
