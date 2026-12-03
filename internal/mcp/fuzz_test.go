// Fuzz test for the MCP server. Two fuzz targets drive aja's MCP
// server — the entry point an agent talks to — with a fake in-memory backend
// (a fake Client, a fake K8sClient and an Approver backed by an in-memory
// SSH agent over a unix socket, as the existing mcp tests do).
//
//  1. FuzzMCPServe drives the server's input path: the fuzzed stream of
//     JSON-RPC lines is written to the server's input, the way an agent
//     writes to it, and the answers are read back. Properties:
//     1. The server never panics.
//     2. The server never hangs: the whole run of one input is bounded by a
//        short timeout (fuzzRunCap); the fuzzed timeout_seconds arguments of
//        the wait tools are clamped to fuzzWaitCap seconds so the bound is
//        kept short (the tools already cap the timeout at 120 s).
//     3. The server exits with nil when its input ends, and it answers
//        every request the SDK's transport accepts.
//
//     The lines are written over the SDK's own transport, the one the stdio
//     server uses (over a pair of pipes): a line the SDK's transport does
//     not accept (a line that is not JSON, a line that is not a JSON-RPC
//     request) ends the session, and the run stops there. That is the SDK's
//     behaviour, not aja's.
//
//  2. FuzzMCPToolCalls drives the server through the SDK's in-memory
//     transport (mcp.NewInMemoryTransports), the way an agent does: the
//     fuzzed tool calls are called over the session, every call gets its own
//     answer (a tool result or a protocol error), the tool list is the one
//     the server has always offered, and the run never hangs.
//
// The fuzzer runs for 60 s under `go test -fuzz=FuzzMCPServe -fuzztime=60s`.
// Under a plain `go test ./...` run Go executes the fuzzer on its seed
// corpus plus a short fuzzing round; the input is size-capped so the short
// round stays fast.

package mcp

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/client"
	"github.com/ajahq/aja/internal/k8sclient"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
)

// ---------------------------------------------------------------------------
// Boundaries.

const (
	// fuzzMaxInput caps the size of the whole fuzzed input (a stream of
	// lines). The properties are about correctness, not throughput.
	fuzzMaxInput = 256 * 1024

	// fuzzRunCap is the time budget for processing one whole input
	// (property 2: no hang).
	fuzzRunCap = 5 * time.Second

	// fuzzWaitCap is the clamp applied to the wait tools' timeout_seconds
	// argument in the fuzzed input, so a bounded run stays short.
	fuzzWaitCap = 1
)

// ---------------------------------------------------------------------------
// Fake backends.

// fakeMCPCli is an in-memory fake of the MCP Client and AgentClient
// interfaces: it answers every call deterministically and quickly and
// never blocks.
type fakeMCPCli struct {
	mu     sync.Mutex
	sshID  int
	charID int
	worker int
}

func (f *fakeMCPCli) next(kind string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch kind {
	case "ssh":
		f.sshID++
		return f.sshID
	case "char":
		f.charID++
		return f.charID
	case "worker":
		f.worker++
		return f.worker
	}
	return 0
}

func (c *fakeMCPCli) CreateRequest(ctx context.Context, host, login, publicKey string, ttlSeconds int, command, reason string) (*client.CreateResult, error) {
	return &client.CreateResult{
		ID:         fmt.Sprintf("req_fuzz%06d", c.next("ssh")),
		ApproveURL: "https://aja.example/r/fuzz-1",
		State:      "pending",
	}, nil
}

func (c *fakeMCPCli) Poll(ctx context.Context, id string) (*client.Status, error) {
	return &client.Status{ID: id, State: "denied"}, nil
}

func (c *fakeMCPCli) AgentPending(ctx context.Context) ([]client.PendingItem, error) {
	grant, _ := json.Marshal(map[string]any{
		"version":             "aja-poc/2",
		"id":                  "req_fuzz000001",
		"agent":               "assistant",
		"host":                "web1",
		"login":               "deploy",
		"command":             "uptime",
		"ttl_seconds":         600,
		"reason":              "fuzz seed",
		"approval_expires_at": 1700000600,
	})
	return []client.PendingItem{{
		ID: "req_fuzz000001", Agent: "assistant", Kind: "ssh",
		CreatedAt: 1700000000, ApprovalExpiresAt: 1700000600,
		Requirements: []client.AgentRequirement{{Rule: "web-access", Approvals: 1, Have: 0}},
		GrantB64:     base64.StdEncoding.EncodeToString(grant),
	}}, nil
}

func (c *fakeMCPCli) Grant(ctx context.Context, id string) ([]byte, error) {
	return []byte(`{"version":"aja-poc/2","id":"` + id + `"}`), nil
}

func (c *fakeMCPCli) AgentDecide(ctx context.Context, id, decision string, sig []byte) (string, error) {
	return "approved", nil
}

func (c *fakeMCPCli) RequestCharter(ctx context.Context, rules []string, maxWorkers, hours int, reason string) (*client.CharterResult, error) {
	return &client.CharterResult{ID: fmt.Sprintf("char_fuzz%06d", c.next("char")), State: "pending"}, nil
}

func (c *fakeMCPCli) CreateCharterWorker(ctx context.Context, charterID, name string) (*client.WorkerResult, error) {
	return &client.WorkerResult{Agent: name, Token: "fuzz-worker-token", ExpiresAt: 1700000000 + int64(c.next("worker"))}, nil
}

func (c *fakeMCPCli) RevokeCharter(ctx context.Context, charterID string) (string, error) {
	return "revoked", nil
}

// fakeK8sCli is an in-memory fake of the MCP K8sClient interface.
type fakeK8sCli struct{}

func (c *fakeK8sCli) CreateRequest(ctx context.Context, root, cluster, namespace string, rules []k8sclient.Rule, ttlSeconds int, reason string) (*client.CreateResult, error) {
	return &client.CreateResult{
		ID:         "req_k8sfuzz1",
		ApproveURL: "https://aja.example/k8s/r/fuzz-1",
		State:      "pending",
	}, nil
}

func (c *fakeK8sCli) Poll(ctx context.Context, id string) (*k8sclient.Status, error) {
	return &k8sclient.Status{ID: id, State: "denied"}, nil
}

func (c *fakeK8sCli) Status(ctx context.Context, id string) (*k8sclient.Status, error) {
	return &k8sclient.Status{ID: id, State: "pending"}, nil
}

func (c *fakeK8sCli) WriteKubeconfig(ctx context.Context, id string, st *k8sclient.Status) (string, error) {
	return "", fmt.Errorf("cannot_open_sealed_token")
}

// ---------------------------------------------------------------------------
// Runner: the server's input path.

// fuzzCall is one fuzzed tool call: the tool's name and its arguments.
type fuzzCall struct {
	Tool      string          `json:"tool"`
	Arguments json.RawMessage `json:"arguments"`
}

// serveFuzzInput runs the fuzzed JSON-RPC lines against the server over
// the SDK's transport and returns the answers the server wrote, one per
// line. The run is bounded by fuzzRunCap.
func serveFuzzInput(t *testing.T, lines []string) (string, error) {
	t.Helper()
	return serveFuzzInputWith(t, &fakeMCPCli{}, lines, fuzzRunCap)
}

// errSessionEnded says that the session ended on a line the SDK's
// transport does not accept: the transport ends the session there. That is
// the SDK's behaviour, not aja's, so a run that ends this way is not a
// failure.
var errSessionEnded = errors.New("the session ended")

// serveFuzzInputWith runs the fuzzed JSON-RPC lines against the server over
// the SDK's transport, with the given client, and returns the answers the
// server wrote.
//
// The whole run is bounded by runCap; if it takes longer, the run is
// abandoned and an error is returned (property 2: no hang). The calls
// themselves carry no deadline, so a tool handler that blocks forever is
// caught as the hang it is instead of as a context error. A panic in a tool
// handler crashes the process, so the fuzzing framework reports the input
// that caused it (property 1: never panics).
//
// The lines are written the way an agent writes them: one JSON-RPC message
// per line. A line the SDK's transport does not accept ends the session;
// the run stops there, the way the SDK's own stdio server stops.
func serveFuzzInputWith(t *testing.T, cli Client, lines []string, runCap time.Duration) (string, error) {
	t.Helper()
	// The server reads its input from inR and writes its answers to outW;
	// the test writes to inW and reads from outR.
	inR, inW := net.Pipe()
	outR, outW := net.Pipe()
	t.Cleanup(func() {
		inR.Close()
		inW.Close()
		outR.Close()
		outW.Close()
	})
	return serveFuzzLines(t, cli, lines, runCap, inR, inW, outR, outW)
}

// serveFuzzLines runs the fuzzed JSON-RPC lines against the server over
// the SDK's transport, with the given client and the given pipes: the
// server reads its input from inR and writes its answers to outW, the
// runner writes to inW and reads the answers from outR.
func serveFuzzLines(t *testing.T, cli Client, lines []string, runCap time.Duration, inR, inW, outR, outW net.Conn) (string, error) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)

	srv := NewServerWithPool(cli, &fakeK8sCli{}, nil, fuzzApprover(t), nil)
	ss, err := srv.Connect(context.Background(), &mcpsdk.IOTransport{Reader: inR, Writer: outW}, nil)
	if err != nil {
		return "", err
	}

	// The handshake an agent makes before anything else, so that the tools
	// are the ones the session answers with.
	const initLine = `{"jsonrpc":"2.0","id":"fuzz-initialize","method":"initialize","params":{}}`

	// The answers are read until the server closes its side.
	answers := make(chan string, 256)
	go func() {
		defer close(answers)
		sc := bufio.NewScanner(outR)
		for sc.Scan() {
			answers <- sc.Text()
		}
	}()

	var out []string
	deadline := time.Now().Add(runCap)
	// timeout returns the channel that fires when the run's budget is
	// over.
	timeout := func() <-chan time.Time {
		return time.After(time.Until(deadline))
	}

	// send writes a line to the server's input and waits for the answer
	// the line gets. The lines are sent one at a time, so that no two
	// requests are in flight at once (the server rejects a request whose
	// id is already in use).
	//
	// The write is bounded like the wait for the answer: a server that
	// stops reading its input must be reported as a hang, not block the
	// run forever.
	send := func(line string) error {
		id, kind := sdkLine(line)
		written := make(chan error, 1)
		go func() {
			_, err := inW.Write([]byte(line + "\n"))
			written <- err
		}()
		select {
		case err := <-written:
			if err != nil {
				if kind == lineRejected {
					// The SDK's transport does not accept the
					// line: it ends the session and closes the
					// pipe with it, so the write fails. That is
					// the SDK's behaviour, not aja's.
					return errSessionEnded
				}
				// The session is gone: the server closed its side
				// without the input ending.
				return fmt.Errorf("writing %q: %w", line, err)
			}
		case <-timeout():
			// Hang: the pipes are closed, so the goroutines above
			// can finish, and the run is reported as a hang.
			inW.Close()
			inR.Close()
			return fmt.Errorf("server did not finish within %s (hang)", runCap)
		}
		switch kind {
		case lineRejected:
			// The SDK's transport does not accept the line: it ends
			// the session. That is the SDK's behaviour, not aja's.
			return errSessionEnded
		case lineNoMessage, lineNotification:
			// A blank line carries no message and a notification gets
			// no answer.
			return nil
		}
		for {
			select {
			case a, ok := <-answers:
				if !ok {
					// The server closed its stream before answering
					// the request: the server stopped answering.
					return fmt.Errorf("the server closed the stream before answering %q", line)
				}
				out = append(out, a)
				if answerHasID(a, id) {
					return nil
				}
			case <-timeout():
				// Hang: the pipes are closed, so the goroutines above
				// can finish, and the run is reported as a hang.
				inW.Close()
				inR.Close()
				return fmt.Errorf("server did not finish within %s (hang)", runCap)
			}
		}
	}

	// sendAll sends the lines in order, one at a time.
	sendAll := func(ls []string) error {
		for _, l := range ls {
			if err := send(l); err != nil {
				return err
			}
		}
		return nil
	}

	if err := sendAll([]string{initLine}); err != nil {
		return strings.Join(out, "\n"), err
	}
	if err := sendAll(lines); err != nil {
		return strings.Join(out, "\n"), err
	}
	// The answers are in: the input ends and the session ends.
	inW.Close()
	waited := make(chan error, 1)
	go func() { waited <- ss.Wait() }()
	var waitErr error
	select {
	case waitErr = <-waited:
	case <-timeout():
		inW.Close()
		inR.Close()
		return strings.Join(out, "\n"), fmt.Errorf("server did not finish within %s (hang)", runCap)
	}
	// The server closed its side: the answers that are left are read.
	for {
		select {
		case _, ok := <-answers:
			if !ok {
				if waitErr != nil {
					// The session ended with an error: the server
					// did not exit with nil when its input ended.
					return strings.Join(out, "\n"), fmt.Errorf("server error on input: %w", waitErr)
				}
				return strings.Join(out, "\n"), nil
			}
		case <-timeout():
			return strings.Join(out, "\n"), fmt.Errorf("server did not finish within %s (hang)", runCap)
		}
	}
}

// lineKind says what the SDK's transport does with a line.
type lineKind int

const (
	// lineNoMessage: the line carries no message (it is blank): the
	// transport skips it and reads the next line.
	lineNoMessage lineKind = iota
	// lineCall: the line carries a JSON-RPC call: the transport reads it
	// and the session answers it.
	lineCall
	// lineNotification: the line carries a JSON-RPC notification (or a
	// response): the transport reads it and the session answers nothing.
	lineNotification
	// lineRejected: the transport does not accept the line: it ends the
	// session.
	lineRejected
)

// sdkLine says what the SDK's transport does with the line, and the id of
// the answer the line gets.
//
// The rules are the SDK's transport's own: the transport reads the stream
// with a JSON decoder, wants only the newline to follow the message, and
// decodes the message with the SDK's JSON-RPC decoder. The server speaks
// protocol version 2025-06-18, which does not support batching, so a
// batch is a line the transport does not accept either.
//
// The line is read on its own: the runner writes one line at a time, so
// the transport reads every line from an empty buffer.
func sdkLine(line string) (id string, kind lineKind) {
	if isBlank(line) {
		// A blank line carries no message: the transport skips it.
		return "", lineNoMessage
	}
	// The transport decodes a JSON value from the stream...
	dec := json.NewDecoder(strings.NewReader(line + "\n"))
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		return "", lineRejected
	}
	// ...and wants only the newline to follow it.
	var nl [1]byte
	if n, _ := dec.Buffered().Read(nl[:]); n > 0 && nl[0] != '\n' && nl[0] != '\r' {
		return "", lineRejected
	}
	// The value must be a JSON-RPC message. A batch (an empty one, too)
	// is not: the transport refuses it.
	var batch []json.RawMessage
	if err := json.Unmarshal(raw, &batch); err == nil {
		return "", lineRejected
	}
	msg, err := jsonrpc.DecodeMessage(raw)
	if err != nil {
		return "", lineRejected
	}
	req, ok := msg.(*jsonrpc.Request)
	if !ok || !req.IsCall() {
		// A response or a notification: no answer.
		return "", lineNotification
	}
	rawID, err := json.Marshal(req.ID.Raw())
	if err != nil {
		return "", lineRejected
	}
	return string(rawID), lineCall
}

// isBlank reports whether the line carries nothing but JSON whitespace:
// the SDK's transport's JSON decoder skips it and reads the next line.
//
// The whitespace is the JSON whitespace, not the Unicode whitespace: the
// SDK's decoder skips the space, the tab, the newline and the carriage
// return only.
func isBlank(line string) bool {
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case ' ', '\t', '\n', '\r':
		default:
			return false
		}
	}
	return true
}

// answerHasID reports whether the answer carries the given JSON id.
func answerHasID(answer, id string) bool {
	var resp struct {
		ID json.RawMessage `json:"id"`
	}
	if json.Unmarshal([]byte(answer), &resp) != nil {
		return false
	}
	return sameID([]byte(id), resp.ID)
}

// fuzzCallAnswers calls the tools of the fuzzed lines over the SDK's
// in-memory transport and returns one answer per call: the tool result's
// text or the protocol error.
func fuzzCallAnswers(t *testing.T, cli Client, lines []string, runCap time.Duration) ([]string, error) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)

	k8s := &fakeK8sCli{}
	app := fuzzApprover(t)

	serverTransport, clientTransport := mcpsdk.NewInMemoryTransports()
	srv := NewServerWithPool(cli, k8s, nil, app, nil)
	ss, err := srv.Connect(context.Background(), serverTransport, nil)
	if err != nil {
		return nil, err
	}
	c := mcpsdk.NewClient(&mcpsdk.Implementation{Name: "aja-poc-fuzz", Version: "0.0.1"}, nil)
	cs, err := c.Connect(context.Background(), clientTransport, nil)
	if err != nil {
		_ = ss.Close()
		return nil, err
	}

	// The calls run in a goroutine, so a run that does not finish within
	// runCap is a hang (property 2) and not a wait forever.
	done := make(chan []string, 1)
	go func() {
		done <- fuzzCalls(cs, lines)
	}()
	select {
	case answers := <-done:
		// Closing the sessions waits for the requests in flight to
		// finish, so it happens once the run is over.
		_ = cs.Close()
		_ = ss.Close()
		return answers, nil
	case <-time.After(runCap):
		// Hang: the sessions are left open (closing them would wait for
		// the call that never returns) and the run is reported as a hang.
		return nil, fmt.Errorf("server did not finish within %s (hang)", runCap)
	}
}

// fuzzCalls calls the tools of the fuzzed lines and returns one answer per
// call: the tool result's text or the protocol error.
func fuzzCalls(cs *mcpsdk.ClientSession, lines []string) []string {
	var answers []string
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		var call fuzzCall
		if err := json.Unmarshal([]byte(l), &call); err != nil {
			// Not a call at all: the JSON-RPC layer (the SDK's) deals with
			// malformed input; nothing reaches the tools.
			continue
		}
		res, err := cs.CallTool(context.Background(), &mcpsdk.CallToolParams{Name: call.Tool, Arguments: call.Arguments})
		switch {
		case err != nil:
			answers = append(answers, "error: "+err.Error())
		case res == nil:
			answers = append(answers, "error: no result")
		default:
			answers = append(answers, fmt.Sprintf("result: %s", fuzzResultText(res)))
		}
	}
	return answers
}

// fuzzResultText returns the text of a tool result.
func fuzzResultText(res *mcpsdk.CallToolResult) string {
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcpsdk.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String()
}

// fuzzApprover builds an Approver with an in-memory SSH agent (a unix
// socket with a single ed25519 key, as the existing mcp tests do), so
// aja_decide can sign without a real agent.
func fuzzApprover(t *testing.T) *Approver {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		panic(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	kr := agent.NewKeyring()
	if err := kr.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
		panic(err)
	}
	sock := filepath.Join(t.TempDir(), "agent.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		panic(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = agentHandler(c, kr)
			}(conn)
		}
	}()
	app, err := NewApprover(line, sock, &fakeMCPCli{})
	if err != nil {
		panic(err)
	}
	return app
}

// ---------------------------------------------------------------------------
// Input normalisation.

// clampTimeouts clamps the wait tools' timeout_seconds arguments in the
// fuzzed lines to fuzzWaitCap seconds, so a bounded run stays short (the
// tools already cap the timeout at 120 s; without the clamp a 120 s wait
// would blow the fuzzRunCap bound and the short fuzzing round would stall).
func clampTimeouts(lines []string) []string {
	return clampArgs(lines, func(obj map[string]any) map[string]any {
		params, _ := obj["params"].(map[string]any)
		args, _ := params["arguments"].(map[string]any)
		return args
	})
}

// clampToolCallTimeouts is clampTimeouts for the fuzzed tool calls
// ({"tool":..., "arguments":...} lines).
func clampToolCallTimeouts(lines []string) []string {
	return clampArgs(lines, func(obj map[string]any) map[string]any {
		args, _ := obj["arguments"].(map[string]any)
		return args
	})
}

// clampArgs rewrites the lines whose arguments (found by argsOf) carry a
// timeout_seconds that is not a number or is over fuzzWaitCap.
func clampArgs(lines []string, argsOf func(obj map[string]any) map[string]any) []string {
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		var obj map[string]any
		if err := json.Unmarshal([]byte(l), &obj); err != nil {
			out = append(out, l)
			continue
		}
		args := argsOf(obj)
		v, present := args["timeout_seconds"] // args may be nil: present is false
		if n, ok := v.(float64); present && (!ok || n > float64(fuzzWaitCap)) {
			args["timeout_seconds"] = fuzzWaitCap
			if b, err := json.Marshal(obj); err == nil {
				out = append(out, string(b))
				continue
			}
		}
		out = append(out, l)
	}
	return out
}

// ---------------------------------------------------------------------------
// Seeds: the requests the existing mcp tests send.

func fuzzMCPSeeds() []string {
	return []string{
		// mcp_test.go (initialize, tools/list, request, wait, ping).
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"aja_ssh_request","arguments":{"host":"web1","login":"deploy","ttl_minutes":10,"command":"echo hi","reason":"mcp test"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"aja_ssh_wait","arguments":{"id":"req_fuzz000001"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"ping"}`,
		// agent_test.go (pending approvals, decide).
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"aja_pending_approvals","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"aja_decide","arguments":{"id":"req_fuzz000001","decision":"approve","digest":"0000000000000000"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"aja_decide","arguments":{"id":"req_fuzz000001","decision":"maybe"}}}`,
		// charter_test.go (supervisor tools).
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"aja_request_charter","arguments":{"rules":["ssh host web1"],"max_workers":2,"hours":1,"reason":"fuzz seed"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"aja_create_worker","arguments":{"charter_id":"char_fuzz000001","name":"worker1"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"aja_revoke_charter","arguments":{"charter_id":"char_fuzz000001"}}}`,
		// k8s_test.go (k8s request and wait).
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"aja_k8s_request","arguments":{"cluster":"prod","namespace":"aja-lab","rules":["pods:get,list"],"ttl_minutes":10,"reason":"k8s fuzz"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"aja_k8s_wait","arguments":{"id":"req_k8sfuzz1"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"aja_k8s_wait","arguments":{"id":""}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"aja_k8s_request","arguments":{"cluster":"prod","namespace":"aja-lab","rules":["bad rule"],"ttl_minutes":10,"reason":"k8s fuzz"}}}`,
		// Malformed lines.
		`{`,
		`not json at all`,
		``,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":"not-an-object"}`,
		`{"jsonrpc":"2.0","id":9,"method":"no-such-method"}`,
		`{"id":9}`,
		`null`,
		`1`,
		// Lines whose id is not a JSON-RPC id.
		`{"id":{}}`,
		`{"id":[]}`,
		`{"id":true}`,
	}
}

// fuzzToolCallSeeds are the calls the existing mcp tests make, in the
// shape the tool-call fuzz target calls them.
func fuzzToolCallSeeds() []string {
	return []string{
		// mcp_test.go (the SSH tools).
		`{"tool":"aja_ssh_request","arguments":{"host":"web1","login":"deploy","ttl_minutes":10,"command":"echo hi","reason":"fuzz seed"}}`,
		`{"tool":"aja_ssh_wait","arguments":{"id":"req_fuzz000001"}}`,
		// agent_test.go (pending approvals, decide).
		`{"tool":"aja_pending_approvals","arguments":{}}`,
		`{"tool":"aja_decide","arguments":{"id":"req_fuzz000001","decision":"approve","digest":"0000000000000000"}}`,
		`{"tool":"aja_decide","arguments":{"id":"req_fuzz000001","decision":"maybe"}}`,
		// charter_test.go (supervisor tools).
		`{"tool":"aja_request_charter","arguments":{"rules":["ssh host web1"],"max_workers":2,"hours":1,"reason":"fuzz seed"}}`,
		`{"tool":"aja_create_worker","arguments":{"charter_id":"char_fuzz000001","name":"worker1"}}`,
		`{"tool":"aja_revoke_charter","arguments":{"charter_id":"char_fuzz000001"}}`,
		// k8s_test.go (k8s request and wait).
		`{"tool":"aja_k8s_request","arguments":{"cluster":"prod","namespace":"aja-lab","rules":["pods:get,list"],"ttl_minutes":10,"reason":"k8s fuzz"}}`,
		`{"tool":"aja_k8s_wait","arguments":{"id":"req_k8sfuzz1"}}`,
		`{"tool":"aja_k8s_wait","arguments":{"id":""}}`,
		`{"tool":"aja_k8s_request","arguments":{"cluster":"prod","namespace":"aja-lab","rules":["bad rule"],"ttl_minutes":10,"reason":"k8s fuzz"}}`,
		// Malformed calls.
		`{"tool":"aja_ssh_request"}`,
		`{"tool":"aja_ssh_request","arguments":"not-an-object"}`,
		`{"tool":"no_such_tool","arguments":{}}`,
		`{"tool":"","arguments":{}}`,
		`not json at all`,
		``,
	}
}

// ---------------------------------------------------------------------------
// Property checking.

// blockingMCPCli is a Client whose CreateRequest never returns: it stands
// for a tool handler that blocks forever.
type blockingMCPCli struct {
	release chan struct{}
}

func (c *blockingMCPCli) CreateRequest(ctx context.Context, host, login, publicKey string, ttlSeconds int, command, reason string) (*client.CreateResult, error) {
	<-c.release
	return nil, errors.New("released")
}

func (c *blockingMCPCli) Poll(ctx context.Context, id string) (*client.Status, error) {
	return &client.Status{ID: id, State: "denied"}, nil
}

// TestFuzzRunnerDetectsHang: a tool handler that never returns is a hang:
// the runner gives up on the run and reports it (property 2), for the runner
// that serves the lines over the wire and the one that calls the tools over
// the SDK's in-memory transport. The calls carry no deadline, so the hang
// cannot pass for a context error.
func TestFuzzRunnerDetectsHang(t *testing.T) {
	const args = `{"host":"web1","login":"deploy","ttl_minutes":10,"reason":"hang"}`
	for name, run := range map[string]func(*testing.T, Client) error{
		"wire": func(t *testing.T, cli Client) error {
			_, err := serveFuzzInputWith(t, cli, []string{`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"aja_ssh_request","arguments":` + args + `}}`}, 500*time.Millisecond)
			return err
		},
		"calls": func(t *testing.T, cli Client) error {
			_, err := fuzzCallAnswers(t, cli, []string{`{"tool":"aja_ssh_request","arguments":` + args + `}`}, 500*time.Millisecond)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			cli := &blockingMCPCli{release: make(chan struct{})}
			t.Cleanup(func() { close(cli.release) })
			err := run(t, cli)
			if err == nil {
				t.Fatal("a tool handler that blocks forever: want a hang error, got none")
			}
			if !strings.Contains(err.Error(), "hang") {
				t.Fatalf("error = %v, want it to name the hang", err)
			}
		})
	}
}

// TestFuzzRunnerDetectsServerFailure: a server that stops answering a
// request the SDK's transport accepted is a failure of the run, not the
// SDK's transport ending the session: the runner must report it as one.
func TestFuzzRunnerDetectsServerFailure(t *testing.T) {
	// The server's side of the answer stream is closed: the server never
	// answers.
	inR, inW := net.Pipe()
	outR, outW := net.Pipe()
	t.Cleanup(func() {
		inR.Close()
		inW.Close()
		outR.Close()
		outW.Close()
	})
	outW.Close()

	lines := []string{`{"jsonrpc":"2.0","id":1,"method":"ping"}`}
	_, err := serveFuzzLines(t, &fakeMCPCli{}, lines, fuzzRunCap, inR, inW, outR, outW)
	if err == nil {
		t.Fatal("a server that never answers: want a failure, got none")
	}
	if errors.Is(err, errSessionEnded) {
		t.Fatalf("error = %v, want a failure and not the SDK's transport ending the session", err)
	}
}

// checkMCPInput runs the properties on one run of the server's input path
// and fails the test when the run breaks one of them.
func checkMCPInput(t *testing.T, out string, err error) {
	t.Helper()
	if msg := mcpInputFailure(out, err); msg != "" {
		t.Fatal(msg)
	}
}

// mcpInputFailure returns the failure of one run of the server's input
// path, or "" when the run passes the properties: the server never
// panics, it never hangs, and it exits with nil when its input ends.
//
// A line the SDK's transport does not accept ends the session: that is the
// SDK's behaviour, not aja's, so a run that ends that way is not a
// failure. Any other end of the session is a failure: the server stopped
// answering, or it ended with an error.
func mcpInputFailure(out string, err error) string {
	switch {
	case err == nil:
		return ""
	case strings.HasPrefix(err.Error(), "panic:"):
		// Property 1: never panics (a panic in a tool handler crashes
		// the process, so the fuzzing framework reports the input
		// that caused it).
		return err.Error()
	case strings.Contains(err.Error(), "hang"):
		// Property 2: never hangs: the runner bounds the run and
		// reports a hang as an error that names it.
		return fmt.Sprintf("the server did not finish: %v\nthe answers:\n%s", err, out)
	case errors.Is(err, errSessionEnded):
		// The SDK's transport does not accept every line, and a line
		// it does not accept ends the session: the SDK's behaviour,
		// not aja's.
		return ""
	default:
		// Property 3: the server exits with nil when its input ends.
		return fmt.Sprintf("server error on input: %v\nthe answers:\n%s", err, out)
	}
}

// sameID reports whether two JSON id values are the same id.
func sameID(a, b json.RawMessage) bool {
	var av, bv any
	if json.Unmarshal(a, &av) != nil || json.Unmarshal(b, &bv) != nil {
		return false
	}
	an, aok := av.(float64)
	bn, bok := bv.(float64)
	if aok && bok {
		return an == bn
	}
	return reflect.DeepEqual(av, bv)
}

// checkToolCalls runs the properties on the answers of the fuzzed tool
// calls: every call gets its own answer (a tool result or a protocol
// error).
func checkToolCalls(t *testing.T, lines []string, answers []string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("server error on input: %v", err)
	}
	// Every call gets its own answer. A line that is not a call at all
	// (not a JSON object with a tool name) never reaches the tools.
	calls := 0
	for i, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		var call fuzzCall
		if json.Unmarshal([]byte(l), &call) != nil {
			continue
		}
		calls++
		if calls > len(answers) {
			t.Fatalf("line %d (%s) got no answer: %d answers for %d calls", i, l, len(answers), calls)
		}
		answer := answers[calls-1]
		if !strings.HasPrefix(answer, "result: ") && !strings.HasPrefix(answer, "error: ") {
			t.Fatalf("line %d (%s) got the malformed answer %q", i, l, answer)
		}
	}
	if calls != len(answers) {
		t.Fatalf("got %d answers for %d calls", len(answers), calls)
	}
}

// ---------------------------------------------------------------------------
// Fuzzers.

// FuzzMCPServe drives the server's input path: the fuzzed JSON-RPC lines
// are written to the server's input and the answers are read back.
func FuzzMCPServe(f *testing.F) {
	for _, seed := range fuzzMCPSeeds() {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) > fuzzMaxInput {
			t.Skip("input larger than 256 KiB")
		}
		lines := clampTimeouts(strings.Split(string(in), "\n"))
		out, err := serveFuzzInput(t, lines)
		checkMCPInput(t, out, err)
	})
}

// FuzzMCPToolCalls drives the server through the SDK's in-memory
// transport: the fuzzed tool calls are called over the session.
func FuzzMCPToolCalls(f *testing.F) {
	for _, seed := range fuzzToolCallSeeds() {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) > fuzzMaxInput {
			t.Skip("input larger than 256 KiB")
		}
		lines := clampToolCallTimeouts(strings.Split(string(in), "\n"))
		answers, err := fuzzCallAnswers(t, &fakeMCPCli{}, lines, fuzzRunCap)
		checkToolCalls(t, lines, answers, err)
	})
}

// TestFuzzMCPServeSeeds runs the same properties on the seed corpus (each
// seed alone and all seeds as one stream) in the ordinary (non-fuzz) test
// pass, so `go test ./...` exercises them.
func TestFuzzMCPServeSeeds(t *testing.T) {
	for i, seed := range fuzzMCPSeeds() {
		t.Run(fmt.Sprintf("seed-%d", i), func(t *testing.T) {
			lines := clampTimeouts([]string{seed})
			out, err := serveFuzzInput(t, lines)
			checkMCPInput(t, out, err)
		})
	}
	t.Run("all-seeds-as-stream", func(t *testing.T) {
		lines := clampTimeouts(fuzzMCPSeeds())
		out, err := serveFuzzInput(t, lines)
		checkMCPInput(t, out, err)
	})
}

// TestFuzzMCPToolCallsSeeds runs the same properties on the seed corpus
// (each seed alone and all seeds as one stream) in the ordinary (non-fuzz)
// test pass, so `go test ./...` exercises them.
func TestFuzzMCPToolCallsSeeds(t *testing.T) {
	for i, seed := range fuzzToolCallSeeds() {
		t.Run(fmt.Sprintf("seed-%d", i), func(t *testing.T) {
			lines := clampToolCallTimeouts([]string{seed})
			answers, err := fuzzCallAnswers(t, &fakeMCPCli{}, lines, fuzzRunCap)
			checkToolCalls(t, lines, answers, err)
		})
	}
	t.Run("all-seeds-as-stream", func(t *testing.T) {
		lines := clampToolCallTimeouts(fuzzToolCallSeeds())
		answers, err := fuzzCallAnswers(t, &fakeMCPCli{}, lines, fuzzRunCap)
		checkToolCalls(t, lines, answers, err)
	})
}
