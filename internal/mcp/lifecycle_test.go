package mcp_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ajahq/aja/internal/awsclient"
	"github.com/ajahq/aja/internal/client"
	"github.com/ajahq/aja/internal/k8sclient"
)

// fakeWaitCli answers aja_ssh_request with a fixed id and every poll with the
// given status or error.
type fakeWaitCli struct {
	st  *client.Status
	err error
}

func (f *fakeWaitCli) CreateRequest(ctx context.Context, host, login, publicKey string, ttl int, command, reason string) (*client.CreateResult, error) {
	return &client.CreateResult{ID: "req_life1", ApproveURL: "https://aja.example/r/req_life1", State: "pending"}, nil
}

func (f *fakeWaitCli) Poll(ctx context.Context, id string) (*client.Status, error) {
	return f.st, f.err
}

func sp(s string) *string { return &s }

func sshKeyPath(home string) string {
	return filepath.Join(home, ".aja-poc", "requests", "req_life1", "id_ed25519")
}

func requestSSH(t *testing.T, s *mcpSession, home string) {
	t.Helper()
	s.callTool("aja_ssh_request", map[string]any{"host": "web1", "login": "deploy", "ttl_minutes": 5, "reason": "t"})
	if _, err := os.Stat(sshKeyPath(home)); err != nil {
		t.Fatalf("key not kept under the request id: %v", err)
	}
}

// A request that ends without access loses its SSH key; the error code is in
// the answer.
func TestMCPSSHWaitEndedWithoutAccessRemovesKey(t *testing.T) {
	for _, state := range []string{"denied", "expired", "cancelled", "failed"} {
		home := t.TempDir()
		t.Setenv("HOME", home)
		cli := &fakeWaitCli{st: &client.Status{ID: "req_life1", State: state, Error: sp("agent_suspended")}}
		s := newMCPSession(t, cli, nil)
		requestSSH(t, s, home)
		text := s.callToolText("aja_ssh_wait", map[string]any{"id": "req_life1"})
		if !strings.Contains(text, "state: "+state) || !strings.Contains(text, "error: agent_suspended") {
			t.Fatalf("%s: text = %q", state, text)
		}
		if _, err := os.Stat(sshKeyPath(home)); err == nil {
			t.Errorf("%s: the private key stayed", state)
		}
	}
}

// A state this client does not know is reported and keeps the key.
func TestMCPSSHWaitUnknownStateKeepsKey(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cli := &fakeWaitCli{st: &client.Status{ID: "req_life1", State: "quarantined"}}
	s := newMCPSession(t, cli, nil)
	requestSSH(t, s, home)
	text := s.callToolText("aja_ssh_wait", map[string]any{"id": "req_life1"})
	if !strings.Contains(text, "state: quarantined") || !strings.Contains(text, "call aja_ssh_wait again") {
		t.Fatalf("text = %q", text)
	}
	if _, err := os.Stat(sshKeyPath(home)); err != nil {
		t.Fatalf("an unknown state deleted the key: %v", err)
	}
}

// A timeout keeps the key; an unreachable server is said to be unreachable.
func TestMCPSSHWaitTimeoutAndUnreachable(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cli := &fakeWaitCli{err: &client.WaitError{Cause: context.DeadlineExceeded, LastState: "pending"}}
	s := newMCPSession(t, cli, nil)
	requestSSH(t, s, home)
	res := s.callTool("aja_ssh_wait", map[string]any{"id": "req_life1"})
	if text := resultText(t, res); res["isError"] == true || !strings.Contains(text, "Still waiting") {
		t.Fatalf("timeout = %v", res)
	}
	cli.err = &client.WaitError{Cause: context.DeadlineExceeded, LastState: "pending", LastErr: errors.New("connection refused")}
	res = s.callTool("aja_ssh_wait", map[string]any{"id": "req_life1"})
	text := resultText(t, res)
	if !strings.Contains(text, "unreachable") || strings.Contains(text, "Still waiting") || !strings.Contains(text, "last known state: pending") {
		t.Fatalf("unreachable = %q", text)
	}
	if _, err := os.Stat(sshKeyPath(home)); err != nil {
		t.Fatalf("a timeout deleted the key: %v", err)
	}
}

// A wait id is one directory name, never a path.
func TestMCPSSHWaitRejectsPathID(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	victim := filepath.Join(home, "victim")
	if err := os.MkdirAll(victim, 0700); err != nil {
		t.Fatal(err)
	}
	cli := &fakeWaitCli{st: &client.Status{ID: "x", State: "denied"}}
	s := newMCPSession(t, cli, nil)
	s.callTool("aja_ssh_wait", map[string]any{"id": "../../victim"})
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("a path id removed a directory: %v", err)
	}
}

// fakeK8sLife is a K8sClient with a fixed poll answer.
type fakeK8sLife struct {
	pollSt, statusSt *k8sclient.Status
	pollErr          error
	writeErr         error
}

func (f *fakeK8sLife) CreateRequest(ctx context.Context, root, cluster, namespace string, rules []k8sclient.Rule, ttl int, reason string) (*client.CreateResult, error) {
	return &client.CreateResult{ID: "req_k1", ApproveURL: "u", State: "pending"}, nil
}

func (f *fakeK8sLife) Poll(ctx context.Context, id string) (*k8sclient.Status, error) {
	return f.pollSt, f.pollErr
}

func (f *fakeK8sLife) Status(ctx context.Context, id string) (*k8sclient.Status, error) {
	return f.statusSt, nil
}

func (f *fakeK8sLife) WriteKubeconfig(ctx context.Context, id string, st *k8sclient.Status) (string, error) {
	return "", f.writeErr
}

func TestMCPK8sWaitDescribe(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	// The token is gone after a server restart: ask to request again.
	f := &fakeK8sLife{pollSt: &k8sclient.Status{ID: "req_k1", State: "approved", Error: sp("token_not_available")},
		writeErr: fmt.Errorf("x: %w", k8sclient.ErrTokenNotAvailable)}
	s := newMCPSession(t, &fakeWaitCli{}, f)
	res := s.callTool("aja_k8s_wait", map[string]any{"id": "req_k1"})
	text := resultText(t, res)
	if res["isError"] != true || !strings.Contains(text, "token_not_available") || !strings.Contains(text, "request the access again") || strings.Contains(text, "internal_error") {
		t.Fatalf("token_not_available = %v", res)
	}
	// The error code of a failed request is reported.
	f = &fakeK8sLife{pollSt: &k8sclient.Status{ID: "req_k1", State: "failed", Error: sp("issue_failed")}}
	s = newMCPSession(t, &fakeWaitCli{}, f)
	if text := s.callToolText("aja_k8s_wait", map[string]any{"id": "req_k1"}); !strings.Contains(text, "state: failed") || !strings.Contains(text, "error: issue_failed") {
		t.Fatalf("failed = %q", text)
	}
	// Timed out, but the request has been approved meanwhile.
	f = &fakeK8sLife{pollErr: context.DeadlineExceeded, statusSt: &k8sclient.Status{ID: "req_k1", State: "approved"}}
	s = newMCPSession(t, &fakeWaitCli{}, f)
	if text := s.callToolText("aja_k8s_wait", map[string]any{"id": "req_k1"}); !strings.Contains(text, "state: approved") || strings.Contains(text, "Still waiting") {
		t.Fatalf("approved on timeout = %q", text)
	}
}

// awsPreApproved answers the request as already approved; a set pollErr fails
// every poll.
type awsPreApproved struct {
	*fakeAWSClient
	pollErr error
}

func (f *awsPreApproved) CreateRequest(ctx context.Context, root, account, role string, actions, resources, regions []string, ttl int, reason string) (*client.CreateResult, error) {
	res, err := f.fakeAWSClient.CreateRequest(ctx, root, account, role, actions, resources, regions, ttl, reason)
	if res != nil {
		res.State = "approved"
		res.AllowRule = "ci"
	}
	return res, err
}

func (f *awsPreApproved) Poll(ctx context.Context, id string) (*awsclient.Status, error) {
	if f.pollErr != nil {
		return nil, f.pollErr
	}
	return f.fakeAWSClient.Poll(ctx, id)
}

func TestMCPAWSPreApprovedAndWaitDescribe(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	f := &awsPreApproved{fakeAWSClient: &fakeAWSClient{state: "issuing"}}
	s := newAWSSession(t, f)
	txt := toolText(s.callTool("aja_request_aws", map[string]any{
		"account": "prod", "role": "deploy", "actions": []string{"s3:GetObject"},
		"resources": []string{"arn:aws:s3:::b/*"}, "ttl_minutes": 30, "reason": "TICKET-1",
	}))
	if !strings.Contains(txt, "Pre-approved by rule ci") || !strings.Contains(txt, "call aja_aws_wait to fetch") {
		t.Fatalf("pre-approved = %q", txt)
	}
	// Issuing is reported as issuing, with the retry hint.
	if txt := toolText(s.callTool("aja_aws_wait", map[string]any{"id": "req_aws1"})); !strings.Contains(txt, "state: issuing") || !strings.Contains(txt, "call aja_aws_wait again") {
		t.Fatalf("issuing = %q", txt)
	}
	// A timeout with the state issuing reports issuing, not pending.
	f.pollErr = &client.WaitError{Cause: context.DeadlineExceeded, LastState: "issuing"}
	if txt := toolText(s.callTool("aja_aws_wait", map[string]any{"id": "req_aws1"})); !strings.Contains(txt, "state: issuing") {
		t.Fatalf("issuing on timeout = %q", txt)
	}
	// An unreachable server is reported as such.
	f.pollErr = &client.WaitError{Cause: context.DeadlineExceeded, LastErr: errors.New("connection refused")}
	if txt := toolText(s.callTool("aja_aws_wait", map[string]any{"id": "req_aws1"})); !strings.Contains(txt, "unreachable") {
		t.Fatalf("unreachable = %q", txt)
	}
}
