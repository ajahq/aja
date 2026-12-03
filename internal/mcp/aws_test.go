package mcp_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/ajahq/aja/internal/awsclient"
	"github.com/ajahq/aja/internal/client"
	"github.com/ajahq/aja/internal/k8sclient"
	"github.com/ajahq/aja/internal/mcp"

	"golang.org/x/crypto/nacl/box"
)

type fakeAWSClient struct {
	state   string
	gotReq  map[string]any
	keyPair *k8sclient.KeyPair
	secret  string
}

func (f *fakeAWSClient) CreateRequest(ctx context.Context, root, account, role string, actions, resources, regions []string, ttl int, reason string) (*client.CreateResult, error) {
	f.gotReq = map[string]any{"account": account, "role": role, "actions": actions, "resources": resources, "regions": regions, "ttl": ttl, "reason": reason}
	_, kp, _ := k8sclient.GenerateKeyPair()
	f.keyPair = kp
	if err := k8sclient.SaveKeyPair(root, "req_aws1", kp); err != nil {
		return nil, err
	}
	return &client.CreateResult{ID: "req_aws1", ApproveURL: "https://aja.example/r/req_aws1", State: "pending"}, nil
}

func (f *fakeAWSClient) Poll(ctx context.Context, id string) (*awsclient.Status, error) {
	return f.Status(ctx, id)
}

func (f *fakeAWSClient) Status(ctx context.Context, id string) (*awsclient.Status, error) {
	st := &awsclient.Status{ID: id, State: f.state}
	if f.state == "approved" {
		plain, _ := json.Marshal(awsclient.Credentials{AccessKeyID: "ASIAX", SecretAccessKey: f.secret, SessionToken: "tok-" + f.secret, Expiration: "2099-01-01T00:00:00Z"})
		sealed, _ := box.SealAnonymous(nil, plain, &f.keyPair.Public, rand.Reader)
		b := base64.StdEncoding.EncodeToString(sealed)
		st.SealedCredentials = &b
		vb := "2099-01-01T00:00:00Z"
		st.ValidBefore = &vb
	}
	return st, nil
}

func newAWSSession(t *testing.T, aws mcp.AWSClient) *mcpSession {
	t.Helper()
	if f, ok := aws.(*fakeAWSClient); ok && f == nil {
		aws = nil
	}
	return sessionFor(t, mcp.NewServerWithPool(nil, nil, aws, nil, nil))
}

func toolText(res map[string]any) string {
	c, _ := res["content"].([]any)
	var b strings.Builder
	for _, x := range c {
		b.WriteString(x.(map[string]any)["text"].(string))
	}
	return b.String()
}

func TestMCPAWSTools(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	f := &fakeAWSClient{state: "pending", secret: "SUPERSECRETVALUE"}
	s := newAWSSession(t, f)

	names := map[string]bool{}
	for _, tl := range s.listTools() {
		names[tl.Name] = true
	}
	if !names["aja_request_aws"] || !names["aja_aws_wait"] {
		t.Fatalf("tools = %v", names)
	}

	res := s.callTool("aja_request_aws", map[string]any{
		"account": "prod", "role": "deploy", "actions": []string{"s3:GetObject"},
		"resources": []string{"arn:aws:s3:::b/*"}, "regions": []string{"eu-west-2"}, "ttl_minutes": 30, "reason": "TICKET-1",
	})
	txt := toolText(res)
	if !strings.Contains(txt, "req_aws1") || !strings.Contains(txt, "https://aja.example/r/req_aws1") || res["isError"] == true {
		t.Fatalf("request result = %v", res)
	}
	if f.gotReq["ttl"] != 1800 || f.gotReq["account"] != "prod" {
		t.Fatalf("request args = %v", f.gotReq)
	}

	// Missing fields.
	if txt := toolText(s.callTool("aja_request_aws", map[string]any{"account": "prod"})); txt != "bad_arguments" {
		t.Fatalf("bad args = %q", txt)
	}

	// Pending wait times out via a cancelled poll: use a denied state instead.
	f.state = "denied"
	if txt := toolText(s.callTool("aja_aws_wait", map[string]any{"id": "req_aws1"})); !strings.Contains(txt, "state: denied") {
		t.Fatalf("denied = %q", txt)
	}

	f.state = "approved"
	res = s.callTool("aja_aws_wait", map[string]any{"id": "req_aws1"})
	txt = toolText(res)
	if !strings.Contains(txt, "state: approved") || !strings.Contains(txt, "aws.env") || !strings.Contains(txt, "expires: 2099") {
		t.Fatalf("approved = %q", txt)
	}
	if strings.Contains(txt, f.secret) || strings.Contains(txt, "tok-") {
		t.Fatalf("credentials leaked into the MCP result: %q", txt)
	}
	root, _ := k8sclient.RequestsRoot()
	b, err := os.ReadFile(root + "/req_aws1/aws.env")
	if err != nil || !strings.Contains(string(b), "export AWS_ACCESS_KEY_ID='ASIAX'") || !strings.Contains(string(b), f.secret) {
		t.Fatalf("env file = %q %v", b, err)
	}
	if fi, _ := os.Stat(root + "/req_aws1/aws-credentials.json"); fi == nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("json file mode = %v", fi)
	}
}

func TestMCPAWSToolsAbsentWithoutClient(t *testing.T) {
	var none mcp.AWSClient
	s := newAWSSession(t, none)
	for _, tl := range s.listTools() {
		if strings.Contains(tl.Name, "aws") {
			t.Fatalf("unexpected tool %s", tl.Name)
		}
	}
}
