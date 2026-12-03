package server_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/server"
)

// slogEnv is an AWS test server with a webhook and an ntfy channel that both
// point at a closed port, and a logger that collects the JSON log lines.
// The URLs, the topic and the token are secrets: no log line may carry them.
type slogEnv struct {
	*awsEnv
	sink interface{ Lines() []string }
}

const (
	slogHookSecret  = "hook-url-secret-QX7"
	slogNTFYTopic   = "ntfy-topic-secret-Z93"
	slogNTFYToken   = "ntfy-token-secret-K41"
	slogAgentSecret = "agent-token-aws"
)

func setupSlogEnv(t *testing.T) *slogEnv {
	t.Helper()
	lg, sink := server.NewLogSink()
	env := setupAWSServerWith(t, func(dir string, cfg map[string]any) {
		hookFile := filepath.Join(dir, "hook-url")
		if err := os.WriteFile(hookFile, []byte("http://127.0.0.1:1/"+slogHookSecret+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		cfg["webhooks"] = []map[string]any{{"name": "ops-slack", "url_file": hookFile, "format": "slack", "insecure": true}}
		cfg["ntfy"] = map[string]any{"allowed_hosts": []string{"127.0.0.1:1"}}
	}, lg)
	env.srv.SetNotifyPrefForTest("gracie", "http://127.0.0.1:1", slogNTFYTopic, slogNTFYToken)
	t.Cleanup(env.srv.Stop)
	return &slogEnv{awsEnv: env, sink: sink}
}

// slogLines parses every log line as JSON and fails on a line that is not.
func slogLines(t *testing.T, e *slogEnv) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range e.sink.Lines() {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("log line is not JSON: %q: %v", l, err)
		}
		if m["level"] == nil || m["msg"] == nil || m["time"] == nil {
			t.Fatalf("log line lacks level, msg or time: %q", l)
		}
		out = append(out, m)
	}
	return out
}

func slogFind(lines []map[string]any, msg string) map[string]any {
	for _, m := range lines {
		if m["msg"] == msg {
			return m
		}
	}
	return nil
}

// TestLogLinesCarryFieldsAndNoSecrets drives an AWS refusal, an AWS issue,
// an invite redeem and a webhook and ntfy failure, then checks that the log
// is JSON with the expected fields and that no secret value appears in it.
func TestLogLinesCarryFieldsAndNoSecrets(t *testing.T) {
	e := setupSlogEnv(t)

	// A refusal: an action of a denied service.
	code, out := e.post(t, e.body(map[string]any{"actions": []string{"iam:CreateUser"}}), e.token)
	if code == 201 {
		t.Fatalf("refusal request was accepted: %v", out)
	}

	// An issue: create, approve with a passkey, read the sealed credentials.
	id := e.create(t)
	if code, out := e.approve(t, id); code != 200 {
		t.Fatalf("approve = %d %v", code, out)
	}
	_, st := e.getK8sStatus(t, id, e.token)
	sealed, _ := st["sealed_credentials"].(string)
	if sealed == "" {
		t.Fatalf("no sealed credentials: %v", st)
	}

	// An invite redeem: the invite token is a secret.
	cookie := signinSoftPasskeyHTTP(t, e.te, e.h, e.reg)
	code, inv, _ := enrollSessionReq(t, e.h, cookie, "POST", "/api/invites", map[string]any{"person": "carol"})
	if code != 200 {
		t.Fatalf("create invite = %d %v", code, inv)
	}
	inviteURL, _ := inv["url"].(string)
	inviteToken := inviteURL[strings.LastIndex(inviteURL, "token=")+len("token="):]
	code, out, _ = enrollSessionReq(t, e.h, "", "POST", "/api/invites/redeem", withAtt(map[string]any{
		"token": inviteToken, "name": "carol-phone",
	}, attest(t, e.h, "invite", inviteToken, freshKey(t), "cred-carol_-")))
	if code != 200 {
		t.Fatalf("redeem invite = %d %v", code, out)
	}

	// Wait for the webhook and ntfy failures to be logged.
	deadline := time.Now().Add(10 * time.Second)
	for {
		lines := slogLines(t, e)
		if slogFind(lines, "webhooks: delivery failed") != nil && slogFind(lines, "ntfy: post failed") != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no webhook or ntfy failure line; log:\n%s", strings.Join(e.sink.Lines(), "\n"))
		}
		time.Sleep(20 * time.Millisecond)
	}
	lines := slogLines(t, e)

	// Expected lines and fields.
	if m := slogFind(lines, "request refused"); m == nil || m["level"] != "WARN" || m["agent"] != "assistant" || m["kind"] != "aws" || m["code"] != "aws_denied_service" {
		t.Errorf("request refused line = %v", m)
	}
	if m := slogFind(lines, "aws credentials issued"); m == nil || m["level"] != "INFO" || m["request_id"] != id || m["agent"] != "assistant" || m["account"] != "prod" {
		t.Errorf("aws credentials issued line = %v", m)
	}
	if m := slogFind(lines, "webhooks: delivery failed"); m == nil || m["webhook"] != "ops-slack" || m["request_id"] == nil || m["err"] == nil {
		t.Errorf("webhook failure line = %v", m)
	}
	if m := slogFind(lines, "ntfy: post failed"); m == nil || m["host"] != "127.0.0.1:1" || m["err"] == nil {
		t.Errorf("ntfy failure line = %v", m)
	}

	// No secret value in any line.
	caKey, err := os.ReadFile(filepath.Join(e.dir, "ca_ed25519"))
	if err != nil {
		t.Fatal(err)
	}
	var caBody []string
	for _, l := range strings.Split(string(caKey), "\n") {
		if l != "" && !strings.HasPrefix(l, "-----") {
			caBody = append(caBody, l)
		}
	}
	secrets := map[string]string{
		"aws base secret":    awsBaseSecret,
		"aws session secret": awsSessSecret,
		"aws session token":  awsSessToken,
		"sealed credentials": sealed,
		"invite token":       inviteToken,
		"webhook url secret": slogHookSecret,
		"ntfy topic":         slogNTFYTopic,
		"ntfy token":         slogNTFYToken,
		"agent token":        slogAgentSecret,
		"ca key body":        caBody[len(caBody)/2],
		"registration token": e.srv.RegistrationToken(),
	}
	all := strings.Join(e.sink.Lines(), "\n")
	for name, v := range secrets {
		if v != "" && strings.Contains(all, v) {
			t.Errorf("the log carries the %s", name)
		}
	}
}
