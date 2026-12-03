package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// enrollFixture starts a server that takes the enrolment and then answers the
// status poll with the given statuses in turn (the last one repeats).
func enrollFixture(t *testing.T, statuses ...string) (srv *httptest.Server, body *map[string]any, polls *atomic.Int32) {
	t.Helper()
	got := map[string]any{}
	polls = &atomic.Int32{}
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "POST" && r.URL.Path == "/api/agents/enroll":
			_ = json.NewDecoder(r.Body).Decode(&got)
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"id":"enr_1","status":"pending"}`))
		case r.Method == "GET" && r.URL.Path == "/api/agents/enroll/enr_1":
			tok, _ := got["token"].(string)
			if r.Header.Get("Authorization") != "Bearer "+tok {
				w.WriteHeader(404)
				return
			}
			n := int(polls.Add(1)) - 1
			if n >= len(statuses) {
				n = len(statuses) - 1
			}
			_, _ = w.Write([]byte(`{"id":"enr_1","status":"` + statuses[n] + `"}`))
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &got, polls
}

func runEnrollCmd(t *testing.T, args ...string) (string, error) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	var out bytes.Buffer
	old := stdout
	stdout = &out
	defer func() { stdout = old }()
	err := runEnroll(args)
	return out.String(), err
}

func TestEnrollWritesTokenFileAndSendsMatchingHash(t *testing.T) {
	srv, body, _ := enrollFixture(t, "pending")
	home := t.TempDir()
	t.Setenv("HOME", home)
	var out bytes.Buffer
	old := stdout
	stdout = &out
	defer func() { stdout = old }()
	if err := runEnroll([]string{"--server", srv.URL, "--name", "ci-bot", "--description", "build agent", "--label", "ci"}); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(home, ".aja-poc", "agents", "ci-bot", "token")
	st, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("token file mode %o, want 600", st.Mode().Perm())
	}
	raw, _ := os.ReadFile(file)
	token := strings.TrimSpace(string(raw))
	if len(token) < 64 {
		t.Errorf("token has %d characters, want at least 64", len(token))
	}
	if (*body)["token"] != token {
		t.Error("the token sent is not the token in the file")
	}
	sum := sha256.Sum256([]byte(token))
	if (*body)["token_sha256"] != hex.EncodeToString(sum[:]) {
		t.Error("token_sha256 does not match the token")
	}
	if (*body)["name"] != "ci-bot" || (*body)["description"] != "build agent" {
		t.Errorf("body: %v", *body)
	}
	if l, _ := (*body)["labels"].([]any); len(l) != 1 || l[0] != "ci" {
		t.Errorf("labels: %v", (*body)["labels"])
	}
	for _, want := range []string{"enr_1", file, "/agents#waiting"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), token) {
		t.Error("the token is in stdout")
	}
}

func TestEnrollRefusesToOverwriteTokenFile(t *testing.T) {
	srv, _, _ := enrollFixture(t, "pending")
	home := t.TempDir()
	t.Setenv("HOME", home)
	args := []string{"--server", srv.URL, "--name", "ci-bot", "--description", "x"}
	var out bytes.Buffer
	old := stdout
	stdout = &out
	defer func() { stdout = old }()
	if err := runEnroll(args); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(home, ".aja-poc", "agents", "ci-bot", "token")
	before, _ := os.ReadFile(file)
	err := runEnroll(args)
	if err == nil || !strings.Contains(err.Error(), "does not overwrite") {
		t.Fatalf("second enrol: %v, want a refusal", err)
	}
	after, _ := os.ReadFile(file)
	if string(before) != string(after) {
		t.Error("the token file changed")
	}
	if strings.Contains(err.Error(), strings.TrimSpace(string(before))) {
		t.Error("the error holds the token")
	}
}

func TestEnrollRefusedByServerRemovesTokenFile(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(409)
		_, _ = w.Write([]byte(`{"error":"not_available"}`))
	}))
	defer srv.Close()
	home := t.TempDir()
	t.Setenv("HOME", home)
	err := runEnroll([]string{"--server", srv.URL, "--name", "ci-bot", "--description", "x"})
	if err == nil || !strings.Contains(err.Error(), "not_available") {
		t.Fatalf("err = %v", err)
	}
	if _, serr := os.Stat(filepath.Join(home, ".aja-poc", "agents", "ci-bot", "token")); serr == nil {
		t.Error("the token file stays after a refusal")
	}
}

func TestEnrollRejectsBadName(t *testing.T) {
	if _, err := runEnrollCmd(t, "--server", "http://127.0.0.1:1", "--name", "../x", "--description", "x"); err == nil {
		t.Fatal("a path in the name is accepted")
	}
	if _, err := runEnrollCmd(t, "--name", "a"); err == nil {
		t.Fatal("missing --server is accepted")
	}
}

func TestEnrollWaitOutcomes(t *testing.T) {
	old := enrollPoll
	enrollPoll = 5 * time.Millisecond
	defer func() { enrollPoll = old }()
	for _, tc := range []struct {
		statuses []string
		wantErr  string
	}{
		{[]string{"pending", "pending", "approved"}, ""},
		{[]string{"pending", "denied"}, "refused"},
		{[]string{"expired"}, "expired"},
	} {
		srv, body, polls := enrollFixture(t, tc.statuses...)
		home := t.TempDir()
		t.Setenv("HOME", home)
		var out bytes.Buffer
		o := stdout
		stdout = &out
		err := runEnroll([]string{"--server", srv.URL, "--name", "ci-bot", "--description", "x", "--wait"})
		stdout = o
		if tc.wantErr == "" {
			if err != nil || !strings.Contains(out.String(), "approved") {
				t.Errorf("%v: err=%v out=%s", tc.statuses, err, out.String())
			}
		} else if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%v: err = %v, want %q", tc.statuses, err, tc.wantErr)
		}
		if int(polls.Load()) != len(tc.statuses) {
			t.Errorf("%v: %d polls", tc.statuses, polls.Load())
		}
		if tok, _ := (*body)["token"].(string); tok != "" && (strings.Contains(out.String(), tok) || (err != nil && strings.Contains(err.Error(), tok))) {
			t.Error("the token is in the output")
		}
	}
}
