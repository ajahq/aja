package client_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/ajahq/aja/internal/awsclient"
	"github.com/ajahq/aja/internal/client"
)

// pollServer answers "issuing" on the first request and "approved" after it.
func pollServer(n *atomic.Int64) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state := "approved"
		if n.Add(1) == 1 {
			state = "issuing"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "req_p", "state": state})
	}))
}

// TestPollWaitsThroughIssuing: Poll must keep waiting while the server issues
// credentials and return only the terminal state (ssh client, then AWS client).
func TestPollWaitsThroughIssuing(t *testing.T) {
	var n atomic.Int64
	srv := pollServer(&n)
	defer srv.Close()
	sshc, err := client.New(srv.URL, "tok")
	if err != nil {
		t.Fatal(err)
	}
	awsc, err := awsclient.New(srv.URL, "tok")
	if err != nil {
		t.Fatal(err)
	}
	for name, poll := range map[string]func() (string, error){
		"ssh": func() (string, error) {
			st, err := sshc.Poll(context.Background(), "req_p")
			if err != nil {
				return "", err
			}
			return st.State, nil
		},
		"aws": func() (string, error) {
			st, err := awsc.Poll(context.Background(), "req_p")
			if err != nil {
				return "", err
			}
			return st.State, nil
		},
	} {
		n.Store(0) // the first request of each client answers "issuing"
		state, err := poll()
		if err != nil || state != "approved" || n.Load() < 2 {
			t.Fatalf("%s: state %q err %v after %d requests, want approved after 2", name, state, err, n.Load())
		}
	}
}
