package client_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ajahq/aja/internal/awsclient"
	"github.com/ajahq/aja/internal/client"
)

const refusalBody = `{"error":"reason_format","pattern":"^[A-Z]+-[0-9]+","hint":"include the Jira ticket, e.g. OPS-123","message":"The reason must match ^[A-Z]+-[0-9]+: include the Jira ticket, e.g. OPS-123"}`

func refusingServer(t *testing.T, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestRefusalMessageReachesTheCaller(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		wantCode   string
		want       string // substring of the error; wantExact: the whole error
		wantExact  bool
	}{
		{"message", refusalBody, "reason_format", "reason_format: The reason must match ^[A-Z]+-[0-9]+: include the Jira ticket, e.g. OPS-123", false},
		{"no message keeps code only", `{"error":"denied"}`, "denied", "denied: forbidden (HTTP 403)", true},
		{"hint added when the message lacks it", `{"error":"reason_format","message":"Bad reason","hint":"use a ticket"}`, "reason_format", "Bad reason: use a ticket", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := refusingServer(t, tc.body)
			c, err := client.New(srv.URL, "tok")
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.CreateRequest(context.Background(), "h", "l", "key", 60, "", "x")
			if err == nil {
				t.Fatal("want an error")
			}
			if client.CodeOf(err) != tc.wantCode {
				t.Fatalf("code = %q", client.CodeOf(err))
			}
			if tc.wantExact && err.Error() != tc.want || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want %q", err.Error(), tc.want)
			}
			if tc.name == "message" && client.MessageOf(err) == "" {
				t.Fatal("MessageOf empty")
			}
		})
	}
}

func TestAWSClientRefusalMessage(t *testing.T) {
	srv := refusingServer(t, refusalBody)
	c, err := awsclient.New(srv.URL, "tok")
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Status(context.Background(), "req_x")
	if err == nil || !strings.Contains(err.Error(), "include the Jira ticket") {
		t.Fatalf("error = %v", err)
	}
}

func TestRequestErrorDropsHTTPPrefixWithMessage(t *testing.T) {
	e := &client.RequestError{StatusCode: 401, Code: "agent_suspended", Message: "This agent is suspended."}
	if got := e.Error(); got != "agent_suspended: This agent is suspended." {
		t.Errorf("got %q", got)
	}
	if e.Code != "agent_suspended" {
		t.Error("code lost")
	}
}
