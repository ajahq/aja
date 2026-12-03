package client_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"runtime"
	"sync"
	"testing"

	"github.com/ajahq/aja/internal/client"
)

// Every call the client makes (the typed calls, the raw grant fetch and the
// shared Do that the K8s and AWS clients use) says which client version made
// it: "aja/<version> (<goos>/<goarch>)".
func TestEveryCallSendsTheClientVersion(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.Method+" "+r.URL.Path] = r.Header.Get("X-Aja-Client")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"req_1","state":"pending"}`))
	}))
	defer srv.Close()

	old := client.Version
	client.Version = "0.3.12"
	defer func() { client.Version = old }()

	c, err := client.New(srv.URL, "tok")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := c.CreateRequest(ctx, "web1", "deploy", "ssh-ed25519 AAAA", 600, "", "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Grant(ctx, "req_1"); err != nil {
		t.Fatal(err)
	}
	if err := client.Do(srv.Client(), "tok", srv.URL, "GET", "/api/x", ctx, nil, nil); err != nil {
		t.Fatal(err)
	}

	want := "aja/0.3.12 (" + runtime.GOOS + "/" + runtime.GOARCH + ")"
	if client.ClientString() != want {
		t.Errorf("ClientString = %q, want %q", client.ClientString(), want)
	}
	if !regexp.MustCompile(`^aja/\S+ \(\w+/\w+\)$`).MatchString(want) {
		t.Errorf("format of %q", want)
	}
	if len(seen) != 3 {
		t.Fatalf("calls seen: %v", seen)
	}
	for call, got := range seen {
		if got != want {
			t.Errorf("%s sent X-Aja-Client %q, want %q", call, got, want)
		}
	}
}
