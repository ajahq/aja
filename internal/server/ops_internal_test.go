package server

import (
	"net/http"
	"testing"
)

func TestKindLabel(t *testing.T) {
	for in, want := range map[string]string{
		"": "ssh", "ssh": "ssh", "k8s": "k8s", "aws": "aws",
		"charter": "charter", "worker": "worker", "surprise": "other", "a b": "other",
	} {
		if got := kindLabel(in); got != want {
			t.Errorf("kindLabel(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHTTPServerHasTimeouts(t *testing.T) {
	srv := newHTTPServer(http.NotFoundHandler())
	if srv.ReadHeaderTimeout == 0 || srv.ReadTimeout == 0 || srv.WriteTimeout == 0 || srv.IdleTimeout == 0 {
		t.Fatalf("a timeout is unset: %+v", srv)
	}
	if srv.WriteTimeout < srv.ReadTimeout {
		t.Fatal("the write timeout must cover the longest response")
	}
}
