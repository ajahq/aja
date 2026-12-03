package server

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// TestStaticFilesAreExactlyTheKnownSet pins the files that /static serves
// without a sign-in. The embed pattern takes every *.js and *.css of the
// folder, so a new file there becomes public; this test makes that a
// deliberate change.
func TestStaticFilesAreExactlyTheKnownSet(t *testing.T) {
	want := []string{
		"access.js", "agent.js", "agents.js", "app.css", "app.js", "audit.js", "base.css",
		"carotation.js", "charter.js", "docs.css", "history.js", "icon.svg", "inbox.js",
		"invite.js", "keys.js", "modelpage.js", "nav.js", "passkeys.js", "pause.js",
		"people.js", "personsec.js", "policy_history.js", "pools.js", "proposal.js",
		"report.js", "request.js", "setup.js", "signin.js", "site.js", "slack.js", "tabs.js",
		"theme.css", "theme.js", "util.js",
	}
	entries, err := fs.ReadDir(staticFiles, "static")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("the embedded static files changed.\n got: %v\nwant: %v\nAdd a new file to this list only if every viewer may load it.", got, want)
	}
}

// 429 carries Retry-After and a plain message; agent_suspended carries one
// too.
func TestWriteErrorPlainMessages(t *testing.T) {
	rec := httptest.NewRecorder()
	writeError(rec, http.StatusTooManyRequests, "rate_limited")
	if rec.Header().Get("Retry-After") != "60" {
		t.Errorf("Retry-After = %q", rec.Header().Get("Retry-After"))
	}
	if !strings.Contains(rec.Body.String(), "Wait a minute") {
		t.Errorf("no plain message: %s", rec.Body.String())
	}
	rec = httptest.NewRecorder()
	writeError(rec, http.StatusUnauthorized, agentSuspended)
	if !strings.Contains(rec.Body.String(), "Ask an owner to resume it") {
		t.Errorf("agent_suspended has no message: %s", rec.Body.String())
	}
}
