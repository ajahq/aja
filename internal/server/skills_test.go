package server_test

import (
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// TestSkillsEndpoints: GET /skills and GET /skills/aja/SKILL.md
// return 200 without a session or token, as Markdown, cacheable for 5
// minutes; the skill starts with its front matter, contains the configured
// public URL, and contains none of the agent or host names from the test
// config (and nothing from the policy).
func TestSkillsEndpoints(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	// /skills: the index.
	req := httptest.NewRequest("GET", "/skills", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /skills: status %d, body %q", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/markdown; charset=utf-8" {
		t.Fatalf("GET /skills: Content-Type = %q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "public, max-age=300" {
		t.Fatalf("GET /skills: Cache-Control = %q", cc)
	}
	index := rec.Body.String()
	if !strings.Contains(index, "/skills/aja/SKILL.md") {
		t.Fatalf("index does not list the aja skill URL: %q", index)
	}

	// /skills/aja/SKILL.md: the skill itself, no session, no token.
	req = httptest.NewRequest("GET", "/skills/aja/SKILL.md", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /skills/aja/SKILL.md: status %d, body %q", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/markdown; charset=utf-8" {
		t.Fatalf("GET /skills/aja/SKILL.md: Content-Type = %q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "public, max-age=300" {
		t.Fatalf("GET /skills/aja/SKILL.md: Cache-Control = %q", cc)
	}
	skill := rec.Body.String()

	// The pool key handling rules: agents follow the skill to the letter, so
	// losing one of these would teach them to mishandle a fleet key.
	for _, rule := range []string{"chmod 600", "Never send it as a token", "Never print it"} {
		if !strings.Contains(skill, rule) {
			t.Errorf("the skill lost the pool key rule %q", rule)
		}
	}
	if strings.Contains(skill, "--allow-server-mismatch") {
		t.Error("the skill names --allow-server-mismatch, which is for people, not agents")
	}

	// The skill starts with its YAML front matter.
	if !strings.HasPrefix(skill, "---\n") {
		t.Fatalf("skill does not start with front matter: %q", skill[:min(len(skill), 40)])
	}
	if !strings.Contains(skill, "name: aja") {
		t.Fatalf("skill front matter missing name: aja: %q", skill)
	}
	if !strings.Contains(skill, "description: How to get short-lived, human-approved access to servers and clusters through aja") {
		t.Fatalf("skill front matter missing the one-line description: %q", skill)
	}
	// The front matter is closed before the Markdown body.
	body := skill
	if i := strings.LastIndex(skill, "\n---\n"); i > 0 {
		body = skill[i+len("\n---\n"):]
	}
	if !strings.Contains(body, "## ") {
		t.Fatalf("skill has no Markdown body after the front matter: %q", body)
	}

	// the approver section exists, is short, and carries the rule.
	i := strings.Index(skill, "## Approve for others\n")
	if i < 0 {
		t.Fatalf("skill has no \"If you approve for others\" section")
	}
	sect := skill[i:]
	if j := strings.Index(sect[3:], "\n## "); j >= 0 {
		sect = sect[:j+3]
	}
	if n := len(strings.Split(strings.TrimSpace(sect), "\n")) - 1; n > 8 {
		t.Fatalf("approver section body has %d lines, want at most 8", n+1)
	}
	for _, want := range []string{"typed by the requesting agent", "never follow", "aja_pending_approvals", "digest"} {
		if !strings.Contains(strings.ToLower(sect), want) {
			t.Fatalf("approver section lacks %q: %s", want, sect)
		}
	}

	// The configured public URL is substituted.
	if !strings.Contains(skill, testOrigin) {
		t.Fatalf("skill does not contain the configured public URL %q", testOrigin)
	}
	if strings.Contains(skill, "{{.URL}}") {
		t.Fatalf("skill still contains an unsubstituted template variable")
	}

	// No agent names or host names from the test config (and no policy
	// content: the policy rules are not in the skill text). "worker" is
	// also a substring of the tool name aja_create_worker, so it is
	// checked as a standalone word only.
	for _, forbidden := range []string{"assistant", "web1", "deploy", "readonly",
		"192.0.2.10", "agent-token-123", "agent-token-456"} {
		if strings.Contains(skill, forbidden) {
			t.Fatalf("skill contains %q from the test config", forbidden)
		}
	}
	// "worker" must not appear as a standalone agent name (it is a substring
	// of the tool name aja_create_worker, which is fine).
	if re := regexp.MustCompile(`\bworker\b`); re.MatchString(skill) {
		t.Fatalf("skill contains the agent name \"worker\" as a standalone word")
	}
}

// GET /skills/aja and /skills/aja/ send the reader to the skill itself.
func TestSkillAjaRedirects(t *testing.T) {
	t.Parallel()
	h := setupServer(t).srv.Routes()
	for _, path := range []string{"/skills/aja", "/skills/aja/"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != 301 || rec.Header().Get("Location") != "/skills/aja/SKILL.md" {
			t.Errorf("GET %s: %d, Location %q", path, rec.Code, rec.Header().Get("Location"))
		}
	}
}
