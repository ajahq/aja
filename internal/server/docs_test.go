package server_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/ajahq/aja/internal/config"

	"golang.org/x/crypto/ssh"
)

// docPageTitles maps every documentation slug to the heading of its page.
// The pages are the ones listed in the task, plus the roles page
// and the install page.
var docPageTitles = map[string]string{
	"get-started":                "Get started: your first approved request",
	"how-it-works":               "How aja works",
	"add-ssh-host":               "Add an SSH host",
	"add-kubernetes":             "Add a Kubernetes cluster",
	"aws":                        "Add an AWS account",
	"connect-agent":              "Connect an agent",
	"agent-pools":                "Agent pools",
	"approver-agents":            "Approver agents",
	"roles":                      "Roles: owner, admin and member",
	"passkeys-and-sessions":      "Passkeys, sessions and lost devices",
	"sign-in-sso":                "Sign in with Authentik or Okta",
	"approvals":                  "Approvals: allow rules, standing approvals and charters",
	"change-policy":              "Change the policy",
	"install":                    "Install aja",
	"upgrade":                    "Upgrade aja",
	"operations":                 "Operations: one instance, crashes and break-glass",
	"backup-restore":             "Backups and restore",
	"keys":                       "Keys and key rotation",
	"notifications-and-webhooks": "Notifications and webhooks",
	"monitoring":                 "Monitoring and the audit log",
	"report":                     "Weekly report",
	"pause":                      "Pause all new requests",
	"changing-the-look":          "Changing the look",
	"configuration":              "Server config reference",
	"policy":                     "Policy language",
	"command-line":               "Command line and MCP tools",
	"security-model":             "Threat model",
	"accepted-risks":             "Accepted risks in a deployment",
	"stores":                     "What aja stores",
}

// h1Re finds the first h1 of a page.
var h1Re = regexp.MustCompile(`(?s)<h1[^>]*>(.*?)</h1>`)

// extractPreAfter returns the content of the first <pre tabindex="0"><code> block that
// follows marker in body, with the HTML entities unescaped.
func extractPreAfter(t *testing.T, body, marker string) string {
	t.Helper()
	i := strings.Index(body, marker)
	if i < 0 {
		t.Fatalf("the page has no %s", marker)
	}
	start := strings.Index(body[i:], "<pre tabindex=\"0\"><code>")
	if start < 0 {
		t.Fatal("no config block after " + marker)
	}
	start += i + len("<pre tabindex=\"0\"><code>")
	end := strings.Index(body[start:], "</code></pre>")
	if end < 0 {
		t.Fatal("no end of the config block")
	}
	text := body[start : start+end]
	text = strings.ReplaceAll(text, "&amp;", "&")
	text = strings.ReplaceAll(text, "&lt;", "<")
	text = strings.ReplaceAll(text, "&gt;", ">")
	text = strings.ReplaceAll(text, "&quot;", `"`)
	text = strings.ReplaceAll(text, "&mdash;", "—")
	return text
}

// getPage fetches a path without a session and returns the status and the
// body (getPage is the shared helper in first_run_test.go).

// TestDocsPagesArePublic: /docs and every documentation page answer 200
// without a session, and every page has its own h1.
func TestDocsPagesArePublic(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	code, index := getPage(t, h, "/docs")
	if code != http.StatusOK {
		t.Fatalf("GET /docs: status = %d, want 200", code)
	}
	if !strings.Contains(index, "<h1>Docs</h1>") {
		t.Error("GET /docs: the index page has no h1")
	}
	// The index lists every page.
	for slug, title := range docPageTitles {
		if !strings.Contains(index, `href="/docs/`+slug+`"`) {
			t.Errorf("GET /docs: no link to /docs/%s", slug)
		}
		if !strings.Contains(index, title) {
			t.Errorf("GET /docs: the index does not mention %q", title)
		}
	}

	headings := map[string]string{}
	for slug, title := range docPageTitles {
		code, body := getPage(t, h, "/docs/"+slug)
		if code != http.StatusOK {
			t.Errorf("GET /docs/%s: status = %d, want 200", slug, code)
			continue
		}
		m := h1Re.FindStringSubmatch(body)
		if m == nil {
			t.Errorf("GET /docs/%s: the page has no h1", slug)
			continue
		}
		if m[1] != title {
			t.Errorf("GET /docs/%s: h1 = %q, want %q", slug, m[1], title)
		}
		if other, ok := headings[m[1]]; ok {
			t.Errorf("GET /docs/%s: the h1 %q is the same as the h1 of /docs/%s", slug, m[1], other)
		}
		headings[m[1]] = slug
		// The page loads its own stylesheet and links to every other page.
		if !strings.Contains(body, `<link rel="stylesheet" href="/static/docs.css">`) {
			t.Errorf("GET /docs/%s: the page does not link /static/docs.css", slug)
		}
		for other := range docPageTitles {
			if !strings.Contains(body, `href="/docs/`+other+`"`) {
				t.Errorf("GET /docs/%s: no link to /docs/%s", slug, other)
			}
		}
	}
}

// TestDocsInstallMinimalConfigParses: the minimal poc.json shown on the
// /docs/install page loads and passes config validation.
func TestDocsInstallMinimalConfigParses(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	_, body := getPage(t, h, "/docs/install")

	// The first <pre tabindex="0"><code> block in section 4 is the minimal poc.json.
	cfgText := extractPreAfter(t, body, "4. Config</h2>")
	var cfgMap map[string]any
	if err := json.Unmarshal([]byte(cfgText), &cfgMap); err != nil {
		t.Fatalf("the minimal config on the page is not JSON: %v", err)
	}

	// The example paths are documentation paths; point the state and the
	// CA key at real files under a temp dir, then validate.
	dir := t.TempDir()
	caKeyPath := filepath.Join(dir, "ca")
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ssh.NewPublicKey(pub); err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(ed25519.PrivateKey(priv), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caKeyPath, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{
		"passkeys_file", "audit_file", "state_file",
		"policy_file", "policy_history_dir",
	} {
		cfgMap[field] = filepath.Join(dir, field)
	}
	cfgMap["ca_key_file"] = caKeyPath
	// The hosts and the agents are not config keys in 0.4: the page must not
	// show them in the minimal config.
	for _, moved := range []string{"agents", "hosts", "clusters"} {
		if _, ok := cfgMap[moved]; ok {
			t.Fatalf("the minimal config on the install page has the moved key %q", moved)
		}
	}

	cfgFile := filepath.Join(dir, "poc.json")
	raw, err := json.Marshal(cfgMap)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgFile, raw, 0644); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(cfgFile)
	if err != nil {
		t.Fatalf("the minimal config from the install page fails config validation: %v", err)
	}
	if keys := c.MovedKeys(); len(keys) != 0 {
		t.Fatalf("the minimal config from the install page has moved keys: %v", keys)
	}
}

// TestDocsUnknownSlugIs404: an unknown slug answers 404, in the same
// layout as the other documentation pages.
func TestDocsUnknownSlugIs404(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	code, body := getPage(t, h, "/docs/no-such-page")
	if code != http.StatusNotFound {
		t.Fatalf("GET /docs/no-such-page: status = %d, want 404", code)
	}
	if !strings.Contains(body, "<h1>Page not found</h1>") {
		t.Error("GET /docs/no-such-page: the 404 page has no h1")
	}
	// The same layout: the list of pages is still there.
	if !strings.Contains(body, `href="/docs/how-it-works"`) {
		t.Error("GET /docs/no-such-page: the 404 page has no list of pages")
	}
	if !strings.Contains(body, `<link rel="stylesheet" href="/static/docs.css">`) {
		t.Error("GET /docs/no-such-page: the 404 page does not link /static/docs.css")
	}
}

// TestDocsEveryPageHasExactlyOneCategory: a page with no category would be
// missing from the index and the side nav. Each page is linked from exactly
// one category card, and the cards come in the agreed order.
func TestDocsEveryPageHasExactlyOneCategory(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	code, index := getPage(t, h, "/docs")
	if code != http.StatusOK {
		t.Fatalf("GET /docs: status = %d", code)
	}
	cards := strings.Split(index, `<section class="docs-cat">`)[1:]
	titles := []string{"Get started", "Connect targets", "Agents", "Approving and policy", "Operating aja", "Reference", "Security"}
	if len(cards) != len(titles) {
		t.Fatalf("index has %d category cards, want %d", len(cards), len(titles))
	}
	for i, c := range cards {
		if !strings.Contains(c, "<h2>"+titles[i]+"</h2>") {
			t.Errorf("card %d is not %q", i, titles[i])
		}
	}
	for slug := range docPageTitles {
		n := 0
		for _, c := range cards {
			if strings.Contains(c, `href="/docs/`+slug+`"`) {
				n++
			}
		}
		if n != 1 {
			t.Errorf("page %q is in %d categories, want exactly 1", slug, n)
		}
	}
	if !strings.Contains(cards[2], `href="/skills/aja/SKILL.md"`) {
		t.Error("Agents has no SKILL.md link")
	}
}

// TestDocsMergedPagesRedirect: the slugs of the pages that were merged into
// other pages still work. Each answers a permanent redirect to the page that
// now holds the content, and the target section exists on that page.
func TestDocsMergedPagesRedirect(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	for old, want := range map[string]string{
		"agent-approvers":         "/docs/approver-agents",
		"add-kubernetes-direct":   "/docs/add-kubernetes#direct",
		"add-kubernetes-operator": "/docs/add-kubernetes#operator",
	} {
		req := httptest.NewRequest("GET", "/docs/"+old, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusMovedPermanently {
			t.Errorf("GET /docs/%s: status = %d, want 301", old, rec.Code)
			continue
		}
		if got := rec.Header().Get("Location"); got != want {
			t.Errorf("GET /docs/%s: Location = %q, want %q", old, got, want)
		}
		page, anchor, _ := strings.Cut(strings.TrimPrefix(want, "/docs/"), "#")
		code, body := getPage(t, h, "/docs/"+page)
		if code != http.StatusOK {
			t.Errorf("GET /docs/%s: status = %d, want 200", page, code)
			continue
		}
		if anchor != "" && !strings.Contains(body, `id="`+anchor+`"`) {
			t.Errorf("GET /docs/%s: no element with id %q", page, anchor)
		}
	}
}

// TestDocsInPageLinksResolve: every in-site link in a documentation page
// points at a page that exists, and every #anchor points at an id on its
// target page.
func TestDocsInPageLinksResolve(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	linkRe := regexp.MustCompile(`href="(/docs/[a-z0-9-]+)(#[a-z0-9-]+)?"`)
	for slug := range docPageTitles {
		_, body := getPage(t, h, "/docs/"+slug)
		for _, m := range linkRe.FindAllStringSubmatch(body, -1) {
			code, target := getPage(t, h, m[1])
			if code != http.StatusOK {
				t.Errorf("/docs/%s links to %s%s, which answers %d", slug, m[1], m[2], code)
				continue
			}
			if m[2] != "" && !strings.Contains(target, `id="`+m[2][1:]+`"`) {
				t.Errorf("/docs/%s links to %s%s, but the target has no such id", slug, m[1], m[2])
			}
		}
		for _, m := range regexp.MustCompile(`href="(#[a-z0-9-]+)"`).FindAllStringSubmatch(body, -1) {
			if !strings.Contains(body, `id="`+m[1][1:]+`"`) {
				t.Errorf("/docs/%s has the link %s, but no such id", slug, m[1])
			}
		}
	}
}

// TestDocsConfigReferenceNamesEveryKey: the config reference names each key of
// the top level, the policy block, the invites block and the metrics block.
// A key added to the config without a line on the page fails this test.
func TestDocsConfigReferenceNamesEveryKey(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	_, body := getPage(t, h, "/docs/configuration")
	for _, typ := range []reflect.Type{
		reflect.TypeOf(config.Config{}), reflect.TypeOf(config.Policy{}),
		reflect.TypeOf(config.InviteConfig{}), reflect.TypeOf(config.Metrics{}),
		reflect.TypeOf(config.ReportsConfig{}),
	} {
		for i := 0; i < typ.NumField(); i++ {
			tag, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
			if tag == "" || tag == "-" {
				continue
			}
			if !strings.Contains(body, "<code>"+tag+"</code>") {
				t.Errorf("/docs/configuration does not name the key %s.%s", typ.Name(), tag)
			}
		}
	}
}

// TestDocsOperationsSections: the pages of the operators have the sections
// that deployers need, and they name the real health endpoints.
func TestDocsOperationsSections(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	for _, c := range []struct {
		path  string
		ids   []string
		texts []string
	}{
		{"/docs/operations", []string{"crash"}, []string{"exactly one"}},
		{"/docs/backup-restore", []string{"backups", "restore"}, nil},
		{"/docs/monitoring", []string{"monitoring", "audit-worm"}, []string{"/healthz", "/readyz", "/metrics", "Object Lock"}},
		{"/docs/pause", []string{"pause"}, []string{"409 paused"}},
		{"/docs/keys", []string{"pinned-keys", "rotate-ssh-ca"}, []string{"aja keys repin"}},
	} {
		path, wants := c.path, c
		_, body := getPage(t, h, path)
		for _, id := range wants.ids {
			if !strings.Contains(body, `id="`+id+`"`) {
				t.Errorf("%s has no section with id %q", path, id)
			}
		}
		for _, want := range wants.texts {
			if !strings.Contains(body, want) {
				t.Errorf("%s does not mention %q", path, want)
			}
		}
		if strings.Contains(body, "no dedicated health endpoint") {
			t.Errorf("%s still says that there is no health endpoint", path)
		}
	}
}

// TestDocsInstallPointsToCompose: the install page points to the Docker
// Compose quick start in the repository.
func TestDocsInstallPointsToCompose(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	_, body := getPage(t, h, "/docs/install")
	if !strings.Contains(body, "deploy/compose/README.md") {
		t.Error("/docs/install does not point to deploy/compose/README.md")
	}
}

// TestDocsCommandLineNamesEveryTool: the command-line page names the MCP
// tools and the commands.
func TestDocsCommandLineNamesEveryTool(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	_, body := getPage(t, h, "/docs/command-line")
	for _, want := range []string{
		"aja_ssh_request", "aja_ssh_wait", "aja_k8s_request", "aja_k8s_wait", "aja_request_aws", "aja_aws_wait",
		"aja_my_rules", "aja_cancel_request", "aja_join_pool", "aja_help", "aja_pending_approvals", "aja_decide",
		"aja_request_charter", "aja_create_worker", "aja_revoke_charter",
		"aja server", "aja enroll", "aja state verify", "aja request", "aja k8s", "aja aws", "aja rules", "aja cancel", "aja mcp", "aja join",
		"aja policy check", "aja policy fmt", "aja version",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/docs/command-line does not mention %q", want)
		}
	}
}

// 0.4.3: the docs explain the --rule format, that write verbs need a name,
// and the allowed_hosts upgrade step.
func TestDocsRuleFormatAndNTFYUpgrade(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	for path, wants := range map[string][]string{
		"/docs/command-line":               {"resource:verb[,verb][:name[,name]]", "names_required", "pods:delete:web-7d9f"},
		"/docs/notifications-and-webhooks": {"ntfy.allowed_hosts", "host_not_allowed", "Before 0.3.24"},
	} {
		code, body := getPage(t, h, path)
		if code != 200 {
			t.Errorf("GET %s: %d", path, code)
			continue
		}
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Errorf("%s lacks %q", path, want)
			}
		}
	}
}

func TestDocsPreFocusable(t *testing.T) {
	t.Parallel()
	_, h := pageHandler(t)
	for slug := range docPageTitles {
		code, body := getPage(t, h, "/docs/"+slug)
		if code != http.StatusOK {
			t.Fatalf("/docs/%s: %d", slug, code)
		}
		for _, m := range regexp.MustCompile(`<pre[^>]*>`).FindAllString(body, -1) {
			if !strings.Contains(m, `tabindex="0"`) {
				t.Errorf("/docs/%s: %s is not focusable", slug, m)
			}
		}
	}
}
