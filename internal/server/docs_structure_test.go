package server_test

// Tests of the structure of the in-app docs: the nav, the links, the opening
// paragraph and the contents list of each page, and the first-run page
// ("Get started") against the real compose files, config loader, policy
// compiler and enrolment route.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"html"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/policy"
)

var (
	docNavRe  = regexp.MustCompile(`(?s)<nav class="docs-nav".*?</nav>`)
	docHrefRe = regexp.MustCompile(`href="([^"]*)"`)
	docPreRe  = regexp.MustCompile(`(?s)<pre tabindex="0"><code>(.*?)</code></pre>`)
	docIDsRe  = regexp.MustCompile(`\sid="([^"]+)"`)
	docH2Open = regexp.MustCompile(`<h2( [^>]*)?>`)
)

// docArticle returns the article of a docs page: the page without the side nav.
func docArticle(body string) string {
	_, after, _ := strings.Cut(body, `<article class="docs-body">`)
	article, _, _ := strings.Cut(after, "</article>")
	return article
}

// docPreBlocks returns the code blocks of a page, with the HTML entities
// unescaped.
func docPreBlocks(body string) []string {
	var out []string
	for _, m := range docPreRe.FindAllStringSubmatch(body, -1) {
		out = append(out, html.UnescapeString(m[1]))
	}
	return out
}

// docBlockWith returns the first code block of the page that holds sub.
func docBlockWith(t *testing.T, body, sub string) string {
	t.Helper()
	for _, b := range docPreBlocks(body) {
		if strings.Contains(b, sub) {
			return b
		}
	}
	t.Fatalf("the page has no code block with %q", sub)
	return ""
}

// TestDocsNavEntriesRender: every entry of the side nav is a page that
// renders (200, its own h1), and the nav lists exactly the known pages, each
// one once. The nav is the same on the index page and on every page.
func TestDocsNavEntriesRender(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	_, index := getPage(t, h, "/docs")
	want := map[string]bool{}
	for slug := range docPageTitles {
		want["/docs/"+slug] = true
	}
	for _, path := range append([]string{"/docs"}, docSortedKeys(want)...) {
		_, body := getPage(t, h, path)
		nav := docNavRe.FindString(body)
		if nav == "" {
			t.Errorf("GET %s: no side nav", path)
			continue
		}
		seen := map[string]int{}
		for _, m := range docHrefRe.FindAllStringSubmatch(nav, -1) {
			seen[m[1]]++
		}
		for link := range want {
			if seen[link] != 1 {
				t.Errorf("GET %s: the nav has %d links to %s, want 1", path, seen[link], link)
			}
		}
		for link := range seen {
			if !want[link] && link != "/docs" && link != "/skills/aja/SKILL.md" {
				t.Errorf("GET %s: the nav links to %s, which is not a known page", path, link)
			}
		}
	}

	// Every entry renders.
	for _, m := range docHrefRe.FindAllStringSubmatch(docNavRe.FindString(index), -1) {
		code, body := getPage(t, h, m[1])
		if code != http.StatusOK {
			t.Errorf("nav entry %s answers %d, want 200", m[1], code)
			continue
		}
		if slug, ok := strings.CutPrefix(m[1], "/docs/"); ok {
			if got := h1Re.FindStringSubmatch(body); got == nil || got[1] != docPageTitles[slug] {
				t.Errorf("nav entry %s: h1 is %v, want %q", m[1], got, docPageTitles[slug])
			}
		}
	}

	// The side nav opens the category of the page being read.
	_, body := getPage(t, h, "/docs/aws")
	nav := docNavRe.FindString(body)
	for _, g := range strings.Split(nav, `<details class="docs-nav-group"`)[1:] {
		head, _, _ := strings.Cut(g, "</summary>")
		open := strings.HasPrefix(head, " open")
		holdsAWS := strings.Contains(g, `href="/docs/aws"`)
		if open != holdsAWS {
			t.Errorf("nav group open = %v, holds the page = %v: only the group of the page must be open", open, holdsAWS)
		}
	}
}

func docSortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// TestDocsEveryInternalLinkResolves: each internal link of the index and of
// every page (a /docs page, an alias, the skill file, a stylesheet or a
// #section) leads to something that exists.
func TestDocsEveryInternalLinkResolves(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	pages := []string{"/docs"}
	for slug := range docPageTitles {
		pages = append(pages, "/docs/"+slug)
	}
	cache := map[string]string{}
	fetch := func(path string) (int, string) {
		req := httptest.NewRequest("GET", path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusMovedPermanently {
			// An alias: follow it one time.
			loc := rec.Header().Get("Location")
			if loc == path || !strings.HasPrefix(loc, "/") {
				return rec.Code, ""
			}
			return fetchDoc(t, h, cache, loc)
		}
		return rec.Code, rec.Body.String()
	}
	for _, page := range pages {
		_, body := getPage(t, h, page)
		for _, m := range docHrefRe.FindAllStringSubmatch(body, -1) {
			link := html.UnescapeString(m[1])
			path, anchor, _ := strings.Cut(link, "#")
			switch {
			case strings.HasPrefix(link, "#"):
				if !strings.Contains(body, `id="`+link[1:]+`"`) {
					t.Errorf("%s: the link %s has no target on the page", page, link)
				}
			case path == "/docs" || strings.HasPrefix(path, "/docs/") || strings.HasPrefix(path, "/skills/") || strings.HasPrefix(path, "/static/"):
				code, target := fetch(path)
				if code != http.StatusOK {
					t.Errorf("%s: the link %s answers %d, want 200", page, link, code)
					continue
				}
				if anchor != "" && !strings.Contains(target, `id="`+anchor+`"`) {
					t.Errorf("%s: the link %s has no element with the id %q", page, link, anchor)
				}
			}
		}
	}
}

// fetchDoc gets a path (following no redirect) and remembers the body.
func fetchDoc(t *testing.T, h http.Handler, cache map[string]string, path string) (int, string) {
	t.Helper()
	p, _, _ := strings.Cut(path, "#")
	if body, ok := cache[p]; ok {
		return http.StatusOK, body
	}
	code, body := getPage(t, h, p)
	if code == http.StatusOK {
		cache[p] = body
	}
	return code, body
}

// TestDocsEveryPageOpensWithItsAudience: the first paragraph of each page
// says who the page is for and what it covers, and every level-2 heading has an
// id, so a reader can link to any section.
func TestDocsEveryPageOpensWithItsAudience(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	leadRe := regexp.MustCompile(`(?s)</h1>\s*<p class="docs-lead">(.*?)</p>`)
	for slug := range docPageTitles {
		_, page := getPage(t, h, "/docs/"+slug)
		body := docArticle(page)
		m := leadRe.FindStringSubmatch(body)
		if m == nil {
			t.Errorf("/docs/%s: the paragraph after the h1 is not the opening paragraph", slug)
			continue
		}
		if !strings.HasPrefix(m[1], "This page is for ") {
			t.Errorf("/docs/%s: the opening paragraph does not start with \"This page is for \": %q", slug, m[1])
		}
		if n := strings.Count(m[1], ". "); n > 1 {
			t.Errorf("/docs/%s: the opening paragraph has %d sentences, want 1 or 2", slug, n+1)
		}
		for _, tag := range docH2Open.FindAllString(body, -1) {
			if !strings.Contains(tag, ` id="`) {
				t.Errorf("/docs/%s: the heading %s has no id", slug, tag)
			}
		}
		// The ids of a page are unique.
		seen := map[string]bool{}
		for _, id := range docIDsRe.FindAllStringSubmatch(body, -1) {
			if seen[id[1]] {
				t.Errorf("/docs/%s: the id %q is used twice", slug, id[1])
			}
			seen[id[1]] = true
		}
	}
}

// TestDocsLongPagesHaveContents: a page with four sections or more has a list
// of contents, and each entry leads to a heading of the page.
func TestDocsLongPagesHaveContents(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	for slug := range docPageTitles {
		_, page := getPage(t, h, "/docs/"+slug)
		body := docArticle(page)
		sections := len(docH2Open.FindAllString(body, -1))
		toc := regexp.MustCompile(`(?s)<nav class="docs-toc".*?</nav>`).FindString(body)
		if sections >= 4 && toc == "" {
			t.Errorf("/docs/%s has %d sections and no list of contents", slug, sections)
		}
		if sections < 4 && toc != "" {
			t.Errorf("/docs/%s has %d sections and a list of contents", slug, sections)
		}
		for _, m := range docHrefRe.FindAllStringSubmatch(toc, -1) {
			id := strings.TrimPrefix(m[1], "#")
			if !regexp.MustCompile(`<h2[^>]* id="` + regexp.QuoteMeta(id) + `"`).MatchString(body) {
				t.Errorf("/docs/%s: the contents entry %s has no heading", slug, m[1])
			}
		}
	}
	// The AWS page, the longest, is one of them.
	_, body := getPage(t, h, "/docs/aws")
	if !strings.Contains(body, `class="docs-toc"`) {
		t.Error("/docs/aws has no list of contents")
	}
}

// TestDocsMovedAnchorsStillResolve: the anchors that other pages, the UI and
// the contributor docs link to exist on the page that now holds them.
func TestDocsMovedAnchorsStillResolve(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	for _, c := range []struct {
		path string
		ids  []string
	}{
		{"/docs/backup-restore", []string{"backups", "restore", "after-restore"}},
		{"/docs/keys", []string{"pinned-keys", "rotate-ssh-ca"}},
		{"/docs/monitoring", []string{"monitoring", "audit-worm"}},
		{"/docs/operations", []string{"crash"}},
		{"/docs/pause", []string{"pause"}},
		{"/docs/policy", []string{"change"}},
		{"/docs/approver-agents", []string{"wake", "decide"}},
		{"/docs/notifications-and-webhooks", []string{"site-settings"}},
		{"/docs/connect-agent", []string{"labels"}},
		{"/docs/how-it-works", []string{"incarnations"}},
		{"/docs/aws", []string{"iac", "stolen-key", "saml-key"}},
		{"/docs/roles", []string{"second-owner", "recovery"}},
		{"/docs/approvals", []string{"allow-rules", "standing-approvals", "charters"}},
		{"/docs/change-policy", []string{"steps", "owner-signature", "applied"}},
		{"/docs/upgrade", []string{"from-0-3"}},
		{"/docs/install", []string{"model"}},
	} {
		path, ids := c.path, c.ids
		_, body := getPage(t, h, path)
		for _, id := range ids {
			if !strings.Contains(body, `id="`+id+`"`) {
				t.Errorf("%s has no element with the id %q", path, id)
			}
		}
	}
}

// composeDir is the compose option of the repository.
func composeDir() string { return filepath.Join("..", "..", "deploy", "compose") }

// TestDocsGetStartedIsReal: every part of the first-run page that a machine
// can check is checked against the real thing: the compose files, the config
// loader, the policy compiler, the enrolment route and the CLI flags.
func TestDocsGetStartedIsReal(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	code, body := getPage(t, h, "/docs/get-started")
	if code != http.StatusOK {
		t.Fatalf("GET /docs/get-started: status = %d", code)
	}

	// The compose files: the page uses their variables and their port.
	compose, err := os.ReadFile(filepath.Join(composeDir(), "docker-compose.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	start := docBlockWith(t, body, "docker compose up")
	for _, want := range []string{"cd deploy/compose", "export AJA_UID=$(id -u) AJA_GID=$(id -g)"} {
		if !strings.Contains(start, want) {
			t.Errorf("the start block lacks %q", want)
		}
	}
	for _, want := range []string{"AJA_UID", "AJA_GID", "${AJA_PORT:-8740}", "config.json"} {
		if !strings.Contains(string(compose), want) {
			t.Errorf("docker-compose.yaml lacks %q, which the page relies on", want)
		}
	}
	if !strings.Contains(body, "http://localhost:8740/setup?token=") {
		t.Error("the page does not show the setup link of the compose port")
	}

	// The three texts: the Targets block and the rule of the page compile
	// with the starter texts, in the order that the page says.
	people, _ := os.ReadFile(filepath.Join(composeDir(), "people.example.aja"))
	rules, _ := os.ReadFile(filepath.Join(composeDir(), "rules.example.aja"))
	if len(people) == 0 || len(rules) == 0 {
		t.Fatal("the compose example texts are empty")
	}
	hostPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostKey, err := ssh.NewPublicKey(hostPub)
	if err != nil {
		t.Fatal(err)
	}
	targets := docBlockWith(t, body, `ssh_host "example"`)
	targets = strings.ReplaceAll(targets, "HOST_ADDRESS", "192.0.2.10")
	targets = strings.ReplaceAll(targets, "ssh-ed25519 AAAA... the line from the host", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostKey))))
	if strings.Contains(targets, "HOST_ADDRESS") {
		t.Fatal("the Targets block has an unknown placeholder")
	}
	rule := docBlockWith(t, body, `rule "hello"`)
	compile := func(name, targetsText, rulesText string) {
		t.Helper()
		var texts policy.ModelTexts
		texts = texts.With(policy.TextPeople, string(people))
		texts = texts.With(policy.TextTargets, targetsText)
		texts = texts.With(policy.TextRules, rulesText)
		if _, errs := policy.CompileModel(texts, policy.ModelOptions{}); len(errs) > 0 {
			t.Fatalf("%s: the texts do not compile: %v", name, errs)
		}
	}
	compile("step 4 (Targets text only)", targets, string(rules))
	compile("step 6 (Targets text and the rule)", targets, string(rules)+"\n"+rule)

	// The config: the compose config allows ntfy.sh, so the ntfy step needs no
	// config edit.
	rawCfg, err := os.ReadFile(filepath.Join(composeDir(), "config.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ca_key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(strings.ReplaceAll(string(rawCfg), "/etc/aja-secrets", dir), "/var/lib/aja", dir)
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("the compose config does not load: %v", err)
	}
	if c.NTFY == nil || len(c.NTFY.AllowedHosts) != 1 || c.NTFY.AllowedHosts[0] != "ntfy.sh" {
		t.Errorf("ntfy.allowed_hosts = %+v, want [ntfy.sh]", c.NTFY)
	}
	ntfyStep := body[strings.Index(body, `id="ntfy"`):strings.Index(body, `id="host"`)]
	if strings.Contains(ntfyStep, "config.json\"") || !strings.Contains(ntfyStep, "openssl rand -hex 16") || !strings.Contains(ntfyStep, "ntfy.sh") {
		t.Error("the ntfy step must use ntfy.sh with a random topic and no config edit")
	}

	// The download: the install script and the os/arch values of the manual
	// download are the ones that the server serves.
	installBlock := docBlockWith(t, body, "download/install.sh | sh")
	if !strings.Contains(installBlock, "curl -fsSL http://localhost:8740/download/install.sh | sh") {
		t.Error("the install step does not use the install script of the server")
	}
	if code, script := getPage(t, h, "/download/install.sh"); code != http.StatusOK || !strings.Contains(script, "uname -s") {
		t.Errorf("GET /download/install.sh: status %d", code)
	}
	manual := docBlockWith(t, body, "download/aja?os=")
	osArch := regexp.MustCompile(`download/aja(?:\.sha256)?\?os=(\w+)&arch=(\w+)`).FindAllStringSubmatch(strings.ReplaceAll(manual, "&amp;", "&"), -1)
	if len(osArch) != 2 {
		t.Fatalf("the manual download has %d os/arch URLs, want 2", len(osArch))
	}
	for _, m := range osArch {
		if (m[1] != "linux" && m[1] != "darwin") || (m[2] != "amd64" && m[2] != "arm64") {
			t.Errorf("the manual download uses os=%s arch=%s, which the server does not serve", m[1], m[2])
		}
		if m[1] != osArch[0][1] || m[2] != osArch[0][2] {
			t.Error("the two manual download URLs name different platforms")
		}
	}
	if code, _ := getPage(t, h, "/download/aja?os=plan9&arch=amd64"); code != http.StatusBadRequest {
		t.Errorf("a bad os gives %d, want 400", code)
	}
	if !strings.Contains(body, "not with a browser") {
		t.Error("the page does not say to use curl, not a browser, on macOS")
	}

	// The enrolment: the flags of aja enroll are the flags of cmd/aja/enroll.go,
	// and the name and the label of the command are accepted by the route.
	enrollCmd := docBlockWith(t, body, "./aja enroll")
	enrollFlags := map[string]bool{"--server": true, "--name": true, "--description": true, "--label": true, "--wait": true}
	gotFlags := map[string]bool{}
	for _, f := range regexp.MustCompile(`--[a-z-]+`).FindAllString(enrollCmd, -1) {
		gotFlags[f] = true
		if !enrollFlags[f] {
			t.Errorf("aja enroll: the page uses the unknown flag %s", f)
		}
	}
	for _, f := range []string{"--server", "--name", "--wait"} {
		if !gotFlags[f] {
			t.Errorf("aja enroll: the page leaves out the flag %s", f)
		}
	}
	nameM := regexp.MustCompile(`--name (\S+)`).FindStringSubmatch(enrollCmd)
	labelM := regexp.MustCompile(`--label (\S+)`).FindStringSubmatch(enrollCmd)
	if nameM == nil || labelM == nil {
		t.Fatal("the enrol command has no --name or --label")
	}
	if !strings.Contains(body, "AJA_TOKEN_FILE=~/.aja-poc/agents/"+nameM[1]+"/token") {
		t.Error("the page does not use the token file of the enrolled agent")
	}
	token := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	sum := sha256.Sum256([]byte(token))
	payload, err := json.Marshal(map[string]any{"name": nameM[1], "description": "First agent", "token_sha256": hex.EncodeToString(sum[:]), "token": token, "labels": []string{labelM[1]}})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/agents/enroll", strings.NewReader(string(payload)))
	req.RemoteAddr = "10.9.9.9:4321"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("the enrolment of the page answers %d (%s), want 202", rec.Code, rec.Body.String())
	}

	// The CLI: only the flags of cmd/aja/help.go, and the rule and the request
	// agree on the command.
	reqCmd := docBlockWith(t, body, "./aja request")
	flagRe := regexp.MustCompile(`--[a-z-]+`)
	known := map[string]bool{"--server": true, "--host": true, "--login": true, "--ttl": true, "--command": true, "--reason": true}
	got := map[string]bool{}
	for _, f := range flagRe.FindAllString(reqCmd, -1) {
		got[f] = true
		if !known[f] {
			t.Errorf("aja request: the page uses the unknown flag %s", f)
		}
	}
	for _, f := range []string{"--host", "--login", "--ttl", "--reason"} {
		if !got[f] {
			t.Errorf("aja request: the page leaves out the required flag %s", f)
		}
	}
	if !strings.Contains(reqCmd, `--command "echo hello from aja"`) || !strings.Contains(rule, `commands = ["echo hello from aja"]`) {
		t.Error("the request and the rule do not name the same command")
	}
	if !strings.Contains(reqCmd, "--host example") || !strings.Contains(reqCmd, "--login deploy") || !strings.Contains(reqCmd, "--ttl 15m") {
		t.Error("the request does not match the host, the login and the time of the starter rule")
	}
	if !strings.Contains(body, "./aja rules --server http://localhost:8740") {
		t.Error("the page does not show aja rules")
	}

	// The CA key address answers.
	if code, ca := getPage(t, h, "/ca.pub"); code != http.StatusOK || !strings.HasPrefix(ca, "ssh-ed25519 ") {
		t.Errorf("GET /ca.pub: %d %.20q", code, ca)
	}

	// The next steps link to the Kubernetes and AWS pages.
	for _, link := range []string{`href="/docs/add-kubernetes"`, `href="/docs/aws"`} {
		if !strings.Contains(body, link) {
			t.Errorf("the page has no %s in its next steps", link)
		}
	}
}
