// The in-app documentation. The pages are plain text in
// docs_templates.html, one {{define "doc_<slug>"}} per page, rendered inside
// the normal layout. They are readable without signing in: the sign-in page
// links here, so somebody can read how to set a server up before they have
// an account.
//
// The pages only describe what the code at this commit really does: every
// setting, file, command and policy keyword below exists in the server, the
// policy language or the examples.

package server

import (
	"bytes"
	_ "embed"
	"html"
	"html/template"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	awsiac "github.com/ajahq/aja/deploy/aws"
)

// docPage is one page of the documentation.
type docPage struct {
	// Slug is the last part of the page's URL (/docs/<slug>).
	Slug string
	// Title is the page's heading (its h1) and its name in the list.
	Title string
	// Blurb is the one-line description shown on the index page.
	Blurb string
}

// docPages is the list of documentation pages. The order here is the order
// of the pages inside each category (a page belongs to exactly one category,
// see docCategories).
var docPages = []docPage{
	{
		Slug:  "get-started",
		Title: "Get started: your first approved request",
		Blurb: "From nothing to a first approved SSH request in about 15 minutes, with Docker Compose.",
	},
	{
		Slug:  "how-it-works",
		Title: "How aja works",
		Blurb: "What happens from the request for access to the end of the access.",
	},
	{
		Slug:  "add-ssh-host",
		Title: "Add an SSH host",
		Blurb: "Make a host trust the signing key of aja, then add the host to the policy.",
	},
	{
		Slug:  "add-kubernetes",
		Title: "Add a Kubernetes cluster",
		Blurb: "Connect a cluster in direct mode (aja issues the access) or operator mode (aja-operator issues it).",
	},
	{
		Slug:  "aws",
		Title: "Add an AWS account",
		Blurb: "Give agents short-lived AWS credentials through roles that you make.",
	},
	{
		Slug:  "connect-agent",
		Title: "Connect an agent",
		Blurb: "Give an agent its token, its keys, its labels and its tools.",
	},
	{
		Slug:  "agent-pools",
		Title: "Agent pools",
		Blurb: "Let a fleet of agents join without a person approving each join, with a fleet key. Each agent keeps its own identity.",
	},
	{
		Slug:  "approver-agents",
		Title: "Approver agents",
		Blurb: "Let an agent approve the requests of other agents. The limits, the wake-up webhook and the signed decision.",
	},
	{
		Slug:  "roles",
		Title: "Roles: owner, admin and member",
		Blurb: "What each role may do, the two-person rule, the second owner and the recovery owner.",
	},
	{
		Slug:  "passkeys-and-sessions",
		Title: "Passkeys, sessions and lost devices",
		Blurb: "Add a passkey, what to do when a device is lost, and how a session ends.",
	},
	{
		Slug:  "sign-in-sso",
		Title: "Sign in with Authentik or Okta",
		Blurb: "Let people sign in with the company sign-in. They still need a passkey to approve.",
	},
	{
		Slug:  "approvals",
		Title: "Approvals: allow rules, standing approvals and charters",
		Blurb: "The ways to approve with fewer taps, and the limit of each one.",
	},
	{
		Slug:  "change-policy",
		Title: "Change the policy",
		Blurb: "How a change to the people, targets or rules is proposed, approved and applied.",
	},
	{
		Slug:  "install",
		Title: "Install aja",
		Blurb: "Start a server for a team: the requirements, the secrets, the Helm chart, the config and the first run.",
	},
	{
		Slug:  "upgrade",
		Title: "Upgrade aja",
		Blurb: "Upgrade a running server, and move from 0.3 to 0.4.",
	},
	{
		Slug:  "operations",
		Title: "Operations: one instance, crashes and break-glass",
		Blurb: "What state aja keeps, why only one instance may run, what happens when aja stops, and break-glass access.",
	},
	{
		Slug:  "backup-restore",
		Title: "Backups and restore",
		Blurb: "Back up the state volume, restore it, and check the state after a restore.",
	},
	{
		Slug:  "keys",
		Title: "Keys and key rotation",
		Blurb: "How aja pins its keys, and how to rotate the SSH CA key.",
	},
	{
		Slug:  "notifications-and-webhooks",
		Title: "Notifications and webhooks",
		Blurb: "Send push messages to people and the audit log to other systems: ntfy, webhooks, Slack and Loki.",
	},
	{
		Slug:  "monitoring",
		Title: "Monitoring and the audit log",
		Blurb: "The health endpoints, the metrics, the alerts to set and the audit log in WORM storage.",
	},
	{
		Slug:  "report",
		Title: "Weekly report",
		Blurb: "The access digest for a security team: who got access, who approved, what is alive now and what changed.",
	},
	{
		Slug:  "pause",
		Title: "Pause all new requests",
		Blurb: "The emergency switch: what it refuses, what it does not stop and how to resume.",
	},
	{
		Slug:  "changing-the-look",
		Title: "Changing the look",
		Blurb: "Change the colours or the styles: the three stylesheets, the tokens and the component classes.",
	},
	{
		Slug:  "configuration",
		Title: "Server config reference",
		Blurb: "Every key of the server config, its default and what it does.",
	},
	{
		Slug:  "policy",
		Title: "Policy language",
		Blurb: "The rules, teams and settings of the policy texts, and how aja decides a request.",
	},
	{
		Slug:  "command-line",
		Title: "Command line and MCP tools",
		Blurb: "The aja commands, the environment variables, the MCP tools, the errors an agent may see and a pointer to the HTTP API.",
	},
	{
		Slug:  "security-model",
		Title: "Threat model",
		Blurb: "What aja protects, what it trusts and where its protection stops.",
	},
	{
		Slug:  "accepted-risks",
		Title: "Accepted risks in a deployment",
		Blurb: "The risks that come from how aja is deployed, which aja cannot close.",
	},
	{
		Slug:  "stores",
		Title: "What aja stores",
		Blurb: "What aja saves on its server, where it saves it and for how long.",
	},
}

// docAliases maps the slug of a page that was merged into another page, or
// moved, to the new address. A request for the old slug gets a permanent
// redirect, so old links keep working.
var docAliases = map[string]string{
	"agent-approvers":         "/docs/approver-agents",
	"add-kubernetes-direct":   "/docs/add-kubernetes#direct",
	"add-kubernetes-operator": "/docs/add-kubernetes#operator",
}

// docCategory is one group of pages on the docs index and in the side nav.
type docCategory struct {
	Title string
	Blurb string
	// Slugs are the pages of the category, in order.
	Slugs []string
	// SkillLink adds the agent skill file (/skills/aja/SKILL.md) as the last
	// entry of the category.
	SkillLink bool
}

// docCategories is the ordered list of categories, in the order of the
// reader's tasks. Every page of docPages must be in exactly one category (a
// test checks it).
var docCategories = []docCategory{
	{
		Title: "Get started",
		Blurb: "Try aja on one computer, and learn what happens to a request.",
		Slugs: []string{"get-started", "how-it-works"},
	},
	{
		Title: "Connect targets",
		Blurb: "SSH hosts, Kubernetes clusters and AWS accounts that aja can give access to.",
		Slugs: []string{"add-ssh-host", "add-kubernetes", "aws"},
	},
	{
		Title:     "Agents",
		Blurb:     "How an agent joins, what it needs and how an agent approves.",
		Slugs:     []string{"connect-agent", "agent-pools", "approver-agents"},
		SkillLink: true,
	},
	{
		Title: "Approving and policy",
		Blurb: "People, sign-in, rules, standing approvals and charters: who decides requests and how the policy changes.",
		Slugs: []string{"roles", "passkeys-and-sessions", "sign-in-sso", "approvals", "change-policy"},
	},
	{
		Title: "Operating aja",
		Blurb: "Install and upgrade, back up, keep the keys, tell people, watch the server and change its look.",
		Slugs: []string{"install", "upgrade", "operations", "backup-restore", "keys", "notifications-and-webhooks", "monitoring", "report", "pause", "changing-the-look"},
	},
	{
		Title: "Reference",
		Blurb: "The config keys, the policy language, the command line and the MCP tools.",
		Slugs: []string{"configuration", "policy", "command-line"},
	},
	{
		Title: "Security",
		Blurb: "The threat model, the accepted risks and what aja stores.",
		Slugs: []string{"security-model", "accepted-risks", "stores"},
	},
}

// docLink is one link in a category: a page or the skill file.
type docLink struct {
	Href  string
	Title string
	Blurb string
	Slug  string
}

// docCategoryView is a category with its links resolved.
type docCategoryView struct {
	Title string
	Blurb string
	Links []docLink
	// Open is true when the side nav shows the category open: it holds the
	// page being read, or no page is being read (the index and the 404 page).
	Open bool
}

// docCategoryViews resolves docCategories against docPages. current is the
// slug of the page being read ("" on the index and the 404 page): its
// category, or every category when current is empty, is open in the side nav.
func docCategoryViews(current string) []docCategoryView {
	var out []docCategoryView
	for _, c := range docCategories {
		v := docCategoryView{Title: c.Title, Blurb: c.Blurb, Open: current == ""}
		for _, slug := range c.Slugs {
			if p, ok := docPageBySlug(slug); ok {
				v.Links = append(v.Links, docLink{Href: "/docs/" + p.Slug, Title: p.Title, Blurb: p.Blurb, Slug: p.Slug})
				if slug == current {
					v.Open = true
				}
			}
		}
		if c.SkillLink {
			v.Links = append(v.Links, docLink{Href: "/skills/aja/SKILL.md", Title: "Agent skill (SKILL.md)", Blurb: "The skill file that an agent reads to use aja."})
		}
		out = append(out, v)
	}
	return out
}

// docPageBySlug returns the page with the given slug.
func docPageBySlug(slug string) (docPage, bool) {
	for _, p := range docPages {
		if p.Slug == slug {
			return p, true
		}
	}
	return docPage{}, false
}

// docsData is the data of the documentation pages: the list of pages, the
// page being shown and the slug that was asked for but is not a page.
type docsData struct {
	// Pages is every documentation page, in order.
	Pages []docPage
	// Categories is the pages grouped, in order.
	Categories []docCategoryView
	// Slug is the page being shown ("" on the index page).
	Slug string
	// Body is the content of the page: the "doc_<slug>" template, already
	// rendered. It is empty on the index page.
	Body template.HTML
	// Missing is the slug that was asked for and is not a page. When it is
	// set the page is a "not found" page (HTTP 404).
	Missing string
}

// The documentation pages (embedded).
//
//go:embed docs_templates.html
var docsTemplatesHTML string

// docsTemplates holds the documentation pages. They are parsed into the same
// namespace as the layout, so the layout can call them.
var docsTemplates = template.Must(uiTemplates.New("docs").Funcs(template.FuncMap{
	// iac returns an embedded Terraform or CloudFormation file (escaped by
	// the template engine), so the docs show the exact files in the repo.
	"iac": awsiac.File,
	// slackManifest is the manifest of the Slack app, the same text that
	// /docs/slack-app-manifest.yaml serves.
	"slackManifest": func() string { return slackAppManifest },
}).Parse(docsTemplatesHTML))

// slackAppManifest is the manifest of the Slack app (two scopes: chat:write
// and im:write).
//
//go:embed slack_app_manifest.yaml
var slackAppManifest string

// handleSlackManifest: GET /docs/slack-app-manifest.yaml. The manifest to
// paste into Slack. No session needed; it holds no secret.
func (s *Server) handleSlackManifest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="aja-slack-app.yaml"`)
	_, _ = w.Write([]byte(slackAppManifest))
}

// handleDocsPage serves the documentation: GET /docs (the index) and
// GET /docs/{slug}. No session is needed; a signed-in person gets the normal
// top bar and tab bar with "Docs" marked as the current page. An unknown
// slug answers 404 with the same layout.
func (s *Server) handleDocsPage(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	if target, ok := docAliases[slug]; ok {
		http.Redirect(w, r, target, http.StatusMovedPermanently)
		return
	}
	docs := &docsData{Pages: docPages}
	title := "Docs"
	page, known := docPageBySlug(slug)
	switch {
	case slug == "":
		// The index page.
	case known:
		docs.Slug = slug
		title = page.Title
	default:
		docs.Missing = slug
	}

	docs.Categories = docCategoryViews(docs.Slug)

	data := &pageData{
		Title: title,
		RPID:  s.cfg.RPID,
		Page:  "docs",
		Docs:  docs,
	}
	if name := s.sessionName(r); name != "" {
		data.SignedIn = true
		data.Name = name
		data.CredentialIDs = s.credIDs()
		// aja-person carries the person (what approvals record), as on the
		// other signed-in pages.
		data.Meta2Key = "person"
		data.Meta2Value = s.sessionPerson(r)
		data.PendingCount = s.pendingCount()
	}

	// The page's content is the "doc_<slug>" template. If it is missing,
	// the page is a "not found" page (fail closed).
	if docs.Slug != "" {
		body, ok := docsBody(docs.Slug, data)
		if !ok {
			docs.Slug = ""
			docs.Missing = slug
		} else {
			docs.Body = body
		}
	}

	status := http.StatusOK
	if docs.Missing != "" {
		status = http.StatusNotFound
	}
	s.renderDocs(w, data, s.sessionPerson(r), status)
}

// docsBody renders the content of one documentation page (the
// "doc_<slug>" template). It reports false when there is no such template.
func docsBody(slug string, data *pageData) (template.HTML, bool) {
	tmpl := docsTemplates.Lookup("doc_" + slug)
	if tmpl == nil {
		return "", false
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return "", false
	}
	return template.HTML(docWithContents(buf.String())), true
}

var (
	// docH2Re finds a level-2 heading: its attributes and its content.
	docH2Re = regexp.MustCompile(`(?s)<h2([^>]*)>(.*?)</h2>`)
	// docIDRe finds an id attribute.
	docIDRe = regexp.MustCompile(`\sid="([^"]*)"`)
	// docTagRe finds a tag, to get the plain text of a heading.
	docTagRe = regexp.MustCompile(`<[^>]*>`)
	// docNonAlnumRe finds a run of characters that an id cannot hold.
	docNonAlnumRe = regexp.MustCompile(`[^a-z0-9]+`)
	// docNumberRe finds the number at the start of a numbered heading.
	docNumberRe = regexp.MustCompile(`^[0-9]+\s*[.)]\s*`)
	// docLeadEndRe finds the end of the opening paragraph of a page (the
	// paragraph that follows the h1).
	docLeadEndRe = regexp.MustCompile(`(?s)</h1>\s*<p class="docs-lead">.*?</p>`)
)

// docMinContents is the number of headings from which a page gets a list of
// contents.
const docMinContents = 4

// docHeadingID makes the id of a heading from its text: lower-case letters and
// digits, joined by "-", with no leading number.
func docHeadingID(text string) string {
	t := docNumberRe.ReplaceAllString(strings.ToLower(text), "")
	t = strings.Trim(docNonAlnumRe.ReplaceAllString(t, "-"), "-")
	if t == "" {
		return "section"
	}
	return t
}

// docWithContents gives each level-2 heading of a page an id (it keeps an id
// that the page sets) and, when the page has docMinContents headings or more,
// adds a list of contents after the opening paragraph. Every page links its
// sections this way, so a reader can link to any section of a long page.
func docWithContents(body string) string {
	taken := map[string]bool{}
	for _, m := range docIDRe.FindAllStringSubmatch(body, -1) {
		taken[m[1]] = true
	}
	type entry struct{ id, text string }
	var entries []entry
	out := docH2Re.ReplaceAllStringFunc(body, func(h string) string {
		m := docH2Re.FindStringSubmatch(h)
		attrs, inner := m[1], m[2]
		text := strings.TrimSpace(html.UnescapeString(docTagRe.ReplaceAllString(inner, "")))
		if idm := docIDRe.FindStringSubmatch(attrs); idm != nil {
			entries = append(entries, entry{idm[1], text})
			return h
		}
		base := docHeadingID(text)
		id := base
		for n := 2; taken[id]; n++ {
			id = base + "-" + strconv.Itoa(n)
		}
		taken[id] = true
		entries = append(entries, entry{id, text})
		return `<h2 id="` + id + `"` + attrs + `>` + inner + `</h2>`
	})
	if len(entries) < docMinContents {
		return out
	}
	loc := docLeadEndRe.FindStringIndex(out)
	if loc == nil {
		return out
	}
	var toc strings.Builder
	toc.WriteString(`<nav class="docs-toc" aria-label="On this page"><p class="docs-toc-title">On this page</p><ul>`)
	for _, e := range entries {
		toc.WriteString(`<li><a href="#` + e.id + `">` + html.EscapeString(e.text) + `</a></li>`)
	}
	toc.WriteString(`</ul></nav>`)
	return out[:loc[1]] + toc.String() + out[loc[1]:]
}

// renderDocs renders the documentation page into a buffer, so the status code
// (404 for an unknown slug) is set before the body is written.
func (s *Server) renderDocs(w http.ResponseWriter, data *pageData, person string, status int) {
	var buf bytes.Buffer
	s.renderPageTo(&buf, data, person)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}
