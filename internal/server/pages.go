package server

import (
	"bytes"
	"compress/gzip"
	"embed"
	"encoding/json"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ajahq/aja/internal/policy"
)

// Page templates (embedded).
//
//go:embed ui_templates.html
var uiTemplatesHTML string

// Static assets (embedded): every script and stylesheet
// of the static folder and the icon. theme.css holds the design tokens (the
// file to edit for a new look), base.css the plain elements (the file
// to replace with a classless stylesheet) and docs.css the documentation's
// own styles.
//
//go:embed static/*.js static/*.css static/icon.svg
var staticFiles embed.FS

// The fonts of the console (Inter and JetBrains Mono), served from the
// server itself: the content security policy allows no other host.
//
//go:embed static/fonts
var staticFonts embed.FS

// uiFuncs are the functions the UI templates may call.
var uiFuncs = template.FuncMap{
	// escquery escapes a value for a URL query string (the "next" of the
	// sign-in page, carried in the query string of the SSO sign-in link).
	// The value is escaped exactly once: the function answers a
	// template.URL, so the template's own URL escaping leaves it alone.
	"escquery": func(s string) template.URL { return template.URL(url.QueryEscape(s)) },
}

var uiTemplates = template.Must(template.New("ui").Funcs(uiFuncs).Parse(uiTemplatesHTML))

const webManifest = `{
  "name": "aja",
  "short_name": "aja",
  "display": "standalone",
  "start_url": "/",
  "theme_color": "#2457d6",
  "background_color": "#f6f7f9",
  "icons": [
    {
      "src": "/static/icon.svg",
      "sizes": "any",
      "type": "image/svg+xml",
      "purpose": "any"
    }
  ]
}
`

// pageData is the data passed to the shared layout template.
type pageData struct {
	Title           string
	RPID            string
	CredentialIDs   []string
	CredentialIDsJS string // JSON array, for the meta tag
	SignedIn        bool
	Name            string // the signed-in person's name
	Initials        string // the person's initials, shown in the top bar
	Page            string // inbox | access | people | request | history | policy_history | passkeys | signin | setup | invite
	MetaKey         string // extra aja- meta key ("" for none)
	MetaValue       string // extra aja- meta value
	Meta2Key        string // second extra aja- meta key ("" for none)
	Meta2Value      string // second extra aja- meta value
	PendingCount    int
	PageScript      string   // static/*.js file name ("" for none)
	PageScripts     []string // additional static/*.js files ("" for none)
	CanChangePolicy bool     // the signed-in person is a policy approver
	// Role is the role of the signed-in person ("owner", "admin" or
	// "member"). It is written to every page as the
	// aja-role meta tag.
	Role string
	// CanSite is true when the signed-in person may use Site settings
	// (canSiteLocked). The menu entries follow it, not Role.
	CanSite bool
	// Bootstrap is true when the signed-in person is the bootstrap person
	// (the config's bootstrap_person). The Inbox shows the Finish setup
	// card only for the bootstrap person while the policy has no roles
	// block.
	Bootstrap bool
	// NoRoles is true when the policy in force has no roles block. The
	// Inbox shows the Finish setup card only while the policy has no roles
	// block.
	NoRoles bool
	// RecoveryOwner is the config's recovery_owner, when it is set: every
	// page then shows the recovery banner.
	RecoveryOwner string
	// TwoPersonOff is true when the signed-in person is an owner of a
	// policy whose settings block writes two_person = false explicitly:
	// the Teams page then says the two-person rule
	// is off because only one person can approve policy changes.
	TwoPersonOff bool
	// NoForm suppresses the setup/invite form: the link is dead (bad token,
	// already used/expired, or the server is already set up), so the page
	// shows only the notice and no Create passkey button.
	NoForm       bool
	Notice       string // shown instead of the form (setup/invite pages)
	InvitePerson string // the person an invite was issued for (invite page)
	// Docs is the data of the documentation pages (nil on every other
	// page).
	Docs *docsData
	// Site is the read-only summary of the server settings on /site (nil on
	// every other page).
	Site *siteSummary
	// Next is the page the sign-in returns to (the "next" query value of
	// the sign-in page). It is empty when the page was asked for without
	// one.
	Next string
	// OIDCLabel is the label of the SSO sign-in button: the configured
	// button_label, or "" when the "oidc" config block is absent. The
	// sign-in page shows no SSO button without the block (the feature is
	// then off), and the Inbox shows no "add your first passkey" card.
	OIDCLabel string
}

// credIDsJSON renders a JSON array of credential IDs (always an array, even
// when empty, so the pages never see a missing value).
func credIDsJSON(ids []string) string {
	if ids == nil {
		ids = []string{}
	}
	b, _ := json.Marshal(ids)
	return string(b)
}

// initials returns the person's initials: the first letter of the first two
// words ("gracie bennett" -> "GB"); one word gives its first letter.
func initials(name string) string {
	fields := strings.Fields(name)
	if len(fields) == 0 {
		return "?"
	}
	var b strings.Builder
	for i, f := range fields {
		if i >= 2 {
			break
		}
		if i < len(f) {
			b.WriteByte(f[0])
		}
	}
	return strings.ToUpper(b.String())
}

// renderPage renders the shared layout with the page data. person is the
// person of the signed-in session ("" when signed out); the top-bar
// initials come from the person's name, not the passkey name (e.g. person
// "gracie" with a passkey named "soft-test" shows "G").
func (s *Server) renderPage(w http.ResponseWriter, data *pageData, person string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	s.renderPageTo(w, data, person)
}

// renderPageTo renders the shared layout into w (any writer, so a page can
// be rendered into a buffer before its status code is known).
func (s *Server) renderPageTo(w io.Writer, data *pageData, person string) {
	data.CredentialIDsJS = credIDsJSON(data.CredentialIDs)
	initialsFor := data.Name
	if person != "" {
		initialsFor = person
	}
	data.Initials = initials(initialsFor)
	// The role of the signed-in person, written to
	// every page as the aja-role meta tag.
	if person != "" {
		s.mu.Lock()
		if data.Role == "" {
			data.Role = s.roleOf(person)
		}
		// Whether the menu offers Site settings: the same rule as the page
		// and its API (canSiteLocked), not the role alone.
		data.CanSite = s.canSiteLocked(person)
		s.mu.Unlock()
	}
	// The recovery banner: when the
	// config names a recovery owner, every page says so.
	data.RecoveryOwner = s.cfg.RecoveryOwner
	_ = uiTemplates.ExecuteTemplate(w, "layout", data)
}

func (s *Server) credIDs() []string {
	s.mu.Lock()
	ids := make([]string, 0, len(s.passkeys))
	for _, pk := range s.passkeys {
		ids = append(ids, pk.CredentialID)
	}
	s.mu.Unlock()
	return ids
}

func (s *Server) pendingCount() int {
	s.mu.Lock()
	n := 0
	for _, rec := range s.requests {
		if s.effectiveState(rec) == statePending {
			n++
		}
	}
	s.mu.Unlock()
	return n
}

// handleInboxPage: GET /. Signed in: the inbox; signed out: /signin?next=/
// (or the not-set-up page when no passkeys exist at all).
func (s *Server) handleInboxPage(w http.ResponseWriter, r *http.Request) {
	name := s.sessionName(r)
	if name == "" {
		if !s.HasPasskeys() {
			s.renderPage(w, &pageData{
				Title: "Not set up",
				RPID:  s.cfg.RPID,
				Page:  "notsetup",
			}, "")
			return
		}
		http.Redirect(w, r, "/signin?next=/", http.StatusFound)
		return
	}
	// aja-person carries the person (what approvals record) so the page can
	// tell which pending requests are already approved by the viewer.
	// NoRoles reads the policy in force, so it takes the server lock (the
	// same lock applyProposal holds while it swaps s.ps) -- the equivalent
	// read in renderPageTo (the aja-role meta tag) holds it too.
	s.mu.Lock()
	noRoles := !s.currentPolicy().HasRoles()
	s.mu.Unlock()
	s.renderPage(w, &pageData{
		Title:         "Inbox",
		RPID:          s.cfg.RPID,
		CredentialIDs: s.credIDs(),
		SignedIn:      true,
		Name:          name,
		Page:          "inbox",
		Meta2Key:      "person",
		Meta2Value:    s.sessionPerson(r),
		PendingCount:  s.pendingCount(),
		PageScript:    "inbox.js",
		Bootstrap:     s.sessionPerson(r) == s.cfg.BootstrapPerson && s.cfg.BootstrapPerson != "",
		NoRoles:       noRoles,
		// The label of the SSO sign-in button: the Inbox card for a person
		// who signed in with the provider names the provider.
		OIDCLabel: s.oidcLabel(),
	}, s.sessionPerson(r))
}

// handleTeamsRedirect: GET /teams. The Teams page became the People page
// (the teams are a tab of it); the old link goes to /people. A fragment in the
// link (#agents, #people) stays with the browser.
func (s *Server) handleTeamsRedirect(w http.ResponseWriter, r *http.Request) {
	target := "/people"
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	http.Redirect(w, r, target, http.StatusFound)
}

// handlePeoplePage: GET /people. The People page: People | Teams | People
// text | Changes tabs (template people_content). people.js fills the list of
// people and the invites; modelpage.js shows the teams, the text editor, the
// pending changes of the People text and its history. Signed out:
// /signin?next=/people.
func (s *Server) handlePeoplePage(w http.ResponseWriter, r *http.Request) {
	name := s.sessionName(r)
	if name == "" {
		http.Redirect(w, r, "/signin?next=/people", http.StatusFound)
		return
	}
	data := &pageData{
		Title:         "People",
		RPID:          s.cfg.RPID,
		CredentialIDs: s.credIDs(),
		SignedIn:      true,
		Name:          name,
		Page:          "people",
		Meta2Key:      "person",
		Meta2Value:    s.sessionPerson(r),
		PendingCount:  s.pendingCount(),
		PageScript:    "modelpage.js",
		PageScripts:   []string{"people.js", "policy_history.js", "personsec.js"},
	}
	if person, ok := s.requireSession(w, r); ok {
		s.mu.Lock()
		data.CanChangePolicy = s.textApprover(policy.TextPeople, person)
		// The two-person note: an owner of a model whose
		// governance block writes two_person = false explicitly (the one-
		// person install) sees a note on the People
		// page. An un-written two_person defaults true once the model has a
		// roles block, so it is not the case here.
		if s.isOwner(person) {
			sm := s.currentPolicy().Settings
			data.TwoPersonOff = sm != nil && sm.TwoPerson != nil && !*sm.TwoPerson
		}
		s.mu.Unlock()
	}
	s.renderPage(w, data, s.sessionPerson(r))
}

// handleTargetsPage: GET /targets. The Targets page: Targets | Targets text |
// Changes tabs (template targets_content); modelpage.js fills them. Signed
// out: /signin?next=/targets.
func (s *Server) handleTargetsPage(w http.ResponseWriter, r *http.Request) {
	name := s.sessionName(r)
	if name == "" {
		http.Redirect(w, r, "/signin?next=/targets", http.StatusFound)
		return
	}
	data := &pageData{
		Title:         "Targets",
		RPID:          s.cfg.RPID,
		CredentialIDs: s.credIDs(),
		SignedIn:      true,
		Name:          name,
		Page:          "targets",
		Meta2Key:      "person",
		Meta2Value:    s.sessionPerson(r),
		PendingCount:  s.pendingCount(),
		PageScript:    "modelpage.js",
		PageScripts:   []string{"policy_history.js"},
	}
	if person, ok := s.requireSession(w, r); ok {
		s.mu.Lock()
		data.CanChangePolicy = s.textApprover(policy.TextTargets, person)
		s.mu.Unlock()
	}
	s.renderPage(w, data, s.sessionPerson(r))
}

// handleAgentsPage: GET /agents. The Agents page: the Agents tab (the active
// and the inactive agents, with the Active / Inactive / All filter) and the
// Waiting to join tab (the pending enrollments). agents.js fills both. Signed
// out: /signin?next=/agents.
func (s *Server) handleAgentsPage(w http.ResponseWriter, r *http.Request) {
	name := s.sessionName(r)
	if name == "" {
		http.Redirect(w, r, "/signin?next=/agents", http.StatusFound)
		return
	}
	// While the policy has no roles block, nobody is an owner and the
	// bootstrap person is the one who can make themselves the owner (the
	// "Finish setup" card on the Inbox). The Waiting to join tab then says
	// so, with a link to that card.
	s.mu.Lock()
	noRoles := !s.currentPolicy().HasRoles()
	s.mu.Unlock()
	s.renderPage(w, &pageData{
		Title:         "Agents",
		RPID:          s.cfg.RPID,
		CredentialIDs: s.credIDs(),
		SignedIn:      true,
		Name:          name,
		Page:          "agents",
		Meta2Key:      "person",
		Meta2Value:    s.sessionPerson(r),
		PendingCount:  s.pendingCount(),
		PageScript:    "agents.js",
		PageScripts:   []string{"pools.js"},
		Bootstrap:     s.sessionPerson(r) == s.cfg.BootstrapPerson && s.cfg.BootstrapPerson != "",
		NoRoles:       noRoles,
	}, s.sessionPerson(r))
}

// handleTeamsAgentRedirect: GET /teams/agents/{name}. The agent pages moved
// out of Teams; the old link goes to /agents/{name}, with its query.
func (s *Server) handleTeamsAgentRedirect(w http.ResponseWriter, r *http.Request) {
	target := "/agents/" + url.PathEscape(r.PathValue("name"))
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	http.Redirect(w, r, target, http.StatusFound)
}

// handleAgentPage: GET /agents/{name}. The agent detail page: the
// agent's details (GET /api/agents/{name}, session) and the actions of its
// role (suspend, resume, remove, rename). A removed agent has the page too,
// read-only (?inst= names the removed instance). Signed out:
// /signin?next=/agents/<name>.
func (s *Server) handleAgentPage(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	sessionName := s.sessionName(r)
	if sessionName == "" {
		next := "/signin?next=/agents/" + url.PathEscape(name)
		if r.URL.RawQuery != "" {
			// The query belongs to the page, not to the sign-in URL.
			next = "/signin?next=" + url.QueryEscape("/agents/"+url.PathEscape(name)+"?"+r.URL.RawQuery)
		}
		http.Redirect(w, r, next, http.StatusFound)
		return
	}
	s.renderPage(w, &pageData{
		Title:         "Agent",
		RPID:          s.cfg.RPID,
		CredentialIDs: s.credIDs(),
		SignedIn:      true,
		Name:          sessionName,
		Page:          "agent",
		MetaKey:       "name",
		MetaValue:     name,
		Meta2Key:      "person",
		Meta2Value:    s.sessionPerson(r),
		PendingCount:  s.pendingCount(),
		PageScript:    "agent.js",
	}, s.sessionPerson(r))
}

// handleRulesPage: GET /rules. The Rules page: Rules | Policy text |
// Changes tabs (template rules_content); access.js (shared with /teams) plus
// policy_history.js (the history list in the Changes panel). Signed out:
// /signin?next=/rules.
func (s *Server) handleRulesPage(w http.ResponseWriter, r *http.Request) {
	name := s.sessionName(r)
	if name == "" {
		http.Redirect(w, r, "/signin?next=/rules", http.StatusFound)
		return
	}
	data := &pageData{
		Title:         "Rules",
		RPID:          s.cfg.RPID,
		CredentialIDs: s.credIDs(),
		SignedIn:      true,
		Name:          name,
		Page:          "rules",
		Meta2Key:      "person",
		Meta2Value:    s.sessionPerson(r),
		PendingCount:  s.pendingCount(),
		PageScript:    "access.js",
		PageScripts:   []string{"policy_history.js"},
	}
	if person, ok := s.requireSession(w, r); ok {
		s.mu.Lock()
		data.CanChangePolicy = s.textApprover(policy.TextRules, person)
		s.mu.Unlock()
	}
	s.renderPage(w, data, s.sessionPerson(r))
}

// handleAccessRedirect: GET /access. the Access page split into Teams
// and Rules; /access now redirects to /rules.
func (s *Server) handleAccessRedirect(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/rules", http.StatusFound)
}

// handleProposalPage: GET /access/proposal/{id}. Signed in: the proposal
// page (diff from the stored proposal bytes, Approve with
// passkey / Deny); signed out: /signin?next=...
func (s *Server) handleProposalPage(w http.ResponseWriter, r *http.Request) {
	name := s.sessionName(r)
	if name == "" {
		next := "/access/proposal/" + r.PathValue("id")
		http.Redirect(w, r, "/signin?next="+next, http.StatusFound)
		return
	}
	data := &pageData{
		Title:         "Proposal",
		RPID:          s.cfg.RPID,
		CredentialIDs: s.credIDs(),
		SignedIn:      true,
		Name:          name,
		Page:          "proposal",
		MetaKey:       "id",
		MetaValue:     r.PathValue("id"),
		Meta2Key:      "person",
		Meta2Value:    s.sessionPerson(r),
		PendingCount:  s.pendingCount(),
		PageScript:    "proposal.js",
	}
	if person, ok := s.requireSession(w, r); ok {
		s.mu.Lock()
		data.CanChangePolicy = s.anyTextApprover(person)
		s.mu.Unlock()
	}
	s.renderPage(w, data, s.sessionPerson(r))
}

// handleRequestPage: GET /r/{id} serves the request page. Without a
// session it is readable only while the request is pending (the one-tap
// approve from a notification); anything else — including an unknown id,
// so the response does not reveal whether an id exists — redirects to
// /signin?next=/r/<id>.
func (s *Server) handleRequestPage(w http.ResponseWriter, r *http.Request) {
	name := s.sessionName(r)
	if name == "" {
		id := r.PathValue("id")
		s.mu.Lock()
		rec := s.requests[id]
		state := requestState("")
		if rec != nil {
			state = s.effectiveState(rec)
		}
		s.mu.Unlock()
		if state != statePending {
			http.Redirect(w, r, "/signin?next=/r/"+url.PathEscape(id), http.StatusFound)
			return
		}
	}
	data := &pageData{
		Title:         "Request",
		RPID:          s.cfg.RPID,
		CredentialIDs: s.credIDs(),
		SignedIn:      name != "",
		Name:          name,
		Page:          "request",
		MetaKey:       "id",
		MetaValue:     r.PathValue("id"),
		PageScript:    "request.js",
	}
	if data.SignedIn {
		data.PendingCount = s.pendingCount()
		// aja-person carries the person (what approvals record), not the
		// passkey name.
		data.Meta2Key = "person"
		data.Meta2Value = s.sessionPerson(r)
	}
	s.renderPage(w, data, s.sessionPerson(r))
}

// handleCharterPage: GET /charters/{id} serves the charter page,
// following handleRequestPage: the document bytes are
// fetched by the page (GET /api/charters/{id}/document), the digest is
// computed locally in the browser, and Approve/Deny sign the charter
// challenge over the passkey. It works signed in or out (the document
// endpoint is session-or-supervisor by design).
func (s *Server) handleCharterPage(w http.ResponseWriter, r *http.Request) {
	name := s.sessionName(r)
	data := &pageData{
		Title:         "Charter",
		RPID:          s.cfg.RPID,
		CredentialIDs: s.credIDs(),
		SignedIn:      name != "",
		Name:          name,
		Page:          "charter",
		MetaKey:       "id",
		MetaValue:     r.PathValue("id"),
		PageScript:    "charter.js",
	}
	if data.SignedIn {
		data.PendingCount = s.pendingCount()
		// aja-person carries the person (what approvals record), not the
		// passkey name.
		data.Meta2Key = "person"
		data.Meta2Value = s.sessionPerson(r)
		// aja-can_change_policy: the charter page's Approve/Deny are only
		// usable by the people in a policy approver team, so the page can
		// show them (or say why it cannot) without a round trip.
		if person, ok := s.requireSession(w, r); ok {
			s.mu.Lock()
			data.CanChangePolicy = s.anyTextApprover(person)
			s.mu.Unlock()
		}
	}
	s.renderPage(w, data, s.sessionPerson(r))
}

// handleHistoryPage: GET /history. Signed in: the history list; signed out:
// /signin?next=/history.
func (s *Server) handleHistoryPage(w http.ResponseWriter, r *http.Request) {
	name := s.sessionName(r)
	if name == "" {
		http.Redirect(w, r, "/signin?next=/history", http.StatusFound)
		return
	}
	s.renderPage(w, &pageData{
		Title:         "History",
		RPID:          s.cfg.RPID,
		CredentialIDs: s.credIDs(),
		SignedIn:      true,
		Name:          name,
		Page:          "history",
		// aja-person carries the person (what approvals record) so the page
		// can show it on the account button, exactly as the
		// Inbox page handler does.
		Meta2Key:     "person",
		Meta2Value:   s.sessionPerson(r),
		PendingCount: s.pendingCount(),
		PageScript:   "history.js",
		PageScripts:  []string{"audit.js"},
	}, s.sessionPerson(r))
}

// handlePolicyHistoryRedirect: GET /policy-history. the policy
// history moved to the Rules page's "changes" tab; /policy-history now
// redirects to /rules#changes.
func (s *Server) handlePolicyHistoryRedirect(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/rules#changes", http.StatusFound)
}

// handleSettingsPage: GET /settings. Your settings: the Passkeys,
// Notifications and Appearance tabs (template settings_content), all about the
// signed-in person; the settings of the whole server are on /site. Signed out:
// /signin?next=/settings.
func (s *Server) handleSettingsPage(w http.ResponseWriter, r *http.Request) {
	name := s.sessionName(r)
	if name == "" {
		http.Redirect(w, r, "/signin?next=/settings", http.StatusFound)
		return
	}
	s.renderPage(w, &pageData{
		Title:         "Your settings",
		RPID:          s.cfg.RPID,
		CredentialIDs: s.credIDs(),
		SignedIn:      true,
		Name:          name,
		Page:          "settings",
		// aja-person carries the person (what approvals record) so the page
		// can show it on the account button, exactly as the
		// Inbox page handler does.
		Meta2Key:     "person",
		Meta2Value:   s.sessionPerson(r),
		PendingCount: s.pendingCount(),
		PageScript:   "passkeys.js",
		PageScripts:  []string{"personsec.js", "slack.js"},
	}, s.sessionPerson(r))
}

// handlePasskeysRedirect: GET /passkeys. Passkeys became the Settings
// page; /passkeys now redirects to /settings#passkeys.
func (s *Server) handlePasskeysRedirect(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/settings#passkeys", http.StatusFound)
}

// handleSigninPage: GET /signin. When no passkeys exist at all, signing in
// cannot work, so the not-set-up page is shown instead of the form.
func (s *Server) handleSigninPage(w http.ResponseWriter, r *http.Request) {
	if !s.HasPasskeys() {
		s.renderPage(w, &pageData{
			Title: "Not set up",
			RPID:  s.cfg.RPID,
			Page:  "notsetup",
		}, "")
		return
	}
	s.renderPage(w, &pageData{
		Title:         "Sign in",
		RPID:          s.cfg.RPID,
		CredentialIDs: s.credIDs(),
		Page:          "signin",
		PageScript:    "signin.js",
		// The page the sign-in returns to, and the label of the SSO
		// sign-in button (empty when the "oidc" block is absent: the
		// feature is then off and the page shows no SSO button).
		Next:      safeNext(r.URL.Query().Get("next")),
		OIDCLabel: s.oidcLabel(),
	}, s.sessionPerson(r))
}

// oidcLabel returns the label of the SSO sign-in button: the configured
// button_label, or "" when the "oidc" config block is absent. It is the
// label the sign-in page shows on the SSO button and the label the Inbox
// card names the provider with.
func (s *Server) oidcLabel() string {
	if s.oidc == nil {
		return ""
	}
	return s.oidc.cfg.ButtonLabel
}

// handleSetupPage serves the bootstrap registration page under /setup?token=.
// The page is only rendered when no passkeys exist and the token matches the
// bootstrap registration token (constant time); the browser creates the
// passkey only after the server has checked the link, so a dead link never
// leaves an orphan passkey on the device.
func (s *Server) handleSetupPage(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	closed := len(s.passkeys) > 0
	tokenOK := !closed && constantTimeEqual(r.URL.Query().Get("token"), s.regToken)
	s.mu.Unlock()
	if closed {
		s.renderPage(w, &pageData{
			Title:  "Already set up",
			RPID:   s.cfg.RPID,
			Page:   "setup",
			NoForm: true,
			Notice: "This server is already set up.",
		}, "")
		return
	}
	if !tokenOK {
		s.renderPage(w, &pageData{
			Title:  "Set up aja",
			RPID:   s.cfg.RPID,
			Page:   "setup",
			NoForm: true,
			Notice: "This setup link is not valid.",
		}, "")
		return
	}
	s.renderPage(w, &pageData{
		Title:         "Set up aja",
		RPID:          s.cfg.RPID,
		CredentialIDs: s.credIDs(),
		Page:          "setup",
		MetaKey:       "token",
		MetaValue:     r.URL.Query().Get("token"),
		PageScript:    "setup.js",
	}, "")
}

// handleInvitePage serves the invite registration page under /invite?token=:
// like the setup page, but the passkey is bound to the person the
// invite was issued for. The page is only rendered while the invite is
// valid (unknown, used or expired shows no form), so the browser creates the
// passkey only after the server has checked the link.
func (s *Server) handleInvitePage(w http.ResponseWriter, r *http.Request) {
	if !s.allowInvitePageView(s.clientIP(r)) {
		s.renderRateLimitedPage(w, "Accept invite", "invite")
		return
	}
	s.mu.Lock()
	inv, ok := s.invites[r.URL.Query().Get("token")]
	valid := ok && !s.Now().After(time.Unix(inv.expires, 0))
	name := ""
	if valid {
		name = inv.person
	}
	s.mu.Unlock()
	if !valid {
		s.renderPage(w, &pageData{
			Title:  "Accept invite",
			RPID:   s.cfg.RPID,
			Page:   "invite",
			NoForm: true,
			Notice: "This invite link is not valid or was already used.",
		}, "")
		return
	}
	s.renderPage(w, &pageData{
		Title:         "Accept invite",
		RPID:          s.cfg.RPID,
		CredentialIDs: s.credIDs(),
		Page:          "invite",
		InvitePerson:  name,
		MetaKey:       "token",
		MetaValue:     r.URL.Query().Get("token"),
		PageScript:    "invite.js",
	}, "")
}

// handleProposalApprove / handleProposalDeny are the two proposal decision
// endpoints; they share one implementation.
func (s *Server) handleProposalApprove(w http.ResponseWriter, r *http.Request) {
	s.handleProposalDecision(w, r, "approve")
}

func (s *Server) handleProposalDeny(w http.ResponseWriter, r *http.Request) {
	s.handleProposalDecision(w, r, "deny")
}

// handleSigninRedirect: GET /signin/redirect. After a successful sign-in the
// page redirects here; the server re-redirects to ?next= (validated) or "/".
// It is never an HTML response, so a redirect response is required here.
func (s *Server) handleSigninRedirect(w http.ResponseWriter, r *http.Request) {
	target := "/"
	if n := safeNext(r.URL.Query().Get("next")); n != "" {
		target = n
	}
	http.Redirect(w, r, target, http.StatusFound)
}

// serveStatic serves the embedded static assets (staticFiles); any other
// name is not found.
// Every response is cacheable for 5 minutes (Cache-Control: public,
// max-age=300), and text assets are gzip-encoded when the client accepts
// it (slow-network fix). The fonts of the fonts folder are the
// exception: they are cached for a year.
func serveStatic(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/static/")
	if strings.HasPrefix(name, "fonts/") {
		serveFont(w, r, strings.TrimPrefix(name, "fonts/"))
		return
	}
	var contentType string
	switch filepath.Ext(name) {
	case ".css":
		contentType = "text/css; charset=utf-8"
	case ".js":
		contentType = "text/javascript; charset=utf-8"
	case ".svg":
		contentType = "image/svg+xml"
	}
	content, err := staticFiles.ReadFile("static/" + name)
	if err != nil || contentType == "" {
		http.NotFound(w, r)
		return
	}
	hdr := w.Header()
	hdr.Set("Content-Type", contentType)
	hdr.Set("Cache-Control", "public, max-age=300")
	acceptsGzip := acceptsGzipEncoding(r.Header.Get("Accept-Encoding"))
	var body []byte
	switch {
	case acceptsGzip && (strings.HasPrefix(contentType, "text/") || strings.Contains(contentType, "javascript") || strings.Contains(contentType, "+json")):
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		_, _ = z.Write(content)
		_ = z.Close()
		body = b.Bytes()
		hdr.Set("Content-Encoding", "gzip")
		w.Header().Set("Vary", "Accept-Encoding")
	default:
		body = content
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write(body)
}

// serveFont serves one of the embedded fonts. Only the woff2 files of the
// fonts folder are served: the folder holds the licences of the fonts too,
// and those are not for the browser. The fonts change with the look of the
// app, not with every release, so they are cached for a year.
func serveFont(w http.ResponseWriter, r *http.Request, name string) {
	if !strings.HasSuffix(name, ".woff2") || strings.Contains(name, "/") {
		http.NotFound(w, r)
		return
	}
	content, err := staticFonts.ReadFile("static/fonts/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	hdr := w.Header()
	hdr.Set("Content-Type", "font/woff2")
	hdr.Set("Cache-Control", "public, max-age=31536000, immutable")
	hdr.Set("Content-Length", strconv.Itoa(len(content)))
	_, _ = w.Write(content)
}

// handleManifest serves the PWA manifest at /manifest.webmanifest.
func handleManifest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/manifest+json")
	_, _ = io.WriteString(w, webManifest)
}

// handleApproveRedirect: GET /approve/{id} redirects (302) to /r/{id}.
func (s *Server) handleApproveRedirect(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/r/"+r.PathValue("id"), http.StatusFound)
}

// acceptsGzipEncoding reports whether an Accept-Encoding header allows gzip:
// gzip is listed and its q-value is not 0 ("gzip;q=0" refuses it).
func acceptsGzipEncoding(header string) bool {
	for _, item := range strings.Split(header, ",") {
		parts := strings.Split(item, ";")
		if strings.ToLower(strings.TrimSpace(parts[0])) != "gzip" {
			continue
		}
		q := 1.0
		for _, p := range parts[1:] {
			k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), "q") {
				f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
				if err != nil {
					f = 0
				}
				q = f
			}
		}
		if q > 0 {
			return true
		}
	}
	return false
}
