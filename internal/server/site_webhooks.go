package server

// Webhooks set in Site settings. An admin adds, changes, tests and removes
// outgoing webhooks (a Slack incoming webhook is one with format "slack")
// from the web UI. They are stored in site.json next to the state file and
// are added to the same dispatcher as the webhooks of the config file, which
// keep working and are listed read-only.
//
// The URL of a webhook is a secret (a Slack webhook URL is a credential). It
// is write-only: no API, page, log line or audit event shows it after it is
// saved, only a hint of the scheme, the host and the last 4 characters.
// Every change is confirmed with the passkey of the admin over a small
// document that names the action and the webhook name, never the URL.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/ajahq/aja/internal/config"

	"golang.org/x/time/rate"
)

const (
	// siteWebhookMax is the number of webhooks that may be set in the UI.
	siteWebhookMax = 20
	// siteWebhookNameMax and siteWebhookURLMax are the length limits.
	siteWebhookNameMax = 64
	siteWebhookURLMax  = 2048
	// siteWebhookEventsMax is the number of event names in a filter.
	siteWebhookEventsMax = 40
	// siteWebhookTestEvent is the event name of the test message.
	siteWebhookTestEvent = "webhook_test"
)

// siteWebhook is one webhook set in the web UI, as stored in site.json.
type siteWebhook struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Format string   `json:"format"` // json | slack | loki
	URL    string   `json:"url"`    // a secret; never leaves the server
	Events []string `json:"events,omitempty"`
	// Enabled is false for a webhook that is kept but sends nothing.
	Enabled bool `json:"enabled"`
	// Secret is the HMAC key of a json webhook (hex). It is shown once, when
	// the webhook is added.
	Secret string `json:"secret,omitempty"`
	// Rev counts the changes. The passkey document of a change carries it,
	// and a delivery queue is kept only while it is the same.
	Rev       int    `json:"rev"`
	CreatedBy string `json:"created_by"`
	CreatedAt int64  `json:"created_at"`
	UpdatedBy string `json:"updated_by"`
	UpdatedAt int64  `json:"updated_at"`
}

// siteFile is the content of site.json.
type siteFile struct {
	Version  int            `json:"version"`
	Webhooks []*siteWebhook `json:"webhooks"`
}

// siteHealth is the last delivery result of one web UI webhook. It is kept
// in memory only. It holds a short code, never a response body.
type siteHealth struct {
	LastOKAt   int64
	LastFailAt int64
	LastCode   string
	// okSeq and failSeq order the two results: the larger one is the last.
	// The times above only have a resolution of one second.
	okSeq, failSeq uint64
}

// siteState is the server's site-settings state.
type siteState struct {
	// hooks, in the order they were added, is guarded by Server.mu.
	hooks []*siteWebhook
	// mu guards health only. It is taken after Server.mu, never before,
	// and the dispatcher workers take nothing else.
	mu     sync.Mutex
	seq    uint64
	health map[string]*siteHealth
	// nonces are the unspent single-use documents, guarded by Server.mu.
	nonces map[string]siteNonce
	// checkRate is the per-person limiter of URL checks, guarded by
	// Server.mu. It is not the shared per-IP map, so traffic from clients
	// cannot evict an admin's entry. Only admins reach it, so it stays small.
	checkRate map[string]*rate.Limiter
	// lookup resolves host names at dial time (the default is the system
	// resolver); tests replace it before any traffic.
	lookup siteLookupFunc
	// guarded refuses private addresses at dial time; open is for the hosts
	// in site_webhook_allowed_hosts.
	guarded, open *http.Client
}

// siteStorePath is the path of site.json: the directory of the state file.
func (s *Server) siteStorePath() string {
	return filepath.Join(filepath.Dir(s.cfg.StateFile), "site.json")
}

// loadSiteFile reads site.json; a missing file is an empty store.
func loadSiteFile(path string) ([]*siteWebhook, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f siteFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("site.json: %w", err)
	}
	return f.Webhooks, nil
}

// initSite loads the stored webhooks and builds the clients. It runs once in
// New, before the dispatcher exists.
func (s *Server) initSite() error {
	hooks, err := loadSiteFile(s.siteStorePath())
	if err != nil {
		return err
	}
	s.site.hooks = hooks
	s.site.health = map[string]*siteHealth{}
	s.site.lookup = defaultSiteLookup
	look := func() siteLookupFunc { return s.site.lookup }
	s.site.guarded = newSiteClient(true, look)
	s.site.open = newSiteClient(false, look)
	return nil
}

// writeSiteLocked stores next in site.json (atomically, mode 0600). Caller
// holds s.mu.
func (s *Server) writeSiteLocked(next []*siteWebhook) error {
	s.checkFence()
	if next == nil {
		next = []*siteWebhook{}
	}
	return writeFileAtomic(s.siteStorePath(), siteFile{Version: 1, Webhooks: next})
}

// siteURLHost returns the bare host name of a webhook URL, lower case.
func siteURLHost(u *url.URL) string {
	return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
}

// checkSiteURL validates a webhook URL for the web UI and returns an error
// code ("" when it is fine): https is required, unless the host is in
// site_webhook_allowed_hosts; an address literal that is private (or
// loopback, link-local, metadata, ...) is refused unless the host is
// allowed. A host name is checked when the connection is made.
func (s *Server) checkSiteURL(raw string) string {
	if raw == "" || len(raw) > siteWebhookURLMax {
		return "invalid_url"
	}
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f {
			return "invalid_url"
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Hostname() == "" || u.User != nil {
		return "invalid_url"
	}
	host := siteURLHost(u)
	allowed := s.cfg.SiteWebhookHostAllowed(host)
	switch u.Scheme {
	case "https":
	case "http":
		if !allowed {
			return "url_not_https"
		}
	default:
		return "invalid_url"
	}
	if allowed {
		return ""
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return "blocked_address"
	}
	if ip, err := netip.ParseAddr(host); err == nil && blockedAddress(ip) {
		return "blocked_address"
	}
	return ""
}

// siteURLHint is what may be shown of a webhook URL: the scheme, the host,
// an ellipsis and the last 4 characters.
func siteURLHint(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "…"
	}
	tail := raw
	if len(tail) > 4 {
		tail = tail[len(tail)-4:]
	}
	return u.Scheme + "://" + u.Host + "/…" + tail
}

// siteClientFor returns the HTTP client for a web UI webhook URL.
func (s *Server) siteClientFor(raw string) *http.Client {
	if u, err := url.Parse(raw); err == nil && s.cfg.SiteWebhookHostAllowed(siteURLHost(u)) {
		return s.site.open
	}
	return s.site.guarded
}

// siteDelivery builds the dispatcher delivery of a stored webhook. It returns
// nil and a code when the webhook can not be used under the current config
// (for example the host left site_webhook_allowed_hosts).
func (s *Server) siteDelivery(w *siteWebhook) (*webhookDelivery, string) {
	if code := s.checkSiteURL(w.URL); code != "" {
		return nil, code
	}
	dl := &webhookDelivery{
		hook:    config.Webhook{Name: w.Name, Format: w.Format, Events: w.Events},
		url:     w.URL,
		secret:  []byte(w.Secret),
		ch:      make(chan webhookEvent, webhookQueueCapacity),
		client:  s.siteClientFor(w.URL),
		siteID:  w.ID,
		siteKey: w.ID + "/" + w.Format + "/" + siteURLSHA(w.URL),
	}
	dl.siteName.Store(&w.Name)
	if len(w.Events) > 0 {
		dl.events = make(map[string]bool, len(w.Events))
		for _, e := range w.Events {
			dl.events[e] = true
		}
	}
	return dl, ""
}

// applySiteLocked makes the dispatcher deliver to the enabled stored
// webhooks, without a restart. A webhook that did not change keeps its queue.
// Caller holds s.mu.
func (s *Server) applySiteLocked() {
	if s.hooks == nil {
		return
	}
	var want []*webhookDelivery
	for _, w := range s.site.hooks {
		if !w.Enabled {
			continue
		}
		dl, code := s.siteDelivery(w)
		if dl == nil {
			s.siteReport(w.ID, false, code)
			continue
		}
		want = append(want, dl)
	}
	s.hooks.replaceSite(want)
}

// siteReport records the outcome of a delivery (the dispatcher calls it from
// its workers). It takes only the health lock.
func (s *Server) siteReport(id string, ok bool, code string) {
	now := time.Now().Unix()
	s.site.mu.Lock()
	defer s.site.mu.Unlock()
	h := s.site.health[id]
	if h == nil {
		h = &siteHealth{}
		s.site.health[id] = h
	}
	s.site.seq++
	if ok {
		h.LastOKAt = now
		h.okSeq = s.site.seq
		h.LastCode = ""
		return
	}
	h.LastFailAt = now
	h.failSeq = s.site.seq
	h.LastCode = code
}

// siteHealthOf returns a copy of the health of one webhook.
func (s *Server) siteHealthOf(id string) siteHealth {
	s.site.mu.Lock()
	defer s.site.mu.Unlock()
	if h := s.site.health[id]; h != nil {
		return *h
	}
	return siteHealth{}
}

// failing reports whether the last delivery of the webhook failed.
func (h siteHealth) failing() bool {
	return h.failSeq > h.okSeq
}

// ---------------------------------------------------------------------------
// API

// siteWebhookView is the JSON form of a stored webhook: no URL, no secret.
type siteWebhookView struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Format     string   `json:"format"`
	URLHint    string   `json:"url_hint"`
	Events     []string `json:"events"`
	Enabled    bool     `json:"enabled"`
	Source     string   `json:"source"`
	CreatedBy  string   `json:"created_by"`
	CreatedAt  int64    `json:"created_at"`
	UpdatedBy  string   `json:"updated_by"`
	UpdatedAt  int64    `json:"updated_at"`
	Status     string   `json:"status"` // ok | failing | untested
	LastOKAt   int64    `json:"last_ok_at,omitempty"`
	LastFailAt int64    `json:"last_fail_at,omitempty"`
	LastCode   string   `json:"last_code,omitempty"`
}

// configWebhookView is the JSON form of a webhook of the config file.
type configWebhookView struct {
	Name   string   `json:"name"`
	Format string   `json:"format"`
	Events []string `json:"events"`
	Source string   `json:"source"`
}

func (s *Server) siteView(w *siteWebhook) siteWebhookView {
	h := s.siteHealthOf(w.ID)
	status := "untested"
	switch {
	case h.failing():
		status = "failing"
	case h.LastOKAt > 0:
		status = "ok"
	}
	return siteWebhookView{
		ID: w.ID, Name: w.Name, Format: w.Format, URLHint: siteURLHint(w.URL),
		Events: orEmpty(w.Events), Enabled: w.Enabled, Source: "site",
		CreatedBy: w.CreatedBy, CreatedAt: w.CreatedAt, UpdatedBy: w.UpdatedBy, UpdatedAt: w.UpdatedAt,
		Status: status, LastOKAt: h.LastOKAt, LastFailAt: h.LastFailAt, LastCode: h.LastCode,
	}
}

// siteAdminLocked checks the session and that the person is an admin or
// above (the same rule as removing an agent). It writes the refusal.
// Caller holds s.mu; on a refusal it has released it.
func (s *Server) siteAdminLocked(w http.ResponseWriter, r *http.Request, person string) bool {
	if !s.sessionValidLocked(r, person) {
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return false
	}
	if !s.canSiteLocked(person) {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "not_an_admin")
		return false
	}
	return true
}

// handleListSiteWebhooks: GET /api/site/webhooks (admin and above).
func (s *Server) handleListSiteWebhooks(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	if !s.siteAdminLocked(w, r, person) {
		return
	}
	hooks := make([]siteWebhookView, 0, len(s.site.hooks))
	for _, h := range s.site.hooks {
		hooks = append(hooks, s.siteView(h))
	}
	cfgHooks := make([]configWebhookView, 0, len(s.cfg.Webhooks))
	for _, h := range s.cfg.Webhooks {
		cfgHooks = append(cfgHooks, configWebhookView{Name: h.Name, Format: h.Format, Events: orEmpty(h.Events), Source: "config"})
	}
	allowed := append([]string{}, s.cfg.SiteWebhookAllowedHosts...)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"webhooks":        hooks,
		"config_webhooks": cfgHooks,
		"allowed_hosts":   allowed,
		"max":             siteWebhookMax,
		"name_max":        siteWebhookNameMax,
	})
}

// siteDoc is the canonical document the admin's passkey signs. It binds the
// whole intent: the action, the webhook name, for an existing webhook its
// revision, and for add and change the format, the enabled flag, the event
// list and the URL as a SHA256 hash (or "keep" when the stored URL stays). It
// never holds the URL itself. The nonce is issued by the server for this one
// document and is spent when a request presents it, so a captured assertion
// can not be used twice. Compact JSON, keys in this order.
type siteDoc struct {
	Action    string    `json:"action"`
	Name      string    `json:"name"`
	Rev       *int      `json:"rev,omitempty"`
	Format    string    `json:"format,omitempty"`
	Enabled   *bool     `json:"enabled,omitempty"`
	Events    *[]string `json:"events,omitempty"`
	URL       string    `json:"url,omitempty"`
	URLSHA256 string    `json:"url_sha256,omitempty"`
	Nonce     string    `json:"nonce"`
}

// siteIntent is what one signed document binds. Server and client both build
// it from the same values: the server rebuilds it from the request body and
// compares by verifying the assertion over its bytes.
type siteIntent struct {
	action  string
	name    string
	rev     *int
	format  string
	enabled *bool
	events  *[]string
	urlSHA  string // hex SHA256 of the exact URL, or "" for "keep"
	hasURL  bool   // add and change carry the url field
}

func (i siteIntent) doc(nonce string) []byte {
	d := siteDoc{Action: "site_webhook_" + i.action, Name: i.name, Rev: i.rev, Format: i.format,
		Enabled: i.enabled, Events: i.events, Nonce: nonce}
	if i.hasURL {
		if i.urlSHA == "" {
			d.URL = "keep"
		} else {
			d.URLSHA256 = i.urlSHA
		}
	}
	b, _ := json.Marshal(d)
	return b
}

// siteURLSHA is the hex SHA256 hash of the exact URL text.
func siteURLSHA(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

const (
	// siteNonceTTL is how long a document stays valid.
	siteNonceTTL = 5 * time.Minute
	// siteNonceMax caps the unspent documents; the oldest is dropped.
	siteNonceMax = 256
)

// siteNonce is one unspent document: who it was issued to, for which action.
type siteNonce struct {
	person, action string
	expires        time.Time
}

// issueSiteNonceLocked returns a fresh single-use nonce. Caller holds s.mu.
func (s *Server) issueSiteNonceLocked(person, action string) (string, error) {
	n := randomHex(16)
	now := s.Now()
	if s.site.nonces == nil {
		s.site.nonces = map[string]siteNonce{}
	}
	oldest, oldestAt := "", time.Time{}
	for k, v := range s.site.nonces {
		if now.After(v.expires) {
			delete(s.site.nonces, k)
		} else if oldest == "" || v.expires.Before(oldestAt) {
			oldest, oldestAt = k, v.expires
		}
	}
	if len(s.site.nonces) >= siteNonceMax && oldest != "" {
		delete(s.site.nonces, oldest)
	}
	s.site.nonces[n] = siteNonce{person: person, action: action, expires: now.Add(siteNonceTTL)}
	return n, nil
}

// verifySiteLocked spends the nonce and verifies the passkey over the
// document rebuilt from the request. It returns the decider, or an error
// code: "document_expired" (nonce unknown, spent, expired, or issued to
// another person or action) or "passkey". The nonce is spent even when the
// passkey check then fails. Caller holds s.mu.
func (s *Server) verifySiteLocked(person string, in siteIntent, sa *siteAssertion) (string, string) {
	if sa == nil {
		return "", "passkey"
	}
	nonce, a := sa.Nonce, &sa.stateAssertion
	n, ok := s.site.nonces[nonce]
	delete(s.site.nonces, nonce)
	if !ok || s.Now().After(n.expires) || n.person != person || n.action != in.action {
		return "", "document_expired"
	}
	return s.verifyPasskeyDocLocked(person, in.doc(nonce), a)
}

// findSiteLocked returns the stored webhook with the id. Caller holds s.mu.
func (s *Server) findSiteLocked(id string) *siteWebhook {
	for _, h := range s.site.hooks {
		if h.ID == id {
			return h
		}
	}
	return nil
}

// validSiteName reports whether name is 1 to 64 characters, with no control
// characters. The name is trimmed first by the caller.
func validSiteName(name string) bool {
	n := utf8.RuneCountInString(name)
	if n < 1 || n > siteWebhookNameMax || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// nameTakenLocked reports whether another webhook, of the UI or of the
// config file, already has the name (ignoring case). exceptID is the webhook
// being changed. Caller holds s.mu.
func (s *Server) nameTakenLocked(name, exceptID string) bool {
	for _, h := range s.site.hooks {
		if h.ID != exceptID && strings.EqualFold(h.Name, name) {
			return true
		}
	}
	for _, h := range s.cfg.Webhooks {
		if strings.EqualFold(h.Name, name) {
			return true
		}
	}
	return false
}

// handleSiteWebhookDocument: GET /api/site/webhooks/decision-document. It
// serves the exact bytes the passkey signs (admin and above), with a new
// single-use nonce in them.
//
//	?action=add&name=&format=&enabled=&events=a,b&url_sha256=<hex>
//	?action=change&id=[&name=&enabled=&events=&url_sha256=]
//	?action=remove|test&id=
//
// For change, a field that is absent keeps its stored value, and an absent
// url_sha256 means the stored URL stays.
func (s *Server) handleSiteWebhookDocument(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	action := q.Get("action")
	s.mu.Lock()
	if !s.siteAdminLocked(w, r, person) {
		return
	}
	fail := func(status int, code string) {
		s.mu.Unlock()
		writeError(w, status, code)
	}
	parseEvents := func() ([]string, bool) {
		return cleanEvents(strings.Split(q.Get("events"), ","))
	}
	var in siteIntent
	switch action {
	case "add":
		name := strings.TrimSpace(q.Get("name"))
		if !validSiteName(name) {
			fail(http.StatusBadRequest, "invalid_name")
			return
		}
		format := q.Get("format")
		if format != "json" && format != "slack" && format != "loki" {
			fail(http.StatusBadRequest, "invalid_format")
			return
		}
		events, ok := parseEvents()
		if !ok {
			fail(http.StatusBadRequest, "invalid_events")
			return
		}
		enabled := q.Get("enabled") != "false"
		sha := q.Get("url_sha256")
		if len(sha) != 64 || strings.Trim(sha, "0123456789abcdef") != "" {
			fail(http.StatusBadRequest, "invalid_url")
			return
		}
		in = siteIntent{action: "add", name: name, format: format, enabled: &enabled, events: &events, urlSHA: sha, hasURL: true}
	case "change":
		h := s.findSiteLocked(q.Get("id"))
		if h == nil {
			fail(http.StatusNotFound, "not_found")
			return
		}
		rev, name, enabled, events := h.Rev, h.Name, h.Enabled, orEmpty(h.Events)
		if q.Has("name") {
			name = strings.TrimSpace(q.Get("name"))
			if !validSiteName(name) {
				fail(http.StatusBadRequest, "invalid_name")
				return
			}
		}
		if q.Has("enabled") {
			enabled = q.Get("enabled") != "false"
		}
		if q.Has("events") {
			var ok bool
			if events, ok = parseEvents(); !ok {
				fail(http.StatusBadRequest, "invalid_events")
				return
			}
		}
		sha := q.Get("url_sha256")
		if sha != "" && (len(sha) != 64 || strings.Trim(sha, "0123456789abcdef") != "") {
			fail(http.StatusBadRequest, "invalid_url")
			return
		}
		in = siteIntent{action: "change", name: name, rev: &rev, format: h.Format, enabled: &enabled, events: &events, urlSHA: sha, hasURL: true}
	case "remove", "test":
		h := s.findSiteLocked(q.Get("id"))
		if h == nil {
			fail(http.StatusNotFound, "not_found")
			return
		}
		rev := h.Rev
		in = siteIntent{action: action, name: h.Name, rev: &rev}
	default:
		fail(http.StatusBadRequest, "bad_request")
		return
	}
	nonce, err := s.issueSiteNonceLocked(person, in.action)
	if err != nil {
		fail(http.StatusInternalServerError, "internal")
		return
	}
	doc := in.doc(nonce)
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(doc)
}

// siteBody is the body of the add and change requests.
type siteBody struct {
	Name      *string        `json:"name"`
	Format    string         `json:"format"`
	URL       *string        `json:"url"`
	Events    *[]string      `json:"events"`
	Enabled   *bool          `json:"enabled"`
	Assertion *siteAssertion `json:"assertion"`
}

// siteAssertion is a passkey assertion plus the nonce of the document it
// signs.
type siteAssertion struct {
	stateAssertion
	Nonce string `json:"nonce"`
}

// readSiteBody reads a request body of at most 64 KiB.
func readSiteBody(w http.ResponseWriter, r *http.Request, v any) bool {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err == nil && len(raw) == 0 {
		raw = []byte("{}")
	}
	if err != nil || json.Unmarshal(raw, v) != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return false
	}
	return true
}

// cleanEvents validates an event filter: names of 1 to 48 lower-case letters,
// digits and underscores, at most 40, no duplicates.
func cleanEvents(in []string) ([]string, bool) {
	if len(in) > siteWebhookEventsMax {
		return nil, false
	}
	seen := map[string]bool{}
	out := []string{}
	for _, e := range in {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if len(e) > 48 || strings.Trim(e, "abcdefghijklmnopqrstuvwxyz0123456789_") != "" {
			return nil, false
		}
		if !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	return out, true
}

// randomHex returns n random bytes in hex.
func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // never fails (crypto/rand, Go 1.24+)
	return hex.EncodeToString(b)
}

// siteAudit writes the audit event of a change: the action, the person, the
// name and the format. Never the URL.
func (s *Server) siteAudit(event, person string, name, format string) {
	_ = s.audit.Append(AuditEvent{
		Event:   event,
		Person:  strPtr(person),
		Webhook: &auditWebhook{Name: name, Format: format},
	})
}

// handleAddSiteWebhook: POST /api/site/webhooks (admin and above, passkey).
func (s *Server) handleAddSiteWebhook(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	var b siteBody
	if !readSiteBody(w, r, &b) {
		return
	}
	name := ""
	if b.Name != nil {
		name = strings.TrimSpace(*b.Name)
	}
	s.mu.Lock()
	if !s.siteAdminLocked(w, r, person) {
		return
	}
	if !validSiteName(name) {
		s.mu.Unlock()
		writeError(w, http.StatusBadRequest, "invalid_name")
		return
	}
	if b.Format != "json" && b.Format != "slack" && b.Format != "loki" {
		s.mu.Unlock()
		writeError(w, http.StatusBadRequest, "invalid_format")
		return
	}
	if b.URL == nil {
		s.mu.Unlock()
		writeError(w, http.StatusBadRequest, "invalid_url")
		return
	}
	rawURL := strings.TrimSpace(*b.URL)
	if code := s.checkSiteURL(rawURL); code != "" {
		s.mu.Unlock()
		writeError(w, http.StatusBadRequest, code)
		return
	}
	events := []string{}
	if b.Events != nil {
		var ok bool
		if events, ok = cleanEvents(*b.Events); !ok {
			s.mu.Unlock()
			writeError(w, http.StatusBadRequest, "invalid_events")
			return
		}
	}
	if len(s.site.hooks) >= siteWebhookMax {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "too_many_webhooks")
		return
	}
	if s.nameTakenLocked(name, "") {
		s.mu.Unlock()
		writeErrorMsg(w, http.StatusConflict, "name_taken", webhookNameTaken)
		return
	}
	enabled := b.Enabled == nil || *b.Enabled
	decider, code := s.verifySiteLocked(person, siteIntent{action: "add", name: name, format: b.Format, enabled: &enabled,
		events: &events, urlSHA: siteURLSHA(rawURL), hasURL: true}, b.Assertion)
	if code != "" {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, code)
		return
	}
	id := randomHex(8)
	secret := ""
	if b.Format == "json" {
		secret = randomHex(32)
	}
	now := s.Now().Unix()
	rec := &siteWebhook{
		ID: "wh_" + id, Name: name, Format: b.Format, URL: rawURL, Events: events, Enabled: enabled,
		Secret: secret, Rev: 1, CreatedBy: decider, CreatedAt: now, UpdatedBy: decider, UpdatedAt: now,
	}
	next := append(append([]*siteWebhook{}, s.site.hooks...), rec)
	if err := s.writeSiteLocked(next); err != nil {
		s.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	s.site.hooks = next
	s.applySiteLocked()
	s.siteAudit("site_webhook_added", decider, rec.Name, rec.Format)
	view := s.siteView(rec)
	s.mu.Unlock()
	resp := map[string]any{"webhook": view}
	if secret != "" {
		// Shown once: the HMAC key the receiver checks X-Aja-Signature with.
		resp["signing_secret"] = secret
	}
	writeJSON(w, http.StatusOK, resp)
}

// siteCheckRateLimit is the number of URL checks one person may make in a
// minute: a person types a few URLs, and each check may resolve a name.
const siteCheckRateLimit = 20

// allowSiteCheckLocked reports whether the person may make another URL check:
// siteCheckRateLimit per minute, one limiter per person. Caller holds s.mu.
func (s *Server) allowSiteCheckLocked(person string) bool {
	if s.site.checkRate == nil {
		s.site.checkRate = make(map[string]*rate.Limiter)
	}
	lim, ok := s.site.checkRate[person]
	if !ok {
		lim = rate.NewLimiter(rate.Every(time.Minute/siteCheckRateLimit), siteCheckRateLimit)
		s.site.checkRate[person] = lim
	}
	return lim.AllowN(s.Now(), 1)
}

// siteCheckResolveTimeout bounds the name lookup of one URL check.
const siteCheckResolveTimeout = 3 * time.Second

// handleCheckSiteWebhookURL: POST /api/site/webhooks/check (admin and
// above, no passkey). Body {"url": ...}. The page calls it before it asks for
// the passkey, so a URL that add or change would refuse is refused first. It
// runs the checks of add (checkSiteURL) and, for a host name that is not in
// site_webhook_allowed_hosts, resolves the name and refuses when every
// address is private. It never connects to the URL, and it never logs or
// returns it: the answer is {"ok":true} or the error code that add gives.
// A name that does not resolve is not refused (delivery reports "dns"). The
// dial-time guard stays the real defence, and add and change check again.
func (s *Server) handleCheckSiteWebhookURL(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	if r.Header.Get("X-Aja") != "1" {
		writeError(w, http.StatusForbidden, "csrf")
		return
	}
	var b siteBody
	if !readSiteBody(w, r, &b) {
		return
	}
	s.mu.Lock()
	if !s.siteAdminLocked(w, r, person) {
		return
	}
	if !s.allowSiteCheckLocked(person) {
		s.mu.Unlock()
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	raw := ""
	if b.URL != nil {
		raw = strings.TrimSpace(*b.URL)
	}
	code := s.checkSiteURL(raw)
	host, resolve := "", false
	if code == "" {
		if u, err := url.Parse(raw); err == nil {
			host = siteURLHost(u)
			_, notIP := netip.ParseAddr(host)
			resolve = notIP != nil && !s.cfg.SiteWebhookHostAllowed(host)
		}
	}
	lookup := s.site.lookup
	s.mu.Unlock()
	if code == "" && resolve {
		ctx, cancel := context.WithTimeout(r.Context(), siteCheckResolveTimeout)
		addrs, err := lookup(ctx, host)
		cancel()
		if err == nil && len(addrs) > 0 {
			usable := false
			for _, a := range addrs {
				if !blockedAddress(a) {
					usable = true
					break
				}
			}
			if !usable {
				code = "blocked_address"
			}
		}
	}
	// The check is a resolve oracle, so each one is logged: the person and
	// the verdict only, never the URL or the host.
	verdict := code
	if verdict == "" {
		verdict = "ok"
	}
	s.logger().Info("site webhook url checked", "person", person, "verdict", verdict)
	if code != "" {
		writeError(w, http.StatusBadRequest, code)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleChangeSiteWebhook: PUT /api/site/webhooks/{id} (admin and above,
// passkey). A field that is absent is kept; an absent or empty url keeps the
// stored URL. The format does not change: remove the webhook and add it again.
func (s *Server) handleChangeSiteWebhook(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	if r.Header.Get("X-Aja") != "1" {
		writeError(w, http.StatusForbidden, "csrf")
		return
	}
	var b siteBody
	if !readSiteBody(w, r, &b) {
		return
	}
	s.mu.Lock()
	if !s.siteAdminLocked(w, r, person) {
		return
	}
	cur := s.findSiteLocked(r.PathValue("id"))
	if cur == nil {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	upd := *cur
	if b.Name != nil {
		upd.Name = strings.TrimSpace(*b.Name)
		if !validSiteName(upd.Name) {
			s.mu.Unlock()
			writeError(w, http.StatusBadRequest, "invalid_name")
			return
		}
		if s.nameTakenLocked(upd.Name, cur.ID) {
			s.mu.Unlock()
			writeErrorMsg(w, http.StatusConflict, "name_taken", webhookNameTaken)
			return
		}
	}
	if b.Format != "" && b.Format != cur.Format {
		s.mu.Unlock()
		writeError(w, http.StatusBadRequest, "format_fixed")
		return
	}
	if b.URL != nil && strings.TrimSpace(*b.URL) != "" {
		upd.URL = strings.TrimSpace(*b.URL)
	}
	// The stored URL is checked again: the config file may have changed. A
	// request that only turns the webhook off skips it, so a webhook whose
	// URL the allow list no longer accepts can still be turned off.
	onlyOff := b.Enabled != nil && !*b.Enabled && b.Name == nil && b.Events == nil &&
		(b.URL == nil || strings.TrimSpace(*b.URL) == "")
	if !onlyOff {
		if code := s.checkSiteURL(upd.URL); code != "" {
			s.mu.Unlock()
			writeError(w, http.StatusBadRequest, code)
			return
		}
	}
	if b.Events != nil {
		var ok bool
		if upd.Events, ok = cleanEvents(*b.Events); !ok {
			s.mu.Unlock()
			writeError(w, http.StatusBadRequest, "invalid_events")
			return
		}
	}
	if b.Enabled != nil {
		upd.Enabled = *b.Enabled
	}
	rev := cur.Rev
	urlSHA := ""
	if upd.URL != cur.URL {
		urlSHA = siteURLSHA(upd.URL)
	}
	updEvents := orEmpty(upd.Events)
	decider, code := s.verifySiteLocked(person, siteIntent{action: "change", name: upd.Name, rev: &rev, format: cur.Format,
		enabled: &upd.Enabled, events: &updEvents, urlSHA: urlSHA, hasURL: true}, b.Assertion)
	if code != "" {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, code)
		return
	}
	upd.Rev = cur.Rev + 1
	upd.UpdatedBy, upd.UpdatedAt = decider, s.Now().Unix()
	next := make([]*siteWebhook, len(s.site.hooks))
	for i, h := range s.site.hooks {
		next[i] = h
		if h.ID == cur.ID {
			next[i] = &upd
		}
	}
	if err := s.writeSiteLocked(next); err != nil {
		s.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	s.site.hooks = next
	// A new URL starts a new delivery history.
	if upd.URL != cur.URL {
		s.site.mu.Lock()
		delete(s.site.health, cur.ID)
		s.site.mu.Unlock()
	}
	s.applySiteLocked()
	s.siteAudit("site_webhook_changed", decider, upd.Name, upd.Format)
	view := s.siteView(&upd)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"webhook": view})
}

// handleRemoveSiteWebhook: DELETE /api/site/webhooks/{id} (admin and above,
// passkey).
func (s *Server) handleRemoveSiteWebhook(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	var b siteBody
	if !readSiteBody(w, r, &b) {
		return
	}
	s.mu.Lock()
	if !s.siteAdminLocked(w, r, person) {
		return
	}
	cur := s.findSiteLocked(r.PathValue("id"))
	if cur == nil {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	rev := cur.Rev
	decider, code := s.verifySiteLocked(person, siteIntent{action: "remove", name: cur.Name, rev: &rev}, b.Assertion)
	if code != "" {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, code)
		return
	}
	next := make([]*siteWebhook, 0, len(s.site.hooks))
	for _, h := range s.site.hooks {
		if h.ID != cur.ID {
			next = append(next, h)
		}
	}
	if err := s.writeSiteLocked(next); err != nil {
		s.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	s.site.hooks = next
	s.site.mu.Lock()
	delete(s.site.health, cur.ID)
	s.site.mu.Unlock()
	s.applySiteLocked()
	s.siteAudit("site_webhook_removed", decider, cur.Name, cur.Format)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{"id": cur.ID, "status": "removed"})
}

// handleTestSiteWebhook: POST /api/site/webhooks/{id}/test (admin and above,
// passkey). It sends one clearly marked test event now, through the same
// address guard as a real delivery, and answers with the result. A webhook
// that is turned off can be tested too.
func (s *Server) handleTestSiteWebhook(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	var b siteBody
	if !readSiteBody(w, r, &b) {
		return
	}
	s.mu.Lock()
	if !s.siteAdminLocked(w, r, person) {
		return
	}
	cur := s.findSiteLocked(r.PathValue("id"))
	if cur == nil {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	rev := cur.Rev
	decider, code := s.verifySiteLocked(person, siteIntent{action: "test", name: cur.Name, rev: &rev}, b.Assertion)
	if code != "" {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, code)
		return
	}
	dl, code := s.siteDelivery(cur)
	id, name, format := cur.ID, cur.Name, cur.Format
	d := s.hooks
	s.mu.Unlock()

	// The request goes out with no lock held: the destination may be slow.
	sent := false
	if dl == nil {
		s.siteReport(id, false, code)
	} else if d != nil {
		ev := AuditEvent{Time: time.Now().UTC(), Event: siteWebhookTestEvent, ID: "test", Person: strPtr(decider)}
		sent, code = d.sendTest(dl, ev)
		s.siteReport(id, sent, code)
	}
	s.siteAudit("site_webhook_tested", decider, name, format)
	resp := map[string]any{"ok": sent}
	if !sent {
		resp["code"] = code
	}
	writeJSON(w, http.StatusOK, resp)
}
