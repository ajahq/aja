package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ajahq/aja/internal/par"
)

// Personal ntfy channels: each signed-in person can set their own
// ntfy channel (server + topic + optional access token). Stored per person
// in the state file; sending to it is a separate step.

// notifyPref is one person's personal ntfy channel (in memory).
type notifyPref struct {
	Server string
	Topic  string
	Token  string
}

// notifySetBody is the body of PUT /api/me/notifications.
type notifySetBody struct {
	Server    string `json:"server"`
	Topic     string `json:"topic"`
	Token     string `json:"token"`
	KeepToken bool   `json:"keep_token"`
}

// notifyGetResponse is the body of GET (and PUT) /api/me/notifications. The
// token is never returned: only has_token.
// Ignored is set when the saved channel is not used: "no_allowed_hosts" (the
// server config lists no ntfy server) or "host_not_allowed" (the channel's
// server is not listed).
type notifyGetResponse struct {
	NTFY         *notifyNTFY `json:"ntfy"`
	AllowedHosts []string    `json:"allowed_hosts"`
	Ignored      string      `json:"ignored,omitempty"`
}

type notifyNTFY struct {
	Server   string `json:"server"`
	Topic    string `json:"topic"`
	HasToken bool   `json:"has_token"`
}

var topicPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// tokenPrintable reports whether s is 1–256 chars, all in 0x21–0x7e.
func tokenPrintable(s string) bool {
	if len(s) == 0 || len(s) > 256 {
		return false
	}
	for _, b := range s {
		if b < 0x21 || b > 0x7e {
			return false
		}
	}
	return true
}

// allowedHostsSorted returns the configured allowed hosts, sorted (the API
// returns them as a list; sorted for a stable response).
func (s *Server) allowedHostsSorted() []string {
	hosts := s.cfg.NTFYAllowedHosts()
	out := make([]string, len(hosts))
	copy(out, hosts)
	sort.Strings(out)
	return out
}

// notifyResponse builds the API response for person from the current
// in-memory prefs (caller holds s.mu).
func (s *Server) notifyResponse(person string) notifyGetResponse {
	resp := notifyGetResponse{
		AllowedHosts: s.allowedHostsSorted(),
	}
	if p, ok := s.notify[person]; ok && p != nil {
		resp.NTFY = &notifyNTFY{Server: p.Server, Topic: p.Topic, HasToken: p.Token != ""}
		if !s.ntfyChannelAllowed(p) {
			resp.Ignored = "host_not_allowed"
			if len(resp.AllowedHosts) == 0 {
				resp.Ignored = "no_allowed_hosts"
			}
		}
	}
	return resp
}

// ntfyChannelAllowed reports whether the server of channel p is in
// ntfy.allowed_hosts. A channel on any other server is saved but never used.
func (s *Server) ntfyChannelAllowed(p *notifyPref) bool {
	u, err := url.Parse(p.Server)
	if err != nil || u.Host == "" {
		return false
	}
	host := strings.ToLower(u.Host)
	for _, h := range s.cfg.NTFYAllowedHosts() {
		if h == host {
			return true
		}
	}
	return false
}

// ntfyChannelHost is the host of channel p, for the log (never the topic or
// the token). It is "" when the server value does not parse.
func ntfyChannelHost(p *notifyPref) string {
	u, err := url.Parse(p.Server)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Host)
}

// LogNTFYStartup logs, once at start, each person whose saved personal ntfy
// channel is on a server that is not allowed, so a missing push is
// explainable before the first event. With no allowed hosts at all it logs
// one line instead. It never logs a topic or a token.
func (s *Server) LogNTFYStartup() {
	s.mu.Lock()
	defer s.mu.Unlock()
	people := make([]string, 0, len(s.notify))
	for person, p := range s.notify {
		if p != nil {
			people = append(people, person)
		}
	}
	if len(people) == 0 {
		return
	}
	sort.Strings(people)
	if len(s.cfg.NTFYAllowedHosts()) == 0 {
		s.logger().Warn("ntfy: personal channels are ignored until ntfy.allowed_hosts is set", "persons_with_channel", len(people))
		return
	}
	for _, person := range people {
		if p := s.notify[person]; !s.ntfyChannelAllowed(p) {
			s.logger().Warn("ntfy: personal channel on a server that is not allowed", "person", person, "host", ntfyChannelHost(p))
		}
	}
}

// notifyPrefSetLocked validates, stores and persists person's pref. The
// validation order (first failure wins) is server, then the allow-list,
// topic, token. Caller holds s.mu; it stays held through writeState and the
// audit append.
func (s *Server) notifyPrefSetLocked(person, server, topic, token string, keepToken bool) (int, string, *notifyPref) {
	u, err := url.Parse(server)
	if err != nil || u.Scheme != "https" || u.User != nil || (u.Path != "" && u.Path != "/") ||
		u.RawQuery != "" || u.Fragment != "" || u.Host == "" {
		return http.StatusBadRequest, "invalid_server", nil
	}
	host := strings.ToLower(u.Host)
	allowed := false
	for _, h := range s.cfg.NTFYAllowedHosts() {
		if h == host {
			allowed = true
			break
		}
	}
	if !allowed {
		return http.StatusBadRequest, "server_not_allowed", nil
	}
	if !topicPattern.MatchString(topic) {
		return http.StatusBadRequest, "invalid_topic", nil
	}
	if token != "" && (len(token) > 256 || !tokenPrintable(token)) {
		return http.StatusBadRequest, "invalid_token", nil
	}
	storedToken := token
	if storedToken == "" && keepToken {
		// The token is a credential of the server that issued it: keep it
		// only while the channel still points at that server.
		if p, ok := s.notify[person]; ok && p != nil && p.Server == "https://"+host {
			storedToken = p.Token
		}
	}
	pref := &notifyPref{Server: "https://" + host, Topic: topic, Token: storedToken}

	prev, hadPrev := s.notify[person]
	s.notify[person] = pref
	if err := s.writeState(); err != nil {
		// Fail closed: the in-memory pref is unchanged on error.
		if hadPrev {
			s.notify[person] = prev
		} else {
			delete(s.notify, person)
		}
		return http.StatusInternalServerError, "internal_error", nil
	}
	_ = s.audit.Append(AuditEvent{
		Event:  "notify_set",
		Person: strPtr(person),
	})
	return http.StatusOK, "", pref
}

// handleGetNotifyPrefs: GET /api/me/notifications (session).
func (s *Server) handleGetNotifyPrefs(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	resp := s.notifyResponse(person)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, resp)
}

// handlePutNotifyPrefs: PUT /api/me/notifications (session + X-Aja + recent
// sign-in).
func (s *Server) handlePutNotifyPrefs(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	// PUT is not covered by requireSession's X-Aja check (POST/DELETE only);
	// apply the same check as POST /api/passkeys.
	if r.Header.Get("X-Aja") != "1" {
		writeError(w, http.StatusForbidden, "csrf")
		return
	}
	if !s.requireRecentSignin(w, r) {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	var nb notifySetBody
	if err := json.Unmarshal(body, &nb); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	// Unknown fields (any key other than server/topic/token/keep_token).
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	for k := range raw {
		switch k {
		case "server", "topic", "token", "keep_token":
		default:
			writeError(w, http.StatusBadRequest, "bad_request")
			return
		}
	}

	s.mu.Lock()
	status, code, _ := s.notifyPrefSetLocked(person, nb.Server, nb.Topic, nb.Token, nb.KeepToken)
	if status != http.StatusOK {
		s.mu.Unlock()
		writeError(w, status, code)
		return
	}
	resp := s.notifyResponse(person)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, resp)
}

// handleDeleteNotifyPrefs: DELETE /api/me/notifications (session + X-Aja +
// recent sign-in). Removes the pref (no error if none).
func (s *Server) handleDeleteNotifyPrefs(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	if r.Header.Get("X-Aja") != "1" {
		writeError(w, http.StatusForbidden, "csrf")
		return
	}
	if !s.requireRecentSignin(w, r) {
		return
	}

	s.mu.Lock()
	prev, had := s.notify[person]
	delete(s.notify, person)
	if err := s.writeState(); err != nil {
		if had {
			s.notify[person] = prev
		}
		s.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	if had {
		_ = s.audit.Append(AuditEvent{
			Event:  "notify_cleared",
			Person: strPtr(person),
		})
	}
	resp := s.notifyResponse(person)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, resp)
}

// notifyDoc converts the in-memory prefs to the persisted shape (caller
// holds s.mu).
func (s *Server) notifyDoc() map[string]*stateNotify {
	out := make(map[string]*stateNotify, len(s.notify))
	for person, p := range s.notify {
		if p == nil {
			continue
		}
		out[person] = &stateNotify{Server: p.Server, Topic: p.Topic, Token: p.Token}
	}
	return out
}

// notifyTestWindow is the minimum time between two test notifications for
// the same person.
const notifyTestWindow = 10 * time.Second

// handleTestNotify: POST /api/me/notifications/test (session + X-Aja, no
// recent sign-in needed). Sends one test notification to the caller's
// personal channel only, synchronously.
func (s *Server) handleTestNotify(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	p, has := s.notify[person]
	if !has || p == nil {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "no_channel")
		return
	}
	if last, seen := s.notifyTestSent[person]; seen && s.Now().Sub(last) < notifyTestWindow {
		s.mu.Unlock()
		writeError(w, http.StatusTooManyRequests, "too_many_requests")
		return
	}
	target := ntfyTarget{URL: p.Server + "/" + p.Topic, Token: p.Token, Person: person}
	s.notifyTestSent[person] = s.Now()
	s.mu.Unlock()

	code := s.postNTFYOnce([]ntfyTarget{target}, "aja: test notification", "", "default",
		fmt.Sprintf("Notifications for %s are working.", person))
	if code < 200 || code >= 300 {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "ntfy_failed", "status": code})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"sent": true})
}

// postNTFYOnce performs the ntfy POSTs for one notification (the test-send
// path) synchronously. It returns the first non-2xx status code seen
// (or 0 when the POST itself failed, i.e. no response code), or 200 when
// every target answered 2xx. Failures are logged per target (host only,
// never the token) and never affect the other targets.
//
// A failure never carries the target URL: the ntfy topic is a shared
// secret, and the error of a failed POST is a *url.Error whose text is the
// full URL. The error is therefore stripped of its URL (stripURLFromError,
// the same helper the webhook dispatcher uses) and only the cause is logged.
func (s *Server) postNTFYOnce(targets []ntfyTarget, title, click, priority, body string) int {
	client := &http.Client{Timeout: 5 * time.Second}
	// The targets are posted together; the answer is read in target order,
	// so the status returned is the first failing target's, as before.
	type answer struct {
		code int
		ok   bool
	}
	answers := make([]answer, len(targets))
	par.Each(len(targets), ntfyParallel, func(i int) {
		code, ok := s.ntfyPostOne(client, targets[i], title, click, priority, body)
		answers[i] = answer{code, ok}
	})
	firstFail := 0
	hadFail := false
	for _, a := range answers {
		if a.ok {
			continue
		}
		hadFail = true
		if firstFail == 0 {
			firstFail = a.code
		}
	}
	if !hadFail {
		return 200
	}
	return firstFail
}
