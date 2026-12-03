package server

import (
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
)

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// renderRateLimitedPage answers a browser page request that hit a rate limit:
// the shared layout with a friendly message, status 429 and Retry-After (an
// HTML page, not the JSON writeError sends to /api/* callers).
func (s *Server) renderRateLimitedPage(w http.ResponseWriter, title, page string) {
	w.Header().Set("Retry-After", "60")
	w.Header().Set("X-Aja-Error", "rate_limited")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusTooManyRequests)
	s.renderPageTo(w, &pageData{
		Title:  title,
		RPID:   s.cfg.RPID,
		Page:   page,
		NoForm: true,
		Notice: "Too many attempts from this network. Wait a minute and try again.",
	}, "")
}

// readJSONBody reads the request body (capped at 1 MiB) into v. On a read
// or JSON error it answers 400 bad_request and returns false.
func readJSONBody(w http.ResponseWriter, r *http.Request, v any) bool {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err == nil {
		err = json.Unmarshal(body, v)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return false
	}
	return true
}

func writeError(w http.ResponseWriter, status int, code string) {
	body := map[string]string{"error": code}
	if m := plainErrorMessages[code]; m != "" {
		body["message"] = m
	}
	if status == http.StatusTooManyRequests {
		// The shared limiters use a one-minute window.
		w.Header().Set("Retry-After", "60")
	}
	writeJSON(w, status, body)
}

// writeErrorMsg is writeError with a message of its own, for a code whose
// words depend on who asks (name_taken means a webhook, an agent or a pool).
func writeErrorMsg(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{"error": code, "message": message})
}

// Messages of name_taken.
const (
	webhookNameTaken = "Another webhook has this name. Use a different name."
	agentNameTaken   = "This name is already used by an agent or a person, is waiting to join, or belongs to a pool (a name that starts with a pool's name and a hyphen is for that pool's agents). Use a different name."
	poolNameTaken    = "A pool cannot have this name: an agent, a person, a pending join or another pool has it, or an agent's name starts with it and a hyphen. Use a different name."
)

// plainErrorMessages gives a plain-words message to the few codes an agent
// or a browser would otherwise show raw.
var plainErrorMessages = map[string]string{
	"not_operator_mode": "This cluster is not in operator mode, so it has no operator trust values. Set mode = \"operator\" in the Targets text.",
	agentSuspended:      "This agent is suspended. Ask an owner to resume it.",
	"rate_limited":      "Too many attempts from this network. Wait a minute and try again.",
	pausedCode:          pausedMessage,
	"invalid_name":      "The name must have 1 to 64 characters and no control characters.",
	"invalid_format":    "The format must be json, slack or loki.",
	"invalid_url":       "The URL is not valid. Use a full URL, such as https://hooks.slack.com/services/...",
	"url_not_https":     "The URL must start with https://. Plain http is only for hosts in site_webhook_allowed_hosts in the server config.",
	"blocked_address":   "This address is inside the network and is not allowed. A host in site_webhook_allowed_hosts in the server config may use it.",
	"invalid_events":    "The events are not valid. Use event names of lower-case letters, digits and underscores.",
	"too_many_webhooks": "There are 20 webhooks already. Remove one before you add another.",
	"format_fixed":      "The format of a webhook does not change. Remove the webhook and add it again.",
}

// strPtr returns a pointer to s.
func strPtr(s string) *string { return &s }

func intPtr(n int) *int { return &n }

// constantTimeEqual is a constant-time string equality check (false at
// once when the lengths differ).
func constantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
