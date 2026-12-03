// Site settings (/site): the settings of the whole server, as against the
// settings of one person (/settings). The page is for admins and owners. This
// first version is read-only: it shows the settings that live in the config
// file, so an admin can see them without opening the file. It never shows a
// URL that can carry a secret (webhook URLs, the ntfy topic) or a file name
// of a secret.

package server

import (
	"net/http"
	"strings"

	"golang.org/x/crypto/ssh"
)

// siteConfigWebhook is one webhook of the config file as the page shows it: the
// name and the format, nothing else.
type siteConfigWebhook struct {
	Name   string
	Format string
}

// siteSummary is what the Site settings page shows of the config file.
type siteSummary struct {
	PublicURL string
	// NTFYServer is the ntfy servers people may use for their own channel
	// (hosts, comma separated), "" when ntfy is not set up.
	NTFYServer string
	Webhooks   []siteConfigWebhook
	// InactiveDays is policy.agent_inactive_days; 0 means the feature is off.
	InactiveDays int
	Version      string
	// SSHCAFingerprint is the fingerprint of the SSH CA key in use: the
	// second channel to compare with /ca.pub before a host trusts it.
	SSHCAFingerprint string
}

// siteSummaryLocked reads the summary from the config. The webhooks are in
// the order of the config file.
func (s *Server) siteSummaryLocked() *siteSummary {
	sum := &siteSummary{
		PublicURL:    s.cfg.PublicURL,
		InactiveDays: s.cfg.Policy.AgentInactiveDays,
		Version:      BuildVersion,
	}
	if s.caKey != nil {
		sum.SSHCAFingerprint = ssh.FingerprintSHA256(s.caKey.PublicKey())
	}
	sum.NTFYServer = strings.Join(s.cfg.NTFYAllowedHosts(), ", ")
	for _, h := range s.cfg.Webhooks {
		sum.Webhooks = append(sum.Webhooks, siteConfigWebhook{Name: h.Name, Format: h.Format})
	}
	return sum
}

// canSiteLocked reports whether the person may use Site settings (the page, its
// API and the menu entry): an admin or an owner, or the bootstrap person while
// the policy has no roles block. It is the rule of the pause resume and of
// the agent actions. Caller holds s.mu.
func (s *Server) canSiteLocked(person string) bool {
	return s.canManageEnrollmentsLocked(person)
}

// handleSitePage: GET /site. Site settings, for admins and owners. Signed
// out: /signin?next=/site. A member gets the not-allowed page (status 403).
func (s *Server) handleSitePage(w http.ResponseWriter, r *http.Request) {
	name := s.sessionName(r)
	if name == "" {
		http.Redirect(w, r, "/signin?next=/site", http.StatusFound)
		return
	}
	person := s.sessionPerson(r)
	data := &pageData{
		Title:         "Site settings",
		RPID:          s.cfg.RPID,
		CredentialIDs: s.credIDs(),
		SignedIn:      true,
		Name:          name,
		Page:          "site",
		PageScript:    "site.js",
		PageScripts:   []string{"carotation.js", "slack.js"},
		Meta2Key:      "person",
		Meta2Value:    person,
		PendingCount:  s.pendingCount(),
	}
	s.mu.Lock()
	allowed := s.canSiteLocked(person)
	if allowed {
		data.Site = s.siteSummaryLocked()
	}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if !allowed {
		data.Title = "Not allowed"
		data.Page = "notallowed"
		w.WriteHeader(http.StatusForbidden)
	}
	s.renderPageTo(w, data, person)
}
