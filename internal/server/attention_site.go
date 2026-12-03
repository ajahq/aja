package server

// siteAttentionLocked counts the webhooks set in Site settings whose last
// delivery failed: the number the menu shows on Site settings, for an admin
// and above (0 for everybody else). Caller holds s.mu.
func (s *Server) siteAttentionLocked(person string) int {
	if !s.canSiteLocked(person) {
		return 0
	}
	n := 0
	for _, h := range s.site.hooks {
		if h.Enabled && s.siteHealthOf(h.ID).failing() {
			n++
		}
	}
	return n
}
