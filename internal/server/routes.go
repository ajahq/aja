package server

import (
	"bytes"
	"net/http"
	"strings"
)

// Routes returns the HTTP handler for the API tables, plus
// the pages.
func (s *Server) Routes() http.Handler {
	// Static assets live on their own mux; "/static/" registered on a mux
	// alongside a method-scoped "/" pattern is rejected by the ServeMux, so
	// the two trees are kept separate.
	staticMux := http.NewServeMux()
	staticMux.Handle("/static/", http.StripPrefix("/static/", http.HandlerFunc(serveStatic)))

	mux := http.NewServeMux()

	mux.HandleFunc("POST /api/requests", s.handleCreateRequest)
	mux.HandleFunc("POST /api/k8s/requests", s.handleCreateK8sRequest)
	mux.HandleFunc("POST /api/aws/requests", s.handleCreateAWSRequest)
	mux.HandleFunc("GET /aws/saml/metadata.xml", s.handleSAMLMetadata)
	mux.HandleFunc("GET /api/requests/{id}", s.handleGetRequest)
	mux.HandleFunc("GET /api/requests/{id}/grant", s.handleGetGrant)
	mux.HandleFunc("POST /api/requests/{id}/approve", s.handleApprove)
	mux.HandleFunc("POST /api/requests/{id}/deny", s.handleDeny)
	mux.HandleFunc("GET /api/agent/pending", s.handleAgentPending)
	mux.HandleFunc("GET /api/agent/rules", s.handleAgentRules)
	mux.HandleFunc("POST /api/agent/requests/{id}/cancel", s.handleAgentCancel)
	mux.HandleFunc("POST /api/requests/{id}/agent-decision", s.handleAgentDecision)

	// Agent enrollment: an agent asks to join, an owner approves
	// it with a passkey signature over the enrollment document.
	mux.HandleFunc("POST /api/agents/enroll", s.handleEnroll)
	mux.HandleFunc("GET /api/agents/enroll/{id}", s.handleEnrollStatus)
	mux.HandleFunc("GET /api/agents", s.handleListAgents)
	mux.HandleFunc("GET /api/agents/enrollments", s.handleListEnrollments)
	mux.HandleFunc("GET /api/agents/enrollments/{id}/document", s.handleEnrollmentDocument)
	mux.HandleFunc("POST /api/agents/enrollments/{id}/approve", s.handleApproveEnrollment)
	mux.HandleFunc("POST /api/agents/enrollments/{id}/deny", s.handleDenyEnrollment)
	// Agent lifecycle: suspend, resume, remove and rename agents.
	mux.HandleFunc("POST /api/agents/{name}/suspend", s.handleSuspendAgent)
	mux.HandleFunc("POST /api/agents/{name}/resume", s.handleResumeAgent)
	mux.HandleFunc("POST /api/agents/{name}/remove", s.handleRemoveAgent)
	mux.HandleFunc("PUT /api/agents/{name}/display-name", s.handleSetDisplayName)
	mux.HandleFunc("POST /api/agents/{name}/labels", s.handleSetAgentLabels)
	mux.HandleFunc("GET /api/agents/labels-document", s.handleLabelsDocument)
	mux.HandleFunc("GET /api/agents/{name}", s.handleGetAgent)
	// The resume and remove documents are served from a path with
	// no {name} segment: /api/agents/{name}/... would conflict with the
	// static /api/agents/enrollments/{id} and /api/agents/enroll/{id}
	// patterns (the mux rejects them as ambiguous). The agent name is the
	// query parameter; the action is the second one.
	mux.HandleFunc("GET /api/agents/decision-document", s.handleDecisionDocument)

	// Agent pools (0.3.14): pre-approved joining with a fleet key. The join
	// endpoints are public (the fleet key and the nonce are the credential);
	// everything else is for admins, with a passkey for each change.
	mux.HandleFunc("GET /api/pools/challenge", s.handlePoolChallenge)
	mux.HandleFunc("POST /api/pools/join", s.handlePoolJoin)
	mux.HandleFunc("GET /api/pools/document", s.handlePoolDocument)
	mux.HandleFunc("GET /api/pools/label-rules", s.handlePoolLabelRules)
	mux.HandleFunc("GET /api/pools", s.handleListPools)
	mux.HandleFunc("POST /api/pools", s.handleCreatePool)
	mux.HandleFunc("GET /api/pools/{name}", s.handleGetPool)
	mux.HandleFunc("PUT /api/pools/{name}", s.handleUpdatePool)
	mux.HandleFunc("POST /api/pools/{name}/key", s.handleRotatePoolKey)
	mux.HandleFunc("POST /api/pools/{name}/export", s.handleExportPoolKey)
	mux.HandleFunc("POST /api/pools/{name}/revoke", s.handleRevokePool)
	mux.HandleFunc("POST /api/pools/{name}/delete", s.handleDeletePool)
	mux.HandleFunc("POST /api/pools/{name}/remove-agents", s.handleRemovePoolAgents)
	mux.HandleFunc("GET /agents/pools/{pool}", s.handlePoolPage)

	mux.HandleFunc("POST /api/register", s.handleRegister)
	mux.HandleFunc("POST /api/register/begin", s.handleRegisterBegin)
	mux.HandleFunc("POST /api/invites/redeem/begin", s.handleRedeemInviteBegin)
	mux.HandleFunc("POST /api/passkeys/begin", s.handlePasskeyBegin)
	mux.HandleFunc("GET /setup", s.handleSetupPage)
	mux.HandleFunc("GET /invite", s.handleInvitePage)
	mux.HandleFunc("POST /api/invites/redeem", s.handleRedeemInvite)
	mux.HandleFunc("POST /api/invites", s.handleCreateInvite)
	mux.HandleFunc("GET /api/invites", s.handleListInvites)
	mux.HandleFunc("DELETE /api/invites/{name}", s.handleDeleteInvite)
	mux.HandleFunc("GET /signin/redirect", s.handleSigninRedirect)

	// The OIDC sign-in: the routes exist only when the
	// configuration has an "oidc" block. Without it the feature is off
	// and nothing changes.
	if s.oidcEnabled() {
		mux.HandleFunc("GET /signin/oidc", s.handleOIDCStart)
		mux.HandleFunc("GET /signin/oidc/callback", s.handleOIDCCallback)
	}

	mux.HandleFunc("GET /api/catalog", s.handleGetCatalog)
	mux.HandleFunc("GET /api/policy", s.handleGetPolicy)
	mux.HandleFunc("GET /api/targets/k8s/{name}/operator-values", s.handleOperatorValues)
	mux.HandleFunc("POST /api/policy/check", s.handlePolicyCheck)
	mux.HandleFunc("POST /api/policy/proposals", s.handleCreateProposal)
	mux.HandleFunc("GET /api/policy/proposals", s.handleListProposals)
	mux.HandleFunc("GET /api/policy/proposals/{id}", s.handleProposalState)
	mux.HandleFunc("GET /api/policy/proposals/{id}/grant", s.handleGetProposal)
	mux.HandleFunc("POST /api/policy/proposals/{id}/approve", s.handleProposalApprove)
	mux.HandleFunc("POST /api/policy/proposals/{id}/deny", s.handleProposalDeny)
	mux.HandleFunc("GET /api/policy/history", s.handlePolicyHistory)
	mux.HandleFunc("GET /api/policy/history/{n}", s.handlePolicyHistoryVersion)
	mux.HandleFunc("GET /api/audit", s.handleAudit)
	mux.HandleFunc("GET /api/audit/export", s.handleAuditExport)
	mux.HandleFunc("GET /api/report", s.handleReportAPI)
	mux.HandleFunc("GET /api/report/export", s.handleReportExport)
	mux.HandleFunc("GET /report", s.handleReportPage)
	mux.HandleFunc("GET /api/people", s.handlePeople)
	mux.HandleFunc("GET /api/ca", s.handleCAStatus)
	mux.HandleFunc("GET /api/ca/decision-document", s.handleCADocument)
	mux.HandleFunc("POST /api/ca/stage", s.handleCAStep("stage"))
	mux.HandleFunc("POST /api/ca/switch", s.handleCAStep("switch"))
	mux.HandleFunc("POST /api/ca/cancel", s.handleCAStep("cancel"))
	mux.HandleFunc("GET /api/pause", s.handleGetPause)
	mux.HandleFunc("GET /api/pause/decision-document", s.handlePauseDocument)
	mux.HandleFunc("POST /api/pause", s.handlePause)
	mux.HandleFunc("POST /api/pause/resume", s.handleResume)

	mux.HandleFunc("POST /api/signin/begin", s.handleSigninBegin)
	mux.HandleFunc("POST /api/signin/finish", s.countSigninFailure(s.handleSigninFinish))
	mux.HandleFunc("POST /api/signout", s.handleSignout)
	mux.HandleFunc("POST /api/me/signout-all", s.handleSignoutAll)
	mux.HandleFunc("POST /api/people/{person}/signout", s.handleEndPersonSessions)
	mux.HandleFunc("GET /api/people/{person}/signout/decision-document", s.handlePersonActionDocument("end_sessions"))
	mux.HandleFunc("GET /api/people/{person}/pause-flag/decision-document", s.handlePersonActionDocument("clear_pause_flag"))
	mux.HandleFunc("GET /api/people/{person}/passkeys", s.handleListPersonPasskeys)
	mux.HandleFunc("GET /api/people/{person}/passkeys/{id}/decision-document", s.handlePersonPasskeyDocument)
	mux.HandleFunc("POST /api/people/{person}/passkeys/{id}/remove", s.handleRemovePersonPasskey)
	mux.HandleFunc("GET /api/people/{person}/rekey/decision-document", s.handleRekeyDocument)
	mux.HandleFunc("POST /api/people/{person}/rekey", s.handleRekey)
	mux.HandleFunc("POST /api/people/{person}/pause-flag/clear", s.handleClearPauseFlag)
	mux.HandleFunc("GET /api/rekeys", s.handleListRekeys)
	mux.HandleFunc("GET /api/rekeys/{id}/decision-document", s.handleRekeyApproveDocument)
	mux.HandleFunc("POST /api/rekeys/{id}/approve", s.handleRekeyApprove)
	mux.HandleFunc("DELETE /api/rekeys/{id}", s.handleCancelRekey)
	mux.HandleFunc("GET /api/passkey-additions", s.handleListPasskeyAdditions)
	mux.HandleFunc("GET /api/passkey-additions/{id}/decision-document", s.handlePasskeyAdditionDocument)
	mux.HandleFunc("POST /api/passkey-additions/{id}/approve", s.handleApprovePasskeyAddition)
	mux.HandleFunc("DELETE /api/passkey-additions/{id}", s.handleCancelPasskeyAddition)
	mux.HandleFunc("GET /api/me", s.handleMeAPI)
	mux.HandleFunc("GET /api/me/notifications", s.handleGetNotifyPrefs)
	mux.HandleFunc("PUT /api/me/notifications", s.handlePutNotifyPrefs)
	mux.HandleFunc("DELETE /api/me/notifications", s.handleDeleteNotifyPrefs)
	mux.HandleFunc("POST /api/me/notifications/test", s.handleTestNotify)

	s.slackRoutes(mux)
	mux.HandleFunc("GET /api/site/webhooks", s.handleListSiteWebhooks)
	mux.HandleFunc("POST /api/site/webhooks", s.handleAddSiteWebhook)
	mux.HandleFunc("POST /api/site/webhooks/check", s.handleCheckSiteWebhookURL)
	mux.HandleFunc("GET /api/site/webhooks/decision-document", s.handleSiteWebhookDocument)
	mux.HandleFunc("PUT /api/site/webhooks/{id}", s.handleChangeSiteWebhook)
	mux.HandleFunc("DELETE /api/site/webhooks/{id}", s.handleRemoveSiteWebhook)
	mux.HandleFunc("POST /api/site/webhooks/{id}/test", s.handleTestSiteWebhook)
	mux.HandleFunc("GET /api/inbox", s.handleInbox)
	mux.HandleFunc("GET /api/attention", s.handleAttention)
	mux.HandleFunc("GET /api/standing", s.handleGetStandings)
	mux.HandleFunc("POST /api/standing/{id}/revoke", s.handleRevokeStanding)
	mux.HandleFunc("POST /api/charters", s.handleCreateCharter)
	mux.HandleFunc("GET /api/charters", s.handleListCharters)
	mux.HandleFunc("GET /api/charters/{id}", s.handleGetCharterInfo)
	mux.HandleFunc("GET /api/charters/{id}/document", s.handleGetCharterDocument)
	mux.HandleFunc("GET /api/charters/{id}/rules", s.handleCharterRules)
	mux.HandleFunc("POST /api/charters/{id}/approve", func(w http.ResponseWriter, r *http.Request) { s.handleCharterDecision(w, r, "approve") })
	mux.HandleFunc("POST /api/charters/{id}/deny", func(w http.ResponseWriter, r *http.Request) { s.handleCharterDecision(w, r, "deny") })
	mux.HandleFunc("POST /api/charters/{id}/revoke", s.handleRevokeCharter)
	mux.HandleFunc("POST /api/charters/{id}/workers", s.handleCreateWorker)
	mux.HandleFunc("GET /api/passkeys", s.handleGetPasskeys)
	mux.HandleFunc("POST /api/passkeys", s.handleAddPasskey)
	mux.HandleFunc("GET /api/passkeys/add-allowed", s.handlePasskeyAddAllowed)
	mux.HandleFunc("DELETE /api/passkeys/{credential_id}", s.handleDeletePasskey)

	mux.HandleFunc("GET /", s.handleInboxPage)
	mux.HandleFunc("GET /people", s.handlePeoplePage)
	mux.HandleFunc("GET /teams", s.handleTeamsRedirect)
	mux.HandleFunc("GET /targets", s.handleTargetsPage)
	mux.HandleFunc("GET /teams/agents/{name}", s.handleTeamsAgentRedirect)
	mux.HandleFunc("GET /agents", s.handleAgentsPage)
	mux.HandleFunc("GET /agents/{name}", s.handleAgentPage)
	mux.HandleFunc("GET /rules", s.handleRulesPage)
	mux.HandleFunc("GET /settings", s.handleSettingsPage)
	mux.HandleFunc("GET /site", s.handleSitePage)
	mux.HandleFunc("GET /access", s.handleAccessRedirect)
	mux.HandleFunc("GET /access/proposal/{id}", s.handleProposalPage)
	mux.HandleFunc("GET /r/{id}", s.handleRequestPage)
	mux.HandleFunc("GET /charters/{id}", s.handleCharterPage)
	mux.HandleFunc("GET /history", s.handleHistoryPage)
	mux.HandleFunc("GET /policy-history", s.handlePolicyHistoryRedirect)
	mux.HandleFunc("GET /passkeys", s.handlePasskeysRedirect)
	mux.HandleFunc("GET /signin", s.handleSigninPage)

	// Health and metrics. /healthz and /readyz are public and tiny; /metrics
	// is 404 until metrics.enabled and then limited by its own controls.
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /readyz", s.handleReadyz)
	mux.HandleFunc("GET /metrics", s.handleMetrics)

	// The documentation. Readable without signing in.
	mux.HandleFunc("GET /docs", s.handleDocsPage)
	mux.HandleFunc("GET /docs/slack-app-manifest.yaml", s.handleSlackManifest)
	mux.HandleFunc("GET /docs/{slug}", s.handleDocsPage)
	// "/docs/" (with the trailing slash) is the index page.
	mux.HandleFunc("GET /docs/{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/docs", http.StatusMovedPermanently)
	})

	mux.HandleFunc("GET /manifest.webmanifest", handleManifest)

	// The skills: public, no session or token. Every other /skills
	// path is a plain 404 (text/plain, no session, no redirect): the catch-
	// all is more specific than the "GET /" pattern, which the mux would
	// otherwise use.
	mux.HandleFunc("GET /skills", s.handleSkillsIndex)
	mux.HandleFunc("GET /skills/aja/SKILL.md", s.handleSkillAja)
	redirectToSkill := func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/skills/aja/SKILL.md", http.StatusMovedPermanently)
	}
	mux.HandleFunc("GET /skills/aja", redirectToSkill)
	mux.HandleFunc("GET /skills/aja/{$}", redirectToSkill)
	mux.HandleFunc("GET /skills/", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	})

	// The client download: public, no session or token (same as /skills).
	mux.HandleFunc("GET /ca.pub", s.handleCAPub)
	s.registerDownloads(mux)

	mux.HandleFunc("GET /approve/{id}", s.handleApproveRedirect)

	// The API namespace answers JSON only: a path that matches no
	// route is a JSON 404, never the HTML sign-in page. The catch-all is
	// registered per method: a method-less "/api/" pattern would conflict
	// with the "GET /" page pattern.
	for _, method := range []string{
		http.MethodGet, http.MethodPost, http.MethodPut,
		http.MethodDelete, http.MethodPatch, http.MethodOptions,
	} {
		mux.HandleFunc(method+" /api/", s.handleAPINotFound)
	}

	// The API namespace is served by one middleware: it answers
	// JSON only, never the HTML sign-in page.
	apiHandler := securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.serveAPI(w, r, mux)
	}))

	return s.countHTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/static/") {
			securityHeaders(staticMux).ServeHTTP(w, r)
			return
		}
		if isAPIPath(r.URL.Path) {
			apiHandler.ServeHTTP(w, r)
			return
		}
		securityHeaders(mux).ServeHTTP(w, r)
	}))
}

// isAPIPath reports whether the path is in the API namespace ("/api" or
// "/api/...").
func isAPIPath(path string) bool {
	return path == "/api" || strings.HasPrefix(path, "/api/")
}

// serveAPI serves the /api/ routes. A path that matches no route
// answers JSON 404 {"error":"not_found"} instead of the HTML sign-in
// page. An agent (a bearer token) with no session on a person-only route
// answers JSON 401 {"error":"session_required"} instead of
// {"error":"unauthorized"}, so the agent knows it needs a person.
func (s *Server) serveAPI(w http.ResponseWriter, r *http.Request, mux *http.ServeMux) {
	// The pattern says whether the path matches a route: a path that
	// matches no route (or a method with no route) has no pattern, and the
	// /api/ catch-all has the catch-all's pattern.
	_, pattern := mux.Handler(r)
	if pattern == "" || strings.HasSuffix(pattern, " /api/") {
		// No route matched this path (or its method).
		s.handleAPINotFound(w, r)
		return
	}
	if !s.agentCaller(r) {
		mux.ServeHTTP(w, r)
		return
	}
	// The caller is an agent with no session: buffer the answer, so that a
	// person-only route's "unauthorized" can be answered as
	// "session_required".
	cw := &apiCapture{header: http.Header{}}
	mux.ServeHTTP(cw, r)
	if cw.status == http.StatusUnauthorized && !s.sessionValid(r) &&
		strings.TrimSpace(cw.body.String()) == `{"error":"unauthorized"}` {
		writeError(w, http.StatusUnauthorized, "session_required")
		return
	}
	for k, vs := range cw.header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	status := cw.status
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	_, _ = w.Write(cw.body.Bytes())
}

// handleAPINotFound answers an /api/ path that matches no route: JSON 404
// not_found, never the HTML sign-in page.
func (s *Server) handleAPINotFound(w http.ResponseWriter, r *http.Request) {
	writeError(w, http.StatusNotFound, "not_found")
}

// apiCapture is a ResponseWriter that buffers the answer, so that the
// /api/ guard can rewrite a refusal.
type apiCapture struct {
	header http.Header
	body   bytes.Buffer
	status int
}

// Header returns the buffered header.
func (c *apiCapture) Header() http.Header { return c.header }

// Write buffers the body.
func (c *apiCapture) Write(p []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	return c.body.Write(p)
}

// WriteHeader records the status (the first one wins).
func (c *apiCapture) WriteHeader(status int) {
	if c.status != 0 {
		return
	}
	c.status = status
}

// agentCaller reports whether the request carries an agent's bearer token.
// It does not record the agent's last-seen time: the route's own
// handler calls authenticate, which does.
func (s *Server) agentCaller(r *http.Request) bool {
	auth := r.Header.Get("Authorization")
	if len(auth) < 8 || auth[:7] != "Bearer " {
		return false
	}
	agent, ok, _ := s.agentForToken(auth[7:])
	return ok && agent != ""
}

// securityHeaders adds the security headers to every
// response.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}
