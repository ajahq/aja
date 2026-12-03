package server

import (
	"crypto/subtle"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ajahq/aja/internal/config"
)

// metricHelp lists every counter and gauge /metrics shows, with its help
// text. Counters and gauges only: the text format is written by hand, so
// aja takes no metrics library.
var metricHelp = []struct{ name, kind, help string }{
	{"aja_build_info", "gauge", "Build information. The value is always 1."},
	{"aja_process_start_time_seconds", "gauge", "Start time of the process, in seconds since the Unix epoch."},
	{"aja_requests_created_total", "counter", "Access requests accepted, by kind."},
	{"aja_decisions_total", "counter", "Decisions on requests, by kind and decision."},
	{"aja_requests_refused_total", "counter", "Requests refused when they were made, by kind and error code."},
	{"aja_requests_open", "gauge", "Requests that are not finished, by kind and state."},
	{"aja_access_issued_total", "counter", "Access issued, by kind."},
	{"aja_access_issue_failures_total", "counter", "Access that could not be issued, by kind."},
	{"aja_agents", "gauge", "Agents, by state."},
	{"aja_pools_open", "gauge", "Agent pools that are not revoked or expired."},
	{"aja_webhook_deliveries_total", "counter", "Webhook deliveries that ended, by result."},
	{"aja_signins_total", "counter", "Passkey and company sign-ins, by result."},
	{"aja_http_requests_total", "counter", "HTTP requests answered, by status class."},
}

// metrics holds the counters. The gauges are not stored: they are counted
// from the server state when /metrics is read.
type metrics struct {
	started time.Time
	mu      sync.Mutex
	// counters maps a metric name to its label string (as written) to its
	// count.
	counters map[string]map[string]uint64
	// tokenLogAt is when the token file error was last logged.
	tokenLogAt time.Time
}

func newMetrics() *metrics {
	return &metrics{started: time.Now(), counters: map[string]map[string]uint64{}}
}

// inc adds one to the counter name with the labels (key, value pairs). It is
// safe on a nil receiver. Label values are cleaned, so a value that came from
// a client can never widen the set of series.
func (m *metrics) inc(name string, labels ...string) {
	if m == nil {
		return
	}
	var b strings.Builder
	for i := 0; i+1 < len(labels); i += 2 {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `%s="%s"`, labels[i], cleanLabel(labels[i+1]))
	}
	key := b.String()
	m.mu.Lock()
	if m.counters[name] == nil {
		m.counters[name] = map[string]uint64{}
	}
	m.counters[name][key]++
	m.mu.Unlock()
}

// cleanLabel keeps a label value to lower-case letters, digits, underscore
// and dash, at most 40 characters; anything else is "other". Error codes
// and kinds are all of this shape.
func cleanLabel(v string) string {
	if v == "" || len(v) > 40 {
		return "other"
	}
	for _, r := range v {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return "other"
		}
	}
	return v
}

// kindLabel is the kind label of an audit event: ssh when the event has
// none, the kinds of the request, charter and worker events as they are, and
// "other" for anything else, so the label never grows.
func kindLabel(k string) string {
	switch k {
	case "", "ssh":
		return "ssh"
	case "k8s", "aws", "charter", "worker":
		return k
	}
	return "other"
}

// observeAudit counts an audit event. Audit.Append calls it after the
// event is written, so every counter moves with the log.
func (m *metrics) observeAudit(ev AuditEvent) {
	kind := kindLabel(ev.Kind)
	switch ev.Event {
	case "requested":
		m.inc("aja_requests_created_total", "kind", kind)
	case "approved", "auto_approved", "denied":
		m.inc("aja_decisions_total", "kind", kind, "decision", ev.Event)
		// An SSH certificate is signed when the request is approved; K8s
		// and AWS access is issued later and audited as "issued".
		if ev.Event != "denied" && kind == "ssh" {
			m.inc("aja_access_issued_total", "kind", kind)
		}
	case "issued":
		m.inc("aja_access_issued_total", "kind", kind)
	case "issue_failed":
		m.inc("aja_access_issue_failures_total", "kind", kind)
	case "request_refused":
		reason := ""
		if ev.Error != nil {
			reason = *ev.Error
		}
		m.inc("aja_requests_refused_total", "kind", kind, "reason", reason)
	case "signed_in":
		m.inc("aja_signins_total", "result", "ok")
	}
}

// statusRecorder remembers the status code of a response.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(p []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(p)
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func codeClass(status int) string {
	if status < 100 || status > 599 {
		return "other"
	}
	return fmt.Sprintf("%dxx", status/100)
}

// countHTTP counts every response by status class.
func (s *Server) countHTTP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		if rec.status == 0 {
			rec.status = http.StatusOK
		}
		s.metrics.inc("aja_http_requests_total", "code_class", codeClass(rec.status))
	})
}

// countSigninFailure counts a refused passkey sign-in (the successful ones
// are counted from the audit log, so the company sign-in is covered too).
func (s *Server) countSigninFailure(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w}
		next(rec, r)
		if rec.status >= 400 {
			s.metrics.inc("aja_signins_total", "result", "failed")
		}
	}
}

// requestKind is the kind of a request.
func requestKind(rec *request) string {
	switch {
	case rec.k8sGrant != nil:
		return "k8s"
	case rec.awsGrant != nil:
		return "aws"
	}
	return "ssh"
}

// handleMetrics answers GET /metrics. It is 404 while metrics are off, and
// 403 for a caller that does not pass every control that is set (source and
// token). It is never public.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	mc := s.cfg.Metrics
	if mc == nil || !mc.Enabled {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if !s.metricsAllowed(r, mc) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var b strings.Builder
	s.writeMetrics(&b)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(b.String()))
}

// metricsAllowed checks the controls of the metrics block.
func (s *Server) metricsAllowed(r *http.Request, mc *config.Metrics) bool {
	if prefixes := mc.AllowFromPrefixes(); len(mc.AllowFrom) > 0 {
		// The direct TCP peer only. X-Forwarded-For is never read here: a
		// pod in trusted_proxies could write any address in it, and the
		// scraper connects to the pod itself, not through the proxy.
		addr, err := netip.ParseAddr(peerIP(r.RemoteAddr))
		if err != nil || !trustedContains(prefixes, addr.Unmap()) {
			return false
		}
	}
	if mc.TokenFile != "" {
		if err := config.CheckSecretFile("metrics.token_file", mc.TokenFile); err != nil {
			s.logMetricsTokenFile(err)
			return false
		}
		raw, err := os.ReadFile(mc.TokenFile)
		if err != nil {
			return false
		}
		want := strings.TrimSpace(string(raw))
		auth := r.Header.Get("Authorization")
		got, ok := strings.CutPrefix(auth, "Bearer ")
		if want == "" || !ok || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			return false
		}
	}
	return true
}

// logMetricsTokenFile logs a refused token file at most once a minute, so a
// scraper cannot fill the log.
func (s *Server) logMetricsTokenFile(err error) {
	now := s.Now()
	s.metrics.mu.Lock()
	due := now.Sub(s.metrics.tokenLogAt) >= time.Minute
	if due {
		s.metrics.tokenLogAt = now
	}
	s.metrics.mu.Unlock()
	if due {
		s.logger().Error("metrics token file refused", "err", err)
	}
}

// writeMetrics writes the Prometheus text format.
func (s *Server) writeMetrics(b *strings.Builder) {
	type sample struct{ labels, value string }
	samples := map[string][]sample{}
	add := func(name, labels, value string) {
		samples[name] = append(samples[name], sample{labels, value})
	}

	add("aja_build_info", fmt.Sprintf(`version="%s"`, cleanVersion(BuildVersion)), "1")
	add("aja_process_start_time_seconds", "", fmt.Sprintf("%d", s.metrics.started.Unix()))

	s.metrics.mu.Lock()
	for name, byLabels := range s.metrics.counters {
		for l, n := range byLabels {
			add(name, l, fmt.Sprintf("%d", n))
		}
	}
	s.metrics.mu.Unlock()

	// The gauges are counted from the state under the lock; the lock is held
	// for one pass over the maps and nothing else.
	open := map[[2]string]int{}
	agents := map[string]int{"active": 0, "suspended": 0}
	pools := 0
	s.mu.Lock()
	for _, rec := range s.requests {
		switch rec.state {
		case statePending, stateApproved, stateIssuing:
			open[[2]string{requestKind(rec), string(rec.state)}]++
		}
	}
	for name := range s.cfg.Agents {
		if s.suspendedConfigAgents[name] != nil {
			agents["suspended"]++
		} else {
			agents["active"]++
		}
	}
	for _, ea := range s.enrolledAgents {
		if ea.Suspended != nil {
			agents["suspended"]++
		} else {
			agents["active"]++
		}
	}
	now := s.Now().Unix()
	for _, p := range s.pools {
		if !p.Revoked && (p.ExpiresAt == 0 || now < p.ExpiresAt) {
			pools++
		}
	}
	s.mu.Unlock()
	for _, kind := range []string{"ssh", "k8s", "aws"} {
		for _, st := range []requestState{statePending, stateApproved, stateIssuing} {
			add("aja_requests_open", fmt.Sprintf(`kind="%s",state="%s"`, kind, st),
				fmt.Sprintf("%d", open[[2]string{kind, string(st)}]))
		}
	}
	for _, st := range []string{"active", "suspended"} {
		add("aja_agents", fmt.Sprintf(`state="%s"`, st), fmt.Sprintf("%d", agents[st]))
	}
	add("aja_pools_open", "", fmt.Sprintf("%d", pools))

	for _, h := range metricHelp {
		fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s %s\n", h.name, h.help, h.name, h.kind)
		ss := samples[h.name]
		sort.Slice(ss, func(i, j int) bool { return ss[i].labels < ss[j].labels })
		for _, x := range ss {
			if x.labels == "" {
				fmt.Fprintf(b, "%s %s\n", h.name, x.value)
			} else {
				fmt.Fprintf(b, "%s{%s} %s\n", h.name, x.labels, x.value)
			}
		}
	}
}

// cleanVersion keeps the build version to characters that need no escaping
// in a label value.
func cleanVersion(v string) string {
	out := make([]rune, 0, len(v))
	for _, r := range v {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '+' || r == '_' {
			out = append(out, r)
		}
	}
	if len(out) == 0 || len(out) > 40 {
		return "unknown"
	}
	return string(out)
}

// handleHealthz answers GET /healthz: the process is up and the HTTP server
// answers. It takes no lock and reads no file.
func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// handleReadyz answers GET /readyz: the state is loaded, the policy is
// compiled and the state directory and the audit log can be written. When
// something is not ready the answer is 503 with the short reasons.
func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var reasons []string
	s.mu.Lock()
	if s.requests == nil {
		reasons = append(reasons, "state_not_loaded")
	}
	if s.ps == nil || s.ps.model == nil {
		reasons = append(reasons, "policy_not_compiled")
	}
	s.mu.Unlock()
	reasons = append(reasons, s.readyFilesystem()...)
	if len(reasons) > 0 {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "not_ready", "reasons": reasons})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// readyFSTTL is how long the filesystem checks of /readyz are reused: the
// endpoint is public, and each check creates or opens a file.
const readyFSTTL = 10 * time.Second

// readyProbeLimit bounds the write probe of /readyz: a state directory on a
// hung mount fails the probe instead of hanging the endpoint.
const readyProbeLimit = 2 * time.Second

// readyFilesystem returns the reasons the state directory or the audit log
// is not writable. The answer is reused for readyFSTTL.
func (s *Server) readyFilesystem() []string {
	now := s.Now()
	s.readyMu.Lock()
	defer s.readyMu.Unlock()
	if !s.readyAt.IsZero() && now.Sub(s.readyAt) < readyFSTTL && now.Sub(s.readyAt) >= 0 {
		return s.readyReasons
	}
	var reasons []string
	if err := probeStateDir(filepath.Dir(s.cfg.StateFile), s.probeLimit(), s.readyProbeHook, &s.probeBusy); err != nil {
		reasons = append(reasons, "state_dir_not_writable")
	}
	if !fileAppendable(s.cfg.AuditFile) {
		reasons = append(reasons, "audit_log_not_writable")
	}
	s.readyAt, s.readyReasons = now, reasons
	return reasons
}

// fileAppendable reports whether the file can be opened for appending (as
// the audit log does, creating it when it is missing).
func fileAppendable(path string) bool {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0600)
	if err != nil {
		return false
	}
	return f.Close() == nil
}

// probeLimit is the time the write probe of /readyz may take.
func (s *Server) probeLimit() time.Duration {
	if s.readyProbeLimit > 0 {
		return s.readyProbeLimit
	}
	return readyProbeLimit
}
