package server

import (
	"crypto/x509"
	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/k8s"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// The leftover sweep (expiry label that is not a number, one audit entry for
// every request it deletes), the objects of an interrupted issue, and the
// end of a charter for direct-mode access.

// addRawExpiry stores one labelled object whose expires label is the literal
// text raw (not necessarily a number).
func (f *cleanupFakeAPI) addRawExpiry(kind, namespace, name, requestID, raw string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := kind + " " + namespace
	f.items[key] = append(f.items[key], map[string]any{
		"metadata": map[string]any{
			"name":      name,
			"namespace": namespace,
			"labels":    map[string]any{k8sLabelRequest: requestID, k8sLabelExpires: raw},
		},
	})
}

// cleanedAudits returns the reason of each "cleaned" entry, by request id.
func cleanedAudits(t *testing.T, s *Server) map[string][]string {
	t.Helper()
	evs, err := s.audit.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for _, ev := range evs {
		if ev.Event == "cleaned" {
			reason := ""
			if ev.Reason != nil {
				reason = *ev.Reason
			}
			out[ev.ID] = append(out[ev.ID], reason)
		}
	}
	return out
}

// An aja-labelled object whose expiry is not a number counts as expired and
// is deleted; unlabelled objects and an unknown request with a future expiry
// stay. Every deleted request has exactly one "cleaned" entry.
func TestSweepTreatsNonNumericExpiryAsExpiredAndAuditsEveryDeletion(t *testing.T) {
	fake := newCleanupFakeAPI()
	future := time.Now().Add(time.Hour).Unix()
	past := time.Now().Add(-time.Hour).Unix()
	// Unknown request, expiry not a number: deleted, expired_unknown.
	fake.addRawExpiry("rolebinding", cleanupTargetNS, "bad-rb", "req_bad", "soon")
	fake.addRawExpiry("role", cleanupTargetNS, "bad-role", "req_bad", "")
	fake.addRawExpiry("serviceaccount", cleanupIdentityNS, "bad-sa", "req_bad", "1e9x")
	// Unknown request, expiry passed: deleted, expired_unknown.
	fake.add("rolebinding", cleanupTargetNS, "old-rb", "req_old", past)
	// Unknown request, expiry in the future: kept.
	fake.add("role", cleanupTargetNS, "other-role", "req_other", future)
	fake.add("serviceaccount", cleanupIdentityNS, "other-sa", "req_other", future)
	// Known request that holds no access: deleted, orphan.
	fake.add("role", cleanupTargetNS, "failed-role", "req_failed", future)
	// Not aja's: no request label.
	fake.addPlain("role", cleanupTargetNS, "plain-role")

	s := cleanupK8sServer(t, fake)
	s.requests["req_failed"] = crashRequest("req_failed", stateFailed, false, time.Time{})

	if err := s.startupK8sCleanup(); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(fake.deleted(), ",")
	for _, want := range []string{
		"rolebinding " + cleanupTargetNS + "/bad-rb", "role " + cleanupTargetNS + "/bad-role",
		"serviceaccount " + cleanupIdentityNS + "/bad-sa", "rolebinding " + cleanupTargetNS + "/old-rb",
		"role " + cleanupTargetNS + "/failed-role",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("not deleted: %s (deleted = %s)", want, got)
		}
	}
	for _, kept := range []string{"other-role", "other-sa", "plain-role"} {
		if strings.Contains(got, kept) {
			t.Errorf("deleted %s although it must stay (deleted = %s)", kept, got)
		}
	}
	audits := cleanedAudits(t, s)
	want := map[string]string{"req_bad": "expired_unknown", "req_old": "expired_unknown", "req_failed": "orphan"}
	if len(audits) != len(want) {
		t.Fatalf("cleaned audits = %v, want one for each of %v", audits, want)
	}
	for id, reason := range want {
		if len(audits[id]) != 1 || audits[id][0] != reason {
			t.Errorf("cleaned audits of %s = %v, want [%s]", id, audits[id], reason)
		}
	}
}

// The objects of a direct-mode request that is still issuing are never swept
// as orphans: the issue owns them.
func TestSweepLeavesObjectsOfIssuingRequest(t *testing.T) {
	fake := newCleanupFakeAPI()
	future := time.Now().Add(time.Hour).Unix()
	fake.add("serviceaccount", cleanupIdentityNS, "sa", "req_issuing", future)
	fake.add("role", cleanupTargetNS, "role", "req_issuing", future)
	s := cleanupK8sServer(t, fake)
	s.requests["req_issuing"] = crashRequest("req_issuing", stateIssuing, false, time.Time{})
	if err := s.startupK8sCleanup(); err != nil {
		t.Fatal(err)
	}
	if got := crashDeleted(fake); got != "" {
		t.Fatalf("deleted = %q, want nothing", got)
	}
	if audits := cleanedAudits(t, s); len(audits) != 0 {
		t.Fatalf("cleaned audits = %v", audits)
	}
}

// deleteRequestObjects (what the restart uses for an interrupted issue)
// deletes the RoleBinding, the Role and the ServiceAccount of the request by
// name.
func TestDeleteRequestObjectsDeletesTheThreeObjects(t *testing.T) {
	fake := newCleanupFakeAPI()
	s := cleanupK8sServer(t, fake)
	rec := crashRequest("req_crash", stateIssuing, false, time.Time{})
	if err := s.deleteRequestObjects(rec); err != nil {
		t.Fatal(err)
	}
	name := grant.K8sObjectName("req_crash")
	// The three deletes run together, so their order is not fixed.
	want := []string{
		"role " + cleanupTargetNS + "/" + name,
		"rolebinding " + cleanupTargetNS + "/" + name,
		"serviceaccount " + cleanupIdentityNS + "/" + name,
	}
	got := strings.Split(crashDeleted(fake), ",")
	sort.Strings(got)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("deleted = %q, want %q", got, want)
	}
}

// The end of a charter revokes the direct-mode access of its workers like a
// suspension does: the request reads failed with the reason, "revoked" is
// audited and the objects are deleted. A worker request that is still
// issuing is failed with the reason so the issue discards its objects.
func TestEndCharterRevokesDirectGrantAndDiscardsIssuing(t *testing.T) {
	fake := newCleanupFakeAPI()
	s := cleanupK8sServer(t, fake)
	s.cfg = &config.Config{StateFile: filepath.Join(t.TempDir(), "state.json")}
	live := crashRequest("req_live", stateApproved, false, time.Now().Add(time.Hour))
	live.agentName = "sup/w1"
	live.k8sToken = "secret"
	issuing := crashRequest("req_issuing", stateIssuing, false, time.Time{})
	issuing.agentName = "sup/w1"
	other := crashRequest("req_other", stateApproved, false, time.Now().Add(time.Hour))
	other.agentName = "someone-else"
	s.requests["req_live"], s.requests["req_issuing"], s.requests["req_other"] = live, issuing, other

	ch := &charter{ID: "chr_1", Supervisor: "sup", Workers: []workerEntry{{Name: "w1"}}}
	s.mu.Lock()
	s.endCharterLocked(ch, "charter_expired")
	s.mu.Unlock()
	s.flushRevokeCleanup()

	if live.state != stateFailed || live.failError == nil || *live.failError != "charter_expired" || live.k8sToken != "" || !live.k8sCleaned {
		t.Fatalf("live request: state=%s failError=%v token=%q cleaned=%v", live.state, live.failError, live.k8sToken, live.k8sCleaned)
	}
	if issuing.state != stateFailed || issuing.failError == nil || *issuing.failError != "charter_expired" {
		t.Fatalf("issuing request: state=%s failError=%v", issuing.state, issuing.failError)
	}
	if other.state != stateApproved {
		t.Fatalf("another agent's request changed: %s", other.state)
	}
	name := grant.K8sObjectName("req_live")
	// The three deletes run together, so their order is not fixed.
	want := []string{
		"role " + cleanupTargetNS + "/" + name,
		"rolebinding " + cleanupTargetNS + "/" + name,
		"serviceaccount " + cleanupIdentityNS + "/" + name,
	}
	got := strings.Split(crashDeleted(fake), ",")
	sort.Strings(got)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("deleted = %q, want %q", got, want)
	}
	evs, err := s.audit.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	var revoked []auditEventOut
	for _, ev := range evs {
		if ev.Event == "revoked" {
			revoked = append(revoked, ev)
		}
	}
	if len(revoked) != 1 || revoked[0].ID != "req_live" || revoked[0].Error == nil || *revoked[0].Error != "charter_expired" {
		t.Fatalf("revoked entries = %+v", revoked)
	}
}

// The sweep leaves the objects of a request whose revoke flush is in flight:
// only the flush deletes them and audits "cleaned" once, with no reason.
func TestSweepSkipsRequestWhoseRevokeFlushIsInFlight(t *testing.T) {
	fake := newCleanupFakeAPI()
	s := cleanupK8sServer(t, fake)
	s.cfg = &config.Config{StateFile: filepath.Join(t.TempDir(), "state.json")}
	live := crashRequest("req_live", stateApproved, false, time.Now().Add(time.Hour))
	live.agentName = "sup/w1"
	s.requests["req_live"] = live
	future := time.Now().Add(time.Hour).Unix()
	fake.add("role", cleanupTargetNS, grant.K8sObjectName("req_live"), "req_live", future)

	ch := &charter{ID: "chr_1", Supervisor: "sup", Workers: []workerEntry{{Name: "w1"}}}
	s.mu.Lock()
	s.endCharterLocked(ch, "charter_revoked") // queues the flush, sets the flag
	s.mu.Unlock()
	if !live.revokeInFlight {
		t.Fatal("the revoked request is not marked in flight")
	}
	if err := s.sweepK8sLeftovers(); err != nil {
		t.Fatal(err)
	}
	if got := crashDeleted(fake); got != "" {
		t.Fatalf("the sweep deleted %q while the flush was in flight", got)
	}
	s.flushRevokeCleanup()
	if live.revokeInFlight || !live.k8sCleaned {
		t.Fatalf("after the flush: inFlight=%v cleaned=%v", live.revokeInFlight, live.k8sCleaned)
	}
	audits := cleanedAudits(t, s)
	if len(audits["req_live"]) != 1 || audits["req_live"][0] != "" {
		t.Fatalf("cleaned audits = %v, want one without a reason", audits["req_live"])
	}
}

// When the sweep cleans a failed request that it knows, it marks the request
// cleaned, so a later revoke flush does not audit "cleaned" a second time.
func TestSweepMarksKnownRequestCleanedSoNoSecondAudit(t *testing.T) {
	fake := newCleanupFakeAPI()
	s := cleanupK8sServer(t, fake)
	s.cfg = &config.Config{StateFile: filepath.Join(t.TempDir(), "state.json")}
	failed := crashRequest("req_failed", stateFailed, false, time.Time{})
	s.requests["req_failed"] = failed
	fake.add("role", cleanupTargetNS, grant.K8sObjectName("req_failed"), "req_failed", time.Now().Add(time.Hour).Unix())

	if err := s.sweepK8sLeftovers(); err != nil {
		t.Fatal(err)
	}
	if !failed.k8sCleaned {
		t.Fatal("the sweep did not mark the request cleaned")
	}
	// A flush that was queued before the sweep ran now finds it cleaned.
	s.mu.Lock()
	s.queueRevokeCleanupLocked(failed)
	s.mu.Unlock()
	s.flushRevokeCleanup()
	audits := cleanedAudits(t, s)
	if len(audits["req_failed"]) != 1 || audits["req_failed"][0] != "orphan" {
		t.Fatalf("cleaned audits = %v, want [orphan] once", audits["req_failed"])
	}
	if failed.revokeInFlight {
		t.Fatal("the flag stayed set after the flush")
	}
}

// The startup (and periodic) cleanup removes the AccessGrants and
// the labelled direct-mode objects whose request the state does not account
// for, and never touches an object that is not aja's.

// addPlain stores one object without any aja label (not aja's).
func (f *cleanupFakeAPI) addPlain(kind, namespace, name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := kind + " " + namespace
	f.items[key] = append(f.items[key], map[string]any{
		"metadata": map[string]any{"name": name, "namespace": namespace},
	})
}

// addAccessGrant stores one AccessGrant (cluster-scoped, no label).
func (f *cleanupFakeAPI) addAccessGrant(name string) {
	f.addPlain("accessgrant", "", name)
}

func crashRequest(id string, state requestState, operator bool, validBefore time.Time) *request {
	return &request{
		state:        state,
		operatorMode: operator,
		k8sGrant:     &grant.K8sGrant{ID: id, Agent: "assistant", Cluster: cleanupCluster, Namespace: cleanupTargetNS, TTL: 600},
		k8sCluster:   cleanupCluster,
		validBefore:  validBefore,
	}
}

func crashOrphanAudits(t *testing.T, s *Server) map[string]bool {
	t.Helper()
	evs, err := s.audit.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, ev := range evs {
		if ev.Event == "cleaned" && ev.Reason != nil && *ev.Reason == "orphan" {
			out[ev.ID] = true
		}
	}
	return out
}

func crashDeleted(fake *cleanupFakeAPI) string { return strings.Join(fake.deleted(), ",") }

// Operator mode: an AccessGrant of a request the state says is pending is
// deleted at startup and audited as an orphan; the AccessGrant of an
// issuing request and an AccessGrant that is not aja's are kept.
func TestCrashStartupDeletesOrphanAccessGrant(t *testing.T) {
	fake := newCleanupFakeAPI()
	now := time.Now()
	fake.addAccessGrant("req-pendingone")
	fake.addAccessGrant("req-issuingone")
	fake.addAccessGrant("somebody-elses-grant")

	s := cleanupK8sServer(t, fake)
	s.k8sClusters[cleanupCluster].mode = "operator"
	s.requests["req_pendingone"] = crashRequest("req_pendingone", statePending, true, time.Time{})
	// Issuing: approved, the operator has not issued yet, expiry in the future.
	s.requests["req_issuingone"] = crashRequest("req_issuingone", stateApproved, true, now.Add(time.Hour))

	if err := s.startupK8sCleanup(); err != nil {
		t.Fatalf("startupK8sCleanup: %v", err)
	}
	if got, want := crashDeleted(fake), "accessgrant /req-pendingone"; got != want {
		t.Fatalf("deleted = %q, want %q", got, want)
	}
	if audits := crashOrphanAudits(t, s); !audits["req_pendingone"] || len(audits) != 1 {
		t.Fatalf("orphan audits = %v, want req_pendingone only", audits)
	}
}

// An AccessGrant of a request the state does not know at all belongs to
// another install sharing the cluster (or this broker lost its state): it is
// left alone, since the AccessGrant spec carries no expiry to honour.
func TestUnknownRequestAccessGrantSurvives(t *testing.T) {
	fake := newCleanupFakeAPI()
	fake.addAccessGrant("req-gone")
	s := cleanupK8sServer(t, fake)
	s.k8sClusters[cleanupCluster].mode = "operator"
	if err := s.startupK8sCleanup(); err != nil {
		t.Fatal(err)
	}
	s.periodicK8sCleanup()
	if got := crashDeleted(fake); got != "" {
		t.Fatalf("deleted = %q, want nothing", got)
	}
	if audits := crashOrphanAudits(t, s); len(audits) != 0 {
		t.Fatalf("orphan audits = %v", audits)
	}
}

// Direct-mode objects of an unknown request survive while their expires
// label is in the future, and are deleted (without an orphan audit entry)
// once it has passed.
func TestUnknownRequestDirectObjectsFollowTheirExpiryLabel(t *testing.T) {
	fake := newCleanupFakeAPI()
	now := time.Now()
	future, past := now.Add(time.Hour).Unix(), now.Add(-time.Hour).Unix()
	fake.add("rolebinding", cleanupTargetNS, "other-future", "req_other", future)
	fake.add("role", cleanupTargetNS, "other-future", "req_other", future)
	fake.add("serviceaccount", cleanupIdentityNS, "other-future", "req_other", future)
	fake.add("rolebinding", cleanupTargetNS, "other-past", "req_stale", past)
	s := cleanupK8sServer(t, fake)
	if err := s.startupK8sCleanup(); err != nil {
		t.Fatal(err)
	}
	if got, want := crashDeleted(fake), "rolebinding "+cleanupTargetNS+"/other-past"; got != want {
		t.Fatalf("deleted = %q, want %q", got, want)
	}
	if audits := crashOrphanAudits(t, s); len(audits) != 0 {
		t.Fatalf("orphan audits = %v, want none for unknown requests", audits)
	}
}

// A broker that starts with an empty state (a wrong path, a lost volume, an
// older backup) must delete nothing that has not expired, however much aja
// access the cluster holds, in either mode.
func TestEmptyStateDeletesNothingThatIsNotExpired(t *testing.T) {
	fake := newCleanupFakeAPI()
	future := time.Now().Add(time.Hour).Unix()
	for _, id := range []string{"req_a", "req_b"} {
		fake.add("rolebinding", cleanupTargetNS, "aja-"+id, id, future)
		fake.add("role", cleanupTargetNS, "aja-"+id, id, future)
		fake.add("serviceaccount", cleanupIdentityNS, "aja-"+id, id, future)
		fake.addAccessGrant(opGrantName(id))
	}
	s := cleanupK8sServer(t, fake)
	if len(s.requests) != 0 {
		t.Fatal("state not empty")
	}
	for _, mode := range []string{"direct", "operator"} {
		s.k8sClusters[cleanupCluster].mode = mode
		if err := s.startupK8sCleanup(); err != nil {
			t.Fatal(err)
		}
		s.periodicK8sCleanup()
	}
	if got := crashDeleted(fake); got != "" {
		t.Fatalf("deleted = %q, want nothing", got)
	}
}

// Direct mode: a labelled RoleBinding (and its Role and ServiceAccount) of
// a pending request is deleted at startup and audited once as an orphan; an
// unlabelled RoleBinding, Role and ServiceAccount survive, and so do the
// objects of an approved live request.
func TestCrashStartupDeletesOrphanDirectObjects(t *testing.T) {
	fake := newCleanupFakeAPI()
	now := time.Now()
	future := now.Add(time.Hour).Unix()
	fake.add("rolebinding", cleanupTargetNS, "aja-pending", "req_pending", future)
	fake.add("role", cleanupTargetNS, "aja-pending", "req_pending", future)
	fake.add("serviceaccount", cleanupIdentityNS, "aja-pending", "req_pending", future)
	fake.add("rolebinding", cleanupTargetNS, "aja-live", "req_live", future)
	fake.addPlain("rolebinding", cleanupTargetNS, "not-ajas")
	fake.addPlain("role", cleanupTargetNS, "not-ajas")
	fake.addPlain("serviceaccount", cleanupIdentityNS, "not-ajas")

	s := cleanupK8sServer(t, fake)
	s.requests["req_pending"] = crashRequest("req_pending", statePending, false, time.Time{})
	s.requests["req_live"] = crashRequest("req_live", stateApproved, false, now.Add(time.Hour))

	if err := s.startupK8sCleanup(); err != nil {
		t.Fatalf("startupK8sCleanup: %v", err)
	}
	got := fake.deleted()
	if len(got) != 3 {
		t.Fatalf("deleted = %v, want the three objects of req_pending", got)
	}
	for _, d := range got {
		if !strings.HasSuffix(d, "/aja-pending") {
			t.Fatalf("deleted %q, which is not an orphan of aja", d)
		}
	}
	audits := crashOrphanAudits(t, s)
	if !audits["req_pending"] || len(audits) != 1 {
		t.Fatalf("orphan audits = %v, want req_pending once", audits)
	}
	evs, _ := s.audit.ReadAll()
	if len(evs) != 1 {
		t.Fatalf("audit has %d entries, want 1 (one per request)", len(evs))
	}
}

// The periodic cleanup runs the same sweep.
func TestCrashPeriodicCleanupDeletesOrphans(t *testing.T) {
	fake := newCleanupFakeAPI()
	fake.add("rolebinding", cleanupTargetNS, "aja-pending", "req_pending", time.Now().Add(time.Hour).Unix())
	s := cleanupK8sServer(t, fake)
	s.requests["req_pending"] = crashRequest("req_pending", statePending, false, time.Time{})
	s.periodicK8sCleanup()
	if got := crashDeleted(fake); got != "rolebinding "+cleanupTargetNS+"/aja-pending" {
		t.Fatalf("deleted = %q", got)
	}
}

func newCleanupFakeAPI() *cleanupFakeAPI {
	return &cleanupFakeAPI{items: map[string][]map[string]any{}}
}

// cleanupKindAndNamespace returns the object kind and the namespace of an API
// path (".../namespaces/<ns>/roles" and friends).
func cleanupKindAndNamespace(path string) (string, string) {
	kind := ""
	switch {
	case strings.Contains(path, "/accessgrants"):
		kind = "accessgrant"
	case strings.Contains(path, "/rolebindings"):
		kind = "rolebinding"
	case strings.Contains(path, "/roles"):
		kind = "role"
	case strings.Contains(path, "/serviceaccounts"):
		kind = "serviceaccount"
	}
	namespace := ""
	parts := strings.Split(strings.Trim(path, "/"), "/")
	for i, p := range parts {
		if p == "namespaces" && i+1 < len(parts) {
			namespace = parts[i+1]
			break
		}
	}
	return kind, namespace
}

// cleanupK8sServer builds a server with one direct-mode cluster pointing at
// the fake API server.
func cleanupK8sServer(t *testing.T, fake *cleanupFakeAPI) *Server {
	t.Helper()
	https := httptest.NewTLSServer(http.HandlerFunc(fake.handler))
	t.Cleanup(https.Close)
	pool := x509.NewCertPool()
	pool.AddCert(https.Certificate())
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "secrets", "targets", "issuer-token") // a token is a file of the targets directory
	_ = os.MkdirAll(filepath.Dir(tokenFile), 0700)
	if err := os.WriteFile(tokenFile, []byte("issuer-token-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	audit, err := NewAudit(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		requests: map[string]*request{},
		audit:    audit,
		cfg:      &config.Config{StateFile: filepath.Join(dir, "state.json")},
		k8sClusters: map[string]*k8sCluster{
			cleanupCluster: {
				name:              cleanupCluster,
				apiServer:         https.URL,
				transport:         k8s.NewTransport(pool),
				tokenFile:         tokenFile,
				identityNamespace: cleanupIdentityNS,
				namespaces:        []string{cleanupTargetNS},
				mode:              "direct",
			},
		},
	}
	s.log.Store(slog.New(slog.NewTextHandler(testLogWriter{t}, nil)))
	return s
}

// cleanupSweepObjects puts the three leftover objects of a failed request (an
// expired Role, RoleBinding and ServiceAccount) and the three objects of a
// live request (a Role, a RoleBinding and a ServiceAccount whose expiry is
// in the future) into the fake.
func cleanupSweepObjects(fake *cleanupFakeAPI, past, future int64) {
	fake.add("role", cleanupTargetNS, "stale-role", "req_stale", past)
	fake.add("rolebinding", cleanupTargetNS, "stale-rolebinding", "req_stale", past)
	fake.add("serviceaccount", cleanupIdentityNS, "stale-serviceaccount", "req_stale", past)
	fake.add("role", cleanupTargetNS, "live-role", "req_live", future)
	fake.add("rolebinding", cleanupTargetNS, "live-rolebinding", "req_live", future)
	fake.add("serviceaccount", cleanupIdentityNS, "live-serviceaccount", "req_live", future)
}

// TestStartupK8sCleanupSweepsLeftovers: the startup sweep
// runs even when no request is approved at all (the objects of a request
// whose issue failed and whose rollback failed too are still there) and
// deletes the objects whose aja.dev/expires label has passed.
func TestStartupK8sCleanupSweepsLeftovers(t *testing.T) {
	fake := newCleanupFakeAPI()
	now := time.Now()
	cleanupSweepObjects(fake, now.Add(-time.Hour).Unix(), now.Add(time.Hour).Unix())

	s := cleanupK8sServer(t, fake)
	// The live request is in the state (objects of a request the
	// state does not know are orphans).
	s.requests["req_live"] = &request{
		state:       stateApproved,
		k8sGrant:    &grant.K8sGrant{ID: "req_live", Cluster: cleanupCluster, Namespace: cleanupTargetNS, TTL: 600},
		k8sCluster:  cleanupCluster,
		validBefore: now.Add(time.Hour),
	}
	if err := s.startupK8sCleanup(); err != nil {
		t.Fatalf("startupK8sCleanup: %v", err)
	}

	want := []string{
		"role " + cleanupTargetNS + "/stale-role",
		"rolebinding " + cleanupTargetNS + "/stale-rolebinding",
		"serviceaccount " + cleanupIdentityNS + "/stale-serviceaccount",
	}
	got := fake.deleted()
	if len(got) != len(want) {
		t.Fatalf("deleted = %v, want %v", got, want)
	}
	for _, w := range want {
		found := false
		for _, g := range got {
			if g == w {
				found = true
			}
		}
		if !found {
			t.Fatalf("deleted = %v, want %v among them", got, w)
		}
	}
}

// TestStartupK8sCleanupKeepsLiveApprovedRequest: the sweep
// never touches the objects of a request that is approved and live: their
// aja.dev/expires label is still in the future.
func TestStartupK8sCleanupKeepsLiveApprovedRequest(t *testing.T) {
	fake := newCleanupFakeAPI()
	now := time.Now()
	cleanupSweepObjects(fake, now.Add(-time.Hour).Unix(), now.Add(time.Hour).Unix())

	s := cleanupK8sServer(t, fake)
	s.requests["req_live"] = &request{
		state:       stateApproved,
		k8sGrant:    &grant.K8sGrant{ID: "req_live", Cluster: cleanupCluster, Namespace: cleanupTargetNS, TTL: 600},
		k8sCluster:  cleanupCluster,
		validBefore: now.Add(time.Hour),
	}
	if err := s.startupK8sCleanup(); err != nil {
		t.Fatalf("startupK8sCleanup: %v", err)
	}

	for _, d := range fake.deleted() {
		if strings.Contains(d, "live-") {
			t.Fatalf("the sweep deleted the objects of a live approved request: %v", fake.deleted())
		}
	}
	got := fake.deleted()
	if len(got) != 3 {
		t.Fatalf("deleted = %v, want the three leftover objects only", got)
	}
}

// TestStartupK8sCleanupSkipsOperatorClusters: the sweep only
// touches the direct-mode clusters: in operator mode the operator creates
// the Role, the RoleBinding and the ServiceAccount, and garbage-collects
// them.
func TestStartupK8sCleanupSkipsOperatorClusters(t *testing.T) {
	fake := newCleanupFakeAPI()
	past := time.Now().Add(-time.Hour).Unix()
	fake.add("role", cleanupTargetNS, "stale-role", "req_stale", past)
	fake.add("role", cleanupOpsNS, "stale-ops-role", "req_ops", past)

	s := cleanupK8sServer(t, fake)
	// A second cluster in operator mode, pointing at the same fake API.
	ops := *s.k8sClusters[cleanupCluster]
	ops.name = "ops"
	ops.mode = "operator"
	ops.namespaces = []string{cleanupOpsNS}
	s.k8sClusters["ops"] = &ops

	if err := s.startupK8sCleanup(); err != nil {
		t.Fatalf("startupK8sCleanup: %v", err)
	}
	got := fake.deleted()
	want := "role " + cleanupTargetNS + "/stale-role"
	if len(got) != 1 || got[0] != want {
		t.Fatalf("deleted = %v, want only %q", got, want)
	}
}
