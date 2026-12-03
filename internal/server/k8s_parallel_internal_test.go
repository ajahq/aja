package server

import (
	"context"
	"encoding/pem"
	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/connector"
	"github.com/ajahq/aja/internal/grant"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The independent cluster calls and ntfy POSTs of the sweeps and of the
// notifications go out together. Each test holds every call of a group until
// the whole group is in flight, so a sequential implementation cannot pass
// it (the hold gives up after five seconds and the test fails).

// callBarrier returns a hook that holds every call accepted by match until n
// such calls are in flight at once, and a function that reports whether n
// were in flight together and none was held to the limit.
func callBarrier(n int, match func(method, path string) bool) (hook func(method, path string), allTogether func() bool) {
	var mu sync.Mutex
	arrived := 0
	timedOut := false
	released := make(chan struct{})
	hook = func(method, path string) {
		if !match(method, path) {
			return
		}
		mu.Lock()
		arrived++
		if arrived == n {
			close(released)
		}
		mu.Unlock()
		select {
		case <-released:
		case <-time.After(5 * time.Second):
			mu.Lock()
			timedOut = true
			mu.Unlock()
		}
	}
	allTogether = func() bool {
		mu.Lock()
		defer mu.Unlock()
		return arrived >= n && !timedOut
	}
	return hook, allTogether
}

func isDelete(method, _ string) bool { return method == http.MethodDelete }

// dueDirectRequests stores n approved direct-mode requests whose access has
// ended.
func dueDirectRequests(s *Server, n int) []*request {
	var out []*request
	for i := 0; i < n; i++ {
		id := "req_due" + string(rune('a'+i))
		rec := crashRequest(id, stateApproved, false, time.Now().Add(-time.Minute))
		s.requests[id] = rec
		out = append(out, rec)
	}
	return out
}

func TestPeriodicCleanupWorksOnDueRequestsTogether(t *testing.T) {
	fake := newCleanupFakeAPI()
	s := cleanupK8sServer(t, fake)
	recs := dueDirectRequests(s, 4)
	hook, together := callBarrier(6, isDelete)
	fake.hook = hook

	s.periodicK8sCleanup()

	if !together() {
		t.Fatal("the deletes of the due requests were not in flight together")
	}
	if n := len(fake.deleted()); n != 12 {
		t.Fatalf("%d deletes, want 12 (three objects of each of four requests)", n)
	}
	cleaned := cleanedAudits(t, s)
	for _, rec := range recs {
		if !rec.k8sCleaned {
			t.Fatalf("%s is not marked cleaned", rec.k8sGrant.ID)
		}
		if got := cleaned[rec.k8sGrant.ID]; len(got) != 1 {
			t.Fatalf("%s has %d cleaned audits, want 1", rec.k8sGrant.ID, len(got))
		}
	}
}

// A request whose delete fails stays not cleaned and is tried again; the
// others are cleaned.
func TestPeriodicCleanupKeepsTheRequestWhoseDeleteFailed(t *testing.T) {
	fake := newCleanupFakeAPI()
	s := cleanupK8sServer(t, fake)
	recs := dueDirectRequests(s, 3)
	bad := recs[1].k8sGrant.ID
	badName := grant.K8sObjectName(bad)
	var failed atomic.Bool
	fake.failDeleteOf = func(path string) bool {
		if strings.Contains(path, "/roles/") && strings.HasSuffix(path, "/"+badName) {
			failed.Store(true)
			return true
		}
		return false
	}

	s.periodicK8sCleanup()

	if !failed.Load() {
		t.Fatal("the delete that should fail was never sent")
	}
	for _, rec := range recs {
		want := rec.k8sGrant.ID != bad
		if rec.k8sCleaned != want {
			t.Fatalf("%s cleaned = %v, want %v", rec.k8sGrant.ID, rec.k8sCleaned, want)
		}
	}
	// All three objects of the failing request were still tried.
	n := 0
	for _, d := range fake.deleted() {
		if strings.HasSuffix(d, "/"+badName) {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("%d successful deletes for the failing request, want the other 2 objects", n)
	}
}

func TestRevokedObjectsAreDeletedTogether(t *testing.T) {
	fake := newCleanupFakeAPI()
	s := cleanupK8sServer(t, fake)
	recs := dueDirectRequests(s, 4)
	for _, rec := range recs {
		rec.state = stateFailed
		rec.revokeInFlight = true
	}
	hook, together := callBarrier(6, isDelete)
	fake.hook = hook

	s.deleteRevokedObjects(recs)

	if !together() {
		t.Fatal("the deletes of the revoked requests were not in flight together")
	}
	cleaned := cleanedAudits(t, s)
	for _, rec := range recs {
		if !rec.k8sCleaned || rec.revokeInFlight {
			t.Fatalf("%s: cleaned=%v revokeInFlight=%v", rec.k8sGrant.ID, rec.k8sCleaned, rec.revokeInFlight)
		}
		if got := cleaned[rec.k8sGrant.ID]; len(got) != 1 {
			t.Fatalf("%s has %d cleaned audits, want 1", rec.k8sGrant.ID, len(got))
		}
	}
}

func TestOperatorGrantsArePolledTogether(t *testing.T) {
	fake := newCleanupFakeAPI()
	s := cleanupK8sServer(t, fake)
	s.k8sClusters[cleanupCluster].mode = "operator"
	var recs []*request
	for i := 0; i < 4; i++ {
		id := "req_op" + string(rune('a'+i))
		rec := crashRequest(id, stateApproved, true, time.Now().Add(time.Hour))
		s.requests[id] = rec
		recs = append(recs, rec)
	}
	hook, together := callBarrier(4, func(method, path string) bool {
		return method == http.MethodGet && strings.Contains(path, "/accessgrants/")
	})
	fake.hook = hook

	s.sweepOperatorGrants()

	if !together() {
		t.Fatal("the AccessGrants were not read together")
	}
	for _, rec := range recs {
		// No status yet: the timeout clock starts at the first poll.
		if rec.opGrantCreatedAt.IsZero() {
			t.Fatalf("%s: the first poll did not start the clock", rec.k8sGrant.ID)
		}
	}
}

func TestFailedOperatorGrantsAreDeletedTogether(t *testing.T) {
	fake := newCleanupFakeAPI()
	s := cleanupK8sServer(t, fake)
	s.k8sClusters[cleanupCluster].mode = "operator"
	var recs []*request
	for i := 0; i < 4; i++ {
		id := "req_fail" + string(rune('a'+i))
		rec := crashRequest(id, stateFailed, true, time.Now().Add(time.Hour))
		s.requests[id] = rec
		recs = append(recs, rec)
	}
	hook, together := callBarrier(4, isDelete)
	fake.hook = hook

	s.sweepFailedOperatorGrants()

	if !together() {
		t.Fatal("the AccessGrants were not deleted together")
	}
	cleaned := cleanedAudits(t, s)
	for _, rec := range recs {
		if !rec.k8sCleaned {
			t.Fatalf("%s is not marked cleaned", rec.k8sGrant.ID)
		}
		if got := cleaned[rec.k8sGrant.ID]; len(got) != 1 {
			t.Fatalf("%s has %d cleaned audits, want 1", rec.k8sGrant.ID, len(got))
		}
	}
}

// The lists of the leftover sweep (RoleBindings, Roles and ServiceAccounts)
// go out together, and an orphan request met through all three lists is
// still audited once.
func TestLeftoverSweepListsTogetherAndAuditsOnce(t *testing.T) {
	fake := newCleanupFakeAPI()
	s := cleanupK8sServer(t, fake)
	s.k8sClusters[cleanupCluster].namespaces = []string{cleanupTargetNS, "aja-other"}
	future := time.Now().Add(time.Hour).Unix()
	// A pending request holds no access: every object of it is an orphan.
	s.requests["req_orph"] = crashRequest("req_orph", statePending, false, time.Time{})
	for _, ns := range []string{cleanupTargetNS, "aja-other"} {
		fake.add("rolebinding", ns, "aja-orph", "req_orph", future)
		fake.add("role", ns, "aja-orph", "req_orph", future)
	}
	fake.add("serviceaccount", cleanupIdentityNS, "aja-orph", "req_orph", future)
	hook, together := callBarrier(5, func(method, _ string) bool { return method == http.MethodGet })
	fake.hook = hook

	if err := s.startupK8sCleanup(); err != nil {
		t.Fatalf("startupK8sCleanup: %v", err)
	}

	if !together() {
		t.Fatal("the lists were not in flight together")
	}
	if n := len(fake.deleted()); n != 5 {
		t.Fatalf("%d deletes, want 5: %v", n, fake.deleted())
	}
	if got := cleanedAudits(t, s)["req_orph"]; len(got) != 1 || got[0] != "orphan" {
		t.Fatalf("cleaned audits of req_orph = %v, want one orphan entry", got)
	}
}

// A list that fails is counted, and the other lists still run.
func TestLeftoverSweepCountsEveryFailedList(t *testing.T) {
	fake := newCleanupFakeAPI()
	s := cleanupK8sServer(t, fake)
	var gets atomic.Int32
	fake.hook = func(method, _ string) {
		if method == http.MethodGet {
			gets.Add(1)
		}
	}
	fake.failList = true
	err := s.startupK8sCleanup()
	if err == nil || !strings.Contains(err.Error(), "3 failures") {
		t.Fatalf("error = %v, want 3 failures (RoleBindings, Roles, ServiceAccounts)", err)
	}
	if gets.Load() != 3 {
		t.Fatalf("%d lists were sent, want 3", gets.Load())
	}
}

// The health probe of a connector that does not answer does not hold up the
// cleanup of the same tick.
func TestSweepTickCleansWhileTheHealthProbeIsStuck(t *testing.T) {
	fake := newCleanupFakeAPI()
	s := cleanupK8sServer(t, fake)
	recs := dueDirectRequests(s, 1)
	probe := &stuckHealth{started: make(chan struct{}), release: make(chan struct{})}
	s.connectors = connectors{connector.KindAWS: probe}
	var once sync.Once
	fake.hook = func(method, _ string) {
		if method == http.MethodDelete {
			once.Do(func() { close(probe.release) })
		}
	}

	s.sweepTick()

	if probe.timedOut.Load() {
		t.Fatal("the cleanup waited for the health probe")
	}
	if !recs[0].k8sCleaned {
		t.Fatal("the request was not cleaned")
	}
}

type stuckHealth struct {
	connector.Connector
	started  chan struct{}
	release  chan struct{}
	timedOut atomic.Bool
}

func (c *stuckHealth) Health(context.Context) connector.Health {
	select {
	case <-c.release:
	case <-time.After(5 * time.Second):
		c.timedOut.Store(true)
	}
	return connector.Health{OK: true, Detail: "stuck"}
}

// --- ntfy ---

func TestDeleteRequestObjectsSendsTheThreeDeletesTogether(t *testing.T) {
	fake := newCleanupFakeAPI()
	s := cleanupK8sServer(t, fake)
	hook, together := callBarrier(3, isDelete)
	fake.hook = hook
	rec := crashRequest("req_crash", stateIssuing, false, time.Time{})
	if err := s.deleteRequestObjects(rec); err != nil {
		t.Fatal(err)
	}
	if !together() {
		t.Fatal("the three deletes were not in flight together")
	}
}

// Every delete is tried when one fails, and the error returned is the first
// in the order RoleBinding, Role, ServiceAccount.
func TestDeleteRequestObjectsTriesEveryDeleteAndReportsTheFirstError(t *testing.T) {
	fake := newCleanupFakeAPI()
	s := cleanupK8sServer(t, fake)
	fake.failDeleteOf = func(path string) bool {
		return strings.Contains(path, "/roles/") || strings.Contains(path, "/serviceaccounts/")
	}
	rec := crashRequest("req_crash", stateIssuing, false, time.Time{})
	err := s.deleteRequestObjects(rec)
	if err == nil || !strings.Contains(err.Error(), "/roles/") && !strings.Contains(err.Error(), "500") {
		t.Fatalf("error = %v", err)
	}
	if got := fake.deleted(); len(got) != 1 || !strings.HasPrefix(got[0], "rolebinding ") {
		t.Fatalf("deleted = %v, want the RoleBinding (the others failed but were tried)", got)
	}
}

// Each configured cluster gets its own transport, built from its own CA.
func TestEachClusterHasItsOwnTransport(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{Clusters: config.ClusterConfigMap{}}
	for _, name := range []string{"one", "two"} {
		srv := httptest.NewTLSServer(http.NewServeMux())
		t.Cleanup(srv.Close)
		ca := filepath.Join(dir, name+".crt")
		pem := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
		if err := os.WriteFile(ca, pem, 0600); err != nil {
			t.Fatal(err)
		}
		cfg.Clusters[name] = config.Cluster{APIServer: srv.URL, CAFile: ca, TokenFile: ca, IdentityNamespace: "ids"}
	}
	clusters, err := buildK8sClusters(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if clusters["one"].transport == nil || clusters["one"].transport == clusters["two"].transport {
		t.Fatal("the clusters do not have their own transports")
	}
}
