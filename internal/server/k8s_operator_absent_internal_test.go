package server

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

const (
	rbacMissingRole = `accessgrants.aja.dev is forbidden: User "system:serviceaccount:aja-system:aja-server" cannot list resource "accessgrants" in API group "aja.dev" at the cluster scope: RBAC: clusterrole.rbac.authorization.k8s.io "aja-operator-client" not found`
	crdMissing      = "the server could not find the requested resource"
)

// sweepLog runs the startup sweep of an operator-mode cluster whose list of
// AccessGrants answers status and message, and returns the log text.
func sweepLog(t *testing.T, status int, message string, times int) (string, error) {
	t.Helper()
	fake := newCleanupFakeAPI()
	fake.listStatus, fake.listMessage = status, message
	s := cleanupK8sServer(t, fake)
	s.k8sClusters[cleanupCluster].mode = "operator"
	var buf bytes.Buffer
	s.log.Store(slog.New(slog.NewTextHandler(&buf, nil)))
	var err error
	for i := 0; i < times; i++ {
		err = s.startupK8sCleanup()
	}
	return buf.String(), err
}

// A cluster in operator mode whose operator is missing is a misconfiguration:
// one ERROR line that names the cluster, says what is missing and what to do. The
// sweep does not count it a second time as a vague failure.
func TestStartupCleanupWithoutOperatorIsOneClearError(t *testing.T) {
	for name, tc := range map[string]struct {
		status  int
		message string
		why     string
	}{
		"clusterrole of the chart not made yet": {403, rbacMissingRole, "ClusterRole of aja-operator for aja was not found"},
		"CRD not installed":                     {404, crdMissing, "AccessGrant resource definition was not found"},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := sweepLog(t, tc.status, tc.message, 1)
			if err != nil {
				t.Fatalf("startupK8sCleanup: %v (the clear error is the only report)", err)
			}
			if strings.Count(out, "level=ERROR") != 1 {
				t.Fatalf("want exactly one ERROR line:\n%s", out)
			}
			for _, want := range []string{
				`cluster \"` + cleanupCluster + `\" is set to operator mode, but aja-operator is not installed there`,
				tc.why, "Install the operator or change the mode of the target.",
			} {
				if !strings.Contains(out, want) {
					t.Errorf("the error lacks %q:\n%s", want, out)
				}
			}
			if strings.Contains(out, "startup cleanup failed") {
				t.Errorf("a second, vague error:\n%s", out)
			}
		})
	}
}

// The sweep runs every 30 seconds: the error is logged once, not each time, and
// once more when the operator was there in between and went away.
func TestOperatorMissingIsLoggedOncePerStateChange(t *testing.T) {
	fake := newCleanupFakeAPI()
	fake.listStatus, fake.listMessage = 403, rbacMissingRole
	s := cleanupK8sServer(t, fake)
	s.k8sClusters[cleanupCluster].mode = "operator"
	var buf bytes.Buffer
	s.log.Store(slog.New(slog.NewTextHandler(&buf, nil)))
	for i := 0; i < 3; i++ {
		if err := s.startupK8sCleanup(); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(buf.String(), "is not installed there"); n != 1 {
		t.Fatalf("logged %d times, want 1:\n%s", n, buf.String())
	}
	// The operator is installed: the list works and the state is cleared.
	fake.mu.Lock()
	fake.listStatus = 0
	fake.mu.Unlock()
	if err := s.startupK8sCleanup(); err != nil {
		t.Fatal(err)
	}
	// It goes away again: the error is logged again.
	fake.mu.Lock()
	fake.listStatus, fake.listMessage = 403, rbacMissingRole
	fake.mu.Unlock()
	if err := s.startupK8sCleanup(); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(buf.String(), "is not installed there"); n != 2 {
		t.Fatalf("logged %d times, want 2:\n%s", n, buf.String())
	}
}

// While aja-operator is being installed, the API server answers 429 for a few
// seconds: a warning, not an error, because the next sweep tries again.
func TestStartupCleanupWhileTheCRDIsInstalledIsAWarning(t *testing.T) {
	out, err := sweepLog(t, 429, "storage is (re)initializing", 1)
	if err != nil {
		t.Fatalf("startupK8sCleanup: %v", err)
	}
	if strings.Contains(out, "level=ERROR") || strings.Count(out, "level=WARN") != 1 {
		t.Fatalf("want one WARN line and no ERROR line:\n%s", out)
	}
}

// Anything else stays an error: a 403 that is not a missing role, a 404 from a
// wrong address (no Status object), a 429 for too many requests, a 500.
func TestStartupCleanupRealErrorsStayErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		status  int
		message string
	}{
		"forbidden for another reason": {403, `accessgrants.aja.dev is forbidden: User "x" cannot list resource "accessgrants"`},
		"404 with no Status message":   {404, ""},
		"too many requests":            {429, "too many requests, please try again later"},
		"server error":                 {500, "boom"},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := sweepLog(t, tc.status, tc.message, 1)
			if err == nil {
				t.Fatal("startupK8sCleanup returned no error")
			}
			if !strings.Contains(out, "level=ERROR") || !strings.Contains(out, "k8s startup cleanup failed") {
				t.Fatalf("want an ERROR line:\n%s", out)
			}
		})
	}
}
