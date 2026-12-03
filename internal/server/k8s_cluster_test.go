package server_test

import (
	"encoding/json"
	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/server"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Security regression: the state file must carry the cluster of every Kubernetes request so that
// after a broker restart the periodic cleanup still resolves the cluster and
// deletes the ServiceAccount, Role and RoleBinding. A record without the
// field from an older state file must still be cleaned when exactly one
// cluster is configured; with several clusters it is kept for manual
// cleanup and a loud log is written.

// k8sGrantForStateFile is the canonical K8s grant document of a direct-mode
// request (version "aja-poc/k8s/2").
func k8sGrantForStateFile(t *testing.T, id, cluster string, created int64) string {
	t.Helper()
	name := objName(id)
	return `{"version":"aja-poc/k8s/2","id":"` + id + `","agent":"assistant","cluster":"` + cluster + `","api_server":"https://192.0.2.1:6443","namespace":"` +
		k8sTargetNS + `","service_account":"` + k8sIdentityNS + `/` + name + `","rbac_rules":[{"api_group":"","resource":"pods","verbs":["delete"],"names":["web-7d9f"]}],"ttl_seconds":600,"reason":"delete one pod","created_at":` +
		fmtInt(created) + `,"approval_expires_at":` + fmtInt(created+600) + `,"policy_version":1,"rules":["lab-pods"]}`
}

// stateFileK8sRecord is one request in a state file: the K8s grant document
// and (cluster=="" when set to nil) the cluster field, as older state files
// wrote it (without the field).
func stateFileK8sRecord(id string, grantDoc, cluster string, hasCluster bool, validBefore string) map[string]any {
	rec := map[string]any{
		"grant_json":       []byte(grantDoc),
		"agent_public_key": "k8s",
		"agent_name":       "assistant",
		"state":            "approved",
		"cleaned":          false,
		"decided_by":       "gracie",
		"decided_at":       time.Now().Unix(),
		"approvals": []map[string]any{
			{"person": "gracie", "passkey": "k8s-cred-1_-", "at": time.Now().Unix()},
		},
	}
	if hasCluster {
		rec["cluster"] = cluster
	}
	if validBefore != "" {
		rec["valid_before"] = validBefore
	}
	return rec
}

// restartK8sServer re-loads the config from the env's dir and builds a
// second server over the same state file (the restart path of main.go).
func restartK8sServer(t *testing.T, env *k8sTestEnv) (*server.Server, http.Handler) {
	t.Helper()
	cfgPath := filepath.Join(env.dir, "poc.json")
	c, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := server.New(c)
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	return s2, s2.Routes()
}

// TestK8sStateFilePersistsCluster: the state file of an approved K8s request
// carries the cluster field.
func TestK8sStateFilePersistsCluster(t *testing.T) {
	env := setupK8sServer(t)
	code, out := env.k8sRequest(t, k8sBody(nil), env.token)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)
	if acode, aout := env.approveK8s(t, id); acode != 200 {
		t.Fatalf("approve: %d %v", acode, aout)
	}

	var doc map[string]any
	if err := json.Unmarshal(stateFileRaw(t, env), &doc); err != nil {
		t.Fatal(err)
	}
	reqs := doc["requests"].(map[string]any)
	sr := reqs[id].(map[string]any)
	if got := sr["cluster"]; got != k8sCluster {
		t.Fatalf("state file cluster = %v, want %q", got, k8sCluster)
	}
}

// TestK8sClusterBindingSurvivesRestart: a K8s request approved before a
// restart is still cleaned after the restart, once its valid_before has
// passed (the cluster binding survives the state round trip).
func TestK8sClusterBindingSurvivesRestart(t *testing.T) {
	env := setupK8sServer(t)
	code, out := env.k8sRequest(t, k8sBody(map[string]any{"ttl_seconds": 600}), env.token)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)
	base := time.Now()
	env.fake.tokenResp = tokenBody("RESTART-ME", base.Add(600*time.Second))
	if acode, aout := env.approveK8s(t, id); acode != 200 {
		t.Fatalf("approve: %d %v", acode, aout)
	}

	// Restart on the same state file before the TTL has passed.
	s2, _ := restartK8sServer(t, env)
	defer s2.Stop()

	s2.SetNow(func() time.Time { return base.Add(601 * time.Second) })
	s2.SetK8sCleanupInterval(10 * time.Millisecond)
	s2.StartK8sCleanup()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if raw := auditRaw(t, env); strings.Contains(raw, "cleaned") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if raw := auditRaw(t, env); !strings.Contains(raw, "cleaned") {
		t.Fatalf("no cleaned audit event after restart; audit: %s", raw)
	}

	deletes := []string{}
	for _, c := range env.fake.callList() {
		if strings.HasPrefix(c, "DELETE ") {
			deletes = append(deletes, c)
		}
	}
	name := objName(id)
	want := []string{
		"DELETE /apis/rbac.authorization.k8s.io/v1/namespaces/" + k8sTargetNS + "/rolebindings/" + name,
		"DELETE /apis/rbac.authorization.k8s.io/v1/namespaces/" + k8sTargetNS + "/roles/" + name,
		"DELETE /api/v1/namespaces/" + k8sIdentityNS + "/serviceaccounts/" + name,
	}
	if len(deletes) != len(want) {
		t.Fatalf("deletes after restart = %v, want %v", deletes, want)
	}
}

// TestK8sRestoreWithoutClusterSingleCluster: a K8s record from an older
// state file without the cluster field is still cleaned (the single
// configured cluster is used).
func TestK8sRestoreWithoutClusterSingleCluster(t *testing.T) {
	env := setupK8sServer(t)
	id := "req_fix4old"
	base := time.Now()
	vb := base.Add(600 * time.Second).UTC().Format(time.RFC3339)

	doc := map[string]any{
		"requests": map[string]any{
			id: stateFileK8sRecord(id, k8sGrantForStateFile(t, id, k8sCluster, base.Unix()), "", false, vb),
		},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeStateKeepingAgents(t, env.srv.StateFile(), raw); err != nil {
		t.Fatal(err)
	}

	s2, _ := restartK8sServer(t, env)
	defer s2.Stop()

	s2.SetNow(func() time.Time { return base.Add(601 * time.Second) })
	s2.SetK8sCleanupInterval(10 * time.Millisecond)
	s2.StartK8sCleanup()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if raw := auditRaw(t, env); strings.Contains(raw, "cleaned") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if raw := auditRaw(t, env); !strings.Contains(raw, "cleaned") {
		t.Fatalf("request without a stored cluster was not cleaned; audit: %s", raw)
	}

	deletes := []string{}
	for _, c := range env.fake.callList() {
		if strings.HasPrefix(c, "DELETE ") {
			deletes = append(deletes, c)
		}
	}
	name := objName(id)
	want := []string{
		"DELETE /apis/rbac.authorization.k8s.io/v1/namespaces/" + k8sTargetNS + "/rolebindings/" + name,
		"DELETE /apis/rbac.authorization.k8s.io/v1/namespaces/" + k8sTargetNS + "/roles/" + name,
		"DELETE /api/v1/namespaces/" + k8sIdentityNS + "/serviceaccounts/" + name,
	}
	if len(deletes) != len(want) {
		t.Fatalf("deletes = %v, want %v", deletes, want)
	}
}

// TestK8sRestoreWithoutClusterMultipleClusters: a K8s record from an older
// state file without the cluster field, with more than one configured
// cluster, is kept for manual cleanup and a loud log is written.
func TestK8sRestoreWithoutClusterMultipleClusters(t *testing.T) {
	dir := t.TempDir()
	env := setupK8sServerInDir(t, dir, "stale")

	id := "req_fix4multi"
	base := time.Now()
	vb := base.Add(600 * time.Second).UTC().Format(time.RFC3339)

	doc := map[string]any{
		"requests": map[string]any{
			id: stateFileK8sRecord(id, k8sGrantForStateFile(t, id, "stale", base.Unix()), "", false, vb),
		},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeStateKeepingAgents(t, env.srv.StateFile(), raw); err != nil {
		t.Fatal(err)
	}

	s2, _ := restartK8sServer(t, env)
	defer s2.Stop()
	lg, sink := server.NewLogSink()
	s2.SetLogger(lg)

	s2.SetNow(func() time.Time { return base.Add(601 * time.Second) })
	s2.SetK8sCleanupInterval(10 * time.Millisecond)
	s2.StartK8sCleanup()
	// Nothing is ever cleaned here, so there is no "cleaned" to wait for:
	// wait until a sweep has reached the request (its loud "keeping the
	// request" log names the id), then let ten more sweeps (10 ms apart) run
	// so a late cleanup would show.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if raw := auditRaw(t, env); strings.Contains(raw, "cleaned") {
			break
		}
		if strings.Contains(strings.Join(sink.Lines(), "\n"), id) {
			time.Sleep(100 * time.Millisecond)
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Not cleaned: it must be kept for manual cleanup.
	if raw := auditRaw(t, env); strings.Contains(raw, "cleaned") {
		t.Fatalf("request without a stored cluster was cleaned although %d clusters are configured; audit: %s", 2, raw)
	}
	logs := sink.Lines()
	found := false
	for _, l := range logs {
		if strings.Contains(l, id) {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("no loud cleanup log for %s; logs: %v", id, logs)
	}
}
