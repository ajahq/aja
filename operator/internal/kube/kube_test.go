package kube

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCreateTokenBody: the request body must carry only apiVersion, kind and spec. A real API
// server rejects an empty status.expirationTimestamp with 400, which broke the first e2e run.
func TestCreateTokenBody(t *testing.T) {
	var got map[string]any
	c := newTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, &got); err != nil {
			t.Errorf("body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":600},"status":{"token":"tok","expirationTimestamp":"2030-01-01T00:00:00Z"}}`)
	}))
	st, err := c.CreateToken(context.Background(), "aja-identities", "aja-x", 600)
	if err != nil {
		t.Fatal(err)
	}
	if st.Token != "tok" {
		t.Fatalf("token %q", st.Token)
	}
	if _, ok := got["status"]; ok {
		t.Fatalf("request body has a status field: %v", got)
	}
	spec, _ := got["spec"].(map[string]any)
	if spec["expirationSeconds"] != float64(600) || len(got) != 3 {
		t.Fatalf("unexpected body %v", got)
	}
}

// TestMain sets POD_NAMESPACE for the package's tests: the operator needs its
// own namespace to find the issued-grant record, and kube.InCluster refuses
// to start without it.
func TestMain(m *testing.M) {
	if err := os.Setenv("POD_NAMESPACE", "aja-operator"); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

// TestGetConfigMapRequest: GET on the namespaced ConfigMap path.
func TestGetConfigMapRequest(t *testing.T) {
	var gotMethod, gotPath string
	c := newTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"aja-operator-issued","namespace":"aja-operator","resourceVersion":"42"},"data":{"req_abc":"1700001000"}}`)
	}))
	cm, err := c.GetConfigMap(context.Background(), "aja-operator", "aja-operator-issued")
	if err != nil {
		t.Fatal(err)
	}
	if gotMethod != http.MethodGet || gotPath != "/api/v1/namespaces/aja-operator/configmaps/aja-operator-issued" {
		t.Fatalf("request %s %s", gotMethod, gotPath)
	}
	if cm.Metadata.Name != "aja-operator-issued" || cm.Metadata.Namespace != "aja-operator" {
		t.Fatalf("metadata = %+v", cm.Metadata)
	}
	if cm.Metadata.ResourceVersion != "42" {
		t.Fatalf("resourceVersion = %q", cm.Metadata.ResourceVersion)
	}
	if cm.Data["req_abc"] != "1700001000" {
		t.Fatalf("data = %v", cm.Data)
	}
}

// TestGetConfigMapNotFound: a missing ConfigMap is a 404 the caller can see.
func TestGetConfigMapNotFound(t *testing.T) {
	c := newTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"kind":"Status","message":"configmaps \"aja-operator-issued\" not found"}`)
	}))
	_, err := c.GetConfigMap(context.Background(), "aja-operator", "aja-operator-issued")
	if err == nil {
		t.Fatal("expected an error for a missing ConfigMap")
	}
	if !IsNotFound(err) {
		t.Fatalf("error = %v, want a 404", err)
	}
}

// TestCreateConfigMapRequest: POST on the namespaced ConfigMap collection,
// and the object the API server created (with its resourceVersion) is written
// back into the caller's ConfigMap.
func TestCreateConfigMapRequest(t *testing.T) {
	var gotMethod, gotPath string
	var gotBody map[string]any
	c := newTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, &gotBody); err != nil {
			t.Errorf("body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"aja-operator-issued","namespace":"aja-operator","resourceVersion":"7"},"data":{}}`)
	}))
	cm := &ConfigMap{
		APIVersion: "v1",
		Kind:       "ConfigMap",
		Metadata:   ObjectMeta{Name: "aja-operator-issued", Namespace: "aja-operator"},
		Data:       map[string]string{},
	}
	if err := c.CreateConfigMap(context.Background(), cm); err != nil {
		t.Fatal(err)
	}
	if gotMethod != http.MethodPost || gotPath != "/api/v1/namespaces/aja-operator/configmaps" {
		t.Fatalf("request %s %s", gotMethod, gotPath)
	}
	if gotBody["apiVersion"] != "v1" || gotBody["kind"] != "ConfigMap" {
		t.Fatalf("body = %v", gotBody)
	}
	meta, _ := gotBody["metadata"].(map[string]any)
	if meta["name"] != "aja-operator-issued" || meta["namespace"] != "aja-operator" {
		t.Fatalf("body metadata = %v", meta)
	}
	if cm.Metadata.ResourceVersion != "7" {
		t.Fatalf("resourceVersion = %q, want the one the API server returned", cm.Metadata.ResourceVersion)
	}
}

// TestUpdateConfigMapRequest: PUT on the ConfigMap, with the
// resourceVersion sent in the body.
func TestUpdateConfigMapRequest(t *testing.T) {
	var gotMethod, gotPath string
	var gotBody map[string]any
	c := newTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, &gotBody); err != nil {
			t.Errorf("body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"aja-operator-issued","namespace":"aja-operator","resourceVersion":"8"},"data":{"req_abc":"1700001000"}}`)
	}))
	cm := &ConfigMap{
		APIVersion: "v1",
		Kind:       "ConfigMap",
		Metadata:   ObjectMeta{Name: "aja-operator-issued", Namespace: "aja-operator", ResourceVersion: "7"},
		Data:       map[string]string{"req_abc": "1700001000"},
	}
	if err := c.UpdateConfigMap(context.Background(), cm); err != nil {
		t.Fatal(err)
	}
	if gotMethod != http.MethodPut || gotPath != "/api/v1/namespaces/aja-operator/configmaps/aja-operator-issued" {
		t.Fatalf("request %s %s", gotMethod, gotPath)
	}
	meta, _ := gotBody["metadata"].(map[string]any)
	if meta["resourceVersion"] != "7" {
		t.Fatalf("body metadata = %v, want the resourceVersion", meta)
	}
	data, _ := gotBody["data"].(map[string]any)
	if data["req_abc"] != "1700001000" {
		t.Fatalf("body data = %v", data)
	}
}

// TestUpdateConfigMapConflict: a conflict (409) from the API server is an
// error the caller must see.
func TestUpdateConfigMapConflict(t *testing.T) {
	c := newTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"kind":"Status","message":"the object has been modified"}`)
	}))
	cm := &ConfigMap{
		Metadata: ObjectMeta{Name: "aja-operator-issued", Namespace: "aja-operator", ResourceVersion: "7"},
	}
	err := c.UpdateConfigMap(context.Background(), cm)
	if err == nil {
		t.Fatal("expected an error on a conflict")
	}
	var re *RequestError
	if !errors.As(err, &re) || re.Status != http.StatusConflict {
		t.Fatalf("error = %v, want a 409", err)
	}
}

// tokenFile writes a token file and returns its path.
func tokenFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("tok-1"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestPodNamespace: the operator's own namespace comes from POD_NAMESPACE and
// is required.
func TestPodNamespace(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "aja-operator")
	ns, err := PodNamespace()
	if err != nil {
		t.Fatal(err)
	}
	if ns != "aja-operator" {
		t.Fatalf("namespace = %q", ns)
	}
	t.Setenv("POD_NAMESPACE", "")
	if _, err := PodNamespace(); err == nil {
		t.Fatal("expected an error when POD_NAMESPACE is empty")
	}
}

// TestInClusterRequiresPodNamespace: the operator refuses to start without
// its own namespace.
func TestInClusterRequiresPodNamespace(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "127.0.0.1")
	t.Setenv("KUBERNETES_SERVICE_PORT", "6443")
	t.Setenv("POD_NAMESPACE", "")
	_, err := InCluster(t.TempDir())
	if err == nil {
		t.Fatal("expected an error when POD_NAMESPACE is empty")
	}
	if !strings.Contains(err.Error(), "POD_NAMESPACE") {
		t.Fatalf("error = %v, want it to name POD_NAMESPACE", err)
	}
}
