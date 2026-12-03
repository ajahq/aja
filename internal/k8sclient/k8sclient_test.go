// Tests for the K8s client side:
// rule-syntax parsing and the kubeconfig writer (contents and modes).

package k8sclient

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestParseRule(t *testing.T) {
	cases := []struct {
		in   string
		want Rule
		ok   bool
	}{
		{`pods:delete:web-7d9f`, Rule{Resource: "pods", Verbs: []string{"delete"}, Names: []string{"web-7d9f"}}, true},
		{`pods:delete`, Rule{Resource: "pods", Verbs: []string{"delete"}, Names: []string{}}, true},
		{`pods:get,list,watch`, Rule{Resource: "pods", Verbs: []string{"get", "list", "watch"}, Names: []string{}}, true},
		{`pods:patch,update:a-1,b-2`, Rule{Resource: "pods", Verbs: []string{"patch", "update"}, Names: []string{"a-1", "b-2"}}, true},
		{`deployments.apps:get:web-7d9f,web-8e10`, Rule{Resource: "deployments.apps", Verbs: []string{"get"}, Names: []string{"web-7d9f", "web-8e10"}}, true},
		// Missing verbs.
		{`pods`, Rule{}, false},
		// Missing resource.
		{`:delete`, Rule{}, false},
		// Empty verb entry.
		{`pods:delete,,get`, Rule{}, false},
		// Duplicate verb.
		{`pods:get,get`, Rule{}, false},
		// Too many verbs.
		{`pods:get,list,watch,patch,delete,update`, Rule{}, false},
		// Empty name entry.
		{`pods:delete:web-7d9f,`, Rule{}, false},
		// Duplicate name.
		{`pods:delete:web-7d9f,web-7d9f`, Rule{}, false},
		// Too many names.
		{`pods:delete:a,b,c,d,e,f`, Rule{}, false},
		// Empty name string after the colon.
		{`pods:delete:`, Rule{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			got, err := ParseRule(tc.in)
			if tc.ok {
				if err != nil {
					t.Fatalf("ParseRule(%q) error: %v", tc.in, err)
				}
				if got.Resource != tc.want.Resource {
					t.Fatalf("ParseRule(%q) resource = %q, want %q", tc.in, got.Resource, tc.want.Resource)
				}
				if !equalStrings(got.Verbs, tc.want.Verbs) {
					t.Fatalf("ParseRule(%q) verbs = %v, want %v", tc.in, got.Verbs, tc.want.Verbs)
				}
				if !equalStrings(got.Names, tc.want.Names) {
					t.Fatalf("ParseRule(%q) names = %v, want %v", tc.in, got.Names, tc.want.Names)
				}
			} else {
				if err == nil {
					t.Fatalf("ParseRule(%q): want error, got %+v", tc.in, got)
				}
			}
		})
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestParseRules(t *testing.T) {
	rules, err := ParseRules([]string{`pods:delete:web-7d9f`, `deployments.apps:get,list`})
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 2 {
		t.Fatalf("len = %d, want 2", len(rules))
	}
	if rules[0].Resource != "pods" || len(rules[1].Names) != 0 {
		t.Fatalf("rules = %+v", rules)
	}
	if _, err := ParseRules([]string{`pods:delete:web-7d9f`, `pods`}); err == nil {
		t.Fatal("want error on bad rule in list")
	}
}

// TestKubeconfigContentsAndModes checks the document written: cluster CA
// base64-encoded, token as user.token, the namespace, and dir 0700 / file
// 0600.
func TestKubeconfigContentsAndModes(t *testing.T) {
	root := t.TempDir()
	const (
		apiServer = "https://192.0.2.160:6443"
		caPEM     = "-----BEGIN CERTIFICATE-----\nMIIBfake\n-----END CERTIFICATE-----\n"
		ns        = "aja-lab"
		tok       = "bearer-secret-token"
		id        = "req_abcd"
	)
	apis, ca, nss, tokS := apiServer, caPEM, ns, tok
	cluster := "prod"
	st := &Status{
		ID:        id,
		State:     "approved",
		Cluster:   &cluster,
		APIServer: &apis,
		CA:        &ca,
		Namespace: &nss,
		Token:     &tokS,
	}
	path, err := WriteKubeconfig(root, id, st)
	if err != nil {
		t.Fatal(err)
	}
	if path != filepath.Join(root, id, "kubeconfig") {
		t.Fatalf("path = %q", path)
	}

	// Directory mode 0700.
	ide, err := os.Stat(filepath.Join(root, id))
	if err != nil {
		t.Fatal(err)
	}
	if m := ide.Mode().Perm(); m != 0700 {
		t.Fatalf("dir mode = %o, want 0700", m)
	}
	// File mode 0600.
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if m := fi.Mode().Perm(); m != 0600 {
		t.Fatalf("file mode = %o, want 0600", m)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		APIVersion     string `json:"apiVersion"`
		Kind           string `json:"kind"`
		CurrentContext string `json:"current-context"`
		Clusters       []struct {
			Name    string `json:"name"`
			Cluster struct {
				Server                   string `json:"server"`
				CertificateAuthorityData string `json:"certificate-authority-data"`
			} `json:"cluster"`
		} `json:"clusters"`
		Contexts []struct {
			Name    string `json:"name"`
			Context struct {
				Cluster   string `json:"cluster"`
				User      string `json:"user"`
				Namespace string `json:"namespace"`
			} `json:"context"`
		} `json:"contexts"`
		Users []struct {
			Name string `json:"name"`
			User struct {
				Token string `json:"token"`
			} `json:"user"`
		} `json:"users"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.APIVersion != "v1" || doc.Kind != "Config" {
		t.Fatalf("apiVersion/Kind = %q/%q", doc.APIVersion, doc.Kind)
	}
	if doc.CurrentContext != "cluster:prod" {
		t.Fatalf("current-context = %q", doc.CurrentContext)
	}
	if len(doc.Clusters) != 1 || doc.Clusters[0].Name != "cluster:prod" {
		t.Fatalf("clusters = %+v", doc.Clusters)
	}
	if doc.Clusters[0].Cluster.Server != apiServer {
		t.Fatalf("cluster server = %q", doc.Clusters[0].Cluster.Server)
	}
	gotCA, err := base64.StdEncoding.DecodeString(doc.Clusters[0].Cluster.CertificateAuthorityData)
	if err != nil {
		t.Fatalf("CA data not base64: %v", err)
	}
	if string(gotCA) != caPEM {
		t.Fatalf("CA = %q, want %q", gotCA, caPEM)
	}
	if len(doc.Contexts) != 1 || doc.Contexts[0].Context.Namespace != ns || doc.Contexts[0].Context.Cluster != "cluster:prod" || doc.Contexts[0].Context.User != "cluster:prod" {
		t.Fatalf("contexts = %+v", doc.Contexts)
	}
	if len(doc.Users) != 1 || doc.Users[0].User.Token != tok {
		t.Fatalf("users = %+v", doc.Users)
	}
}

// TestWriteKubeconfigNotApproved: writing for a non-approved request fails
// and writes nothing.
func TestWriteKubeconfigNotApproved(t *testing.T) {
	root := t.TempDir()
	apis, ca, nss, tokS := "https://x", "ca", "aja-lab", "tok"
	cluster := "prod"
	st := &Status{
		ID: "req_x", State: "denied",
		Cluster:   &cluster,
		APIServer: &apis, CA: &ca, Namespace: &nss, Token: &tokS,
	}
	if _, err := WriteKubeconfig(root, "req_x", st); err == nil {
		t.Fatal("want error for denied request")
	}
	if _, err := os.Stat(filepath.Join(root, "req_x", "kubeconfig")); !os.IsNotExist(err) {
		t.Fatalf("file must not exist, stat err = %v", err)
	}
}

// TestBuildKubeconfigMissingFields: the builder fails when any of the
// status fields is missing.
func TestBuildKubeconfigMissingFields(t *testing.T) {
	apis, ca, nss, tokS := "https://x", "ca", "aja-lab", "tok"
	full := &Status{State: "approved", APIServer: &apis, CA: &ca, Namespace: &nss, Token: &tokS}
	if _, err := BuildKubeconfig(full, "prod"); err != nil {
		t.Fatal(err)
	}
	for name, zero := range map[string]func(*Status){
		"api_server": func(s *Status) { s.APIServer = nil },
		"ca":         func(s *Status) { s.CA = nil },
		"namespace":  func(s *Status) { s.Namespace = nil },
		"token":      func(s *Status) { s.Token = nil },
	} {
		st := *full
		zero(&st)
		if _, err := BuildKubeconfig(&st, "prod"); err == nil {
			t.Fatalf("BuildKubeconfig with nil %s: want error", name)
		}
	}
}

// TestBuildKubeconfigExactPaths asserts the exact JSON paths kubectl reads:
// current-context, contexts[0].name, contexts[0].context.{cluster,user,
// namespace}, clusters[0].cluster.{server,certificate-authority-data},
// users[0].user.token, and that the references agree.
func TestBuildKubeconfigExactPaths(t *testing.T) {
	apis, ca, nss, tokS := "https://10.0.0.1:6443", "ca-pem", "aja-lab", "tok"
	cluster := "prod"
	st := &Status{
		ID:        "req_ABC",
		State:     "approved",
		Cluster:   &cluster,
		APIServer: &apis,
		CA:        &ca,
		Namespace: &nss,
		Token:     &tokS,
	}
	kc, err := BuildKubeconfig(st, "prod")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(kc)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}

	get := func(parts ...string) (any, bool) {
		var cur any = doc
		for _, p := range parts {
			switch c := cur.(type) {
			case map[string]any:
				v, ok := c[p]
				if !ok {
					return nil, false
				}
				cur = v
			case []any:
				idx, err := strconv.Atoi(p)
				if err != nil || idx < 0 || idx >= len(c) {
					return nil, false
				}
				cur = c[idx]
			default:
				return nil, false
			}
		}
		return cur, true
	}

	if v, ok := get("current-context"); !ok || v != "cluster:prod" {
		t.Fatalf("current-context = %v, want cluster:prod", v)
	}
	if v, ok := get("contexts", "0", "name"); !ok || v != "cluster:prod" {
		t.Fatalf("contexts[0].name = %v, want cluster:prod", v)
	}
	ctxCluster, ok1 := get("contexts", "0", "context", "cluster")
	ctxUser, ok2 := get("contexts", "0", "context", "user")
	ctxNS, ok3 := get("contexts", "0", "context", "namespace")
	if !ok1 || !ok2 || !ok3 {
		t.Fatalf("missing context fields: %s", raw)
	}
	if ctxCluster != "cluster:prod" {
		t.Fatalf("contexts[0].context.cluster = %v", ctxCluster)
	}
	if ctxUser != "cluster:prod" {
		t.Fatalf("contexts[0].context.user = %v", ctxUser)
	}
	if ctxNS != "aja-lab" {
		t.Fatalf("contexts[0].context.namespace = %v, want aja-lab", ctxNS)
	}

	server, ok1 := get("clusters", "0", "cluster", "server")
	caData, ok2 := get("clusters", "0", "cluster", "certificate-authority-data")
	if !ok1 || !ok2 {
		t.Fatalf("missing cluster fields: %s", raw)
	}
	if server != "https://10.0.0.1:6443" {
		t.Fatalf("clusters[0].cluster.server = %v", server)
	}
	gotCA, err := base64.StdEncoding.DecodeString(caData.(string))
	if err != nil || string(gotCA) != "ca-pem" {
		t.Fatalf("certificate-authority-data = %q, want ca-pem", caData)
	}

	token, ok := get("users", "0", "user", "token")
	if !ok || token != "tok" {
		t.Fatalf("users[0].user.token = %v, want tok", token)
	}

	// Consistency: current-context, contexts[0].context.cluster and
	// clusters[0].name agree; contexts[0].context.user equals users[0].name.
	if v, _ := get("clusters", "0", "name"); v != ctxCluster {
		t.Fatalf("clusters[0].name = %v, contexts[0].context.cluster = %v", v, ctxCluster)
	}
	if v, _ := get("current-context"); v != ctxCluster {
		t.Fatalf("current-context = %v, contexts[0].context.cluster = %v", v, ctxCluster)
	}
	if v, _ := get("users", "0", "name"); v != ctxUser {
		t.Fatalf("users[0].name = %v, contexts[0].context.user = %v", v, ctxUser)
	}
}
