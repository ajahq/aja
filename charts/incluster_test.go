package charts

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Upgrade of an in-cluster 0.3 deployment: with rbac.k8sConnector enabled the
// pod token and the cluster CA are projected into the secrets directory;
// without it they are not.
func TestChart6InClusterSecretsProjectedOnlyWithK8sConnector(t *testing.T) {
	on, err := helmRender(t, []string{"templates/deployment.yaml"}, "rbac.k8sConnector.enabled=true", "rbac.k8sConnector.clusterRole=r")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"mountPath: /etc/aja-secrets/targets", "path: kube-token", "path: kube-ca.crt", "serviceAccountToken:", "name: kube-root-ca.crt"} {
		if !strings.Contains(on, want) {
			t.Errorf("enabled: deployment lacks %q", want)
		}
	}
	off, err := helmRender(t, []string{"templates/deployment.yaml"})
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"mountPath: /etc/aja-secrets/targets", "path: kube-token", "path: kube-ca.crt"} {
		if strings.Contains(off, bad) {
			t.Errorf("disabled: deployment has %q", bad)
		}
	}
}

// An upgrade with UNCHANGED 0.3 values must render: the keys that moved in 0.4
// (aws.accounts, config.hosts, config.clusters, config.agents, oidc subjects,
// the TTL limits) go into config.json, where the first start of 0.4 migrates
// them. After that aja ignores them with a warning.
func TestChart7ValuesOf03Render(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		if os.Getenv("AJA_REQUIRE_HELM") != "" {
			t.Fatal("helm binary not found and AJA_REQUIRE_HELM is set")
		}
		t.Skip("helm binary not found")
	}
	out, err := exec.Command(helm, "template", "t", "aja-server", "-f", "testdata/values-0.3.yaml", "--set", "networkPolicy.egress.allowAll=true", "--show-only", "templates/configmap.yaml").CombinedOutput()
	if err != nil {
		t.Fatalf("helm template with the values of 0.3: %v\n%s", err, out)
	}
	_, after, ok := strings.Cut(string(out), "config.json: |")
	if !ok {
		t.Fatalf("no config.json:\n%s", out)
	}
	for _, want := range []string{`"accounts"`, `"sandbox"`, `"hosts"`, `"clusters"`, `"token_file": "/var/run/secrets/kubernetes.io/serviceaccount/token"`, `"agents"`, `"subjects"`, `"k8s_max_ttl_seconds"`, `"ca_file": "/etc/kube-ca/ca.crt"`} {
		if !strings.Contains(after, want) {
			t.Errorf("config.json of the 0.3 values lacks %s", want)
		}
	}
}

// The in-cluster token and CA are projected under the targets directory, so
// the migration can name them without a copy.
func TestChart7InClusterFilesAreProjectedForThe03Values(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm binary not found")
	}
	out, err := exec.Command(helm, "template", "t", "aja-server", "-f", "testdata/values-0.3.yaml", "--set", "networkPolicy.egress.allowAll=true", "--show-only", "templates/deployment.yaml").CombinedOutput()
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	for _, want := range []string{"mountPath: /etc/aja-secrets/targets", "path: kube-token", "path: kube-ca.crt", "serviceAccountToken", "expirationSeconds: 3600"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("the Deployment lacks %q", want)
		}
	}
}

// TestChart7TargetsMountPointExists guards the 0.4.0 outage: the projected
// target-secrets volume is mounted inside the read-only secrets mount, so the
// copy-secrets init container must make the mount point in the emptyDir.
func TestChart7TargetsMountPointExists(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm binary not found")
	}
	out, err := exec.Command(helm, "template", "t", "aja-server", "-f", "testdata/values-0.3.yaml", "--set", "networkPolicy.egress.allowAll=true", "--show-only", "templates/deployment.yaml").CombinedOutput()
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "mountPath: /etc/aja-secrets/targets") {
		t.Fatal("the Deployment lacks the target-secrets mount")
	}
	// `aja copy-secrets` makes /dst/targets (cmd/aja/copysecrets_test.go checks it).
	if !strings.Contains(string(out), "- copy-secrets") || !strings.Contains(string(out), "- --to=/dst") {
		t.Error("the init container does not run aja copy-secrets into /dst: the targets mount point is not made (read-only mount point)")
	}
}

// TestChart7ClusterCAIsReadable guards the 0.4.1 outage: a configMap file is
// owned by root, so the projected CA needs a mode that aja's user can read.
func TestChart7ClusterCAIsReadable(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm binary not found")
	}
	out, err := exec.Command(helm, "template", "t", "aja-server", "-f", "testdata/values-0.3.yaml", "--set", "networkPolicy.egress.allowAll=true", "--show-only", "templates/deployment.yaml").CombinedOutput()
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	i := strings.Index(string(out), "path: kube-ca.crt")
	if i < 0 {
		t.Fatal("no kube-ca.crt item")
	}
	end := i + 300
	if end > len(out) {
		end = len(out)
	}
	if !strings.Contains(string(out)[i:end], "mode: 0444") {
		t.Error("kube-ca.crt is not mode 0444: aja (not root) cannot read a root-owned 0400 configMap file")
	}
}
