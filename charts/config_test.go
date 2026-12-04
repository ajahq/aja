package charts

import (
	"encoding/json"
	"strings"
	"testing"
)

// The model of 0.4: the chart no longer renders hosts, clusters or AWS
// accounts into config.json. It may seed the three texts of a fresh install.

func renderedConfig(t *testing.T, sets ...string) map[string]any {
	t.Helper()
	out, err := helmRender(t, []string{"templates/configmap.yaml"}, sets...)
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	_, after, ok := strings.Cut(out, "config.json: |")
	if !ok {
		t.Fatalf("no config.json in the ConfigMap:\n%s", out)
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(after), &cfg); err != nil {
		t.Fatalf("config.json: %v\n%s", err, after)
	}
	return cfg
}

func TestChart5ConfigHasNoTargetsAndOwnsTheSecretsDir(t *testing.T) {
	cfg := renderedConfig(t)
	for _, moved := range []string{"agents", "hosts", "clusters"} {
		if _, ok := cfg[moved]; ok {
			t.Errorf("config.json has the moved key %q", moved)
		}
	}
	if cfg["secrets_dir"] != "/etc/aja-secrets" {
		t.Errorf("secrets_dir = %v, want /etc/aja-secrets", cfg["secrets_dir"])
	}
	if _, ok := cfg["seed_dir"]; ok {
		t.Errorf("seed_dir is set without a seed: %v", cfg["seed_dir"])
	}
}

func TestChart5AWSAccountsAreNotRendered(t *testing.T) {
	cfg := renderedConfig(t, "aws.enabled=true", "aws.region=eu-west-2", "aws.saml.existingSecret=s")
	aws, _ := cfg["aws"].(map[string]any)
	if aws == nil || aws["region"] != "eu-west-2" {
		t.Fatalf("aws = %v", cfg["aws"])
	}
	if _, ok := aws["accounts"]; ok {
		t.Errorf("config.json has aws.accounts: %v", aws["accounts"])
	}
}

func TestChart5SeedsTheThreeTextsWhenAllAreSet(t *testing.T) {
	sets := []string{"policy.people=roles {}", "policy.targets=limits {}", "policy.rules=# rules"}
	cfg := renderedConfig(t, sets...)
	if cfg["seed_dir"] != "/etc/aja-seed" {
		t.Errorf("seed_dir = %v, want /etc/aja-seed", cfg["seed_dir"])
	}
	out, err := helmRender(t, []string{"templates/seed-configmap.yaml"}, sets...)
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	for _, want := range []string{"name: aja-seed", "people.aja:", "targets.aja:", "rules.aja:", "roles {}", "# rules"} {
		if !strings.Contains(out, want) {
			t.Errorf("seed ConfigMap lacks %q:\n%s", want, out)
		}
	}
	dep, err := helmRender(t, []string{"templates/deployment.yaml"}, sets...)
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, dep)
	}
	if !strings.Contains(dep, "mountPath: /etc/aja-seed") || !strings.Contains(dep, "name: aja-seed") {
		t.Errorf("the pod does not mount the seed:\n%s", dep)
	}
}

func TestChart5NoSeedMeansNoSeedConfigMapOrMount(t *testing.T) {
	out, err := helmRender(t, []string{"templates/seed-configmap.yaml"})
	if err == nil && strings.Contains(out, "kind: ConfigMap") {
		t.Errorf("a seed ConfigMap is rendered without a seed:\n%s", out)
	}
	dep, err := helmRender(t, []string{"templates/deployment.yaml"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(dep, "/etc/aja-seed") {
		t.Errorf("the pod mounts a seed without one:\n%s", dep)
	}
}

func TestChart5AllThreeTextsOrNone(t *testing.T) {
	out, err := helmRender(t, []string{"templates/configmap.yaml"}, "policy.rules=# only the rules")
	if err == nil || !strings.Contains(out, "all three") {
		t.Errorf("one seed text did not fail the render: %v\n%s", err, out)
	}
}

func TestChart5SecretFilesAreMountedInsideTheSecretsDir(t *testing.T) {
	dep, err := helmRender(t, []string{"templates/deployment.yaml"}, "rbac.k8sConnector.enabled=true", "rbac.k8sConnector.clusterRole=c")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"mountPath: /etc/aja-secrets/targets", "path: kube-token", "path: kube-ca.crt"} {
		if !strings.Contains(dep, want) {
			t.Errorf("deployment lacks %q", want)
		}
	}
}
