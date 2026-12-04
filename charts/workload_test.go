package charts

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The 0.4.7 chart: an egress NetworkPolicy, image digests, the init container
// that is the aja image, resource limits, the 0.3 kube paths only when needed.

const egressExtra = "networkPolicy.egress.extra[0].cidr=203.0.113.0/24"

func egressSets(more ...string) []string {
	return append([]string{"networkPolicy.enabled=true", egressExtra, "networkPolicy.egress.extra[0].ports={443}"}, more...)
}

func TestChart8EgressIsRenderedAndDefaultDeny(t *testing.T) {
	out, err := renderNetworkPolicy(t, egressSets("networkPolicy.egress.apiServerCIDRs={10.43.0.1/32,192.0.2.160/32}",
		"networkPolicy.egress.extra[0].name=sso", "networkPolicy.egress.extra[0].except={203.0.113.9/32}")...)
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	for _, want := range []string{
		"- Egress", "k8s-app: kube-dns", "port: 53", "ipBlock: {cidr: 10.43.0.1/32}", "ipBlock: {cidr: 192.0.2.160/32}",
		"port: 6443", "cidr: 203.0.113.0/24", "203.0.113.9/32", "port: 443", "# sso",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("egress lacks %q:\n%s", want, out)
		}
	}
	// Default deny: nothing allows every destination, and the only rules are
	// DNS, the API server and the listed destination.
	i := strings.Index(out, "  egress:")
	if i < 0 {
		t.Fatalf("no egress section:\n%s", out)
	}
	eg := out[i:]
	if strings.Contains(eg, "- {}") || strings.Contains(eg, "0.0.0.0/0") {
		t.Errorf("egress allows everything:\n%s", eg)
	}
	if n := strings.Count(eg, "    - to:"); n != 3 {
		t.Errorf("egress has %d rules, want 3 (DNS, API server, extra):\n%s", n, eg)
	}
}

func TestChart8EgressCanBeSwitchedOff(t *testing.T) {
	out, err := renderNetworkPolicy(t, "networkPolicy.enabled=true", "networkPolicy.egress.enabled=false", "config.oidc.issuer=https://x")
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	if strings.Contains(out, "Egress") {
		t.Error("egress rendered although switched off")
	}
}

func TestChart8EgressAllowAll(t *testing.T) {
	out, err := renderNetworkPolicy(t, "networkPolicy.enabled=true", "networkPolicy.egress.allowAll=true", "config.oidc.issuer=https://x")
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	if !strings.Contains(out, "- {}") {
		t.Errorf("allowAll does not allow everything:\n%s", out)
	}
}

// Egress on, a connector that needs egress configured, the list empty: the
// render fails and says what to set.
func TestChart8EgressEmptyListFailsWithConnectors(t *testing.T) {
	for _, need := range []string{"config.oidc.issuer=https://x", "config.webhooks[0].name=w", "config.ntfy.allowed_hosts={n}", "config.slack.bot_token_file=/etc/aja-secrets/slack_bot_token", "aws.enabled=true", "policy.targets=x"} {
		sets := []string{"networkPolicy.enabled=true", need}
		if strings.HasPrefix(need, "aws.") {
			sets = append(sets, "aws.region=eu-west-2")
		}
		out, err := renderNetworkPolicy(t, sets...)
		if err == nil {
			t.Errorf("%s: an empty egress.extra rendered:\n%s", need, out)
			continue
		}
		if !strings.Contains(out, "networkPolicy.egress.extra is empty") || !strings.Contains(out, "allowAll") {
			t.Errorf("%s: the error does not say what to do:\n%s", need, out)
		}
	}
	// No connector configured: DNS only renders.
	if out, err := renderNetworkPolicy(t, "networkPolicy.enabled=true"); err != nil {
		t.Errorf("no connector, no extra: %v\n%s", err, out)
	}
	// The kubernetes connector needs the API server CIDRs.
	out, err := renderNetworkPolicy(t, "networkPolicy.enabled=true", "rbac.k8sConnector.enabled=true", "rbac.k8sConnector.clusterRole=r")
	if err == nil || !strings.Contains(out, "apiServerCIDRs is required") {
		t.Errorf("k8sConnector without apiServerCIDRs: %v\n%s", err, out)
	}
	// SSH hosts alone need no egress: aja only signs certificates.
	if out, err := renderNetworkPolicy(t, "networkPolicy.enabled=true", "config.hosts[0].name=web1", "config.hosts[0].address=10.0.0.5:22"); err != nil {
		t.Errorf("SSH hosts alone made egress.extra required: %v\n%s", err, out)
	}
	// An internet entry must not also open the private networks.
	out, err = renderNetworkPolicy(t, "networkPolicy.enabled=true", "networkPolicy.egress.extra[0].cidr=0.0.0.0/0", "networkPolicy.egress.extra[0].ports={443}")
	if err == nil || !strings.Contains(out, "needs except") {
		t.Errorf("0.0.0.0/0 without except rendered: %v\n%s", err, out)
	}
	if out, err := renderNetworkPolicy(t, "networkPolicy.enabled=true", "networkPolicy.egress.extra[0].cidr=0.0.0.0/0", "networkPolicy.egress.extra[0].ports={443}",
		"networkPolicy.egress.extra[0].except={10.0.0.0/8,172.16.0.0/12,192.168.0.0/16}"); err != nil {
		t.Errorf("0.0.0.0/0 with except: %v\n%s", err, out)
	}
	// An extra entry needs cidr and ports.
	out, err = renderNetworkPolicy(t, "networkPolicy.enabled=true", "networkPolicy.egress.extra[0].cidr=10.0.0.0/8")
	if err == nil || !strings.Contains(out, "ports is required") {
		t.Errorf("extra without ports: %v\n%s", err, out)
	}
}

func TestChart8DigestPinsTheImages(t *testing.T) {
	const d = "sha256:6e60fa0f6e60fa0f6e60fa0f6e60fa0f6e60fa0f6e60fa0f6e60fa0f6e60fa0f"
	out, err := helmRender(t, []string{"templates/deployment.yaml"}, "image.digest="+d, "image.tag=9.9.9")
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	want := "image: \"ghcr.io/ajahq/aja-server@" + d + "\""
	if n := strings.Count(out, want); n != 2 {
		t.Errorf("want the digest image in the container and the init container (2), got %d:\n%s", n, out)
	}
	if strings.Contains(out, "9.9.9") {
		t.Error("the tag is not ignored when a digest is set")
	}
	out, err = helmRender(t, []string{"templates/backup-cronjob.yaml"}, "backup.image.digest="+d)
	if err != nil || !strings.Contains(out, "image: \"busybox@"+d+"\"") || strings.Contains(out, "1.36.1") {
		t.Errorf("backup digest: %v\n%s", err, out)
	}
}

func TestChart8InitContainerIsTheAjaImage(t *testing.T) {
	// The tag is set, so the test does not move with the chart version.
	out, err := helmRender(t, []string{"templates/deployment.yaml"}, "image.tag=0.4.6")
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	if strings.Contains(out, "busybox") || strings.Contains(out, "sh\n") {
		t.Errorf("the pod uses busybox or a shell:\n%s", out)
	}
	init := out[strings.Index(out, "initContainers:"):strings.Index(out, "      containers:")]
	for _, want := range []string{"image: \"ghcr.io/ajahq/aja-server:0.4.6\"", "command: [\"/aja\"]", "- copy-secrets", "- --from=/src", "- --to=/dst"} {
		if !strings.Contains(init, want) {
			t.Errorf("init container lacks %q:\n%s", want, init)
		}
	}
	// An override with its own repository and digest.
	out, err = helmRender(t, []string{"templates/deployment.yaml"}, "image.digest=sha256:aa", "initImage.repository=reg.example/aja-init", "initImage.digest=sha256:bb")
	if err != nil || !strings.Contains(out, "reg.example/aja-init@sha256:bb") {
		t.Errorf("initImage override: %v\n%s", err, out)
	}
	// The AWS keys are copied by name.
	out, err = helmRender(t, []string{"templates/deployment.yaml"}, "aws.enabled=true", "aws.region=eu-west-2", "aws.saml.existingSecret=x")
	if err != nil || !strings.Contains(out, "--also=saml_key,saml_cert") {
		t.Errorf("aws init args: %v\n%s", err, out)
	}
}

func TestChart8ResourceLimitsAreSet(t *testing.T) {
	out, err := helmRender(t, []string{"templates/deployment.yaml", "templates/backup-cronjob.yaml"})
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	// server, init container, backup: each has requests and limits.
	if n := strings.Count(out, "limits:"); n != 3 {
		t.Errorf("want 3 limits blocks (server, init, backup), got %d:\n%s", n, out)
	}
	if n := strings.Count(out, "requests:"); n != 3 {
		t.Errorf("want 3 requests blocks, got %d", n)
	}
}

// Only what is used is projected: no 0.3 default-path token or CA without
// config.clusters; the token of the targets only with the connector.
func TestChart8OneTokenWhereUsed(t *testing.T) {
	out, err := helmRender(t, []string{"templates/deployment.yaml"})
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	for _, bad := range []string{"kube-api-access", "/etc/kube-ca", "serviceAccountToken"} {
		if strings.Contains(out, bad) {
			t.Errorf("the default render projects %q", bad)
		}
	}
	out, err = helmRender(t, []string{"templates/deployment.yaml"}, "rbac.k8sConnector.enabled=true", "rbac.k8sConnector.clusterRole=r")
	if err != nil || strings.Count(out, "serviceAccountToken") != 1 || strings.Contains(out, "kube-api-access") {
		t.Errorf("the connector projects exactly one token: %v\n%s", err, out)
	}
	// A 0.3 config that still has clusters keeps the old paths for the first start.
	out, err = helmRender(t, []string{"templates/deployment.yaml"}, "networkPolicy.egress.allowAll=true", "config.clusters.c.mode=direct")
	if err != nil || !strings.Contains(out, "kube-api-access") || !strings.Contains(out, "mountPath: /etc/kube-ca") {
		t.Errorf("config.clusters should keep the 0.3 paths: %v\n%s", err, out)
	}
}

// The unchanged values of a 0.3 install have networkPolicy on with an OIDC
// issuer and no egress list: the upgrade stops with the egress message.
func TestChart8Values03NeedAnEgressDecision(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		if os.Getenv("AJA_REQUIRE_HELM") != "" {
			t.Fatal("helm binary not found and AJA_REQUIRE_HELM is set")
		}
		t.Skip("helm binary not found")
	}
	out, err := exec.Command(helm, "template", "t", "aja-server", "-f", "testdata/values-0.3.yaml").CombinedOutput()
	if err == nil || !strings.Contains(string(out), "networkPolicy.egress.extra is empty") {
		t.Errorf("the 0.3 values did not stop at the egress check: %v\n%s", err, out)
	}
}
