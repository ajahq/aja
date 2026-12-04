package charts

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The files this task owns: the rest of the chart is owned by other tasks.
var chartFiles = []string{
	"templates/_helpers.tpl",
	"templates/deployment.yaml",
	"templates/service.yaml",
	"templates/ingress.yaml",
	"templates/pvc.yaml",
	"templates/httproute.yaml",
	"values.yaml",
}

// The literals that belong to a specific cluster and must not appear in the
// files above: the chart is generic and takes everything else from values.
var bannedLiterals = []string{"nginx", "letsencrypt", "aja-tls", "aja-state"}

// TestChart2TemplatesContainNoSpecificLiterals: the chart is generic, so its
// templates and values hold no literal that belongs to a specific cluster,
// secret store or registry.
func TestChart2TemplatesContainNoSpecificLiterals(t *testing.T) {
	for _, tc := range []struct {
		files  []string
		banned []string
	}{
		{chartFiles, bannedLiterals},
		{storeChartFiles, chartBannedLiterals},
	} {
		for _, rel := range tc.files {
			b, err := os.ReadFile(filepath.Join("aja-server", rel))
			if err != nil {
				t.Fatalf("reading %s: %v", rel, err)
			}
			for _, lit := range tc.banned {
				if strings.Contains(string(b), lit) {
					t.Errorf("%s contains the literal %q", rel, lit)
				}
			}
		}
	}
}

// The templates and values of the chart, except the backup templates
// (which are owned by another task).
var storeChartFiles = []string{
	"templates/configmap.yaml",
	"templates/deployment.yaml",
	"templates/externalsecret.yaml",
	"templates/imagepullsecret.yaml",
	"templates/serviceaccount.yaml",
	"values.yaml",
}

// The literals that belong to a specific secret store, registry or cluster
// and must not appear in the files above: the chart is generic and takes
// everything else from values. The maintainer's registry domain is written in
// two parts so that this file does not hold it as one string.
var chartBannedLiterals = []string{"vault", "harbor", "56" + "sw", "aja-operator-client"}

// The in-container paths the chart owns, as the template sets them, pinned
// to what existing installs already use so an upgrade keeps the state.
var chartStatePaths = map[string]string{
	"policy_file":        "/var/lib/aja/policy.aja",
	"policy_history_dir": "/var/lib/aja/history",
	"state_file":         "/var/lib/aja/requests.json",
	"passkeys_file":      "/var/lib/aja/passkeys.json",
	"audit_file":         "/var/lib/aja/audit.jsonl",
}

func TestChart2ConfigMapOwnsStatePaths(t *testing.T) {
	cfg := renderedConfig(t)
	for key, path := range chartStatePaths {
		if cfg[key] != path {
			t.Errorf("config.json %s = %v, want %s", key, cfg[key], path)
		}
	}
}

// TestChart2PublicURLScheme: public_url is https for a Gateway route or an
// Ingress with TLS, http for an Ingress without it; rp_id is the host.
func TestChart2PublicURLScheme(t *testing.T) {
	for _, tc := range []struct {
		name string
		sets []string
		want string
	}{
		{"gateway route", []string{"gateway.enabled=true", "gateway.parentRefs[0].name=shared-gw", "ingress.enabled=false", "ingress.host=aja.example.com"}, "https://aja.example.com"},
		{"ingress TLS", []string{"ingress.enabled=true", "ingress.tls.enabled=true", "ingress.host=aja.example.com"}, "https://aja.example.com"},
		{"ingress without TLS", []string{"ingress.enabled=true", "ingress.host=aja.example.com"}, "http://aja.example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := renderedConfig(t, tc.sets...)
			if cfg["public_url"] != tc.want {
				t.Errorf("public_url = %v, want %s", cfg["public_url"], tc.want)
			}
			if cfg["rp_id"] != "aja.example.com" {
				t.Errorf("rp_id = %v, want aja.example.com", cfg["rp_id"])
			}
		})
	}
}

// renderBackupCronJob renders the backup CronJob with the given --set values.
func renderBackupCronJob(t *testing.T, sets ...string) string {
	t.Helper()
	out, err := helmRender(t, []string{"templates/backup-cronjob.yaml"}, sets...)
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	return out
}

func TestChart2BackupDeadlinesHaveDefaults(t *testing.T) {
	out := renderBackupCronJob(t)
	for _, want := range []string{"startingDeadlineSeconds: 300", "activeDeadlineSeconds: 3600", "concurrencyPolicy: Forbid"} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered CronJob lacks %q:\n%s", want, out)
		}
	}
}

func TestChart2BackupDeadlinesFromValues(t *testing.T) {
	out := renderBackupCronJob(t, "backup.startingDeadlineSeconds=60", "backup.activeDeadlineSeconds=900")
	for _, want := range []string{"startingDeadlineSeconds: 60", "activeDeadlineSeconds: 900"} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered CronJob lacks %q:\n%s", want, out)
		}
	}
}

func TestChart2BackupWritesTempFileThenMoves(t *testing.T) {
	out := renderBackupCronJob(t)
	for _, want := range []string{
		"rm -f /backups/.aja-state-*.part",
		`tar -C /state --exclude=./sessions.json -czf "/backups/.aja-state-$ts.tar.gz.part" .`,
		`mv "/backups/.aja-state-$ts.tar.gz.part" "/backups/aja-state-$ts.tar.gz"`,
		"ls -1t /backups/aja-state-*.tar.gz",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered CronJob lacks %q:\n%s", want, out)
		}
	}
	if strings.Index(out, "tar -C") > strings.Index(out, "mv \"") {
		t.Error("the mv comes before the tar")
	}
}

// The backup leaves out sessions.json: a restore signs everyone out and cannot
// revive a session that ended after the backup. Only the file in the root of
// the state volume is excluded, nothing else.
func TestChart2BackupExcludesSessionsFile(t *testing.T) {
	out := renderBackupCronJob(t)
	var tarLine string
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "tar -C /state") {
			tarLine = l
		}
	}
	if tarLine == "" {
		t.Fatalf("no tar line in:\n%s", out)
	}
	if !strings.Contains(tarLine, "--exclude=./sessions.json") {
		t.Errorf("the tar line does not exclude ./sessions.json: %s", tarLine)
	}
	if strings.Count(tarLine, "--exclude=") != 1 || strings.Contains(tarLine, "--exclude=keys") || strings.Contains(tarLine, "--exclude=*") {
		t.Errorf("the tar line excludes more than the sessions file: %s", tarLine)
	}
}

func renderNetworkPolicy(t *testing.T, sets ...string) (string, error) {
	t.Helper()
	return helmRender(t, []string{"templates/networkpolicy.yaml"}, sets...)
}

// The NetworkPolicy is off by default: nothing is rendered.
func TestChart2NetworkPolicyOffByDefault(t *testing.T) {
	out, err := renderNetworkPolicy(t)
	if err == nil && strings.Contains(out, "kind: NetworkPolicy") {
		t.Errorf("a NetworkPolicy is rendered by default:\n%s", out)
	}
}

// Switched on, it selects the aja pod, limits ingress to the container port
// and allows the Envoy Gateway proxy pods by default, plus extra sources.
func TestChart2NetworkPolicyLimitsIngress(t *testing.T) {
	out, err := renderNetworkPolicy(t, "networkPolicy.enabled=true", "containerPort=8741",
		"networkPolicy.extraFrom[0].podSelector.matchLabels.app=debug")
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	for _, want := range []string{
		"kind: NetworkPolicy",
		"app.kubernetes.io/name: aja-server",
		"- Ingress",
		"kubernetes.io/metadata.name: envoy-gateway-system",
		"app.kubernetes.io/component: proxy",
		"app: debug",
		"port: 8741",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the NetworkPolicy lacks %q:\n%s", want, out)
		}
	}
	// Egress is limited too, by default (chart8_test.go has the details).
	if !strings.Contains(out, "- Egress") {
		t.Error("the NetworkPolicy does not limit egress by default")
	}
}

// The allowed sources are configurable: a replaced allowFrom drops the Envoy
// default.
func TestChart2NetworkPolicyAllowFromIsConfigurable(t *testing.T) {
	out, err := renderNetworkPolicy(t, "networkPolicy.enabled=true",
		"networkPolicy.allowFrom[0].namespaceSelector.matchLabels.team=edge")
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	if !strings.Contains(out, "team: edge") {
		t.Errorf("the configured source is missing:\n%s", out)
	}
}

// With no source in allowFrom and extraFrom the render fails: an empty "from"
// would allow every source.
func TestChart2NetworkPolicyNeedsASource(t *testing.T) {
	out, err := renderNetworkPolicy(t, "networkPolicy.enabled=true", "networkPolicy.allowFrom=null", "networkPolicy.extraFrom=null")
	if err == nil {
		t.Fatalf("an empty source list rendered:\n%s", out)
	}
	if !strings.Contains(out, "networkPolicy.enabled needs a source") {
		t.Errorf("the error does not say what to do:\n%s", out)
	}
	out, err = renderNetworkPolicy(t, "networkPolicy.enabled=true", "networkPolicy.allowFrom=null",
		"networkPolicy.extraFrom[0].podSelector.matchLabels.app=x")
	if err != nil || strings.Contains(out, "from: []") {
		t.Errorf("one extra source alone must render: %v\n%s", err, out)
	}
}

// renderPodChecksum renders the Deployment and returns its checksum/config pod
// annotation.
func renderPodChecksum(t *testing.T, sets ...string) string {
	t.Helper()
	out, err := helmRender(t, []string{"templates/deployment.yaml"}, sets...)
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	for _, line := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "checksum/config:"); ok {
			return strings.TrimSpace(v)
		}
	}
	t.Fatalf("no checksum/config annotation on the pod template:\n%s", out)
	return ""
}

// A values-only change of the config rolls the pod: the checksum/config
// annotation follows the rendered ConfigMap, and stays the same when nothing
// in it changes.
func TestChart2ConfigChangeChangesThePodChecksum(t *testing.T) {
	base := renderPodChecksum(t)
	if again := renderPodChecksum(t); again != base {
		t.Errorf("the checksum changed with no change of values: %s then %s", base, again)
	}
	if len(base) != 64 {
		t.Errorf("checksum %q is not a sha256 hex string", base)
	}
	changed := renderPodChecksum(t, "config.proxy_hops=2")
	if changed == base {
		t.Error("a config value changed but the checksum/config annotation did not")
	}
}

// helmRender renders the chart with the default values plus the --set
// values, limited to the given templates. The test is skipped without helm,
// unless AJA_REQUIRE_HELM is set.
func helmRender(t *testing.T, show []string, sets ...string) (string, error) {
	t.Helper()
	helm, err := exec.LookPath("helm")
	if err != nil {
		if os.Getenv("AJA_REQUIRE_HELM") != "" {
			t.Fatal("helm binary not found and AJA_REQUIRE_HELM is set")
		}
		t.Skip("helm binary not found")
	}
	args := []string{"template", "t", "aja-server", "--set", "secrets.existingSecret=s"}
	for _, s := range show {
		args = append(args, "--show-only", s)
	}
	for _, s := range sets {
		args = append(args, "--set", s)
	}
	out, err := exec.Command(helm, args...).CombinedOutput()
	return string(out), err
}

func TestChart2ProbesUseHealthEndpoints(t *testing.T) {
	out, err := helmRender(t, []string{"templates/deployment.yaml"})
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	for probe, path := range map[string]string{"readinessProbe": "/readyz", "livenessProbe": "/healthz"} {
		_, after, ok := strings.Cut(out, probe+":")
		if !ok {
			t.Fatalf("no %s in the Deployment", probe)
		}
		line := strings.SplitN(after, "port:", 2)[0]
		if !strings.Contains(line, "path: "+path+"\n") {
			t.Errorf("%s does not probe %s:\n%s", probe, path, line)
		}
	}
}

func TestChart2MetricsOffByDefaultAndNeedsAControl(t *testing.T) {
	out, err := helmRender(t, []string{"templates/configmap.yaml"})
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	if strings.Contains(out, `"metrics"`) {
		t.Errorf("the default config has a metrics block:\n%s", out)
	}
	if out, err := helmRender(t, nil, "metrics.enabled=true"); err == nil {
		t.Errorf("metrics.enabled with no allowFrom or tokenKey rendered:\n%s", out)
	}
}

func TestChart2MetricsConfigServiceMonitorAndNetworkPolicy(t *testing.T) {
	out, err := helmRender(t, []string{"templates/configmap.yaml"},
		"metrics.enabled=true", "metrics.allowFrom[0]=10.42.0.0/16", "metrics.tokenKey=metrics_token")
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	_, after, _ := strings.Cut(out, "config.json: |")
	var cfg struct {
		Metrics struct {
			Enabled   bool     `json:"enabled"`
			AllowFrom []string `json:"allow_from"`
			TokenFile string   `json:"token_file"`
		} `json:"metrics"`
	}
	if err := json.Unmarshal([]byte(after), &cfg); err != nil {
		t.Fatalf("parsing config.json: %v\n%s", err, after)
	}
	if !cfg.Metrics.Enabled || len(cfg.Metrics.AllowFrom) != 1 || cfg.Metrics.AllowFrom[0] != "10.42.0.0/16" ||
		cfg.Metrics.TokenFile != "/etc/aja-secrets/metrics_token" {
		t.Errorf("metrics config = %+v", cfg.Metrics)
	}

	// The ServiceMonitor is off unless asked for.
	if out, err := helmRender(t, nil, "metrics.enabled=true", "metrics.tokenKey=k"); err != nil || strings.Contains(out, "kind: ServiceMonitor") {
		t.Errorf("ServiceMonitor without serviceMonitor.enabled (err %v)", err)
	}
	out, err = helmRender(t, []string{"templates/servicemonitor.yaml"},
		"metrics.enabled=true", "metrics.tokenKey=metrics_token", "metrics.serviceMonitor.enabled=true")
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	for _, want := range []string{"kind: ServiceMonitor", "path: /metrics", "key: metrics_token", "name: s"} {
		if !strings.Contains(out, want) {
			t.Errorf("ServiceMonitor lacks %q:\n%s", want, out)
		}
	}

	// The NetworkPolicy lets the scrape source in only when metrics are on.
	np := []string{"networkPolicy.enabled=true", "metrics.scrapeFrom[0].podSelector.matchLabels.app=prometheus"}
	out, err = helmRender(t, []string{"templates/networkpolicy.yaml"}, np...)
	if err != nil || strings.Contains(out, "prometheus") {
		t.Errorf("scrape source present with metrics off (err %v):\n%s", err, out)
	}
	out, err = helmRender(t, []string{"templates/networkpolicy.yaml"}, append(np, "metrics.enabled=true", "metrics.tokenKey=k")...)
	if err != nil || !strings.Contains(out, "prometheus") {
		t.Errorf("scrape source missing with metrics on (err %v):\n%s", err, out)
	}
}

// The shared ntfy channel was removed in 0.3.24: a values file that still
// sets config.ntfy.url or config.ntfy.token_file fails at render with the
// message, not later as a crash loop. allowed_hosts alone renders.
func TestChart2SharedNtfyChannelFailsTheRender(t *testing.T) {
	for _, set := range []string{"config.ntfy.url=https://ntfy.example/aja", "config.ntfy.token_file=/etc/aja-secrets/ntfy_token"} {
		out, err := helmRender(t, []string{"templates/configmap.yaml"}, set)
		if err == nil {
			t.Fatalf("%s rendered:\n%s", set, out)
		}
		if !strings.Contains(out, "the shared ntfy channel was removed in 0.3.24") {
			t.Errorf("%s: the error does not say what to do:\n%s", set, out)
		}
	}
	// The message names config.ntfy.allowed_hosts and the host of the old url
	// (before 0.3.24 that host was allowed without a line; now it is not).
	out, err := helmRender(t, []string{"templates/configmap.yaml"}, "config.ntfy.url=https://ntfy.example/aja")
	if err == nil || !strings.Contains(out, "config.ntfy.allowed_hosts") || !strings.Contains(out, "ntfy.example") {
		t.Errorf("the error must name config.ntfy.allowed_hosts and the old host (err %v):\n%s", err, out)
	}
	out, err = helmRender(t, []string{"templates/configmap.yaml"}, "config.ntfy.allowed_hosts[0]=ntfy.example")
	if err != nil || !strings.Contains(out, "ntfy.example") {
		t.Errorf("allowed_hosts alone must render: %v\n%s", err, out)
	}
}

// The config names a key file under /etc/aja-secrets only for a key that the
// deployer lists (secrets.keys) or a SAML Secret that the deployer names. A
// path that is set must exist, so an unlisted key is never named. The chart
// does not copy keys onto the state volume.
func TestChart2KeysComeFromTheSecretOnlyWhenListed(t *testing.T) {
	out, err := helmRender(t, []string{"templates/configmap.yaml", "templates/deployment.yaml"})
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	if strings.Contains(out, "ca_key_file") || strings.Contains(out, "signing_key_file") {
		t.Errorf("no key is listed: the config must set no key path:\n%s", out)
	}
	out, err = helmRender(t, []string{"templates/configmap.yaml"}, "secrets.keys={ca_key}")
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	if !strings.Contains(out, `"ca_key_file": "/etc/aja-secrets/ca_key"`) {
		t.Errorf("ca_key is listed: the config must name /etc/aja-secrets/ca_key:\n%s", out)
	}
	if strings.Contains(out, "/state/keys") || strings.Contains(out, "ssh_ca") {
		t.Errorf("the chart must not copy keys onto the state volume")
	}
	if out, err = helmRender(t, []string{"templates/configmap.yaml"}, "secrets.keys={saml_key}"); err == nil {
		t.Errorf("an unknown key in secrets.keys must fail the render:\n%s", out)
	}
	if out, err = helmRender(t, []string{"templates/configmap.yaml"}, "secrets.create.caKey=x"); err == nil {
		t.Errorf("secrets.create.caKey without secrets.keys must fail the render:\n%s", out)
	}
	// An ExternalSecret that syncs ca_key (the default properties) without
	// secrets.keys would leave the synced CA unused: the render fails.
	es := []string{"secrets.existingSecret=", "secrets.externalSecret.enabled=true", "secrets.externalSecret.secretStoreRef.name=s", "secrets.externalSecret.remoteKey=k"}
	if out, err = helmRender(t, []string{"templates/configmap.yaml"}, es...); err == nil || !strings.Contains(out, "syncs ca_key but secrets.keys does not list ca_key") {
		t.Errorf("an ExternalSecret syncing ca_key without secrets.keys must fail the render:\n%s", out)
	}
	if out, err = helmRender(t, []string{"templates/configmap.yaml"}, append(es, "secrets.keys={ca_key}")...); err != nil {
		t.Errorf("an ExternalSecret syncing ca_key with secrets.keys={ca_key} must render: %v\n%s", err, out)
	}
	if out, err = helmRender(t, []string{"templates/configmap.yaml"}, append(es, "secrets.externalSecret.properties={slack_url}")...); err != nil {
		t.Errorf("an ExternalSecret without ca_key needs no secrets.keys: %v\n%s", err, out)
	}
	// ca_key_next (the next CA key of a rotation) sets ca_next_key_file, needs
	// ca_key, and an ExternalSecret that syncs it must list it.
	out, err = helmRender(t, []string{"templates/configmap.yaml"}, "secrets.keys={ca_key,ca_key_next}")
	if err != nil || !strings.Contains(out, `"ca_next_key_file": "/etc/aja-secrets/ca_key_next"`) || !strings.Contains(out, `"ca_key_file": "/etc/aja-secrets/ca_key"`) {
		t.Errorf("ca_key and ca_key_next listed: the config must name both files: %v\n%s", err, out)
	}
	if out, err = helmRender(t, []string{"templates/configmap.yaml"}, "secrets.keys={ca_key}"); err != nil || strings.Contains(out, "ca_next_key_file") {
		t.Errorf("ca_key_next not listed: the config must not name ca_next_key_file: %v\n%s", err, out)
	}
	if out, err = helmRender(t, []string{"templates/configmap.yaml"}, "secrets.keys={ca_key_next}"); err == nil || !strings.Contains(out, "lists ca_key_next but not ca_key") {
		t.Errorf("ca_key_next without ca_key must fail the render:\n%s", out)
	}
	if out, err = helmRender(t, []string{"templates/configmap.yaml"}, append(es, "secrets.keys={ca_key}", "secrets.externalSecret.properties={ca_key,ca_key_next}")...); err == nil || !strings.Contains(out, "syncs ca_key_next but secrets.keys does not list ca_key_next") {
		t.Errorf("an ExternalSecret syncing ca_key_next without listing it must fail the render:\n%s", out)
	}
	if out, err = helmRender(t, []string{"templates/configmap.yaml"}, append(es, "secrets.keys={ca_key,ca_key_next}", "secrets.externalSecret.properties={ca_key,ca_key_next}")...); err != nil {
		t.Errorf("an ExternalSecret syncing both keys with both listed must render: %v\n%s", err, out)
	}
	// AWS with a SAML Secret sets the SAML paths; AWS without one sets none.
	raw, err := exec.Command("helm", "template", "t", "aja-server", "-f", "aja-server/ci/values-aws.yaml",
		"--show-only", "templates/configmap.yaml").CombinedOutput()
	if err != nil {
		t.Fatalf("helm template (aws): %v\n%s", err, raw)
	}
	if !strings.Contains(string(raw), `"signing_key_file": "/etc/aja-secrets/saml_key"`) {
		t.Errorf("the SAML key path must be under /etc/aja-secrets:\n%s", raw)
	}
	out, err = helmRender(t, []string{"templates/configmap.yaml"}, "aws.enabled=true", "aws.region=eu-west-2")
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	if strings.Contains(out, "signing_key_file") {
		t.Errorf("no SAML Secret: the config must set no SAML path:\n%s", out)
	}
}

// secrets.create must put its values in the Secret. The template once read
// secrets.caKey instead of secrets.create.caKey, so the Secret was empty and aja
// did not start; only an install on a real cluster showed it.
func TestChart2CreateSecretHoldsValues(t *testing.T) {
	out, err := helmRender(t, []string{"templates/externalsecret.yaml"},
		"secrets.existingSecret=", "secrets.create.enabled=true", "secrets.keys={ca_key}",
		"secrets.create.caKey=KEY", "secrets.create.slackURL=URL", "secrets.create.slackBotToken=BOT", "secrets.create.oidcSecret=OIDC")
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	for k, v := range map[string]string{"ca_key": "S0VZ", "slack_url": "VVJM", "slack_bot_token": "Qk9U", "oidc_secret": "T0lEQw=="} {
		if !strings.Contains(out, k+": \""+v+"\"") {
			t.Errorf("the Secret must hold %s (base64 %s):\n%s", k, v, out)
		}
	}
}
