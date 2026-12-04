# aja-server

This Helm chart installs the aja server (agent-jit-access), the approval server. It makes one pod (one writer to the state volume), a state volume, the server configuration as a ConfigMap and a Service. It can also make an Ingress or Gateway API route and a nightly backup.

## Requirements

- **A volume** for the state (passkeys, audit log, requests, policy). The chart makes a PersistentVolumeClaim, or uses a claim that you name. The volume must be writable by uid 65532.
- **A Secret.** It may hold the SSH CA private key (`ca_key`), `slack_url`, `slack_bot_token` and `oidc_secret`. Make it yourself, sync it with the External Secrets Operator, or (testing only) let the chart render it. The chart uses `ca_key` only when you list it in `secrets.keys: [ca_key]`. With no listed key, aja makes its own SSH CA key on the state volume, and the volume and every backup then hold that key.
- **Optional:** an Ingress controller and cert-manager for TLS, or a Gateway API implementation. WebAuthn needs HTTPS and a stable host name. A real install needs a route.

Put the whole server configuration under `config`. The chart sets each path in the container. It adds `public_url` and `rp_id` from `ingress.host`. The scheme of `public_url` is `https` when `ingress.tls.enabled` or `gateway.enabled` is `true`. Else it is `http`. The server does not start when the configuration is not complete.

## Install

<!-- x-release-please-start-version -->
```sh
helm install aja oci://ghcr.io/ajahq/charts/aja-server --version 0.7.0 -f my-values.yaml
```
<!-- x-release-please-end -->

If you use `secrets.existingSecret`, make the Secret:

```sh
kubectl create secret generic aja-secrets \
  --from-file=ca_key=/path/to/ca_key \
  --from-file=slack_url=/path/to/slack_url
```

Then list the keys that the Secret holds in your values:

```yaml
secrets:
  existingSecret: aja-secrets
  keys: [ca_key]
```

A key path that the configuration sets must exist. If you list `ca_key` and the Secret has no `ca_key`, aja does not start. The message names the path. Fix the Secret, or remove `ca_key` from `secrets.keys` to let aja make a key.

## Examples

### Gateway API (HTTPRoute)

Use this for a Gateway API implementation, for example Envoy Gateway. The Gateway terminates TLS. Its certificate must cover the host.

```yaml
image:
  repository: ghcr.io/ajahq/aja-server
ingress:
  enabled: false
  host: aja.example.com       # the route host name and the WebAuthn host
gateway:
  enabled: true
  parentRefs:
    - name: shared-gw
      namespace: gateway-system
      sectionName: https
secrets:
  existingSecret: aja-secrets
```

The chart reads `ingress.host` also when `ingress.enabled` is `false`. It uses it for the route host name, `public_url` and `rp_id`. The scheme of `public_url` is `https` for a Gateway route.

### Limit who can reach the server (NetworkPolicy)

The server takes the client IP from `X-Forwarded-For` of the proxies in `config.trusted_proxies`. Only that proxy should connect to the server. Turn the optional NetworkPolicy on to enforce it:

```yaml
networkPolicy:
  enabled: true
  allowFrom:                  # the default: the Envoy Gateway proxy pods
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: envoy-gateway-system
      podSelector:
        matchLabels:
          app.kubernetes.io/component: proxy
  extraFrom: []               # more sources, if you need them
config:
  trusted_proxies: ["10.42.0.0/16"]   # the pod CIDR of those proxy pods
  proxy_hops: 1                       # one proxy in front
```

It limits ingress to the container port. Agents that run in the cluster and call the server directly (for example at the Service name) are blocked: they must use the Gateway URL (`public_url`). The backup job only reads the state volume and needs no entry. It is off by default, and the cluster needs a CNI that enforces NetworkPolicy.

### nginx Ingress with cert-manager

The ingress-nginx project is retired. It gets no security fixes. For a new install, use the Gateway API example above.

```yaml
image:
  repository: ghcr.io/ajahq/aja-server
ingress:
  enabled: true
  className: nginx
  host: aja.example.com
  annotations:
    cert-manager.io/cluster-issuer: letsencrypt
  tls:
    enabled: true
    secretName: aja-tls
secrets:
  existingSecret: aja-secrets
```

### Traefik

```yaml
ingress:
  enabled: true
  className: traefik
  host: aja.example.com
  annotations:
    traefik.ingress.kubernetes.io/router.entrypoints: websecure
    traefik.ingress.kubernetes.io/router.tls: "true"
secrets:
  existingSecret: aja-secrets
```

### An existing claim for the state

```yaml
persistence:
  existingClaim: my-aja-state
```

The backup job uses the same volume.

### External Secrets

```yaml
secrets:
  externalSecret:
    enabled: true
    secretStoreRef:
      name: my-store
      kind: ClusterSecretStore
    remoteKey: aja/server
```

### AWS connector

aja is a SAML identity provider for AWS and holds no AWS credentials.

```yaml
aws:
  enabled: true
  region: eu-west-2
  max_ttl: 1h
  saml:
    existingSecret: aja-aws-saml   # holds the keys saml_key and saml_cert
```

The `aws` values are the keys of the `aws` section of the server configuration. The chart writes them into `config.json`. It sets the `saml` file paths only when `aws.saml.existingSecret` names a Secret. With no name, aja makes its own SAML key and certificate on the state volume. Do not also set `config.aws`. The accounts and roles are not config keys in 0.4: write `aws_account` blocks in the Targets text (`policy.targets`, see below).

1. Make the key and the certificate: `aja aws saml-keygen --out ./saml`.
2. Make the Secret, for example `kubectl create secret generic aja-aws-saml --from-file=saml_key=./saml/saml.key --from-file=saml_cert=./saml/saml.crt`.
3. Start the pod. An init container copies the files to `/etc/aja-secrets/saml_key` and `saml_cert` (mode 0400, owned by the server user). After you change the Secret, restart the pod.
4. Get the metadata from `https://<host>/aws/saml/metadata.xml` and make the SAML provider in each target account. The IAM side is on the "Add an AWS account" docs page.

## The three texts: people, targets and rules

In 0.4 the access model is three texts: People (`people.aja`), Targets (`targets.aja`) and Rules (`rules.aja`). They are in the state volume. People hosts, clusters and AWS accounts are Targets. Agents enroll with `aja enroll` (pool agents use `aja join`). The `config` values keep the server settings only.

For a **new install**, set all three `policy.people`, `policy.targets` and `policy.rules` (or none, and write the texts later). aja copies them into the state volume at its first start, and **only when the state has no texts yet**. After that the texts in the state volume are the only copy. A change to these values does nothing. Change the texts in aja, with a proposal that people approve.

```yaml
policy:
  targets: |
    cluster "prod" {
      api                = "https://kubernetes.default.svc"
      ca_file            = "kube-ca.crt"
      token_file         = "kube-token"
      identity_namespace = "aja-identities"
      namespace "aja-lab" {
        resource "pods" {
          verbs = ["get", "list"]
        }
      }
    }
```

### Issuer ClusterRole

Direct-mode Kubernetes needs a ClusterRole for the pod's ServiceAccount. You can make it yourself and name it in `rbac.k8sConnector.clusterRole`. Or let the chart make it: set `rbac.k8sConnector.enabled` and `rbac.k8sConnector.createClusterRole` to `true`. Set one of the two options, not both. The chart then renders the ClusterRole `<release>-issuer` and binds it. The role holds the issuing rights: create, get, list and delete on service accounts, roles and role bindings, and create on service account tokens. It also holds the rules that you list in `rbac.k8sConnector.grantableRules`. Kubernetes lets a role hold only what its maker holds, so aja can grant a right only when you list it:

```yaml
rbac:
  k8sConnector:
    enabled: true
    createClusterRole: true
    grantableRules:
      - apiGroups: [""]
        resources: [pods, pods/log]
        verbs: [get, list]
```

With no `grantableRules`, aja can grant nothing, and the install notes say so. The render fails when a rule has `escalate`, `bind`, `impersonate` or `*`, when a rule lacks `apiGroups`, `resources` or `verbs`, or when it has a key other than those and `resourceNames`. A ClusterRoleBinding cannot change its role: to move a release from `clusterRole` to `createClusterRole`, delete the binding `<release>-k8s-connector` first.

A cluster names its secret files as plain file names in the targets directory, `/etc/aja-secrets/targets`. The directory holds no key of aja: a name cannot reach `ca_key` or any other file outside it. A name has no slash, no `..` and no leading dot. When `rbac.k8sConnector.enabled` is true, the chart projects the pod token as `kube-token` and the cluster CA as `kube-ca.crt` there. For other clusters, make a Secret with the CA and token files and set `targetSecrets` to its name. A cluster needs an `https` API address; there is no option for plain text. A secret is never in a text.

### Upgrade from 0.3

1. Do nothing for an in-cluster cluster. With `rbac.k8sConnector.enabled`, the chart projects the pod token and the cluster CA into the secrets directory. The migration maps `ca_file: /etc/kube-ca/ca.crt` and `token_file: /var/run/secrets/kubernetes.io/serviceaccount/token` to `kube-ca.crt` and `kube-token`. For a cluster with files at other paths, put the CA file and the token file in a Secret, name them `<cluster>-ca.crt` and `<cluster>-token`, and set `targetSecrets` to the name of the Secret before the upgrade. The secrets directory is read-only in the pod, so the migration cannot copy the files there. The migration uses the files that it finds under these names. For a new cluster, use `targetSecrets` too.
2. Leave `config.agents`, `config.hosts`, `config.clusters`, `config.aws.accounts` (`aws.accounts`), `config.policy.max_ttl_seconds` and `config.oidc.subjects` in your values. Upgrade the chart. At the first start, aja moves them into the three texts and the enrolled agents. The audit log records `model_migrated`. The old files stay as `*.pre-0.4` backups in the state volume.
3. Remove the moved keys from your values and upgrade again. A config that still has a moved key is refused at every later start. The log says which keys.

## DNS

DNS is outside the chart. external-dns makes the record from the Ingress host or Gateway host names. Otherwise, make the record yourself.

## Upgrade from 0.1

Chart 0.1 named its resources `aja-server` and its state claim `aja-state`. The Deployment selector is immutable. Keep both names:

```yaml
fullnameOverride: aja-server
persistence:
  existingClaim: aja-state
```

## Backups

When `backup.enabled` is true (the default), a CronJob archives the state volume to a second volume (`backup.persistence`) on `backup.schedule`. It keeps the newest `backup.keep` archives. It runs on the node of the server pod, because the state volume is usually ReadWriteOnce.

**Warning: Do not keep the backup on node-local storage. A backup on node-local storage is lost with its node.** Set `backup.persistence` (`existingClaim` or `storageClass`) to storage that outlives the node. Copy the archives off the cluster.

The backups volume must also be reachable from whichever node runs the server pod. The backup pod has a required pod affinity to the server pod (the state volume is usually ReadWriteOnce), so it always runs on the node of the server. A node-local storage class (for example `local-path`) or a `hostPath` volume is bound to one node. When the server pod runs on a different node, the backup pod stays Pending. Use network storage for `backup.persistence`. As a safeguard, the Job fails after `backup.activeDeadlineSeconds` (default 3600) and a run that cannot start within `backup.startingDeadlineSeconds` (default 300) of its schedule is skipped, so one stuck run does not block the later runs. The chart does not render the CronJob when `persistence.enabled` is false.

## Values

The `config` key holds the server configuration. See the commented example in `values.yaml`. Set `config.log_format` to `json` (the default) or `text` to choose the format of the server log.

| Key | Default | Description |
|---|---|---|
| `nameOverride` | `""` | Replaces the chart name in resource names. |
| `fullnameOverride` | `""` | Replaces the whole resource name (necessary to upgrade from 0.1). |
| `image.repository` | `ghcr.io/ajahq/aja-server` | Server image repository. Set it to use a mirror or your own registry. |
| `image.tag` | `""` | Image tag. Empty means the appVersion of the chart. Ignored when `image.digest` is set. |
| `image.digest` | `""` | Image digest (`sha256:...`). When set the image is `repository@digest`. Pin it in production. |
| `initImage.repository`, `initImage.tag`, `initImage.digest`, `initImage.pullPolicy` | `""` | The init container (`aja copy-secrets`). Empty repository: the aja-server image itself (same tag or digest as `image`; distroless, no shell, no second image). Set a repository only for another image that has `/aja`. |
| `initImage.resources` | 10m/16Mi requests, 100m/32Mi limits | Resources of the init container. |
| `image.pullPolicy` | `IfNotPresent` | Image pull policy. |
| `podAnnotations`, `podLabels`, `nodeSelector`, `tolerations`, `affinity`, `priorityClassName` | empty | Standard pod settings. `podLabels` does not change the selector. |
| `resources` | requests 100m / 256Mi, limits 500m / 512Mi | Container resources. |
| `podSecurityContext`, `securityContext` | non-root 65532, RuntimeDefault seccomp, read-only root, drop ALL | Hardened security contexts. |
| `extraEnv`, `extraVolumes`, `extraVolumeMounts` | `[]` | Extra environment variables (name/value), pod volumes and container volume mounts. |
| `probes` | readiness 2/10/3, liveness 5/30/3 | Probe times (`initialDelaySeconds`, `periodSeconds`, `timeoutSeconds`). Readiness probes `/readyz`, liveness probes `/healthz`. |
| `metrics.enabled` | `false` | Turn on `/metrics` (Prometheus text). Needs `metrics.allowFrom` or `metrics.tokenKey`; it is never public. |
| `metrics.allowFrom` | `[]` | CIDRs or IPs that may scrape. The server checks the TCP peer address only, never `X-Forwarded-For`, so list the Prometheus pod or its pod CIDR. |
| `metrics.tokenKey` | `""` | Key of the server Secret with a bearer token the scraper must send. |
| `metrics.scrapeFrom` | `[]` | Extra NetworkPolicy sources for scraping (used when `networkPolicy.enabled`). |
| `metrics.serviceMonitor.enabled`, `.interval`, `.labels` | `false`, `30s`, `{}` | A Prometheus Operator ServiceMonitor. |
| `containerPort` | `8740` | Container listen port. |
| `service.type`, `service.port`, `service.annotations` | `ClusterIP`, `80`, `{}` | Service type, port (integer) and annotations. |
| `ingress.enabled` | `false` | Make an Ingress. |
| `ingress.className` | `""` | Ingress class. Empty means the cluster default. |
| `ingress.annotations` | `{}` | Ingress annotations (cert-manager, external-dns). |
| `ingress.host` | `""` | Host name of the server. Required when the Ingress is on. |
| `ingress.tls.enabled` | `false` | Add a tls block. |
| `ingress.tls.secretName` | `""` | TLS Secret name. Empty means `<fullname>-tls`. |
| `ingress.extraTls`, `ingress.extraHosts` | `[]` | Extra tls blocks and hosts. |
| `gateway.enabled` | `false` | Make a Gateway API HTTPRoute. |
| `gateway.parentRefs` | `[]` | HTTPRoute parentRefs (required when on). |
| `gateway.hostnames` | `[]` | Route host names. Empty means `[ingress.host]`. |
| `gateway.annotations`, `gateway.labels` | `{}` | HTTPRoute annotations and labels. |
| `networkPolicy.enabled` | `false` | Make a NetworkPolicy that limits ingress to the port of the server. |
| `networkPolicy.allowFrom` | the Envoy Gateway proxy pods | NetworkPolicyPeer list that may connect (namespace `envoy-gateway-system`, label `app.kubernetes.io/component=proxy`). |
| `networkPolicy.extraFrom` | `[]` | More sources, added to `allowFrom`. |
| `networkPolicy.egress.enabled` | `true` | With `networkPolicy.enabled`: limit egress. Everything not listed below is denied. Needs a CNI that enforces egress. |
| `networkPolicy.egress.allowAll` | `false` | Allow every destination (an empty egress rule). Skips the egress `fail`. Not recommended. |
| `networkPolicy.egress.dnsNamespace` | `kube-system` | Namespace of the cluster DNS (pods `k8s-app=kube-dns`, port 53). |
| `networkPolicy.egress.apiServerCIDRs` | `[]` | CIDRs of the Kubernetes API server (the kubernetes Service IP and the endpoints). Required with `rbac.k8sConnector.enabled`. |
| `networkPolicy.egress.apiServerPorts` | `[443, 6443]` | TCP ports of the API server. |
| `networkPolicy.egress.extra` | `[]` | Other destinations, each `{name, cidr, except, ports}` (TCP): the OIDC issuer, the ntfy server, webhooks, AWS STS (443), and Kubernetes clusters other than this one. Never SSH hosts: aja only signs certificates. A `0.0.0.0/0` entry must carry `except` with the private ranges. The render fails when this is empty and oidc, webhooks, ntfy, clusters, the AWS connector or a Targets text are configured (unless `allowAll` or `egress.enabled=false`). The operator needs no entry: it is reached through the API server. |
| `persistence.enabled` | `true` | Use a PVC for the state. When false, the state is in an emptyDir and is lost. |
| `persistence.existingClaim` | `""` | Use this claim. Make no new claim. |
| `persistence.storageClass` | `""` | Storage class. Empty is the cluster default. `"-"` is `""`. |
| `persistence.size`, `persistence.accessModes`, `persistence.annotations` | `1Gi`, `[ReadWriteOnce]`, `{}` | State volume size (string), access modes and PVC annotations. |
| `imagePullSecrets` | `[]` | Names of image pull Secrets. |
| `serviceAccount.create`, `serviceAccount.name`, `serviceAccount.annotations` | `true`, `""`, `{}` | Make the ServiceAccount, set its name (empty means the fullname) and annotations (workload identity, IRSA). |
| `rbac.k8sConnector.enabled` | `false` | Bind the ServiceAccount to a ClusterRole. |
| `rbac.k8sConnector.clusterRole` | `""` | ClusterRole to bind. Leave it empty when you set `createClusterRole`. |
| `rbac.k8sConnector.createClusterRole` | `false` | Make the issuer ClusterRole of direct mode (`<release>-issuer`) and bind it. See "Issuer ClusterRole" below. |
| `rbac.k8sConnector.grantableRules` | `[]` | The rules aja may grant, as ClusterRole rules (`apiGroups`, `resources`, `verbs`, optional `resourceNames`). Used with `createClusterRole`. |
| `secrets.existingSecret` | `""` | A Secret you made (keys `ca_key`, `slack_url`, `slack_bot_token`, `oidc_secret`). For the Slack app set `config.slack.bot_token_file` to `/etc/aja-secrets/slack_bot_token` and allow slack.com (TCP 443) in `networkPolicy.egress.extra`. |
| `secrets.keys` | `[]` | The keys that the Secret holds and aja must use. The values are `ca_key` and `ca_key_next` (the next CA key of a rotation; it needs `ca_key`, and sets `ca_next_key_file`). With no listed key, aja makes its own SSH CA key. |
| `secrets.externalSecret.*` | off | Sync the Secret with External Secrets: `enabled`, `secretStoreRef.name/kind`, `remoteKey`, `properties`, `refreshInterval`. |
| `secrets.create.*` | off | Render the Secret from values (testing only): `enabled`, `name`, `caKey`, `slackURL`, `slackBotToken`, `oidcSecret`. |
| `aws.enabled` | `false` | Turn on the AWS connector. |
| `aws.region` | `""` | STS region (required when on). |
| `aws.endpoint`, `aws.max_ttl`, `aws.source_ip` | empty | Optional keys of the connector section. |
| `aws.accounts` | `{}` | Moved in 0.4: write `aws_account` blocks in the Targets text. Setting it fails the render. |
| `aws.saml.existingSecret` | `""` | Secret with the keys `saml_key` and `saml_cert` (the SAML signing key and certificate of aja). |
| `aws.saml.entity_id` | `""` | SAML entity id (the issuer). Empty means `public_url` + `/aws/saml`. |
| `imagePullSecret.externalSecret.*` | off | Sync an image pull Secret: `enabled`, `name`, `secretStoreRef.name/kind`, `remoteKey`, `registry`. |
| `backup.enabled` | `true` | Make the backup CronJob. |
| `backup.schedule` | `"17 2 * * *"` | Cron schedule (string). |
| `backup.keep` | `14` | Number of archives to keep. |
| `backup.activeDeadlineSeconds` | `3600` | Longest run time of one backup Job, in seconds. After this the Job fails. |
| `backup.startingDeadlineSeconds` | `300` | Latest start after the scheduled time, in seconds. A later run is skipped. |
| `backup.image.repository`, `backup.image.tag`, `backup.image.digest`, `backup.image.pullPolicy` | `busybox`, `1.36.1`, `""`, `IfNotPresent` | Backup image (it needs sh, tar and ls). A digest wins over the tag. |
| `backup.resources` | 10m/32Mi requests, 200m/128Mi limits | Resources of the backup container. |
| `backup.persistence.enabled` | `true` | Use a PVC for the archives. When false, the archives are in an emptyDir and are lost. |
| `backup.persistence.existingClaim` | `""` | Use this claim for the archives. |
| `backup.persistence.storageClass` | `""` | Storage class. Empty is the cluster default. `"-"` is `""`. |
| `backup.persistence.size`, `backup.persistence.accessModes` | `1Gi`, `[ReadWriteOnce]` | Backup volume size (string) and access modes. |
| `config` | `{}` | Server configuration, written to `config.json`. |
| `policy.people`, `policy.targets`, `policy.rules` | `""` | The three texts of a new install, copied once when the state has none. Set all three or none. |
