# aja-operator deployment

The operator is in this repository: the code is in `operator/`, the chart is `charts/aja-operator` and the image is `ghcr.io/ajahq/aja-operator`. It is released together with aja and, from the next release, has the same version. See also the [operator overview](../operator/README.md).

## Install

Some values have no default and the render fails, naming the value, until you
set them: `trust.cluster`, `trust.rp_id`, `trust.origin`, at least one entry
in `trust.namespaces` (a namespace that already exists) and at least
`trust.required_approvals` (default 1) distinct `trust.approvers` (the operator
refuses to start otherwise). `trust.origin` must be
`https://`: the operator refuses `http://` origins, so local testing (kind,
minikube) needs TLS in front of aja too. `networkPolicy.apiServerCIDRs` is also
required unless you set `networkPolicy.enabled=false`.

Minimal install:

```sh
kubectl create namespace my-app   # a namespace the operator may grant access in
helm install aja-operator charts/aja-operator \
  --namespace aja-system --create-namespace \
  --set trust.cluster=my-cluster \
  --set trust.rp_id=aja.example.com \
  --set trust.origin=https://aja.example.com \
  --set 'trust.namespaces.my-app.pods={get,list}' \
  --set 'networkPolicy.apiServerCIDRs={10.96.0.1/32}' \
  -f trust-values.yaml   # the trust: block that aja exports (see "Trust values from aja")
```

To install a release, replace `charts/aja-operator` with
`oci://ghcr.io/ajahq/charts/aja-operator --version X.Y.Z`.

The image defaults to `ghcr.io/ajahq/aja-operator` at the chart's
appVersion (override with `image.repository` / `image.tag`; a private registry
needs `imagePullSecrets`). The operator pod restarts on `helm upgrade` when the
trust values change (`checksum/config` annotation).

### Trust values from aja

Do not write `trust.approvers` by hand. aja exports the trust values for each
cluster that is in operator mode: the cluster, the API server, the relying
party, the origin and one approver entry for each passkey of each person who
can approve for that cluster. The file has public keys only. Get it in one of
these ways:

- On the **Targets** page of aja, the panel **Operator trust values** under the
  cluster has the text and a **Copy** button.
- On the aja server: `aja operator-values --config /etc/aja/config.json --cluster my-cluster`.
- From the API, signed in as an owner, an admin or a Targets approver:
  `GET /api/targets/k8s/my-cluster/operator-values`.

Save the text as `trust-values.yaml` and pass it to Helm with `-f`. Each approver
has a comment with the fingerprint of the key: `SHA256:` and the base64 of the
SHA-256 hash of the SPKI public key. The operator logs the same fingerprint for
each approver when it starts and when a reload changes the approvers:

```sh
kubectl -n aja-system logs deploy/aja-operator | grep approver_loaded
```

When you install the operator you trust aja to show the right keys, like
accepting an SSH host key the first time. The same fingerprint is on the
Passkeys page of each person in aja. The comparison catches mistakes and old
exports. It does not catch an aja that was already compromised at setup,
because aja also serves that page. Two checks do not depend on aja:

1. Each approver reads the `approver_loaded` lines in the operator log. The log
   must show their name once for each passkey that they own, and no name that
   they do not know.
2. One real test approval must be accepted by the operator.

Once the operator runs, the trust document is in the cluster: a compromised aja
cannot add an approver or lower `trust.required_approvals`. The operator takes
the larger of `trust.required_approvals` and the number in each signed grant,
and aja writes the number in the grant. The cluster therefore enforces one
quorum and one list of approvers for all of its grants, whatever the rules in
aja say. The export sets the quorum to the largest number that any rule for the
cluster asks for. A rule that asks for fewer approvals has its grants refused
until it asks for that many.

`approvers` (the passkeys allowed to approve grants) is a list; each entry needs
`name`, `credential_id`, `public_key_spki` and `alg`. `charts/aja-operator/ci/full-values.yaml` is a complete example (the CI chart job lints
and templates it).

Full list of values: `image.{repository,tag,digest,pullPolicy}`,
`trust.{cluster,rp_id,origin,identity_namespace,required_approvals,max_ttl_seconds,maxApprovalWindowSeconds,approvers,namespaces}`,
`createIdentityNamespace`, `resources`, `interval`,
`client.{enabled,serviceAccount.{create,name,namespace}}`, `imagePullSecrets`,
`networkPolicy.{enabled,apiServerCIDRs,apiServerPorts}`. See `values.yaml`.

The chart installs:

- the `accessgrants.aja.dev` CRD (under `crds/`, so it is applied before the templates);
- the identity namespace (`aja-identities` by default; disable with
  `--set createIdentityNamespace=false`), labelled Pod Security `restricted`
  and carrying a `ResourceQuota` (`aja-identities-no-pods`) of zero pods, so
  nothing can run there and mount an `aja-*` ServiceAccount token. With
  `createIdentityNamespace=false` (an existing namespace) the quota is still
  rendered while `identityNamespace.lockdown` is true (the default), but the
  chart cannot label a namespace it does not own: whoever owns it must set
  `pod-security.kubernetes.io/enforce=restricted` on it. The ServiceAccounts
  the operator creates also set `automountServiceAccountToken: false`;
- the operator's ServiceAccount, trust ConfigMap and single-replica Deployment;
- RBAC: a ClusterRole/Binding for `accessgrants` and `accessgrants/status`, a
  Role/Binding in the identity namespace for ServiceAccounts and token requests,
  a Role/Binding in the release namespace for the issued-grant record
  (`aja-operator-issued`), and, for each namespace in `values.trust.namespaces`, a
  Role/Binding that mirrors that namespace's ceiling so the operator can grant it;
- a NetworkPolicy (egress to DNS and the API server, ingress to the health port
  only). `networkPolicy.apiServerCIDRs` is required when it is enabled: the
  render fails without it, because the policy would otherwise allow DNS alone.

The trust document lives in `values.yaml` under `trust` and is mounted read-only
to `/etc/aja/trust.json`. `trust.maxApprovalWindowSeconds` (3600 by default) is
the operator's cap on the approval window of a signed grant; it is rendered into
the trust document as `max_approval_window_seconds`.

The Deployment sets `POD_NAMESPACE` from `metadata.namespace`: the operator
stores the ids of the grants it has issued in the `aja-operator-issued`
ConfigMap in its own namespace, and refuses to start without it. aja cannot
write that record — its ClusterRole has no access to configmaps.

The Deployment uses the `Recreate` update strategy so that two operators never
run at the same time during a rolling upgrade: two operators could both see
the same grant as unissued and issue it twice.

Set `image.digest` (`sha256:…`) to run the exact reviewed image: the
Deployment then uses `repository@digest` and ignores `image.tag`.
`image.pullPolicy` defaults to `IfNotPresent`.

## Ceiling warning

**Read this before adding a verb to `trust.namespaces`.** Anything that lets
the agent create or change a pod template — `create`, `update` or `patch` on
`pods`, `deployments`, `statefulsets`, `daemonsets`, `replicasets`, `jobs` or
`cronjobs` — lets it run any image as **any ServiceAccount in that
namespace**, and so act with that ServiceAccount's RBAC. Treat those verbs as
namespace-wide impersonation, not as "may restart a deployment". The chart ships no default
ceiling; the examples that include `patch` on `deployments.apps` or `delete` on
`pods` are for a lab only, so do not use them for a namespace whose
ServiceAccounts hold anything worth taking.

The operator's objects are created from the verified grant id, so their names
are predictable (`aja-<id without req_>` in the identity namespace and in the
ceiling namespace). A principal that already holds `bind` or
`create rolebindings` in a ceiling namespace could pre-bind that
ServiceAccount name before the grant is issued. The operator's identity-namespace
RBAC does not grant that, but review who else holds it in each ceiling
namespace.

## `client`

The `client` values (enabled by default) install a `ClusterRole` and
`ClusterRoleBinding` named `aja-operator-client` that grant `create`, `get`,
`list` and `delete` on `accessgrants.aja.dev` (the access broker's own minimal
permissions) and bind them to the aja client ServiceAccount. They do not grant
`update`, `patch`, or anything on `accessgrants/status`. This is independent of
the operator's own RBAC above.

With `client.serviceAccount.create=true` (the default) the chart also creates
the ServiceAccount (`client.serviceAccount.name`, default `aja-client`, in
`client.serviceAccount.namespace`, default the release namespace). It does
**not** create a long-lived token Secret by default: aja-server binds to the
ClusterRole with its own projected, expiring token, which is what you should
use. If you really need a stored token, set
`client.serviceAccount.createTokenSecret=true` for a Secret of type
`kubernetes.io/service-account-token` named `<name>-token`; write it to a
file and point aja's `token_file` at it:

```sh
kubectl -n aja-system get secret aja-client-token -o jsonpath='{.data.token}' | base64 -d > /etc/aja/token
chmod 600 /etc/aja/token
```

The token does not expire until the Secret is deleted, so treat the file like a
password. Set `client.serviceAccount.create=false` to bind an existing
ServiceAccount instead (then `client.serviceAccount.name` is required), or
`client.enabled=false` to install no client RBAC at all.

## Example AccessGrant

`metadata.name` must be the grant document's `id` with `_` replaced by `-`
(`req_ab12…` becomes `req-ab12…`; Kubernetes rejects underscores in names).
`spec` is immutable after creation. The CRD caps `spec.grant` at 16384
characters, each approval field at 4096 and `approvals` at 16 entries.

```yaml
apiVersion: aja.dev/v1alpha1
kind: AccessGrant
metadata:
  name: req-ab12
spec:
  grant: <base64 of the exact grant document bytes>
  approvals:
    - credential_id: <base64url>
      client_data_json: <base64url>
      authenticator_data: <base64url>
      signature: <base64url>
```

## Reading the status

```sh
kubectl get accessgrant req-ab12 -o jsonpath='{.status}'
```

| field          | meaning                                                        |
|----------------|----------------------------------------------------------------|
| `phase`        | `Pending` → `Issued` / `Rejected` / `Expired`                   |
| `reason`       | error code when `Rejected` (e.g. `not_enough_approvals`)        |
| `message`      | plain words for the reason; set for `unsupported_grant_version` (the version received and the versions accepted) |
| `grantDigest`  | hex SHA-256 of the grant bytes                                   |
| `namespace`    | namespace where the Role/RoleBinding were created               |
| `serviceAccount` | identity ServiceAccount, e.g. `aja-identities/aja-ab12`       |
| `issuedAt`     | unix seconds of issuance                                         |
| `expiresAt`    | unix seconds when the grant expires and objects are deleted     |
| `sealedToken`  | base64 of the token sealed to the requesting agent's X25519 key; only present while `Issued` and only readable by that agent |

`kubectl get accessgrants` shows the `PHASE`, `REASON` and `EXPIRES` columns
directly.
