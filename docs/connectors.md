# Connectors

A connector turns an approved scope into a credential. aja issues three kinds of access: SSH certificates,
Kubernetes access and AWS sessions. Only AWS goes through a connector (`internal/connector/aws`); the server
issues SSH and Kubernetes itself (sections 2 and 3). To add a new connector, follow
[connectors/adding-a-connector.md](connectors/adding-a-connector.md), with AWS as the model.

## 1. Connector core (`internal/connector`)

The package holds the vocabulary: interface, scope, ceiling, plan digest, lease and registry.

```go
type Connector interface {
    Kind() Kind
    Ceiling() Ceiling
    Validate(scope Scope) error
    Prepare(ctx, scope Scope, now time.Time) (Prepared, error)   // offline, no side effect
    Issue(ctx, scope Scope, p Prepared, d Delivery, lease Lease, now time.Time) (Issued, error)
    Revoke(ctx, lease Lease) error      // may return ErrNotRevocable
    Cleanup(ctx, lease Lease) error
    Health(ctx) Health
    AuditFields(lease Lease) map[string]string
    SecretValues() []string
}
```

- Kinds: `aws`.
- `Scope` has `Kind`, `TTLSeconds`, `GrantID`, `GrantDigest`, `RuleNames`, `PolicyVersion` and the per-kind
  field `AWS`: `AWSScope{Account, Role, AccountID, RoleARN, SAMLProviderARN, Actions, Resources, Regions, Agent,
  Approver}`. A new connector adds its own field.
- `Ceiling` is the operator limit: `Target(name)`, `Allowed(target, op, value)`, `MaxTTLSeconds()`.
- `PlanDigest(scope)` is the SHA-256 of the canonical JSON of `{kind, ttl_seconds, rule_names, policy_version,
  <kind scope>}`. It excludes `GrantID`, `GrantDigest` and `AWS.Approver`, and writes lists as non-nil. `Issue`
  refuses a plan whose digest differs (`plan_mismatch`). Put into the digest everything that the approver sees
  and the backend enforces. Keep out anything that changes between approval and issue.
- `Prepared` holds a `Description` (a sentence and rows `{Key, Value, Write}`), `TTLSeconds` and `PlanDigest`.
  `Issued` holds `Public` (map), `Secret`, `Sealed`, `NotAfter` and `ConnectorData`.
- `Lease`: the server writes it with the state `issuing` before it calls `Issue`. AWS `Revoke` returns
  `ErrNotRevocable`.
- The registry (`Register`, `Types`, `New`) takes a factory per kind. A duplicate kind panics. The `aws` package
  registers in `init()`. `internal/server/connector.go` (`buildConnectors`) builds AWS only when the `aws`
  config block exists, at startup and on a Targets apply, and logs its health on the 30 s tick.
- Policy blocks: the policy package compiles every block itself (`compileSSH`, `compileK8s` and `compileAWS`
  in `compileRule`). There is no block registry.

The server runs AWS through `Validate`, `Prepare` and `Issue` (`issueAWS` in `internal/server/aws.go`). It
issues SSH and Kubernetes through `sshca` and `internal/k8s` directly, with no connector.

## 2. SSH

The server signs an OpenSSH user certificate with `ca_key_file`. The host must trust the CA
(`TrustedUserCAKeys`) and list the principal (`AuthorizedPrincipalsFile`).

Request: `POST /api/requests` with `host`, `login`, `public_key`, `ttl_seconds`, `command`, `reason`
([api.md](api.md) section 2). The public key must be one `ssh-ed25519` key and not a certificate. The
fingerprint goes into the grant.

Certificate (`sshca.Build`):

| Field | Value |
|---|---|
| Type | user |
| Key | the agent public key |
| `KeyId` | the request id |
| Serial | the first 8 bytes of the grant digest, big-endian |
| Principals | one: `login@host` |
| `ValidAfter` | now minus 60 s |
| `ValidBefore` | now plus TTL |
| With a command | critical option `force-command` equal to the command; no extensions |
| Without a command | extension `permit-pty` only |

The certificate has no `source-address`, no port forwarding, no agent forwarding, no X11 and no `user-rc`.

The answer to the agent has `certificate` (an `authorized_keys` line), `known_hosts` (a line `host key` or
`[host]:port key`; port 22 is written without brackets), `address`, `principal`, `valid_before` (RFC 3339,
UTC). There is no secret, because the agent keeps its private key. Health checks that the CA is loaded and that
hosts have an address. A certificate cannot be revoked; the audit records `revoke_unsupported`.

Host configuration: `internal/config/config.go` (for deployers, `/docs/configuration`). The `aja request` command writes the key, the
certificate and `known_hosts` and prints the `ssh` command.

## 3. Kubernetes

Config: `clusters.<name>` (`internal/config/config.go`; for deployers, `/docs/add-kubernetes`). `identity_namespace` holds one service
account per request. Request: `POST /api/k8s/requests` with `cluster`, `namespace`, `rules`
(`[{resource, verbs, names}]`), `ttl_seconds`, `reason`, `recipient_key`.

### Validation order

1. 401 `unauthorized` or `agent_suspended`; 400 `bad_request`.
2. `unknown_cluster` (400), `namespace_not_allowed`.
3. Rules: 1 to 5 rules (else `resource_not_allowed`); each resource is configured for the namespace
   (`resource_not_allowed`); 1 to 5 distinct verbs, each configured (`verb_not_allowed`); at most 5 distinct
   names that are valid DNS-1123 names, at most 253 characters (`bad_names`, pattern `dns1123Name`); a rule with a verb other than
   `get`, `list`, `watch` and no names gives `names_required`.
4. `ttl_seconds` is present and from 600 to `k8s_max_ttl_seconds` (`bad_ttl`).
5. `reason`: 1 to 500 printable ASCII bytes (`bad_reason`).
6. Policy evaluation ([policy.md](policy.md), Evaluation). A refusal is audited as `request_refused`.
7. `recipient_key`: an operator-mode cluster needs a valid key (`bad_recipient_key`). A direct cluster ignores a
   valid key and refuses an invalid one.
8. For direct clusters, allow rules and standing approvals can approve at once. Operator-mode requests always
   wait for a passkey.
9. If the policy version moved: 409 `policy_changed`.

The answer is 201 with `id`, `approve_url` and `state`.

`resource` can have the form `deployments.apps` (group `apps`) or `pods/log` (core group). The form
`<plural>.<group>/<sub>` loses the `/sub` part, so the Role covers the whole resource. Do not use it until the
code is fixed (`splitResource` in `internal/grant/k8s.go`).

### Direct mode (default)

The grant is `aja-poc/k8s/2` ([architecture.md](architecture.md) section 5). `service_account` is
`<identity_namespace>/aja-<id without req_>`. Issue sequence (`issueK8s`, 10 s per call, labels
`aja.dev/request: <id>` and `aja.dev/expires: <unix time of now plus TTL>` on every object). It follows the
AWS protocol (`issueAWS`):

- Under `s.mu`, the completing decision is stored as `issuing` in one state write (never as `approved`). This
  is before any cluster call. A second decision on an `issuing` request gives 409 `not_pending`. The state is
  never `approved` on disk before the token exists.
- `s.mu` is released for the four cluster calls below. Other API calls are not blocked.
- `s.mu` is taken again. If the request is still `issuing`, it becomes `approved` with the token in memory,
  the state is stored, and only then the audit entry `approved` and the webhook are written (and the standing
  approval is created). A failed issue has no `approved` entry: the objects are deleted, the state is
  `failed` (`k8s_error`) and `issue_failed` is audited.
- If the state changed meanwhile (the agent was suspended or the charter ended), the new objects are deleted,
  the token is dropped and `issue_discarded` is audited with the reason. The request stays `failed` with the reason
  (`agent_suspended`, `charter_revoked`, `charter_expired`).
- A restart that finds a direct-mode request in `issuing` deletes its labelled objects at once (best effort),
  sets `failed` and audits `issue_failed` once ("issue interrupted by a restart"). The request is never issued
  again. The agent requests again. Operator mode is not changed.

The steps:

1. ServiceAccount in `identity_namespace`, with `automountServiceAccountToken: false`.
2. Role in the target namespace with the approved `apiGroups`, `resources`, `verbs` and, when set,
   `resourceNames`.
3. RoleBinding from the Role to the service account.
4. TokenRequest with `expirationSeconds` equal to the TTL. The token must be non-empty; the expiry must be in
   the future and at most TTL plus 60 s ahead. `valid_before` is that expiry.

Steps 1 and 2 are sent together (the RoleBinding needs the Role). Step 3 follows, and the token is requested only
after the RoleBinding exists, so a token is never live without its binding. The step named in `issue_failed` is
the one that failed. On failure, aja deletes the objects in reverse order (404 is fine); that includes the Role
when only the service account failed. The request becomes `failed` with
`k8s_error`. The audit event `issue_failed` names the step (`serviceaccount`, `role`, `rolebinding`, `token`),
the HTTP status and at most 300 bytes of the Kubernetes status message. It never contains the token.

The token stays in memory (`k8sToken`) and not in state, audit or logs. `GET /api/requests/{id}` returns it to
the requesting agent with `cluster`, `api_server`, `ca`, `namespace`, `valid_before`, until `valid_before`.
After `valid_before` the state reads `expired`.

A normal restart of the server loses the token. The access stays on the cluster until `valid_before`, but
nobody can read the token again. For such a request `GET /api/requests/{id}` has `state` `approved`, no token,
`error` `token_not_available` and a `note`. The request page says the same. The agent must request again.
`aja k8s` stops with a clear message.

Revoke: when the agent is suspended or the charter ends, aja takes the token away, sets the request to `failed`
with the reason (`agent_suspended`, `charter_revoked`, `charter_expired`), audits `revoked` with the reason, and
deletes the three objects. If a delete fails, the periodic sweep deletes the objects later as orphans.

Cleanup (every 30 s, `periodicK8sCleanup`): for each approved request past `valid_before`, delete the
RoleBinding, the Role and the ServiceAccount (the three deletes go out together, several requests at a time);
retry on error; then mark it cleaned and audit `cleaned`. At
startup (`startupK8sCleanup`, direct clusters only) aja lists objects with the label `aja.dev/request` and
deletes those whose `aja.dev/expires` has passed or is not a number (only a fault or tampering makes it so).
This also removes the leftovers of a failed rollback. The sweep also deletes the objects of a request that
holds no access (not `approved`, or past `valid_before`). It audits one `cleaned` entry for each request id
and sweep: reason `orphan` when the request is in the state, `expired_unknown` when it is not. Objects
without the label `aja.dev/request` are never touched. Objects of an unknown request with an expiry in the
future are kept (they may belong to another aja install). A request that is `issuing` is never an orphan.

### Operator mode

The cluster has `mode: operator`. `token_file` holds the token of a service account that you create, for
example `aja-client`. The operator chart does not create it: `client.serviceAccount.*` of the chart binds a
service account that exists already. The account needs only `create`, `get`, `list` and `delete` on
`accessgrants.aja.dev`. After the operator chart has installed the CRD, run:

```sh
kubectl -n aja-system create serviceaccount aja-client
kubectl create clusterrole aja-broker-client --verb=create,get,list,delete --resource=accessgrants.aja.dev
kubectl create clusterrolebinding aja-broker-client --clusterrole=aja-broker-client \
  --serviceaccount=aja-system:aja-client
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: Secret
type: kubernetes.io/service-account-token
metadata:
  name: aja-client-token
  namespace: aja-system
  annotations:
    kubernetes.io/service-account.name: aja-client
EOF
kubectl -n aja-system get secret aja-client-token -o jsonpath='{.data.token}' | base64 -d > /etc/aja/token
chmod 600 /etc/aja/token
```

Set `token_file` to `/etc/aja/token`. The token does not expire until you delete the Secret. The
`aja-operator` program (a separate repository) holds the rights to create roles.

1. A person approves with a passkey. An agent decision gives 403 `operator_needs_passkey`. A matching allow rule gives
   403 `allow_not_supported_in_operator_mode`. Allow rules and
   standing approvals are off.
2. aja stores each raw assertion and creates a cluster-scoped `AccessGrant` (`aja.dev/v1alpha1`, path
   `/apis/aja.dev/v1alpha1/accessgrants/<id with _ replaced by ->`). `spec.grant` is the base64 of the grant
   bytes (`aja/k8s-grant/4`). The grant carries `approvals_required` (1 to 16), the number of distinct approvers the
   matching rules need (rules whose approver teams overlap count as the largest `approvals` among them, rules whose teams share nobody add up), inside the signed bytes. The operator needs at least
   that many distinct passkey signatures, or its own `required_approvals` if that is higher. The approval page shows
   "Needs N approvals" from the same field. The operator accepts only version 4. An operator that does not
   accept the version answers `Rejected` with the reason `unsupported_grant_version` and a `message` that names the
   versions it accepts. The request fails with `operator_rejected:unsupported_grant_version`, and the message to the agent
   and on the request page says to upgrade the operator. An older operator answers `Rejected` (`bad_grant`) and the
   request fails with `operator_rejected:bad_grant`. A request that was pending in 0.4.3 is
   cancelled at start (`grant_format_changed`); the agent asks again. If a policy change alters the number for a
   waiting request, it is cancelled (`policy_changed`) and the agent asks again. `spec.approvals` is the list of assertions `{credential_id, client_data_json,
   authenticator_data, signature}`. A 409 on create counts as success.
3. The request stays `approved` (the agent sees `issuing`) with `valid_before` equal to now plus TTL.
4. The operator verifies the passkey signatures and the policy, creates the objects, and writes `status`:
   `phase` (`Issued`, `Rejected`, `Expired`), `reason`, `message`, `grantDigest`, `namespace`, `serviceAccount`, `issuedAt`,
   `expiresAt`, `sealedToken`.
5. Every 30 s `sweepOperatorGrants` reads the status. `Issued` with `expiresAt` and `sealedToken`: store them
   and audit `issued`. `Rejected`: fail with `operator_rejected:<reason>`. `Expired`: fail with
   `operator_expired`. Missing AccessGrant, or no status after 2 min: fail with `operator_timeout`. The timer is
   not persisted, so it restarts after a server restart.
6. A failed request gets its AccessGrant deleted (retried each tick). At expiry aja deletes only the
   AccessGrant. The operator removes the objects.

The agent opens `sealed_token` with the X25519 key in `~/.aja-poc/requests/<id>/x25519.key`. The CLI deletes the
key after it writes the kubeconfig (`cannot_open_sealed_token` on failure).

Client: `aja k8s --rule 'resource:verb[,verb][:name[,name]]' ...` writes `~/.aja-poc/requests/<id>/kubeconfig`
(only `get`, `list` and `watch` may leave out the name; any other verb, such as `delete`, needs one, or the server answers `names_required`)
(directory 0700, file 0600) and prints `KUBECONFIG=<path>`. The CLI polls every 2 s for up to 15 min. A connection error does not stop it: it tries again with a longer
wait (2 s, doubling up to 30 s) until the 15 min end. When a request ends without access (denied, failed,
expired, cancelled), the CLI deletes the private key `x25519.key`.

### Agent setup: client and sealed secrets

An agent gets the client from the server: `GET /download/aja` and `GET /download/aja.sha256`
([api.md](api.md)). The client makes the X25519 key pair, sends the public key as `recipient_key`, opens
`sealed_token` or `sealed_credentials` with `box.OpenAnonymous`, and writes the kubeconfig or the credential
files. The skill (`/skills/aja/SKILL.md`) also has a raw HTTP fallback for an agent that cannot run the client:
the value is the standard base64 of a libsodium sealed box (`crypto_box_seal`). The Kubernetes plaintext is the
bare bearer token. The kubeconfig comes from `api_server`, `ca` and `namespace` in the same response. The AWS
plaintext is the JSON `{access_key_id, secret_access_key, session_token, expiration}`. Tests
(`download_internal_test.go`) check that `sealToRecipient` (the AWS sealing function) makes a box that
`box.OpenAnonymous` opens, and that the Python recipe in the skill opens it. The operator makes the
Kubernetes `sealed_token` outside this repository, so no test here covers it. The format is the same.

## 4. AWS

aja is a SAML identity provider for AWS and holds no AWS credentials. The server signs a SAML assertion and calls
STS `AssumeRoleWithSAML` with a session policy that it builds from the approved scope. The session policy can only
narrow the role. Prerequisites in AWS: [deploy/aws](../deploy/aws) (Terraform and CloudFormation for the SAML
provider and the target roles) and the in-app page `/docs/aws`. The signing key and certificate come from
`aja aws saml-keygen`; the metadata for the SAML provider is `GET /aws/saml/metadata.xml` or
`aja aws saml-metadata`.

### Request (`POST /api/aws/requests`, `internal/server/aws.go`)

Body: `account`, `role`, `actions`, `resources`, `regions`, `ttl_seconds`, `reason`, `recipient_key`.
`awsValidate` maps connector codes to API codes: unknown account or role gives 404
`unknown_account_or_role`; an agent that the rule does not allow gives 403 `agent_not_allowed`; a denied service
gives `aws_denied_service`; invalid parameters give `action_not_allowed`, `resource_not_allowed`, `bad_ttl` or
`bad_request`. One refusal class hides the difference between an unknown role and an action not allowed, so an
agent cannot map the configuration.

Limits: an action matches `^([A-Za-z0-9-]+):([A-Za-z0-9*]+)$` and is at most 128 bytes. A resource is `*` or
`^arn:[A-Za-z0-9*:/._+=,@-]+$` and is at most 1024 bytes. The API accepts at most 20 items per list; the
connector accepts at most 32. Regions: at most 10. TTL: 900 s up to the role `max_ttl` (at most 43200 s).
`sts`, `iam` and `organizations` actions are always refused, whatever the ceiling says. A wildcard service is
refused.

### Approval and issue

1. Only a person with a passkey approves (`aws_needs_passkey`). Allow rules and standing approvals are off.
2. The grant (`aja/aws-grant/2`) holds `account`, `account_id`, `role`, `role_arn`, `saml_provider_arn`. At issue time `issueAWS`
   compares them with the current configuration. A difference fails the request with `aws_error` ("role
   configuration changed since approval"). This is the identity drift check.
3. The session policy is exactly
   `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":[...],"Resource":[...],"Condition":{...}}]}`.
   Lists are sorted and without duplicates. The `Condition` holds `IpAddress` with `aws:SourceIp` when
   `source_ip` is set, and `StringEquals` with `aws:RequestedRegion` when regions are set. The policy has at
   most 2048 bytes.
4. The assertion (`internal/connector/aws/saml.go`) has the issuer `aws.saml.entity_id`, the agent name as
   NameID, `https://signin.aws.amazon.com/saml` as audience and recipient, and a validity of 2 minutes. Its
   attributes are `Role` (`<role arn>,<provider arn>`), `RoleSessionName` (the request id), `SourceIdentity`
   (the agent name), `SessionDuration` and the principal tags `aja-request`, `aja-agent`, `aja-approver` (the
   approver is the person who signed). The assertion is signed (enveloped, exclusive c14n, RSA-SHA256) with
   `goxmldsig`; it never leaves the server.
5. The STS call (`internal/connector/aws/sts.go`) is an unsigned Query API POST: `Action=AssumeRoleWithSAML`,
   version `2011-06-15`, `RoleArn`, `PrincipalArn` (the SAML provider), `SAMLAssertion`, `Policy` and
   `DurationSeconds`. The timeout is 30 s, the response limit 64 KiB, and redirects are not followed. The request
   is stored as `issuing` first. The server releases `s.mu` for the call and checks the state again after it.
6. Public result: `access_key_id`, `assumed_role_arn`, `expiration`, `region`. The secret JSON
   `{secret_access_key, session_token}` is sealed to `recipient_key` and stored as `sealed_credentials`.
7. The agent collects the result with `aja aws` or the MCP tool `aja_aws_wait`. `--format process` prints the
   `credential_process` JSON. `--format env` prints `export` lines.

Failure codes on the request: `aws_error`, `aws_sts_error`, `forbidden_by_connector`, `invalid_params`,
`plan_mismatch`. STS credentials cannot be revoked. A revoke attempt audits `revoke_unsupported`. At expiry
the sweep audits `cleaned`.

Health: the connector shows the SAML mode, the entity id and the expiry of the signing certificate (a warning
within 30 days, not OK after expiry). It makes no STS call.

The risk level shown to the approver is a function of the request (`awsRisk`). It is never low.
