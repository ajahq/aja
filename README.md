<p align="center"><img src="assets/brand/aja-icon.svg" width="112" alt="aja icon: a keyhole inside a countdown ring"></p>

# aja

**a**gent **j**ust-in-time **a**ccess

**Just-in-time access for AI agents, approved by a person's passkey and enforced by the cluster itself.**

aja gives an agent a short-lived credential for one exact scope, only after the right person signs that scope with a passkey. It has no AI inside. Every decision depends only on signed inputs, configuration and the clock.

Kubernetes is the main target. SSH and AWS use the same approval flow.

## The problem

An AI agent that works on real systems needs real access. The usual answer is a standing credential: a kubeconfig, an SSH key or an AWS key. A standing credential stays valid when nobody watches. A prompt-injected or buggy agent can use it for anything it allows.

aja removes the standing credential. The agent requests the exact scope that a task needs, for example "get and list pods in one namespace for 15 minutes". A person approves that scope. The agent gets a credential that fits the scope and expires on its own.

## How a grant flows

### Kubernetes

In operator mode, the cluster does not have to trust aja. The operator (`aja-operator`) runs in the cluster. It verifies the passkey signatures itself, against approver keys that you put in the cluster.

```mermaid
sequenceDiagram
    participant Agent
    participant aja as aja server
    participant Person
    participant Op as aja-operator (in the cluster)
    participant API as Kubernetes API

    Agent->>aja: request (cluster, namespace, rules, ttl, recipient key)
    aja->>aja: check policy, build grant, compute digest
    aja-->>Person: approval link (passkey challenge = grant digest)
    Person->>aja: passkey assertion signing the digest
    aja->>Op: AccessGrant (grant bytes + assertions)
    Op->>Op: verify signatures against the cluster's own approver keys
    Op->>Op: check ceiling, TTL, replay record
    Op->>API: ServiceAccount, Role, RoleBinding, token
    Op-->>aja: token sealed to the agent's key
    aja-->>Agent: sealed token
    Agent->>API: kubectl with the token
    Note over Op,API: at expiry the operator deletes the objects
```

The cluster holds the trust: the approver keys, the namespaces and verbs that a grant may contain, and a time limit. A grant outside that ceiling fails, even with valid signatures. The operator records each grant that it issues, so aja cannot make it issue the same grant twice. The token is sealed to the key of the agent. Only the agent can open it.

The Role in the grant holds exactly the approved resources, verbs and object names. The ServiceAccount has no other rights.

### SSH

```mermaid
sequenceDiagram
    participant Agent
    participant aja
    participant Person
    participant Host

    Agent->>aja: request (host, login, command, ttl)
    aja->>aja: check policy, build grant, compute digest
    aja-->>Person: approval link (passkey challenge = grant digest)
    Person->>aja: passkey assertion signing the digest
    aja->>aja: verify signature, issue SSH certificate
    aja-->>Agent: certificate + known_hosts + ssh command
    Agent->>Host: ssh with the certificate
    Note over Agent,Host: certificate expires after TTL
```

aja signs an OpenSSH user certificate with its CA. A requested command becomes a `force-command` in the certificate. For AWS, aja is a SAML identity provider. It assumes an IAM role with a session policy that can only narrow the role. The page [docs/security.md](docs/security.md) says what each connector limits.

## What makes it different

- **Deterministic. No AI in the product.** Policy evaluation is a pure function. The same inputs always give the same decision. A model cannot talk aja into a grant.
- **The passkey signs the exact grant.** The WebAuthn challenge is the SHA-256 digest of the grant bytes. The browser computes it from the bytes that it fetched, and shows the scope from the same bytes. A deny signs a different challenge, so a captured deny never works as an approval.
- **Deny wins.** A deny rule beats every allow rule. Anything that is unknown, malformed or unverifiable is refused.
- **The credential expires on its own.** Each credential has a TTL. aja and the operator delete the objects that they made.
- **The cluster verifies, not only aja.** In Kubernetes operator mode, a stolen aja server cannot make access that no person signed.
- **One binary and files.** aja has no database. State is JSON files on one volume. The same binary is the server, the agent CLI and the MCP server.
- **Policy changes need the right people.** A change that makes access easier needs an owner's passkey. A two-person rule applies to policy.

Approval may also come from an allow rule (narrow, short, limited in use) or from an approver agent that policy names. Kubernetes operator mode and AWS always need a person's passkey.

## Quick start

### Kubernetes (kind and Helm)

Run aja-server and aja-operator in a local kind cluster, approve a first Kubernetes grant with your passkey and watch it expire. You need Docker, kind, Helm, kubectl and [mkcert](https://github.com/FiloSottile/mkcert) (passkeys need a trusted `https://localhost`).

```bash
git clone https://github.com/ajahq/aja && cd aja
deploy/quickstart/kind.sh              # cluster, aja-server and a TLS proxy; prints a setup link
# Open the link and make your passkey. Then:
deploy/quickstart/kind.sh --operator   # aja-operator, trusting your passkey
```

An agent then requests `get` and `list` on pods in a demo namespace for 10 minutes. You approve with the passkey. The agent uses its token. At the expiry, the operator removes the ServiceAccount, Role and RoleBinding. [docs/quickstart-kubernetes.md](docs/quickstart-kubernetes.md) has every step. `deploy/quickstart/verify.sh` runs all of it, with a virtual passkey, on a throwaway cluster.

The Helm charts are the primary install path. The server chart is `deploy/helm/aja-server`. The operator chart is `deploy/helm/aja-operator` in the [aja-operator](https://github.com/ajahq/aja-operator) repository. For a real install, read the chart READMEs. Images: `ghcr.io/ajahq/aja-server` and `ghcr.io/ajahq/aja-operator`.

### Docker Compose (one machine)

Use Compose to try aja on one computer. It starts one container with one state volume.

```bash
cd deploy/compose
export AJA_UID=$(id -u) AJA_GID=$(id -g)
docker compose up
```

The output has a setup link, `http://localhost:8740/setup?token=...`. Open it in a browser on the same computer. Make the first passkey. Compose publishes the port on `127.0.0.1` only. See [deploy/compose/README.md](deploy/compose/README.md). The in-app guide at `/docs/get-started` goes on to the first approved SSH request.

### Build from source

```bash
go build -mod=vendor ./cmd/aja
```

The Go module is `github.com/ajahq/aja`.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/approval-dark.png">
    <img src="assets/screenshots/approval-light.png" width="49%" alt="The approval page: an agent wants to get and list pods in the demo namespace for 10 minutes, with the allowed and not-allowed scope">
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/active-access-dark.png">
    <img src="assets/screenshots/active-access-light.png" width="49%" alt="The Active tab: access in use now, with the time left">
  </picture>
</p>

## Features

- **Kubernetes through aja-operator.** An `AccessGrant` object (`aja.dev/v1alpha1`) carries the grant and the passkey signatures into the cluster. The operator makes a ServiceAccount, a Role, a RoleBinding and a sealed token. A direct mode, where aja holds a small issuer token, also exists.
- **SSH certificates.** Short-lived OpenSSH user certificates, with `force-command` for a fixed command.
- **AWS.** Temporary credentials through SAML and STS, limited by a session policy. aja holds no AWS keys. The credentials are sealed to the agent's key.
- **Policy language.** Three texts: People (roles, teams), Targets (hosts, clusters, AWS accounts) and Rules (`deny`, `allow` and `approve` rules). aja compiles them together and checks them before it applies them.
- **Roles and agents.** Owner, admin and member roles. An owner approves each agent enrollment. An idle agent is suspended (90 days by default).
- **Notifications and audit.** ntfy, Slack and signed webhooks. An append-only audit log.
- **OIDC sign-in.** Sign-in with an OIDC provider. Sign-in grants no approval power: only a passkey approves.
- **MCP server and CLI.** `aja mcp` and the `aja` command let an agent request access.

## Compatibility with aja-operator

aja and [aja-operator](https://github.com/ajahq/aja-operator) have their own version numbers. The only contract between them is the signed grant format and the `AccessGrant` resource. A pair that does not match fails closed: the operator rejects the grant and no access is made.

| aja | aja-operator | Grant format |
|---|---|---|
| 0.4.4 and later | 0.2.0 and later | `aja/k8s-grant/4` |
| 0.4.3 and earlier | 0.1.x | `aja/k8s-grant/3` |

The supported pair is the latest aja with the latest aja-operator. CI tests this pair. When the operator does not accept the grant format, the request fails with `operator_rejected:unsupported_grant_version`. Upgrade the operator.

## Documentation

| Page | Content |
|---|---|
| [docs/security.md](docs/security.md) | Security design: threat model, what the passkey signs, invariants, review history, known limits |
| [docs/how-it-was-built.md](docs/how-it-was-built.md) | How the project was built, and how it was checked |
| [docs/architecture.md](docs/architecture.md) | Components, trust model, request flow, grant and digest |
| [docs/connectors.md](docs/connectors.md) | SSH, Kubernetes and AWS in detail |
| [docs/policy.md](docs/policy.md) | Policy evaluation and policy change |
| [docs/approvals.md](docs/approvals.md) | Allow rules, standing approvals, agent approvals, charters |
| [docs/identity.md](docs/identity.md) | Passkeys, sign-in, sessions, agent enrollment |
| [docs/api.md](docs/api.md) | HTTP routes, audit events, error codes |
| [docs/ci.md](docs/ci.md), [docs/releasing.md](docs/releasing.md) | CI jobs and release steps |
| [docs/web-ui-and-deploy.md](docs/web-ui-and-deploy.md) | Web UI and chart notes for contributors |

The user documentation is part of the server. aja serves it at `/docs`. Its source is `internal/server/docs_templates.html`.

## Status

aja is beta and has a version below 1.0. Expect changes.

- aja runs as one instance. State is files on one persistent volume. Back up the volume. By default the volume also holds the SSH CA key and other generated keys, so protect it like the keys.
- Not supported yet: high availability, SAML sign-in and SCIM.
- The audit log is append-only but has no hash chain. Ship it to storage that you trust.
- A security review of the approval core has found real defects, and each was fixed. See [docs/security.md](docs/security.md). No independent third party has audited aja.

## How it was built

The author designed aja and directed its build. AI agents wrote the code through a harness with task files, acceptance checklists, mechanical gates and a reviewer pass. A second model reviewed the security core adversarially. The product itself contains no AI. Read [docs/how-it-was-built.md](docs/how-it-was-built.md).

## Security

To report a vulnerability, read [SECURITY.md](SECURITY.md). For the design, read [docs/security.md](docs/security.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

Apache License 2.0. Copyright Graham Moore. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
