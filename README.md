<p align="center"><img src="assets/brand/aja-icon.svg" width="112" alt="aja icon: a keyhole inside a countdown ring"></p>

# aja

**a**gent **j**ust-in-time **a**ccess

**Just-in-time access for AI agents, approved by a person's passkey and enforced by the cluster itself.**

aja gives an agent a short-lived credential for one exact scope, only after the right person signs that scope with a passkey. It has no AI inside. Every decision depends only on signed inputs, configuration and the clock.

Kubernetes is the main target. SSH and AWS use the same approval flow.

## What it looks like

You tell your agent: *"Tell me why my pods are dying in my prod cluster. Here's the skill to get access."* The agent has no kubeconfig. This is a real run of Claude Code against a throwaway cluster, with demo data.

### 1. You ask your agent

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/story-ask-dark.png">
    <img src="assets/screenshots/story-ask-light.png" width="100%" alt="A terminal. The person runs claude -p with the question 'Tell me why my pods are dying in my prod cluster' and a link to the aja skill. The agent fetches the skill, runs aja rules, then aja k8s for pods, pod logs, events and deployments in the payments namespace of prod for 10 minutes. aja prints an approval link and the agent asks the person to approve it.">
  </picture>
</p>

The agent reads the skill, finds the rule that covers it with `aja rules`, and asks aja for the exact scope it needs. aja prints an approval link. The agent waits.

### 2. You approve

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/story-approve-dark.png">
    <img src="assets/screenshots/story-approve-light.png" width="100%" alt="The aja approval page. The agent ops-agent wants to get and list pods, pod logs, events and deployments in the payments namespace of the prod cluster for 10 minutes. The page shows the scope and has Deny and Approve buttons for a passkey approval.">
  </picture>
</p>

`ops-agent` asked to `get` and `list` pods, pod logs, events and deployments in the `payments` namespace of `prod` for 10 minutes: read-only, nothing else. You check the scope and approve it with your passkey.

### 3. Your agent answers, and its access ends by itself

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/story-answer-dark.png">
    <img src="assets/screenshots/story-answer-light.png" width="100%" alt="The same terminal after the approval. The agent lists the pods and events, reads the logs and the pod spec, and answers: the payments-api pods are OOM-killed because the container allocates 256 MiB at startup and its memory limit is 64Mi. Ten minutes later the same kubeconfig is refused with Unauthorized, and the agent asks for a new approval.">
  </picture>
</p>

The agent gets a kubeconfig for that scope, finds the cause (the pods are OOM-killed: a 256 MiB cache preload against a 64Mi limit) and says so. Ten minutes later the credential is gone. The agent has to ask again. [docs/demo](docs/demo/README.md) shows how these screenshots were made.

## What you get

<table>
  <tr>
    <td width="33%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/inbox-dark.png">
        <img src="assets/screenshots/inbox-light.png" alt="The aja inbox: two requests that need approval, one from deploy-bot for the prod cluster and one from ci-agent for a web host, each with its reason, duration and risk.">
      </picture>
      <br><strong>One inbox.</strong> Every request that needs you, with the agent, the scope, the reason and the risk.
    </td>
    <td width="33%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/active-dark.png">
        <img src="assets/screenshots/active-light.png" alt="The Active tab of the aja inbox: two approved requests that are in use now, each with who approved it and the time left before it ends.">
      </picture>
      <br><strong>Access with a clock.</strong> What is in use now, who approved it and when it ends by itself.
    </td>
    <td width="33%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/terminal-dark.png">
        <img src="assets/screenshots/terminal-light.png" alt="A terminal: the aja request command prints an approval link, waits, then prints the ssh command, and ssh-keygen shows the short-lived certificate with its principal, its validity and a force-command.">
      </picture>
      <br><strong>The agent's side.</strong> The <code>aja</code> command asks, waits and receives a short-lived certificate for exactly that command.
    </td>
  </tr>
</table>

## The problem

An AI agent that works on real systems needs real access. The usual answer is a standing credential: a kubeconfig, an SSH key or an AWS key. A standing credential stays valid when nobody watches. A prompt-injected or buggy agent can use it for anything it allows.

aja removes the standing credential. The agent requests the exact scope that a task needs, for example "get and list pods in one namespace for 15 minutes". A person approves that scope. The agent gets a credential that fits the scope and expires on its own.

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

Run aja-server and aja-operator in a local kind cluster, approve a first Kubernetes grant with your passkey and watch it expire. You need Docker, kind, Helm, kubectl, openssl and [mkcert](https://github.com/FiloSottile/mkcert) (passkeys need a trusted `https://localhost`).

```bash
git clone https://github.com/ajahq/aja && cd aja
deploy/quickstart/kind.sh              # cluster, aja-server and a TLS proxy; prints a setup link
# Open the link and make your passkey. Then:
deploy/quickstart/kind.sh --operator   # aja-operator, trusting your passkey
```

An agent then requests `get` and `list` on pods in a demo namespace for 10 minutes. You approve with the passkey. The agent uses its token. At the expiry, the operator removes the ServiceAccount, Role and RoleBinding. [docs/quickstart-kubernetes.md](docs/quickstart-kubernetes.md) has every step. By hand it takes about 15 minutes, 10 of them to wait for the expiry. `deploy/quickstart/verify.sh` runs all of it, with a virtual passkey, on a throwaway cluster (read the guide first: it pulls a large image and deletes a cluster of its own name).

The Helm charts are the primary install path. Both are in this repository and are published to GitHub Container Registry:

```bash
helm install aja-server   oci://ghcr.io/ajahq/charts/aja-server   --version X.Y.Z --namespace aja-system --create-namespace -f my-values.yaml
helm install aja-operator oci://ghcr.io/ajahq/charts/aja-operator --version X.Y.Z --namespace aja-system -f trust-values.yaml
```

Replace `X.Y.Z` with a release from the [releases page](https://github.com/ajahq/aja/releases). There is no `latest` tag. The images are `ghcr.io/ajahq/aja-server` and `ghcr.io/ajahq/aja-operator`. For a real install, read the chart READMEs in [charts/aja-server](charts/aja-server/README.md) and [the operator guide](docs/operator.md).

### Agent clients

Each [release on GitHub](https://github.com/ajahq/aja/releases) has the `aja` command for linux and macOS (amd64 and arm64), a `SHA256SUMS` file to check the downloads, and the SBOM of the server image. A running server also offers the clients at `/download/install.sh`. Verify a download with `sha256sum -c SHA256SUMS` or `gh attestation verify aja-linux-amd64 --owner ajahq`.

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
go build ./cmd/aja                  # the server and the agent command
go build ./operator/cmd/aja-operator   # the Kubernetes operator
```

There is one Go module, `github.com/ajahq/aja`, for both programs.

## How it works

### Kubernetes grant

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

### SSH grant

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

## Features

- **Kubernetes through aja-operator.** An `AccessGrant` object (`aja.dev/v1alpha1`) carries the grant and the passkey signatures into the cluster. The operator makes a ServiceAccount, a Role, a RoleBinding and a sealed token. A direct mode, where aja holds a small issuer token, also exists.
- **SSH certificates.** Short-lived OpenSSH user certificates, with `force-command` for a fixed command.
- **AWS.** Temporary credentials through SAML and STS, limited by a session policy. aja holds no AWS keys. The credentials are sealed to the agent's key.
- **Policy language.** Three texts: People (roles, teams), Targets (hosts, clusters, AWS accounts) and Rules (`deny`, `allow` and `approve` rules). aja compiles them together and checks them before it applies them.
- **Roles and agents.** Owner, admin and member roles. An owner approves each agent enrollment. An idle agent is suspended (90 days by default).
- **Notifications and audit.** ntfy, Slack and signed webhooks. An append-only audit log.
- **OIDC sign-in.** Sign-in with an OIDC provider. Sign-in grants no approval power: only a passkey approves.
- **MCP server and CLI.** `aja mcp` and the `aja` command let an agent request access.

## Repository layout

aja and its Kubernetes operator are released together from this repository, with one version number.

| Path | Content |
|---|---|
| `cmd/aja`, `internal/` | The aja server and the `aja` agent command (one binary) |
| `operator/` | aja-operator: its code (`cmd/`, `internal/`), `Dockerfile` and the [history of its releases before it joined this repository](operator/CHANGELOG.md) |
| `charts/aja-server`, `charts/aja-operator` | The Helm charts, and the chart render tests |
| `deploy/` | Quick start (kind), Docker Compose, AWS files, Grafana dashboard |
| `docs/` | Documentation for contributors and the [operator guide](docs/operator.md) |
| `e2e/`, `scripts/` | Browser tests, and the scripts that CI runs |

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
| [docs/operator.md](docs/operator.md) | Install aja-operator: values, trust values and checks |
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
