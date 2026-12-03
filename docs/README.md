# aja contributor documentation

These pages are for people who change aja: how it works inside, how CI and releases run, and how to add a connector.
When a page and the code disagree, the code is correct. Fix the page.

Deployer and user documentation is **not** here. The one place for it is the in-app docs that aja serves at `/docs`
(source: `internal/server/docs_templates.html`, page list and categories: `internal/server/docs.go`). It has seven
categories: Get started, Connect targets, Agents, Approving and policy, Operating aja, Reference and Security. Do not
copy that material into these pages. These pages are for contributors only.

| Page | Content |
|---|---|
| [quickstart-kubernetes.md](quickstart-kubernetes.md) | Hands-on quick start: kind, aja-server and aja-operator to a first approved Kubernetes grant (this page is for readers, not only contributors) |
| [architecture.md](architecture.md) | Components, trust model, request flow, grant and digest, sealing, storage, limits, security rules |
| [identity.md](identity.md) | Passkey and OIDC sign-in, sessions, agent enrollment, incarnations, pools: protocol and code |
| [policy.md](policy.md) | Policy code map, evaluation internals, policy change and apply order |
| [approvals.md](approvals.md) | Routes and check orders of allow rules, standing approvals, agent approvals, charters; webhook delivery |
| [connectors.md](connectors.md) | Connector interface, SSH, Kubernetes, AWS |
| [connectors/adding-a-connector.md](connectors/adding-a-connector.md) | Checklist for a new connector |
| [api.md](api.md) | HTTP routes, audit events, error codes |
| [web-ui-and-deploy.md](web-ui-and-deploy.md) | Web UI and CSS rules, chart facts for the code |
| [ci.md](ci.md), [releasing.md](releasing.md) | CI jobs and the release steps |
| [publishing.md](publishing.md) | The publish pipeline to the public GitHub repository |

## Rules for these pages

1. Write in simplified technical English (see `STYLE.md`): short sentences, the active voice, the simple tenses, one
   word for one meaning. Write code names in `code` font.
2. Write a procedure as numbered steps, one action in each step.
3. Say a fact once and link to it. A fact for deployers and users goes in the in-app docs, not here.
4. State the file that owns each fact. Do not cite line numbers.
5. Comments in code explain why. They never contain task identifiers.
6. When you change a config key, a command, an MCP tool or a route, update the in-app page in the same change.
   `internal/server/docs_test.go` and `docs_structure_test.go` check the page list, the nav, the links, the opening
   paragraph of each page and the first-run page.
