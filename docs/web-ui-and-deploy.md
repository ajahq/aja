# Web UI rules and deployment

This page is for people who change the embedded web UI (`internal/server/static/`,
`ui_templates.html`) or the Helm chart (`deploy/helm/aja-server`). For routes, see [api.md](api.md).

## 1. Web UI

### Pages

The navigation is Inbox (`/`), Agents (`/agents`), Teams (`/teams`), Rules (`/rules`), History (`/history`),
Docs (`/docs`). The Agents page has the tabs Agents and Waiting to join. With no owner yet, Waiting to join tells the bootstrap person to make themselves the owner, with a link to the Inbox card. The Teams page has the tabs Teams and
People. The account menu has Your settings (`/settings`: passkeys, notifications, appearance), Site settings
(`/site`, only for an admin or an owner), Docs and Sign out. A member who opens `/site` gets the not-allowed page
(status 403). The wordmark has the subtitle "agent just-in-time access"; the top bar hides it below 420 px.
A signed-out person is redirected to
`/signin?next=...`. `safeNext` accepts only a path that starts with `/`, not `//`, with no backslash and no
control character, also in percent-encoded form. Exceptions:

- `/r/{id}` works without a session while the request is pending. An unknown id redirects, so it does not
  reveal whether the id exists.
- `/charters/{id}`, `/docs`, `/skills` and `/skills/aja/SKILL.md` are public. Other `/skills/*` paths give 404.
- `/setup?token=` works only while no passkey exists (constant-time token comparison).
- `/invite?token=` allows 60 page views and 20 redeem calls per minute per client.
- `/access`, `/people`, `/policy-history`, `/passkeys`, `/approve/{id}` redirect to their current page.
  `/teams/agents/{name}` redirects to `/agents/{name}` and keeps the query. `/teams#agents` goes to `/agents`
  in the browser (`nav.js`), because the fragment does not reach the server.

### Attention counts

`GET /api/attention` returns `{"inbox":N,"agents":N,"rules":N,"site":N}` for the person who asks. `inbox` is the
number of pending requests that the person may approve and has not approved, plus the team-lead permissions
that wait for a policy approver. `agents` is the number of agents that ask to join, for a person who may
approve them (an owner). `rules` is the number of policy changes that wait for the approval of the person.
`site` comes from `siteAttentionLocked` (`internal/server/attention_site.go`).

`nav.js` shows each count on the menu item in the top bar, the sidebar and the tab bar, and on the tab in the
page that holds the work ("Waiting to join", "Changes"). The item has the accessible name "Agents, 2 need
attention". The Inbox page asks for the counts with each refresh of its own poll (3 seconds). Every other page
has one timer in `nav.js` (5 seconds, only while the page is visible).

### Slots for other work

`<div id="pause-slot"></div>` is the first element of the Agents tab. `<div id="site-notifications-slot"></div>`
is the first section of `/site`. Both are empty: other scripts fill them.

### Static files

1. `serveStatic` serves a fixed list of embedded files. Anything else gives 404. The list: CSS `app`, `theme`,
   `base`, `docs`; the scripts named in `static/`; `icon.svg`; fonts `inter-latin-{400,500,600}-normal` and
   `jetbrains-mono-latin-{400,500}-normal` (`.woff2`). When you add a script, add it to the list.
2. Cache header: `public, max-age=300`. Fonts: `public, max-age=31536000, immutable`. Text and scripts are
   gzipped when the client accepts it.
3. Every response has `Content-Security-Policy`, `X-Content-Type-Options: nosniff` and
   `Referrer-Policy: no-referrer`. The policy value is in [api.md](api.md) section 1.
4. Pages carry values in `<meta name="aja-...">` tags (for example `rp_id`, `credential_ids`, `role`,
   `can_change_policy`, `oidc_label`).
5. There is no inline script, no `style=` attribute and no `on*=` handler. Tests (`pages_test.go`,
   `swarm_ui_test.go`) fail on them. CI runs `node --check` on every script, and `eslint` and `prettier`.
6. Browser storage use is wrapped in `try/catch`. Keys: `aja-theme`, `aja-poc-policy-draft/<person>`.

### CSS rules (guard tests: `css_guard_test.go`, `css1_test.go`, `css2a_test.go`)

1. Load order: `theme.css`, `base.css`, `app.css`, with cascade layers `reset, base, components, utilities`.
2. `theme.css` holds only tokens (custom properties, `@font-face`, theme blocks). `base.css` has no class or id
   selector. `app.css` and `docs.css` rules are all in a layer and have no element-only rule.
3. No colour literal and no pixel font size outside `theme.css`. Use `var(--color-*)` and `var(--text-*)`. Every
   token used must exist.
4. Height, padding and font size of buttons, inputs, selects, textareas, `.btn`, `-btn` classes and
   `[role=tab]` come only from `base.css` through `--control-*` tokens. `--control-height` is 32 px, and 44 px for
   a coarse pointer. Button variants: `primary`, `ghost`, `danger` and the default outline. Do not use size
   classes.
5. Group buttons in `.btnrow`: the main action last.
6. Themes: `theme.js` reads `localStorage` key `aja-theme` (`light`, `dark`, `system`) and sets `data-theme` on
   `<html>`. The default is dark. Fonts are served by aja, because the CSP allows no other host.

### Behavior

- The inbox and request page refresh every 3 s while visible. They stay quiet until 3 refreshes fail in a row.
- The inbox has four tabs: Needs you, Waiting, Active and Recent. The side panel shows three figures. Each
  figure is a link to a tab: "Waiting for you" opens Needs you, "Active access now" opens the section "Access
  in use now" on the Active tab, and "Requests in the last 24 hours" opens Recent. "Waiting for you" is the number
  on the Needs you badge (requests, join requests, policy changes and team-lead permissions you may decide), with a
  line under it that says what it is made of, such as "2 requests, 1 join, 1 policy change". "Active access now"
  counts the access in use; when the Active badge is higher, a line says "plus N team-lead permissions and M
  automatic approvals".
- The section "Access in use now" lists each approved request whose access has not ended. A row shows the agent,
  what it has, the target, the duration, who approved it, and the time left. The time left counts down. The
  badge on the Active tab counts these requests, the active team-lead permissions and the active automatic
  approvals.
- `GET /api/inbox` returns `pending`, `recent` and `active`. `recent` has at most 50 requests and follows the
  `since` and `until` days. `active` has all approved requests with a `valid_before` in the future. It has no
  limit and no day filter. The request that ends first is first.
- The agent text on the approval page (command, names, reason) is shown as text typed by the agent. The scope
  rows come from the validated grant.

## 2. Helm chart and operations (`deploy/helm/aja-server`)

The chart, the health endpoints, the metrics and backups are described for deployers in the in-app docs
(`/docs/install`, `/docs/operations`, `/docs/backup-restore`, `/docs/monitoring`, `/docs/configuration`). The chart README (`deploy/helm/aja-server/README.md`) lists
every value. Facts that matter for the code:

- The Deployment has `replicas: 1` in the template (it is not a value) and the `Recreate` strategy. aja has one writer to
  the state volume.
- The chart forces the file paths (`/etc/aja-secrets/ca_key`, and `passkeys.json`, `audit.jsonl`, `requests.json`,
  `policy.aja` (the 0.3 file the migration reads), `history` under `/var/lib/aja`; `secrets_dir` is `/etc/aja-secrets`; the secret files of the targets are in `/etc/aja-secrets/targets` (the chart projects the pod token and the cluster CA there, and `targetSecrets` adds the keys of a Secret). The three texts
  `people.aja`, `targets.aja` and `rules.aja` are in `/var/lib/aja`. `policy.people`, `policy.targets` and `policy.rules` seed them
  on a fresh state volume).
- Probes: readiness `GET /readyz`, liveness `GET /healthz`. The handlers are in `internal/server/metrics.go`.
- Metrics are in `internal/server/metrics.go` (a fixed list of names; no agent, person, host or address is a label).
  The event counters are fed by the audit log.
- The backup CronJob is `templates/backup-cronjob.yaml` (a `tar` of the state volume).

Chart tests: `deploy/helm/chart1_test.go`, `chart2_test.go`, `chart4_test.go`. CI renders the chart with
`ci/values-minimal.yaml`, `ci/values-full.yaml` and `ci/values-aws.yaml`, and checks that the chart README names
every top-level value. When you add a value, update `values.yaml`, `values.schema.json`, the README and the
templates together.

