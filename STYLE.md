# Writing style for aja documentation

User-facing text in aja uses ASD-STE100 Simplified Technical English
(issue 9). This file lists the rules we apply and the technical terms we
allow. It covers the in-app docs (`internal/server/docs_templates.html`),
`README.md`, the agent skill (`internal/server/skills/aja.md`), the MCP tool
descriptions and the READMEs under `deploy/`.

## Rules for user-facing text (full STE)

Sentences

- A procedural sentence has 20 words or fewer. A descriptive sentence has
  25 words or fewer.
- One instruction in each sentence. Use the imperative mood for steps.
- Put a procedure in numbered steps. Put the result of a step in its own
  sentence.
- Use the active voice. Use the simple present, simple past or simple
  future. Do not use the perfect or progressive tenses.
- Use articles ("the", "a"). Do not use contractions. Do not use idioms.

Paragraphs

- One topic in each paragraph. Six sentences or fewer.
- Say a fact once and link to the page that owns it. Do not repeat it.

Words

- Use one word for one meaning, and use the same word every time. Example:
  always "agent", never "bot" or "client"; always "request" for the noun and the verb, never "ask for".
- Do not use phrasal verbs. Write "remove", not "take out"; "start", not
  "set up" (the noun "setup" and product names are allowed); "stop", not
  "shut down"; "continue", not "carry on".
- Do not use a verb ending in -ing as a noun when a plain noun works.
  Write "the log", not "the logging".
- Do not use "can" for permission. Use "may" for permission and "can" for
  ability.
- Write numbers as digits. Write units after a space or in code ("30
  minutes", `max_ttl = "30m"`).

Warnings and cautions

- Start with the instruction. Then give the reason in the next sentence.
- Example: "Do not give the broker role `iam:*`. A broker with `iam:*` can
  make new roles."
- Never remove a security warning to save words.

Not prose (keep exact)

- Code blocks, config examples, policy examples, command lines, error and
  refusal codes, field names and the embedded Terraform and CloudFormation.
- Exact strings that the product shows, for example button labels and
  event names. Put them in `code` or in quotes.

## Relaxed rules for design documents

Design documents may contain a paragraph that gives
the rationale for a decision. For all other text, apply the STE rules:
choose the same approved words, keep the sentence length limits and use the
active voice. A design document does not need numbered steps unless it
describes a procedure.

## Approved technical terms

These terms are technical names or technical verbs of the aja domain. Use
them as written. Each has one meaning.

Nouns (aja)

- agent, approver, approver agent, approval, standing approval, request,
  grant, rule, policy, proposal, quorum, charter, worker, team, group,
  owner, admin, member, bootstrap person, recovery owner, invite
- passkey, WebAuthn, relying party, digest, signature, audit log, audit
  event, webhook, ntfy, Inbox, History, Settings, connector, ceiling
- token, bearer token, sealed token, kubeconfig, secret file, state volume,
  state file, break-glass, sweep, expiry, TTL (`max_ttl`)
- host, login, principal, forced command, full shell, host key

Nouns (infrastructure)

- SSH, OpenSSH certificate, CA, CA key, `TrustedUserCAKeys`
- Kubernetes, cluster, namespace, service account, Role, RoleBinding,
  AccessGrant, operator, aja-operator, identity namespace, Helm, chart,
  ConfigMap, Secret, CronJob, Deployment, PersistentVolumeClaim,
  Ingress, pod
- AWS, STS, IAM, role, trust policy, session policy, ARN, CloudTrail,
  `SourceIdentity`, SAML, assertion, SAML provider, metadata
- OIDC, SSO, Authentik, Okta, issuer, subject, Vault, Terraform,
  CloudFormation, StackSet, Loki, Grafana, Slack, MCP, JSON-RPC, HMAC,
  SHA-256, ed25519, X25519, CIDR, TLS, HTTPS, URL

Verbs (technical)

- approve, deny, request, issue, revoke, enroll, seal, sign, verify,
  propose, apply, reload, rotate, restore, back up, scale, mount, deliver,
  retry, expire, bind, grant, match

Verbs and words in general use that STE allows here

- allow, keep, make, put, give, send, show, use, write, read, start,
  stop, wait, change, add, remove, set, check, need, may, must, never,
  only, again, before, after, until

Words to avoid and their replacements

| Avoid | Use |
| --- | --- |
| set up (verb), spin up | start, configure, make |
| take out, take away | remove |
| carry out | do, perform |
| find out | learn, find |
| look at, look up | examine, find |
| hand out, hand over | give |
| pick up (a token) | collect, get |
| log in (verb) | sign in (people), connect (SSH); "login" is the noun for an SSH login name |
| in order to | to |
| e.g. / i.e. | for example / that is |
| ensure, make sure | make certain, or write the condition directly |
| utilize | use |
| via | with, through |
