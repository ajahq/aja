# Security policy

## Report a vulnerability

Use GitHub private vulnerability reporting: [report a vulnerability](https://github.com/ajahq/aja/security/advisories/new), or open the Security tab of the repository and select "Report a vulnerability".

Do not open a public issue for a vulnerability. Do not post details in a pull request or a discussion.

Include the version (`aja --version`), the deploy method and the steps to reproduce the problem. Remove all secrets from the report.

## Supported versions

Only the latest minor release line receives security fixes. When a new minor release line starts, the previous line is no longer supported.

## Threat model

- Each approval is a passkey signature over the digest of the exact grant. The agent gets only what the person signed.
- The private key of the agent never leaves the agent. aja seals AWS credentials and operator-mode Kubernetes tokens to the public key of the agent. A direct-mode Kubernetes token goes to the requesting agent over TLS. aja never writes it to disk.
- In operator mode, aja-operator verifies the passkey signatures inside the cluster. A compromised aja server cannot make cluster access that no person signed.
- The server still serves the approval page. A person must trust that the page shows what the passkey signs.
- For SSH, aja holds the key of the certificate authority (the SSH CA key). Anyone who controls the aja server or that key can sign certificates. Protect the key as you protect any SSH CA.
- By default the SSH CA key, the SAML key and the session key are in `keys/` on the state volume. The volume and every backup then hold a signing key. Protect them like the key. If you set `ca_key_file` to a secret outside the volume, back that up separately. A key path that you set must exist, or aja does not start.

## Accepted risks in a deployment

These are risks of how aja is deployed, not defects of aja. aja cannot close them; the owner of a deployment accepts them knowingly, or closes them in the cluster and the Git repository. A deployment should write down which it has accepted.

- **A host that holds cluster-admin bypasses every aja control.** An agent host with a kubeconfig that is cluster-admin (for example the `system:masters` client certificate of a k3s server) can read the Secrets of aja (the SSH CA key, the SAML signing key, the OIDC secret), change the trust ConfigMap of the operator, mint tokens for any identity, and rewrite the state volume through a pod. aja exists to gate exactly such agents, so give an agent host a scoped kubeconfig (a dedicated user bound to `view`, or to the few namespaces it deploys to) and keep the admin kubeconfig on a host that no agent runs on.
- **Whoever can merge to the GitOps repository can add approvers without a passkey.** When the operator trust root (`trust.approvers`, `required_approvals`, the namespace ceiling) and the aja config (OIDC issuer, `trusted_proxies`, `bootstrap_person`, webhooks) are applied from a Git repository by an automatic sync, a merge to those paths changes them with no passkey involved. Protect those paths with required human review (branch protection and a code-owner rule that an agent account cannot satisfy), keep the two applications in their own project limited to that repository path, and alert when the config checksum of a Deployment changes.
- **State and backups are plaintext on the volume.** The state volume holds the passkey public keys, the policy texts and the audit log. It also holds the personal ntfy tokens, the webhook URLs and signing secrets set in Site settings (`site.json`) and the private fleet keys (`pool-keys/`). Unless you set the key files, it holds the SSH CA, SAML and session keys (`keys/`). The backup archives hold the same. A backup is as sensitive as the keys. Anyone who can read or write the volume or its export (for example an NFS export open to the LAN without `root_squash`) can read the audit trail and rewrite the policy. Restrict the export to the nodes, protect the volume like the keys, and keep archives off shared storage that others can read.
- **A workload that can read Secrets cluster-wide can read the keys of aja.** A monitoring agent, a backup tool or any ClusterRole with `get` on `secrets` reads `ca_key`, the SAML key and the OIDC secret. Remove `secrets` from broad roles or bind them per namespace, and use the egress NetworkPolicy of the chart (`networkPolicy.egress`) so that a compromised pod reaches only the destinations it needs.
