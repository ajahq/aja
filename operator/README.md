# aja-operator

The Kubernetes operator of [aja](../README.md), an access broker that gives AI
agents short-lived access to infrastructure only after a human approves it with a passkey. aja
proposes an `AccessGrant`; the operator checks, against approver keys the cluster itself trusts, that
enough valid passkey signatures cover the exact grant bytes, and only then creates a ServiceAccount,
Role and RoleBinding inside a ceiling you configured, with a token sealed to the requesting agent's
key. A compromised aja cannot mint access that a human did not sign, and everything the operator
issued is removed when the grant expires.

It is written in Go using only the standard library and `golang.org/x/crypto` (no client-go or
controller-runtime), runs as a single replica and keeps its state in the cluster.

It lives in this repository, in the same Go module as aja, and is released together with aja. The
only contract between the two is the signed grant format and the `AccessGrant` resource; a pair that
does not match fails closed (the operator rejects the grant with `unsupported_grant_version` and
creates nothing). See [docs/operator.md](../docs/operator.md) for installing the Helm chart
(`charts/aja-operator`). The code is in `cmd/` and `internal/` in this directory.

## Replay protection

One signed grant issues at most once, and only inside a window the operator caps.

- **What is recorded:** the id of every grant the operator has issued (e.g. `req_abc`), mapped to
  that grant's `approval_expires_at` in Unix seconds.
- **Where:** the `aja-operator-issued` ConfigMap in the operator's own namespace
  (`POD_NAMESPACE`). The id is written before anything is created for the grant, with the
  ConfigMap's `resourceVersion`: a conflict or any other write error leaves the grant unissued, so
  it is retried on the next reconcile. Entries whose window has passed are dropped on the next
  write.
- **A replay:** a grant deleted and recreated with the same name and spec is rejected with reason
  `already_issued`, and no ServiceAccount, Role, RoleBinding or token is created. Any objects left
  over from the first issue (e.g. when its status patch failed) are deleted before the rejection.
- **The window:** `max_approval_window_seconds` in the trust configuration (3600 by default, 60 to
  86400) caps `approval_expires_at - created_at`; a grant outside it is rejected with
  `approval_window_invalid`.
- **aja cannot write the record:** the operator's Role grants it `get`, `create` and `update` on
  that one ConfigMap, and aja's own ClusterRole has no access to configmaps at all.
