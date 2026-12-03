package connector

import (
	"context"
	"errors"
	"time"
)

// ErrNotRevocable is what a connector returns from Revoke when it cannot
// revoke an issued credential. The server then records that the credential
// can only end by expiry, and audits the outcome revoke_unsupported
// (docs/connectors.md).
var ErrNotRevocable = errors.New("connector: this connector cannot revoke an issued credential")

// Connector is one plug-in. Every connector is asked the same questions in
// the same order, so the server has one code path, not one per kind
// (docs/connectors.md).
type Connector interface {
	// Kind is the connector's type name.
	Kind() Kind

	// Ceiling is what this connector can reach: the named targets (hosts,
	// clusters, secret engines) and, for each, the operations allowed on
	// it. The policy compiler uses it to refuse rules that name anything
	// outside the connector's reach.
	Ceiling() Ceiling

	// Validate checks a scope against the ceiling: the named targets, the
	// operations allowed on them and the requested TTL. It has no side
	// effects and must not talk to the target system. It is the
	// connector's own check of its own scope; the request-level
	// validation (the reason, which is request metadata and not part of
	// the scope) stays with the grant validators, so the error codes and
	// the HTTP status do not change.
	Validate(scope Scope) error

	// Prepare turns a scope into the plan that Issue will follow: the
	// words the approver reads, the TTL, and a digest over the plan. It
	// is side-effect free and offline (docs/connectors.md).
	Prepare(ctx context.Context, scope Scope, now time.Time) (Prepared, error)

	// Issue mints exactly the credential Prepare described. It is called
	// only after the approval. The lease carries the id the server minted
	// and the connector's own data for this lease as it was before this
	// call (empty on the first call), so a connector can see what it has
	// already done for this lease (docs/connectors.md).
	Issue(ctx context.Context, scope Scope, p Prepared, d Delivery, lease Lease, now time.Time) (Issued, error)

	// Revoke ends an issued credential early. A connector that cannot
	// revoke returns ErrNotRevocable; the server then records that the
	// credential can only end by expiry.
	Revoke(ctx context.Context, lease Lease) error

	// Cleanup removes what Issue created at the target system, at expiry
	// or after a failure. What aja itself holds — the sealed copy of a
	// fixed secret (docs/connectors.md) — is the
	// server's own field: the connector keeps no copy of it and cannot
	// reach it, so the server deletes it (docs/connectors.md).
	Cleanup(ctx context.Context, lease Lease) error

	// Health reports whether the connector can issue right now.
	Health(ctx context.Context) Health

	// AuditFields returns the connector-specific audit fields for a
	// lease. It reads the lease's scope and the lease's own connector
	// data (docs/connectors.md). It never returns
	// secret material.
	AuditFields(lease Lease) map[string]string

	// SecretValues returns every secret value this connector holds, so
	// that whoever holds the connector's output can redact them
	// (docs/connectors.md). The server calls it for
	// an in-process connector; an out-of-process connector applies the
	// same redaction to its own output before it leaves the connector
	// process (docs/connectors.md).
	SecretValues() []string
}
