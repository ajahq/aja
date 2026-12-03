package aws

import "errors"

// The error codes of the connector. They are the connector codes of
// docs/connectors.md; the caller maps them to its own responses.
const (
	// CodeUnknownResource: the account or role is not configured.
	CodeUnknownResource = "unknown_resource"
	// CodeInvalidParams: an action, resource, region or TTL is malformed,
	// outside the role's ceiling, or the session policy is too large.
	CodeInvalidParams = "invalid_params"
	// CodeForbidden: the request names an action in the deny list (sts, iam,
	// organizations), a wildcard service, or has no usable identity.
	CodeForbidden = "forbidden_by_connector"
	// CodeSTS: STS (or the credentials needed to call it) failed.
	CodeSTS = "aws_sts_error"
	// CodeConfigChanged: the account id or role ARN the approver signed is
	// not what the connector's configuration names for the role now.
	CodeConfigChanged = "role_config_changed"
	// CodePlanMismatch: Issue was given a scope other than the prepared one.
	CodePlanMismatch = "plan_mismatch"
)

// Error is the connector's error. Its text never contains credentials: the
// detail is a fixed string, a validated token, or STS's error code and
// message after redaction.
type Error struct {
	Code   string
	Detail string
}

// Error renders "aws connector: <code>: <detail>".
func (e *Error) Error() string {
	if e.Detail == "" {
		return "aws connector: " + e.Code
	}
	return "aws connector: " + e.Code + ": " + e.Detail
}

// Code returns the connector error code of err, or "" if err is not an
// *Error.
func Code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func errf(code, detail string) *Error { return &Error{Code: code, Detail: detail} }
