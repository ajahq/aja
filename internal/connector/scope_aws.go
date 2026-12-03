package connector

// AWSScope is one STS AssumeRoleWithSAML into one configured role, narrowed by a
// session policy (docs/connectors.md). The session policy is
// generated from Actions, Resources and Regions; it is never supplied.
type AWSScope struct {
	Account string `json:"account"` // account name from the configuration
	Role    string `json:"role"`    // role name within the account
	// AccountID and RoleARN are the 12-digit account id and the role ARN
	// the approver signed (the grant's account_id and role_arn). They are
	// part of the plan digest. Issue assumes exactly RoleARN, and refuses
	// (role_config_changed) when the connector's own configuration no
	// longer names that account id and ARN for the role: defence in depth
	// on top of the server's own check, never a loosening.
	AccountID string `json:"account_id,omitempty"`
	RoleARN   string `json:"role_arn,omitempty"`
	// SAMLProviderARN is the IAM SAML provider ARN the approver signed (the
	// grant's saml_provider_arn): the PrincipalArn of the STS call. Same
	// drift rules as RoleARN.
	SAMLProviderARN string `json:"saml_provider_arn,omitempty"`
	// Actions are IAM actions "service:Action", an optional "*" allowed in
	// the Action part only. sts, iam and organizations are refused.
	Actions []string `json:"actions"`
	// Resources are ARNs (with optional "*" wildcards) or "*" where the
	// role's ceiling allows it.
	Resources []string `json:"resources"`
	// Regions, when non-empty, restricts the session to those regions with
	// an aws:RequestedRegion condition.
	Regions []string `json:"regions,omitempty"`
	// Agent is the requesting agent's name: STS SourceIdentity and the
	// aja-agent session tag. It is known at submission, so it is part of
	// the plan.
	Agent string `json:"agent"`
	// Approver is the approving person, for the aja-approver session tag.
	// The server fills it in after the approval; it is not part of the
	// plan digest. Empty means the tag is omitted.
	Approver string `json:"approver,omitempty"`
}
