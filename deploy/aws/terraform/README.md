# aja AWS connector: Terraform

aja is a SAML identity provider for AWS. It holds no AWS credentials.

- `modules/aja-saml-provider` makes the IAM SAML provider from aja's metadata (one per account).
- `modules/aja-target-role` makes one target role. The role trusts only that SAML provider, only for `sts:AssumeRoleWithSAML`. It refuses calls without a source identity and the `aja-request` and `aja-agent` tags.
- `examples/single-account` uses both modules, with an S3 read-only role.

Requirements: Terraform 1.6 or later and `hashicorp/aws` 5.x. The CloudFormation equivalents are in `../cloudformation`.
