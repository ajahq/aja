# The IAM SAML provider that makes this account trust aja. It holds only aja's
# public metadata (the signing certificate). aja has no AWS credentials.
resource "aws_iam_saml_provider" "this" {
  name                   = var.name
  saml_metadata_document = var.metadata_document
}
