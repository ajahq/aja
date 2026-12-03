provider "aws" {
  region = var.region
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  actions   = ["s3:GetObject", "s3:ListBucket"]
  bucket    = "arn:${data.aws_partition.current.partition}:s3:::${var.bucket_name}"
  resources = [local.bucket, "${local.bucket}/*"]
}

# The SAML provider: this account trusts aja's signing certificate.
module "saml_provider" {
  source = "../../modules/aja-saml-provider"

  metadata_document = file(var.metadata_file)
  account_id        = data.aws_caller_identity.current.account_id
}

# The permission ceiling in AWS: read one bucket.
data "aws_iam_policy_document" "s3_read" {
  statement {
    effect    = "Allow"
    actions   = local.actions
    resources = local.resources
  }
}

# One target role, trusting only aja's SAML provider.
module "s3_read" {
  source = "../../modules/aja-target-role"

  role_name          = "aja-s3-read"
  saml_provider_arn  = module.saml_provider.provider_arn
  account_id         = data.aws_caller_identity.current.account_id
  inline_policy_json = data.aws_iam_policy_document.s3_read.json
  allowed_actions    = local.actions
  allowed_resources  = local.resources
}
