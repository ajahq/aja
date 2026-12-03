# Trusts only aja's SAML provider, only for the audience AWS uses, and only
# when the assertion carries a source identity and the aja-request and
# aja-agent principal tags.
data "aws_iam_policy_document" "trust" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithSAML", "sts:TagSession", "sts:SetSourceIdentity"]
    principals {
      type        = "Federated"
      identifiers = [var.saml_provider_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "SAML:aud"
      values   = ["https://signin.aws.amazon.com/saml"]
    }
    condition {
      test     = "Null"
      variable = "sts:SourceIdentity"
      values   = ["false"]
    }
    condition {
      test     = "Null"
      variable = "aws:RequestTag/aja-request"
      values   = ["false"]
    }
    condition {
      test     = "Null"
      variable = "aws:RequestTag/aja-agent"
      values   = ["false"]
    }
    # No other session tags, so ABAC policies cannot be fed arbitrary tags.
    condition {
      test     = "ForAllValues:StringEquals"
      variable = "aws:TagKeys"
      values   = ["aja-request", "aja-agent", "aja-approver"]
    }
    # Optional: only calls from aja's egress addresses. The caller of
    # AssumeRoleWithSAML is aja, so this limits where a stolen signing key
    # may be used from.
    dynamic "condition" {
      for_each = length(var.source_cidrs) > 0 ? [1] : []
      content {
        test     = "IpAddress"
        variable = "aws:SourceIp"
        values   = var.source_cidrs
      }
    }
  }
}

resource "aws_iam_role" "this" {
  name                 = var.role_name
  description          = "Assumed by aja for one approved job"
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  max_session_duration = var.max_session_duration
}

resource "aws_iam_role_policy_attachment" "managed" {
  for_each   = toset(var.managed_policy_arns)
  role       = aws_iam_role.this.name
  policy_arn = each.value
}

resource "aws_iam_role_policy" "inline" {
  count  = var.inline_policy_json == null ? 0 : 1
  name   = "permissions"
  role   = aws_iam_role.this.name
  policy = var.inline_policy_json
}
