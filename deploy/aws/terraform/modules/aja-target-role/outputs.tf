output "role_arn" {
  description = "ARN of the target role."
  value       = aws_iam_role.this.arn
}

output "aja_role_snippet" {
  description = "A role block (inside an aws_account block) to paste into the Targets text of aja."
  value       = <<-EOT
    role "${trimprefix(var.role_name, var.role_name_prefix)}" {
      arn               = "${aws_iam_role.this.arn}"
      max_ttl           = "${var.max_session_duration}s"
      allowed_actions   = ${jsonencode(var.allowed_actions)}
      allowed_resources = ${jsonencode(var.allowed_resources)}
    }
  EOT
}

output "aja_account_snippet" {
  description = "A whole aws_account block for the Targets text of aja, with this role in it."
  value       = <<-EOT
    aws_account "${var.aja_account_name}" {
      id                = "${var.account_id}"
      saml_provider_arn = "${var.saml_provider_arn}"
      role "${trimprefix(var.role_name, var.role_name_prefix)}" {
        arn               = "${aws_iam_role.this.arn}"
        max_ttl           = "${var.max_session_duration}s"
        allowed_actions   = ${jsonencode(var.allowed_actions)}
        allowed_resources = ${jsonencode(var.allowed_resources)}
      }
    }
  EOT
}
