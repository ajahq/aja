output "provider_arn" {
  description = "ARN of the SAML provider. Give it to aja-target-role as saml_provider_arn."
  value       = aws_iam_saml_provider.this.arn
}

output "aja_provider_snippet" {
  description = "The saml_provider_arn line of this account's aws_account block in the Targets text of aja."
  value       = "saml_provider_arn = \"${aws_iam_saml_provider.this.arn}\""
}
