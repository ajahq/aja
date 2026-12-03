output "aja_account_snippet" {
  value = module.s3_read.aja_account_snippet
}

output "saml_provider_arn" {
  value = module.saml_provider.provider_arn
}
