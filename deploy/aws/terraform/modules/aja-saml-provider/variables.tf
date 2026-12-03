variable "name" {
  description = "Name of the SAML provider. Use the same name in every account."
  type        = string
  default     = "aja"

  validation {
    condition     = can(regex("^[A-Za-z0-9+=,.@_-]{1,128}$", var.name))
    error_message = "name must be a valid IAM SAML provider name."
  }
}

variable "metadata_document" {
  description = "aja's SAML metadata (the output of `aja aws saml-metadata`, or GET /aws/saml/metadata.xml). Public data only."
  type        = string
}

variable "account_id" {
  description = "Account ID of this provider, for the aja config snippet."
  type        = string
}
