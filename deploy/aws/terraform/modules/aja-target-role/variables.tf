variable "role_name" {
  description = "Name of the target role."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9+=,.@_-]{1,64}$", var.role_name))
    error_message = "role_name must be a valid IAM role name."
  }
}

variable "role_name_prefix" {
  description = "Prefix cut from the role name to make the role's name in aja's config (aja-deploy becomes deploy)."
  type        = string
  default     = "aja-"
}

variable "saml_provider_arn" {
  description = "ARN of aja's SAML provider in this account (the provider_arn output of aja-saml-provider). Only this provider may be used to assume the role."
  type        = string
}

variable "source_cidrs" {
  description = "Optional list of CIDR blocks (aja's egress addresses). When set, the trust policy also needs aws:SourceIp in this list, so an assertion made with a stolen signing key is refused from other addresses. Empty (default) adds no condition."
  type        = list(string)
  default     = []
}

variable "max_session_duration" {
  description = "The role's maximum session duration in seconds (3600 to 43200). AssumeRoleWithSAML allows a session up to this value; aja's max_ttl must not be higher."
  type        = number
  default     = 3600

  validation {
    condition     = var.max_session_duration >= 3600 && var.max_session_duration <= 43200
    error_message = "max_session_duration must be between 3600 and 43200."
  }
}

variable "managed_policy_arns" {
  description = "Managed policies attached to the role (the permission ceiling in AWS)."
  type        = list(string)
  default     = []
}

variable "inline_policy_json" {
  description = "Inline permission policy (JSON, for example from aws_iam_policy_document). Null for none."
  type        = string
  default     = null
}

variable "account_id" {
  description = "Account ID of this role, for the aja config snippet."
  type        = string
}

variable "aja_account_name" {
  description = "Name of the account in aja's aws config (letters, digits, - and _)."
  type        = string
  default     = "prod"
}

variable "allowed_actions" {
  description = "Suggested allowed_actions of the aja role ceiling."
  type        = list(string)
  default     = []
}

variable "allowed_resources" {
  description = "Suggested allowed_resources of the aja role ceiling."
  type        = list(string)
  default     = []
}
