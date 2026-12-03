variable "region" {
  description = "AWS region (also aja's STS region)."
  type        = string
  default     = "eu-west-2"
}

variable "bucket_name" {
  description = "The bucket aja may let agents read."
  type        = string
}

variable "metadata_file" {
  description = "Path of aja's SAML metadata file (the output of `aja aws saml-metadata`)."
  type        = string
}
