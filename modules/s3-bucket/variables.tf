variable "name" {
  description = "Globally unique bucket name (Terraform manages the bucket, so the name is not generated)."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.name))
    error_message = "name must be a valid S3 bucket name (3-63 chars, lowercase letters, digits, dots and hyphens)."
  }
}

variable "tags" {
  description = "Resource tags. Must include every key listed in mandatory_tags."
  type        = map(string)

  validation {
    condition     = alltrue([for k in var.mandatory_tags : contains(keys(var.tags), k)])
    error_message = "tags must include the mandatory governance tags: Environment, Owner, ManagedBy, CostCenter."
  }
}

variable "mandatory_tags" {
  description = "Tag keys that make a bucket discoverable and accountable."
  type        = list(string)
  default     = ["Environment", "Owner", "ManagedBy", "CostCenter"]
}

variable "kms_key_arn" {
  description = "Optional customer managed KMS key. When null the bucket uses SSE-S3 (AES256)."
  type        = string
  default     = null
}

variable "force_destroy" {
  description = "Allow Terraform to delete a non-empty bucket. Only ever true for ephemeral environments."
  type        = bool
  default     = false
}
