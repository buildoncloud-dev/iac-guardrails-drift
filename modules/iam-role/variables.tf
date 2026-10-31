variable "name" {
  description = "Role name."
  type        = string
}

variable "assume_role_services" {
  description = "AWS service principals allowed to assume the role, e.g. [\"ec2.amazonaws.com\"]."
  type        = list(string)

  validation {
    condition = length(var.assume_role_services) > 0 && alltrue([
      for s in var.assume_role_services : can(regex("^[a-z0-9-]+\\.amazonaws\\.com$", s))
    ])
    error_message = "assume_role_services must be concrete service principals such as ec2.amazonaws.com; wildcards and account principals are rejected by design."
  }
}

variable "statements" {
  description = "Permission statements. Wildcard actions are rejected."
  type = list(object({
    sid       = optional(string)
    actions   = list(string)
    resources = list(string)
  }))
  default = []

  validation {
    condition     = alltrue([for s in var.statements : length(s.actions) > 0 && length(s.resources) > 0])
    error_message = "Every statement needs at least one action and one resource."
  }

  validation {
    condition     = alltrue([for s in var.statements : !contains(s.actions, "*")])
    error_message = "Wildcard actions are not allowed; list the specific actions the workload needs."
  }
}

variable "max_session_duration" {
  description = "Maximum session duration in seconds (1h by default, 12h ceiling)."
  type        = number
  default     = 3600

  validation {
    condition     = var.max_session_duration >= 3600 && var.max_session_duration <= 43200
    error_message = "max_session_duration must be between 3600 and 43200 seconds."
  }
}

variable "permissions_boundary_arn" {
  description = "Optional permissions boundary ARN."
  type        = string
  default     = null
}

variable "tags" {
  description = "Role and policy tags."
  type        = map(string)
  default     = {}
}
