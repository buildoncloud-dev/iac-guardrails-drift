variable "name" {
  description = "Name prefix for every resource in the VPC."
  type        = string

  validation {
    condition     = length(trimspace(var.name)) > 0
    error_message = "name must not be empty."
  }
}

variable "cidr_block" {
  description = "IPv4 CIDR for the VPC."
  type        = string
  default     = "10.10.0.0/16"

  validation {
    condition     = can(cidrhost(var.cidr_block, 0))
    error_message = "cidr_block must be a valid IPv4 CIDR, for example 10.10.0.0/16."
  }
}

variable "az_count" {
  description = "Number of availability zones (and therefore public subnets) to create."
  type        = number
  default     = 2

  validation {
    condition     = var.az_count >= 1 && var.az_count <= 4
    error_message = "az_count must be between 1 and 4."
  }
}

variable "tags" {
  description = "Tags applied to every resource. Environment/Owner/ManagedBy/CostCenter are applied by the caller."
  type        = map(string)
  default     = {}
}
