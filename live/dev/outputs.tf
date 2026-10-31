output "vpc_id" {
  description = "VPC id for this environment."
  value       = module.vpc.vpc_id
}

output "public_subnet_ids" {
  description = "Public subnet ids."
  value       = module.vpc.public_subnet_ids
}

output "default_security_group_id" {
  description = "Locked-down default security group — the target of the drift demo."
  value       = module.vpc.default_security_group_id
}

output "bucket_name" {
  description = "Artifact bucket name."
  value       = module.artifacts.bucket_name
}

output "bucket_arn" {
  description = "Artifact bucket ARN."
  value       = module.artifacts.bucket_arn
}

output "app_role_arn" {
  description = "Application role ARN."
  value       = module.app_role.role_arn
}
