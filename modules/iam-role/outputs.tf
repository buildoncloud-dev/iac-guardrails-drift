output "role_arn" {
  description = "Role ARN."
  value       = aws_iam_role.this.arn
}

output "role_name" {
  description = "Role name."
  value       = aws_iam_role.this.name
}

output "policy_arn" {
  description = "ARN of the attached customer managed policy."
  value       = aws_iam_policy.this.arn
}
