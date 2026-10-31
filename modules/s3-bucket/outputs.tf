output "bucket_name" {
  description = "Bucket name."
  value       = aws_s3_bucket.this.bucket
}

output "bucket_id" {
  description = "Bucket id (same as the name)."
  value       = aws_s3_bucket.this.id
}

output "bucket_arn" {
  description = "Bucket ARN."
  value       = aws_s3_bucket.this.arn
}

output "encryption_algorithm" {
  description = "Effective default encryption algorithm."
  value       = var.kms_key_arn == null ? "AES256" : "aws:kms"
}
