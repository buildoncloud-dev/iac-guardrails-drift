# The point of this suite is that the guardrails are not variables: there is no
# input that turns encryption, versioning or the public access block off.
mock_provider "aws" {}

variables {
  name = "guardrails-test-bucket"
  tags = {
    Environment = "test"
    Owner       = "platform-team"
    ManagedBy   = "terraform"
    CostCenter  = "cc-1042"
  }
}

run "default_encryption_is_sse_s3" {
  command = plan

  assert {
    condition = one([
      for r in aws_s3_bucket_server_side_encryption_configuration.this.rule :
      r.apply_server_side_encryption_by_default[0].sse_algorithm
    ]) == "AES256"
    error_message = "Without a KMS key the bucket must still default to AES256."
  }
}

run "kms_key_switches_the_algorithm" {
  command = plan

  variables {
    kms_key_arn = "arn:aws:kms:us-east-1:000000000000:key/1234abcd"
  }

  assert {
    condition = one([
      for r in aws_s3_bucket_server_side_encryption_configuration.this.rule :
      r.apply_server_side_encryption_by_default[0].sse_algorithm
    ]) == "aws:kms"
    error_message = "A customer managed key must select aws:kms."
  }
}

run "versioning_cannot_be_suspended" {
  command = plan

  assert {
    condition     = aws_s3_bucket_versioning.this.versioning_configuration[0].status == "Enabled"
    error_message = "Versioning is not optional: it is the recovery path for accidental deletes."
  }
}

run "public_access_is_blocked_on_all_four_switches" {
  command = plan

  assert {
    condition = (
      aws_s3_bucket_public_access_block.this.block_public_acls == true &&
      aws_s3_bucket_public_access_block.this.block_public_policy == true &&
      aws_s3_bucket_public_access_block.this.ignore_public_acls == true &&
      aws_s3_bucket_public_access_block.this.restrict_public_buckets == true
    )
    error_message = "All four public access block switches must be true."
  }
}

run "acls_are_disabled" {
  command = plan

  assert {
    condition     = one([for r in aws_s3_bucket_ownership_controls.this.rule : r.object_ownership]) == "BucketOwnerEnforced"
    error_message = "BucketOwnerEnforced removes ACLs, which is the root cause of most public-object incidents."
  }
}

run "missing_mandatory_tags_are_a_plan_error" {
  command = plan

  variables {
    tags = { Environment = "dev" }
  }

  expect_failures = [var.tags]
}

run "invalid_bucket_name_is_rejected" {
  command = plan

  variables {
    name = "Not A Bucket"
  }

  expect_failures = [var.name]
}
