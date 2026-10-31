locals {
  environment = "dev"

  common_tags = {
    Environment = local.environment
    Owner       = "platform-team"
    ManagedBy   = "terraform"
    CostCenter  = "cc-1042"
    Project     = "iac-guardrails-drift"
  }
}

module "vpc" {
  source = "../../modules/vpc" # pinned: vpc @ v0.4.0

  name       = "guardrails-${local.environment}"
  cidr_block = "10.10.0.0/16"
  az_count   = 1
  tags       = local.common_tags
}

module "artifacts" {
  source = "../../modules/s3-bucket" # pinned: s3-bucket @ v0.4.0

  name          = "guardrails-${local.environment}-artifacts"
  tags          = local.common_tags
  force_destroy = true
}

module "app_role" {
  source = "../../modules/iam-role" # pinned: iam-role @ v0.4.0

  name                 = "guardrails-${local.environment}-app"
  assume_role_services = ["ec2.amazonaws.com"]
  statements = [
    {
      sid     = "ArtifactsReadWrite"
      actions = ["s3:GetObject", "s3:PutObject", "s3:ListBucket"]
      resources = [
        module.artifacts.bucket_arn,
        "${module.artifacts.bucket_arn}/*",
      ]
    },
  ]
  tags = local.common_tags
}
