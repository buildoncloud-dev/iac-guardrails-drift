#!/usr/bin/env bash
# Creates the S3 bucket Terraform uses for remote state.
#
# Runs inside LocalStack (mounted into /etc/localstack/init/ready.d) and can also
# be run from the host through `make bootstrap`. Every step is idempotent.
set -euo pipefail

BUCKET="${TFSTATE_BUCKET:-iac-guardrails-tfstate}"
ENDPOINT="${AWS_ENDPOINT_URL:-http://localhost:4566}"

s3api() {
  if command -v awslocal >/dev/null 2>&1; then
    awslocal s3api "$@"
  else
    aws --endpoint-url "$ENDPOINT" s3api "$@"
  fi
}

if s3api head-bucket --bucket "$BUCKET" 2>/dev/null; then
  echo "bootstrap: state bucket $BUCKET already exists"
  exit 0
fi

s3api create-bucket --bucket "$BUCKET"

# The state bucket is the single most valuable object in the account: versioned,
# encrypted and never public.
s3api put-bucket-versioning --bucket "$BUCKET" \
  --versioning-configuration Status=Enabled

s3api put-bucket-encryption --bucket "$BUCKET" \
  --server-side-encryption-configuration \
  '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'

s3api put-public-access-block --bucket "$BUCKET" \
  --public-access-block-configuration \
  "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"

echo "bootstrap: created state bucket $BUCKET"
