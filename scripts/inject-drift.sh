#!/usr/bin/env bash
# Creates drift the way it really happens: someone opens a port in the console,
# or a "temporary" bucket policy change is made at 2am and never reverted.
#
# Deliberate mix:
#   * three security-relevant changes (default SG, public access block, versioning)
#   * one benign change (a tag) to prove the classifier does not cry wolf
set -euo pipefail
cd "$(dirname "$0")/.."

ENV="${1:-dev}"
BUCKET="guardrails-${ENV}-artifacts"
COMPOSE="${COMPOSE:-docker compose}"

awslocal_() { $COMPOSE exec -T localstack awslocal "$@"; }

echo "inject-drift: environment=$ENV bucket=$BUCKET"

SG_ID=$(terraform -chdir="live/$ENV" output -raw default_security_group_id)
if [ -z "$SG_ID" ]; then
  echo "inject-drift: cannot read default_security_group_id — run 'make apply' first" >&2
  exit 1
fi

# 1. Security: SSH from anywhere on the default security group.
awslocal_ ec2 authorize-security-group-ingress \
  --group-id "$SG_ID" \
  --protocol tcp --port 22 --cidr 0.0.0.0/0 >/dev/null
echo "  + default security group now allows 0.0.0.0/0:22"

# 2. Security: the public access block is relaxed, which is how buckets become
#    public two changes later.
awslocal_ s3api put-public-access-block --bucket "$BUCKET" \
  --public-access-block-configuration \
  "BlockPublicAcls=false,IgnorePublicAcls=false,BlockPublicPolicy=false,RestrictPublicBuckets=false" >/dev/null
echo "  + public access block relaxed on $BUCKET"

# 3. Security: versioning suspended, removing the recovery window.
awslocal_ s3api put-bucket-versioning --bucket "$BUCKET" \
  --versioning-configuration Status=Suspended >/dev/null
echo "  + versioning suspended on $BUCKET"

# 4. Benign: someone retagged the bucket in the console.
awslocal_ s3api put-bucket-tagging --bucket "$BUCKET" --tagging \
  "TagSet=[{Key=Environment,Value=${ENV}},{Key=Owner,Value=platform-team},{Key=ManagedBy,Value=terraform},{Key=CostCenter,Value=cc-1042},{Key=Project,Value=website}]" >/dev/null
echo "  + Project tag changed to 'website' (benign)"

echo "inject-drift: done"
