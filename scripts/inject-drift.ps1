# Creates drift the way it really happens: someone opens a port in the console,
# or a "temporary" bucket change is made at 2am and never reverted.
#
# Deliberate mix:
#   * three security-relevant changes (default SG, public access block, versioning)
#   * one benign change (a tag) to prove the classifier does not cry wolf
param(
    [string]$Environment = "dev"
)

$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)

$bucket = "guardrails-$Environment-artifacts"
$sgId = (terraform -chdir="live/$Environment" output -raw default_security_group_id)
if ([string]::IsNullOrWhiteSpace($sgId)) {
    throw "cannot read default_security_group_id - run 'terraform -chdir=live/$Environment apply' first"
}

function Invoke-LocalStack {
    param([string[]]$Arguments)
    docker compose exec -T localstack awslocal @Arguments
    if ($LASTEXITCODE -ne 0) { throw "awslocal $($Arguments -join ' ') failed" }
}

Write-Host "inject-drift: environment=$Environment bucket=$bucket"

Invoke-LocalStack @("ec2", "authorize-security-group-ingress", "--group-id", $sgId, "--protocol", "tcp", "--port", "22", "--cidr", "0.0.0.0/0")
Write-Host "  + default security group now allows 0.0.0.0/0:22"

Invoke-LocalStack @("s3api", "put-public-access-block", "--bucket", $bucket,
    "--public-access-block-configuration",
    "BlockPublicAcls=false,IgnorePublicAcls=false,BlockPublicPolicy=false,RestrictPublicBuckets=false")
Write-Host "  + public access block relaxed on $bucket"

Invoke-LocalStack @("s3api", "put-bucket-versioning", "--bucket", $bucket, "--versioning-configuration", "Status=Suspended")
Write-Host "  + versioning suspended on $bucket"

$tagging = "TagSet=[{Key=Environment,Value=$Environment},{Key=Owner,Value=platform-team},{Key=ManagedBy,Value=terraform},{Key=CostCenter,Value=cc-1042},{Key=Project,Value=website}]"
Invoke-LocalStack @("s3api", "put-bucket-tagging", "--bucket", $bucket, "--tagging", $tagging)
Write-Host "  + Project tag changed to 'website' (benign)"

Write-Host "inject-drift: done"
