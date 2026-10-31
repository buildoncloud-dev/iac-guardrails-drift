# End-to-end proof for Windows. Run with `pwsh -File scripts/demo.ps1` or
# `make demo` when a POSIX shell is available.
#
# The sequence is the product story: a clean stack plans to nothing, someone
# changes three security-relevant things plus one harmless tag out of band, the
# CLI finds them, separates the noise, fails CI, and a re-apply returns the
# environment to clean.
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)

$bin = "bin/driftctl-lite.exe"
$reports = "reports"
$failures = 0
$start = Get-Date

function Step([string]$Text) { Write-Host "`n==> $Text" -ForegroundColor Cyan }
function Pass([string]$Text) { Write-Host "PASS  $Text" -ForegroundColor Green }
function Fail([string]$Text) {
    Write-Host "FAIL  $Text" -ForegroundColor Red
    $script:failures++
}

function Assert-Equal([int]$Actual, [int]$Expected, [string]$Text) {
    if ($Actual -eq $Expected) { Pass "$Text (exit $Actual)" } else { Fail "$Text (exit $Actual, expected $Expected)" }
}

function Assert-Contains([string]$Path, [string]$Pattern, [string]$Text) {
    if (Select-String -Path $Path -Pattern $Pattern -Quiet) { Pass $Text } else { Fail $Text }
}

function Invoke-Terraform([string[]]$Arguments) {
    terraform @Arguments
    if ($LASTEXITCODE -ne 0) { throw "terraform $($Arguments -join ' ') failed with $LASTEXITCODE" }
}

New-Item -ItemType Directory -Force -Path $reports | Out-Null

Step "1/9 build driftctl-lite"
Push-Location driftctl
go build -o "../$bin" ./cmd/driftctl-lite
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "go build failed" }
Pop-Location

Step "2/9 start LocalStack"
docker compose up -d --wait
if ($LASTEXITCODE -ne 0) { throw "docker compose up failed" }

Step "3/9 create the remote state bucket"
docker compose exec -T localstack bash /etc/localstack/init/ready.d/00-bootstrap.sh
if ($LASTEXITCODE -ne 0) { throw "state bootstrap failed" }

Step "4/9 init and apply dev, stage, prod"
foreach ($env in @("dev", "stage", "prod")) {
    Write-Host "  init $env"
    Invoke-Terraform @("-chdir=live/$env", "init", "-input=false", "-no-color")
    Write-Host "  apply $env"
    Invoke-Terraform @("-chdir=live/$env", "apply", "-auto-approve", "-input=false", "-no-color")
}
Pass "three environments applied"

Step "5/9 scan a clean stack (expect exit 0)"
& $bin scan --envs dev,stage,prod --out "$reports/clean.md" | Out-Null
Assert-Equal $LASTEXITCODE 0 "clean scan exits 0"
Assert-Contains "$reports/clean.md" "Verdict: .*PASS" "clean report says PASS"

Step "6/9 inject out-of-band drift into dev"
pwsh -NoProfile -File scripts/inject-drift.ps1
if ($LASTEXITCODE -ne 0) { throw "drift injection failed" }

Step "7/9 scan with drift (expect exit 2 and a graded report)"
& $bin scan --envs dev,stage,prod --out "$reports/drift.md" | Out-Null
Assert-Equal $LASTEXITCODE 2 "drift scan exits 2 (gate breached)"
Assert-Contains "$reports/drift.md" "Verdict: .*FAIL" "drift report says FAIL"
Assert-Contains "$reports/drift.md" "3 security-relevant change" "exactly 3 security-relevant changes classified"
Assert-Contains "$reports/drift.md" "s3.public_access_block" "public access block relaxation flagged"
Assert-Contains "$reports/drift.md" "s3.versioning" "suspended versioning flagged"
Assert-Contains "$reports/drift.md" "0\.0\.0\.0/0" "world-open SSH ingress flagged"
Assert-Contains "$reports/drift.md" "benign change" "the tag change is reported as benign, not security"

Step "8/9 stage and prod were not touched (expect exit 0)"
& $bin scan --envs stage,prod --out "$reports/untouched.md" | Out-Null
Assert-Equal $LASTEXITCODE 0 "stage+prod still converge"

Step "9/9 re-apply dev and confirm the drift is gone (expect exit 0)"
Invoke-Terraform @("-chdir=live/dev", "apply", "-auto-approve", "-input=false", "-no-color")
& $bin scan --envs dev,stage,prod --out "$reports/remediated.md" | Out-Null
Assert-Equal $LASTEXITCODE 0 "re-apply clears the drift"

Step "metrics (these are the numbers quoted in the resume bullets)"
Select-String -Path "$reports/drift.md" -Pattern '^\| (Environments scanned|Managed resources in scope|Drifted resources|Security-relevant findings|Policy-relevant findings|Benign findings|Wall time)' |
    ForEach-Object { Write-Host "  $($_.Line)" }

$elapsed = [int](((Get-Date) - $start).TotalSeconds)
Write-Host ""
if ($failures -ne 0) {
    Write-Host "DEMO FAILED: $failures assertion(s) failed" -ForegroundColor Red
    exit 1
}
Write-Host "DEMO PASSED in ${elapsed}s - reports are in $reports/ (LocalStack is still up; 'docker compose down -v' to stop it)" -ForegroundColor Green
