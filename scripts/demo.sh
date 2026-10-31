#!/usr/bin/env bash
# End-to-end proof. Run with `make demo`.
#
# The sequence is the product story: a clean stack plans to nothing, someone
# changes three security-relevant things plus one harmless tag out of band, the
# CLI finds them, separates the noise, fails CI, and a re-apply returns the
# environment to clean.
#
# Leaves LocalStack running so you can inspect the drift afterwards.
set -euo pipefail
cd "$(dirname "$0")/.."

case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) EXT=".exe" ;;
  *) EXT="" ;;
esac

BIN="bin/driftctl-lite${EXT}"
REPORTS="reports"
FAILURES=0
START=$SECONDS

step() { printf '\n==> %s\n' "$*"; }
pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; FAILURES=$((FAILURES + 1)); }

check_contains() { # check_contains <file> <pattern> <description>
  if grep -qE "$2" "$1"; then pass "$3"; else fail "$3"; fi
}

step "1/9 build driftctl-lite"
mkdir -p "$REPORTS"
( cd driftctl && go build -o "../$BIN" ./cmd/driftctl-lite )

step "2/9 start LocalStack"
docker compose up -d --wait

step "3/9 create the remote state bucket"
docker compose exec -T localstack bash /etc/localstack/init/ready.d/00-bootstrap.sh

step "4/9 init and apply dev, stage, prod"
for env in dev stage prod; do
  echo "  init $env"
  terraform -chdir="live/$env" init -input=false -no-color >/dev/null
  echo "  apply $env"
  terraform -chdir="live/$env" apply -auto-approve -input=false -no-color >/dev/null
done
pass "three environments applied"

step "5/9 scan a clean stack (expect exit 0)"
RC=0
"./$BIN" scan --envs dev,stage,prod --out "$REPORTS/clean.md" || RC=$?
if [ "$RC" -eq 0 ]; then pass "clean scan exits 0"; else fail "clean scan exited $RC (expected 0)"; fi
check_contains "$REPORTS/clean.md" "Verdict: .*PASS" "clean report says PASS"

step "6/9 inject out-of-band drift into dev"
bash scripts/inject-drift.sh

step "7/9 scan with drift (expect exit 2 and a graded report)"
RC=0
"./$BIN" scan --envs dev,stage,prod --out "$REPORTS/drift.md" || RC=$?
if [ "$RC" -eq 2 ]; then pass "drift scan exits 2 (gate breached)"; else fail "drift scan exited $RC (expected 2)"; fi
check_contains "$REPORTS/drift.md" "Verdict: .*FAIL" "drift report says FAIL"
check_contains "$REPORTS/drift.md" "3 security-relevant change" "exactly 3 security-relevant changes classified"
check_contains "$REPORTS/drift.md" "s3.public_access_block" "public access block relaxation flagged"
check_contains "$REPORTS/drift.md" "s3.versioning" "suspended versioning flagged"
check_contains "$REPORTS/drift.md" "0.0.0.0/0" "world-open SSH ingress flagged"
check_contains "$REPORTS/drift.md" "benign change" "the tag change is reported as benign, not security"

step "8/9 stage and prod were not touched (expect exit 0)"
RC=0
"./$BIN" scan --envs stage,prod --out "$REPORTS/untouched.md" || RC=$?
if [ "$RC" -eq 0 ]; then pass "stage+prod still converge (exit 0)"; else fail "stage+prod scan exited $RC (expected 0)"; fi

step "9/9 re-apply dev and confirm the drift is gone (expect exit 0)"
terraform -chdir=live/dev apply -auto-approve -input=false -no-color >/dev/null
RC=0
"./$BIN" scan --envs dev,stage,prod --out "$REPORTS/remediated.md" || RC=$?
if [ "$RC" -eq 0 ]; then pass "re-apply clears the drift"; else fail "post-remediation scan exited $RC (expected 0)"; fi

step "metrics (these are the numbers quoted in the resume bullets)"
grep -E '^\| (Environments scanned|Managed resources in scope|Drifted resources|Security-relevant findings|Policy-relevant findings|Benign findings|Wall time)' \
  "$REPORTS/drift.md" | sed 's/^/  /'

printf '\n'
if [ "$FAILURES" -ne 0 ]; then
  printf 'DEMO FAILED: %d assertion(s) failed\n' "$FAILURES"
  exit 1
fi
printf 'DEMO PASSED in %ss — reports are in %s/ (LocalStack is still up; `make down` to stop it)\n' \
  "$((SECONDS - START))" "$REPORTS"
