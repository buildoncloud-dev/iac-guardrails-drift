# Guardrails that fail loudly, and drift detection that runs on a laptop

## The problem

Most Terraform repositories I've worked in have the same shape: a few module directories, three
environments, and a set of rules that live in a wiki or a review checklist. The rules are real —
no public buckets, encryption on, mandatory tags — but nothing enforces them. A module default
overrides a good intention during composition, or someone opens a port in the console at 2am,
and the next `terraform plan` shows twenty lines of diff that nobody reads.

I wanted to build the parts that catch that, without paying for an AWS account to demonstrate
them. The constraint was: real Terraform, real policy engines, real CI, running against
LocalStack, and a drift tool that classifies what it finds instead of dumping a diff.

## Design decisions

The first decision was that guardrails should be structure, not configuration.
`modules/s3-bucket` has no variable that disables encryption, versioning or the public access
block. A caller chooses a name, tags and optionally a KMS key. If a setting can be switched off,
it will be, usually during an incident. The trade-off is inflexibility: a workload that
genuinely needs public objects cannot use this module. That is the right answer for an artifact
bucket — it should use a different module with a different name.

The second decision was to test the absence of options. With `mock_provider`, `terraform test`
runs offline and asserts that versioning is `Enabled`, that all four public access flags are
true, and that the trust policy validation rejects `"*"`. Twenty runs across three modules,
seven of them negative cases. Mocked providers mean these tests never prove AWS behaviour — only
the module's own wiring, which is the part I keep breaking.

Third, policy runs against the plan, not the source. Checkov reads HCL and catches
resource-shaped mistakes. OPA reads `terraform show -json`, so it sees what the plan would leave
behind after module composition and variable resolution. Two engines means duplicate maintenance,
and I accepted that because they fail at different times: Checkov at authoring, OPA after
composition, where a module default can quietly undo a caller's intent.

Module versioning needed its own mechanism. Terraform has no `version` argument for local module
sources, so each module carries a `VERSION` file, every `module` block names the version it
expects in a comment, and a script fails the build when the two disagree. That is a convention
with a check attached, not a lockfile. The real answer is a separate module repository with
`?ref=` pins, which is what I would do once the modules have consumers.

For drift, `driftctl-lite` runs `terraform plan -detailed-exitcode`, parses the JSON, flattens
`before` and `after` into attribute paths, and grades each changed path against an ordered rule
catalog. Findings aggregate per resource and rule, so a rewritten bucket policy is one row.
Severity decides the gate: `security` fails on HIGH and above, `policy` adds MEDIUM, `any`
includes informational changes. Exit codes are 0, 1 for errors, 2 for a gate breach.

Two modes matter. In `drift` mode a planned create means a resource vanished from the live
environment — real drift. In `plan` mode, a pull request preview, creates are the point and are
not findings. Creations are graded on their values: a compliant bucket in a PR produces nothing,
`block_public_acls = false` produces CRITICAL.

## The failure

The demo passed on its fourth attempt. The one worth writing about is a false positive that would
have made the tool untrustworthy.

After injecting drift, the scan reported a bucket policy as `policy: {...} → removed`, severity
CRITICAL. Nothing had touched that policy. Terraform's plan JSON carries `before`, `after` and
`after_unknown`. When a value cannot be computed until apply, `after` omits it and `after_unknown`
marks the path `true`. My flattener compared the known `before` string against a missing key and
concluded "deleted".

The fix was to treat marks as first-class: collect the paths in `after_unknown`, skip any path
under them, and if a resource has no gradable diffs left, emit one INFO finding saying the change
is not known until apply. That last part matters — without it the report's row count stops
matching the resource count and a reader cannot tell whether something was dropped. It also means
a policy rewritten to something dangerous at apply time is caught after apply, not before. I would
rather say that out loud than pretend the plan saw it.

The same afternoon, the same approach caught three other defects: a wrong Terraform flag
(`-plan=` instead of `-out=`), a plan decoder that assumed `before_sensitive` was always a map
when it can be a bare `true`, and Makefile shell detection that depended on `$OS` being set.
None of them were visible to `go build` or `go vet`.

## Results

From a fresh clone on Windows 11, `make demo` runs nine steps and twelve assertions in 378
seconds: 57 managed resources across dev, stage and prod (17/19/21), four out-of-band changes
injected into dev, then a scan.

The scan reports `drifted=5 security=3 benign=2` and exits 2. Three findings are the ones I
injected: world-open SSH on the default security group, all four public access flags relaxed, and
versioning suspended. The benign rows are a `Project` tag edit and the policy whose value
Terraform defers. Stage and prod scan clean and exit 0. Re-applying dev changes four resources and
the next scan exits 0.

Each environment's plan takes about 16.5 seconds — 57 resources refreshed three times, and the
demo runs four scans. That is most of the six minutes.

The other gates: `terraform test` 20/20; conftest 14/14 on a compliant plan, while a deliberately
mutated plan tripped four rules; Checkov 65 passed and 0 failed with five documented skips; tflint
clean.

## What I'd change in production

Replace the static credentials with OIDC, and give the scanner its own read-only role. Drift
detection needs `Get*`, `List*`, `Describe*` and read on state. A scheduled job with write access
is a liability.

Separate plan from apply: Atlantis or Spacelift for the apply path with approvals, while the scan
stays a separate identity on a schedule.

Plan-based drift cannot see resources created entirely outside Terraform. They never enter state,
so no plan reports them. That needs resource discovery — AWS Config, cloudquery, imports — and it
is a different tool.

Suppression with an expiry date, as code. Real estates have accepted drift. Model it with a rule,
resource, reason and expiry, and fail the gate when the suppression expires.

Emit SARIF for code scanning and Prometheus counters for alerting. Markdown is for humans.

Then automate the loop: CloudTrail to EventBridge on mutating calls for protected resources, then
either auto-revert through the pipeline or a ticket with the diff attached. Detection without
remediation trains people to ignore alerts.

Two things I would fix in the classifier. Sets flatten by index, so reordering an ingress list
looks like a change — safe, but noisy; a schema-aware normaliser would remove that class. And the
rules themselves are a heuristic: they encode what I believe is security-relevant. That belief
should be tested like code, with Rego unit tests and a corpus of saved plans.

The five Checkov skips are debt. Two of them are real gaps — no VPC flow logs, no S3 event
notifications. Skipping them keeps CI green; it does not make the design right.
