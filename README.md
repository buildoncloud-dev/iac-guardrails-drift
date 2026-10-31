# iac-guardrails-drift

Production-shaped Terraform guardrails and drift detection that run entirely on a laptop:
LocalStack instead of an AWS account, real modules, real policy engines, real CI.

Most "IaC best practice" repos show you a nice `main.tf`. This one shows the parts that
actually keep infrastructure honest: guardrails that cannot be switched off, tests that run
without a cloud, policy that reads the **plan** rather than the source, and a CLI that
answers one question per environment — *has anything changed, and does any of it matter?*

## Verification status

`make demo` is the acceptance test: it asserts the claims below and exits non-zero if any
assertion fails. It was run from a fresh clone on Windows 11 (Docker Desktop, Terraform
1.16.2, Go 1.23, GNU make 4.4.1) and passes in 378 s with 12/12 assertions.

| Part | Status |
| --- | --- |
| `make demo` | **passes**, 12/12 assertions, 378 s cold |
| Terraform apply + S3 backend against LocalStack | **executed**: 17/19/21 resources created |
| `terraform test` | **20/20 runs pass** — 7 vpc, 7 s3-bucket, 6 iam-role, mock providers only |
| conftest / OPA | **14/14 on a compliant plan**; a deliberately mutated plan trips 4 rules (public access block, world-open ingress, wildcard action, missing tag) |
| Checkov 3.2.334 | **65 passed, 0 failed** after five documented skips |
| tflint 0.53.0 + AWS ruleset 0.35.0 | **0 issues** |
| `driftctl-lite` | builds, `go vet` clean; unit tests and fixtures included |
| Terraform HCL | formatted and parse-checked with `terraform fmt` |

The first run failed four times before it passed. Every failure was a real defect in this
repo, not in the environment; they are listed under [what the first run
caught](#what-the-first-run-caught).

## Architecture

```mermaid
flowchart TD
    subgraph repo["Repository"]
        mods["modules/<br/>vpc · s3-bucket · iam-role<br/>VERSION 0.4.0, pin enforced by script"]
        live["live/<br/>dev · stage · prod<br/>provider + backend pinned"]
        mods -->|"consumed by"| live
    end

    subgraph runtime["Local runtime — no cloud account, no spend"]
        ls["LocalStack :4566<br/>S3 · IAM · EC2 · STS"]
        state[("S3 backend<br/>iac-guardrails-tfstate<br/>versioned · encrypted · locked")]
    end

    live -->|"AWS API via endpoints"| ls
    live -->|"state + lockfile"| state

    subgraph checks["Static checks (no cloud, no credentials)"]
        tf["terraform test<br/>mock_provider · 20 runs"]
        lint["terraform fmt / validate · tflint"]
        cv["Checkov<br/>resource shape"]
    end

    live -.-> tf
    live -.-> lint
    live -.-> cv

    cli["driftctl-lite<br/>Go, stdlib only"]
    cli -->|"plan -detailed-exitcode"| live
    live -->|"show -json"| cli
    cli -->|"17-rule catalog"| rep["reports/*.md<br/>exit 0 / 1 / 2"]
    rep --> opa["conftest / OPA<br/>14 deny rules on plan JSON"]
    rep --> pr["GitHub Actions<br/>PR comment · job summary · artifact"]
```

Two independent signals come out of the same plan document:

- **Policy** (Checkov, OPA) answers *"is this configuration allowed to exist?"* — it runs
  before anything is applied.
- **Drift** (`driftctl-lite`) answers *"did reality move away from the configuration?"* — it
  runs against live state and grades what it finds.

## Layout

```
modules/                  reusable, versioned, independently tested
  vpc/                    VPC, public subnets, IGW, locked-down default SG
  s3-bucket/              encryption, versioning, PAB, ownership, TLS-only policy
  iam-role/               narrow trust policy, scoped managed policy
live/
  dev/ stage/ prod/       one root per environment: backend, provider pin, composition
policy/
  terraform.rego          OPA rules over plan JSON
  tags.rego               mandatory tag gate
  checkov.yaml            Checkov config, every skip carries a reason
scripts/
  demo.sh|.ps1            end-to-end proof
  inject-drift.sh|.ps1    out-of-band changes, the way they really happen
  check-module-pins.sh    makes modules/*/VERSION load-bearing
driftctl/                 the Go CLI (cmd/ + internal/{tfplan,classify,report,explain})
bootstrap/                LocalStack ready hook: creates the state bucket
.github/workflows/iac.yml fmt, validate, tflint, test, policy, plan preview, drift
```

## Quickstart

Prerequisites: Docker with Compose v2 (running), Terraform ≥ 1.10 (for `use_lockfile` and
`mock_provider`), Go ≥ 1.22, GNU make 4.x, and on Windows PowerShell 7 (`pwsh`) — the
default `powershell.exe` 5.1 is not enough because the Makefile calls `pwsh`. Optional:
`checkov` and `conftest` for `make policy`, `tflint` for `make tflint`.

One command proves the whole thing end to end:

```bash
make demo        # apply, scan, inject drift, detect, remediate — 12 assertions
```

To drive it yourself on Linux, macOS, WSL or Git Bash:

```bash
make up          # LocalStack on :4566; the ready hook creates the state bucket
make bootstrap   # idempotent, safe to re-run
make init
make apply
make cli
./bin/driftctl-lite scan --envs dev,stage,prod --out reports/drift.md
```

On Windows no POSIX shell is guaranteed. `make demo` handles that itself (it delegates to
`scripts/demo.ps1`), but the other targets need bash — the Makefile says so instead of failing
with a shell error. Without one, run the steps directly:

```powershell
docker compose up -d --wait
docker compose exec -T localstack bash /etc/localstack/init/ready.d/00-bootstrap.sh
terraform -chdir=live/dev init
terraform -chdir=live/dev apply -auto-approve
make cli
./bin/driftctl-lite.exe scan --envs dev,stage,prod --out reports/drift.md
```

To get the POSIX targets on Windows, put Git Bash on PATH for the session:
`set PATH=%PATH%;C:\Program Files\Git\bin`.

Budget about six minutes for the first `make demo`: LocalStack image pull, three AWS provider
downloads, three applies and four plans — each plan refreshes 17–21 resources and takes ~17 s.
Later runs reuse the image and are faster.

## What `make demo` proves

`make demo` runs nine steps and makes twelve assertions:

1. builds the CLI, starts LocalStack, creates the state bucket;
2. applies dev, stage, prod;
3. scans the clean stack and expects exit `0`;
4. injects four out-of-band changes into **dev only**:

   | Change | Intent |
   | --- | --- |
   | `authorize-security-group-ingress` → `0.0.0.0/0:22` on the default SG | security |
   | public access block relaxed (all four flags `false`) | security |
   | bucket versioning suspended | security |
   | `Project` tag changed to `website` | benign |

5. scans again and expects exit `2`: three security findings, plus two benign rows (the tag,
   and a bucket policy whose new value Terraform cannot know until apply);
6. scans stage and prod alone and expects exit `0` (the blast radius is one environment);
7. re-applies dev and expects exit `0` again.

Expected console output from step 5:

```
driftctl-lite 0.1.0 · mode=drift · gate=security
  dev      resources=17  drifted=5   security=3  policy=0  benign=2    16.4s  FAIL
  stage    resources=19  drifted=0   security=0  policy=0  benign=0    16.5s  PASS
  prod     resources=21  drifted=0   security=0  policy=0  benign=0    16.4s  PASS
  total    resources=57 drifted=5 security=3 policy=0 benign=2
```

and from the report it writes:

| Resource | Action | Rule | Severity | Evidence |
| --- | --- | --- | --- | --- |
| `module.vpc.aws_default_security_group.this` | update | `network.security_group_ingress` | **CRITICAL** | rule exposes the resource to any IPv4/IPv6 address (0.0.0.0/0 or ::/0)<br>`ingress[0].cidr_blocks[0]`: `0.0.0.0/0` → removed |
| `module.artifacts.aws_s3_bucket_public_access_block.this` | update | `s3.public_access_block` | **CRITICAL** | S3 public access block changed<br>`block_public_acls`: `false` → `true` |
| `module.artifacts.aws_s3_bucket_versioning.this` | update | `s3.versioning` | **HIGH** | S3 versioning state changed<br>`versioning_configuration[0].status`: `Suspended` → `Enabled` |

The tag change lands in a collapsed *benign changes* block. That separation is the whole
point: a plan diff treats all four identically, a human does not.

## How drift is classified

`driftctl-lite` flattens `change.before` and `change.after` into attribute paths, diffs them,
and maps each changed path onto an ordered rule catalog. Findings aggregate per rule and
resource, so a rewritten bucket policy is one row instead of thirty.

| Rule | What it detects | Severity |
| --- | --- | --- |
| `s3.public_access_block` | any of the four PAB flags change | CRITICAL |
| `s3.bucket_policy` | bucket policy document changes | CRITICAL |
| `s3.versioning` | versioning status leaves `Enabled` | HIGH |
| `s3.encryption` | default encryption configuration changes | HIGH |
| `s3.ownership` | object ownership changes (ACLs may return) | HIGH |
| `s3.bucket_flags` | legacy `acl` / `policy` / `website` on the bucket | HIGH |
| `iam.trust_policy` | `assume_role_policy` changes | HIGH |
| `iam.permissions` | managed policy document changes | HIGH |
| `iam.attachment` | policy attachment changes | HIGH |
| `network.security_group_ingress` | ingress on an SG or the default SG | HIGH, CRITICAL if `0.0.0.0/0` / `::/0` |
| `network.security_group_rule` | standalone ingress rule changes | HIGH |
| `network.vpc_cidr` | VPC CIDR changes | HIGH |
| `network.vpc_dns` | DNS support or hostnames disabled | MEDIUM |
| `network.subnet_public_ip` | subnet starts auto-assigning public IPs | MEDIUM |
| `tags.changed` | any tag change | LOW, MEDIUM for `Environment`/`Owner`/`ManagedBy`/`CostCenter` |
| `action.destroy` / `action.replace` / `action.missing` | plan-level actions | HIGH (missing only in drift mode) |
| `change.unknown` | a value Terraform defers to apply time | INFO (never graded) |
| `change.unclassified` | anything else | INFO |

Design decisions worth calling out:

- **Creations are graded on their values, not their existence.** A pull request that creates a
  compliant bucket produces no findings; one that creates `block_public_acls = false` produces
  a CRITICAL. Without this, every PR preview is noise.
- **Wildcards escalate.** Any changed value containing `0.0.0.0/0`, `::/0`, `"Action": "*"` or
  a wildcard principal is promoted to CRITICAL regardless of which rule matched.
- **Sensitive values never reach the report.** Terraform's `before_sensitive`/`after_sensitive`
  marks are honoured and rendered as `(sensitive)`.
- **A destroy is always security-relevant**: losing a bucket or a role changes the blast radius
  even when no attribute rule fires.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | no findings at or above the gate |
| `1` | scan error: Terraform failed, bad flags, unreadable plan |
| `2` | gate breached — this is what fails CI |

Gate levels: `security` (default in drift mode, CRITICAL + HIGH), `policy` (default in plan
mode, adds MEDIUM), `any` (everything, including INFO), `none` (report only).

### The LLM is optional and never load-bearing

`--explain` adds a short triage paragraph to the report. It calls an OpenAI-compatible
endpoint configured with `LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODEL` (see `.env.example`).
The classification, the gate and the exit code stay deterministic: if the endpoint is down,
the report says so and the scan still fails or passes on the rules alone.

## Policy gates

```bash
make policy    # plans every environment, then runs checkov and conftest on the result
```

- **Checkov** covers resource shape: public bucket flags, encryption defaults, IAM wildcards.
  `policy/checkov.yaml` skips three checks, each with the reason written next to it.
- **OPA/conftest** covers what static scanning cannot see, because it reads
  `terraform show -json`: would this plan leave a public bucket behind, a world-open ingress,
  a wildcard principal, or a resource missing `Environment`/`Owner`/`ManagedBy`/`CostCenter`?

A failing gate looks like this:

```
FAIL - reports/plan-dev.json - main - module.vpc.aws_default_security_group.this: ingress open to 0.0.0.0/0
```

The two engines are deliberately overlapping on the important rules. Checkov catches the
mistake at authoring time; conftest catches it after module composition, where a module
default can override a good intention.

## Terraform tests

```bash
make test    # terraform test per module, mock_provider, no cloud
```

20 runs across three suites: 13 assertions on what the module must produce, and 7 negative
cases proving the guardrails reject bad input (`cidr_block = "10.0.0.0/33"`, `az_count = 9`,
`assume_role_services = ["*"]`, `actions = ["*"]`, `max_session_duration = 43201`, missing
mandatory tags, invalid bucket name).

The tests are the reason the guardrails are trustworthy: they assert the **absence** of
options (there is no variable that disables versioning) rather than documenting intent.

## CI

`.github/workflows/iac.yml` runs five jobs:

| Job | What it does |
| --- | --- |
| `static` | `terraform fmt -check`, `validate` everywhere, `tflint`, module pin check |
| `unit` | `terraform test` per module, `go vet`, `go test` |
| `policy` | starts LocalStack, plans all environments, runs Checkov + conftest |
| `preview` | per-environment plan preview as a sticky PR comment, artifacts on failure |
| `drift` | on push/schedule: applies the stack, scans, writes the job summary + artifact |

The preview job is the interesting one: `driftctl-lite` runs the plan itself, so the JSON it
classifies and the summary a reviewer reads cannot disagree.

## Module version pinning

Terraform has no `version` argument for local module sources, so this repo makes the pin
explicit and enforced:

- `modules/<name>/VERSION` holds the version;
- every `module` block carries `# pinned: <name> @ v<version>`;
- `scripts/check-module-pins.sh` fails if any environment drifts from the recorded version,
  and it runs in `make pins` and in the `static` CI job.

When the modules move to their own repository, the same discipline becomes
`source = "git::https://...//modules/vpc?ref=v0.4.0"` and the script validates the `?ref=`.

## What I would do in production

1. **Kill long-lived credentials.** CI assumes a role via GitHub OIDC; the workflow needs the
   `id-token` permission in write scope, one role per environment, scoped to the repo and
   branch. The static `access_key = "test"` in these providers exists only because LocalStack
   accepts anything.
2. **Split the drift identity from the apply identity.** The scanner needs `Get*`/`List*`/
   `Describe*` and `s3:GetObject` on state — nothing more. Read-only drift credentials make a
   compromised scheduled job boring.
3. **Separate plan from apply.** Atlantis, Terraform Cloud or Spacelift for the apply path with
   approvals, while drift runs on a schedule. `driftctl-lite` stays the classifier in both
   paths; it is deliberately a library plus a thin CLI.
4. **Suppression with an expiry date.** Real estates have accepted drift (autoscaled tags, a
   legacy SG). Model it as code — `rule`, `resource`, `reason`, `expires` — and fail the gate
   when the suppression expires. Never a UI toggle.
5. **Emit machine-readable output.** SARIF for GitHub code scanning, plus Prometheus metrics
   (`drift_findings{severity,env}`, `drift_age_seconds`). Markdown is for humans; alerting and
   dashboards need numbers.
6. **Close the loop automatically.** CloudTrail → EventBridge on mutating API calls for
   protected resources, then either auto-revert via the pipeline or open a ticket with the
   plan diff attached. Detection without a remediation path just trains people to ignore alerts.
7. **Policy as a signed artifact.** Publish the OPA bundle to an OCI registry, sign it with
   cosign, pin by digest; add Rego unit tests (`opa test`) and a golden-plan test corpus so a
   rule change cannot silently widen the gate.
8. **Supply chain.** Renovate/Dependabot on module refs and provider constraints, committed
   `.terraform.lock.hcl` for every platform, `terraform init -lockfile=readonly` in CI, and
   provenance checks on providers. An unpinned provider is an unreviewed code change.
9. **Semantic diffs instead of raw attribute paths.** Set ordering and computed attributes
   produce false positives today; a schema-aware normaliser (or `terraform plan -json` change
   streams) would remove the class entirely.
10. **Cover the resources that actually leak.** S3/VPC/IAM is the teaching set; production needs
    KMS key policies, EKS public endpoints, RDS `publicly_accessible`, security groups modelled
    as `aws_vpc_security_group_ingress_rule`, and every account in the organisation scanned in
    parallel with per-account concurrency limits.

## Resume bullets

Every number below is printed by `make demo` (resources, drift counts, wall time) or by
`make test` — none of it is estimated.

- Built a LocalStack-backed Terraform platform (3 environments, 57 managed resources) with
  version-pinned reusable modules and guardrails that cannot be disabled from the caller:
  encryption, versioning, public access block, ACL-free ownership, and no auto-assigned
  public IPs.
- Wrote `driftctl-lite` (Go, standard library only), which plans every environment with
  `-detailed-exitcode`, parses the JSON plan and grades changes against a 17-rule catalog —
  separating a four-change drift event into 3 security findings, 1 benign tag change and 1
  value it refuses to guess, with no manual triage.
- Added two independent policy gates (Checkov for resource shape, 14 OPA/Rego deny rules over
  plan JSON for cross-cutting rules) plus a GitHub Actions pipeline that fails a pull request
  on a relaxed public access block or a `0.0.0.0/0` ingress rule and comments the plan summary
  on the PR.
- Closed the detect → remediate loop as one command: `make demo` injects out-of-band drift,
  fails with exit 2, re-applies and returns to exit 0, with per-environment wall time and
  findings counts printed for measurement.

## What the first run caught

`make demo` was first executed from a fresh clone on Windows, following only this README. It
failed four times, each for a different reason. All four are fixed and the run now passes:

| Failure | Cause | Fix |
| --- | --- | --- |
| `make demo` died before step 1 | the Makefile detected Windows via `$(OS)`, which is not always set, so it tried `bash` and make reported `CreateProcess failed` | detect on `MAKE_HOST` (compiled into make), run recipes under `cmd.exe`, delegate the demo to `scripts/demo.ps1`, and give POSIX-only targets a real message |
| bootstrap exited 127; the container logged `set: pipefail` | `core.autocrlf=true` (Git for Windows default) checked scripts out as CRLF, breaking both the shebang and `set -o pipefail` | `.gitattributes` forces LF for shell, Terraform and Rego files |
| every scan failed with `flag provided but not defined: -plan` | `driftctl-lite` passed `-plan=` to `terraform plan`; the flag is `-out=` | use `-out=` |
| a bucket policy graded CRITICAL "policy removed" | `after_unknown.policy = true` — Terraform defers the document to apply, and an absent `after` value looked like a deletion | unknown paths are never graded; they surface as `change.unknown` |

Running the CI-only gates afterwards found two more: Checkov failed `CKV2_AWS_11` (no VPC flow
logs) and `CKV2_AWS_62` (no S3 event notifications). Both are genuine gaps in the design, not
false positives, and both are now documented skips in `policy/checkov.yaml` rather than
silently disabled — implementing them would mean a log destination and a notification
consumer, which is out of scope for a POC.

## Limitations, honestly

- **Unknown-at-plan values are not graded.** When Terraform cannot compute a value until apply
  (computed policy documents, generated ids), the change is reported as `change.unknown` (INFO)
  instead of being guessed. That is honest, but it means a policy rewritten to something
  insecure is caught at apply time rather than at plan time.
- **A Windows checkout needs LF.** `.gitattributes` guarantees it on clone, but an editor that
  rewrites `scripts/*.sh` as CRLF puts you back at `set: pipefail`. The fix is `git checkout -- .`.

- **Plan-based drift has a blind spot.** Resources created entirely outside Terraform never
  appear in state, so no plan can see them. That needs resource discovery (AWS Config,
  cloudquery, `terraform import`) and is out of scope here.
- **Set ordering can produce spurious diffs.** Flattening sets by index means a reordered
  ingress list looks like a change. It is safe (over-reports, never under-reports) but noisy.
- **LocalStack is not AWS.** IAM policy *evaluation* is not enforced, so a policy that would be
  rejected in a real account can apply cleanly here. The IAM tests assert document structure,
  not authorisation outcomes.
- **The demo asserts on report text.** If you reword a finding message, update `demo.sh` and
  `demo.ps1`; that coupling is deliberate — the demo should fail when the product's claims
  change.
- **`use_lockfile` needs a backend that supports conditional writes.** LocalStack 3.8 does;
  older versions silently skip locking, so pin the image.
