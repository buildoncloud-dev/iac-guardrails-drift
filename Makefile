# GNU make. Recipes use '>' as the prefix instead of a literal tab so the file
# survives copy-paste and editors that eat tabs.
.RECIPEPREFIX := >
.DEFAULT_GOAL := help

ENVS ?= dev stage prod
TF ?= terraform
COMPOSE ?= docker compose
REPORTS ?= reports
MODULES := vpc s3-bucket iam-role

# Windows detection that does not trust the caller's environment: $(OS) and
# $(COMSPEC) are usually set but can be stripped (CI wrappers, some terminals).
# MAKE_HOST is compiled into the make binary, so it always answers.
ifneq (,$(findstring Windows,$(MAKE_HOST))$(findstring mingw,$(MAKE_HOST))$(findstring msys,$(MAKE_HOST))$(findstring cygwin,$(MAKE_HOST))$(OS))
WINDOWS := 1
endif

ifeq ($(WINDOWS),1)
# cmd.exe is the only shell guaranteed on Windows. `make demo` still works: it
# delegates to scripts/demo.ps1. Recipes that need loops or POSIX utilities are
# marked POSIX-only and fail with instructions instead of a shell error.
SHELL := cmd.exe
.SHELLFLAGS := /c
DEMO := pwsh -NoProfile -File scripts/demo.ps1
DRIFT := pwsh -NoProfile -File scripts/inject-drift.ps1
BIN := bin/driftctl-lite.exe
else
SHELL := /bin/sh
DEMO := bash scripts/demo.sh
DRIFT := bash scripts/inject-drift.sh
BIN := bin/driftctl-lite
endif

.PHONY: help up down bootstrap init apply destroy fmt fmt-fix validate tflint pins test policy cli lint-go test-go scan drift demo clean check

ifeq ($(WINDOWS),1)
posix-shell:
> @echo This target needs a POSIX shell (bash). On Windows, either:
> @echo   make demo                            full end-to-end run, no bash needed
> @echo   pwsh -NoProfile -File scripts/demo.ps1
> @echo   or add Git Bash to PATH for this session:
> @echo     set PATH=%%PATH%%;C:\Program Files\Git\bin
> @exit /b 1
else
posix-shell:
> @true
endif

help: ## show this help
> @echo "iac-guardrails-drift"
> @echo ""
> @echo "  make up          start LocalStack and wait for health"
> @echo "  make bootstrap   create the remote state bucket"
> @echo "  make init        terraform init in every environment"
> @echo "  make apply       apply every environment"
> @echo "  make fmt         check formatting (fmt-fix to rewrite)"
> @echo "  make validate    terraform validate everywhere"
> @echo "  make tflint      tflint --init + recursive lint"
> @echo "  make pins        verify module version pins match modules/*/VERSION"
> @echo "  make test        terraform test per module (mocked providers)"
> @echo "  make test-go     go test ./... for driftctl-lite"
> @echo "  make policy      checkov + conftest against the plans"
> @echo "  make cli         build driftctl-lite"
> @echo "  make scan        drift scan all environments into reports/drift.md"
> @echo "  make drift       inject out-of-band drift into dev"
> @echo "  make demo        full proof: clean -> drift -> detected -> remediated"
> @echo "  make down        stop LocalStack and delete volumes"
> @echo "  make clean       remove build and report artifacts"

up: ## start LocalStack
> $(COMPOSE) up -d --wait

down: ## stop LocalStack
> $(COMPOSE) down -v

bootstrap: ## create the remote state bucket
> $(COMPOSE) exec -T localstack bash /etc/localstack/init/ready.d/00-bootstrap.sh

init: posix-shell ## terraform init in every environment
> @for env in $(ENVS); do echo "== init $$env"; $(TF) -chdir=live/$$env init -input=false -no-color >/dev/null; done

apply: posix-shell ## apply every environment
> @for env in $(ENVS); do echo "== apply $$env"; $(TF) -chdir=live/$$env apply -auto-approve -input=false -no-color; done

destroy: posix-shell ## destroy every environment
> @for env in $(ENVS); do $(TF) -chdir=live/$$env destroy -auto-approve -input=false -no-color; done

fmt: ## check formatting
> $(TF) fmt -recursive -check -diff

fmt-fix: ## rewrite formatting
> $(TF) fmt -recursive

validate: posix-shell ## terraform validate for modules and environments
> @for m in $(MODULES); do echo "== validate modules/$$m"; $(TF) -chdir=modules/$$m init -backend=false -input=false -no-color >/dev/null && $(TF) -chdir=modules/$$m validate -no-color; done
> @for env in $(ENVS); do echo "== validate live/$$env"; $(TF) -chdir=live/$$env init -backend=false -input=false -no-color >/dev/null && $(TF) -chdir=live/$$env validate -no-color; done

tflint: ## lint with tflint
> tflint --init
> tflint --recursive --format compact

pins: posix-shell ## verify module pins
> bash scripts/check-module-pins.sh

test: posix-shell ## terraform test per module
> @for m in $(MODULES); do echo "== test modules/$$m"; $(TF) -chdir=modules/$$m init -backend=false -input=false -no-color >/dev/null; $(TF) -chdir=modules/$$m test -no-color; done

policy: init ## checkov + conftest on the current plans
> mkdir -p $(REPORTS)
> @for env in $(ENVS); do \
>   echo "== plan $$env"; \
>   $(TF) -chdir=live/$$env plan -input=false -lock=false -no-color -out=../../$(REPORTS)/plan-$$env.bin >/dev/null && \
>   $(TF) -chdir=live/$$env show -json ../../$(REPORTS)/plan-$$env.bin > $(REPORTS)/plan-$$env.json; \
> done
> checkov -d . --config-file policy/checkov.yaml --compact
> @for env in $(ENVS); do echo "== conftest $$env"; conftest test --policy policy $(REPORTS)/plan-$$env.json; done

cli: ## build driftctl-lite
> cd driftctl && go build -o ../$(BIN) ./cmd/driftctl-lite

lint-go: ## go vet
> cd driftctl && go vet ./...

test-go: ## go unit tests
> cd driftctl && go test ./...

scan: cli init ## drift scan all environments
> mkdir -p $(REPORTS)
> ./$(BIN) scan --envs $(ENVS) --out $(REPORTS)/drift.md

drift: ## inject out-of-band drift into dev
> $(DRIFT)

demo: ## end-to-end proof, exits non-zero if any assertion fails
> $(DEMO)

check: fmt validate pins test-go ## fast local gate
> @echo "check: ok"

clean: posix-shell ## remove artifacts
> rm -rf bin $(REPORTS)
> find live modules -name '.terraform' -type d -prune -exec rm -rf {} + 2>/dev/null || true
> find live -name '.driftctl.tfplan' -delete 2>/dev/null || true
