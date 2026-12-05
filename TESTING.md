# Testing

## Test suite map

```
tests/
├── unit/               — no AWS credentials needed; moto mocks all AWS calls
│   ├── dispatcher/      test_detection_rules.py  — all 5 rules + dispatcher routing/SNS/responder-gating
│   └── responder/       test_responder.py        — safety gate + real moto IAM state-transition checks
├── offline/             — no AWS credentials needed; static analysis and structural checks
│   ├── test_terraform_validate.py    — wraps scripts/dev/validate_tf_structure.py
│   ├── test_iam_policy_documents.py  — asserts boundary/policy semantics directly from the JSON/.tpl source
│   ├── test_checkov_scan.py          — proves Checkov itself works (known-bad fixture) + runs it for real
│   └── test_lambda_env_wiring.py     — asserts every os.environ var a handler reads is set in that Lambda's Terraform env block (see "A bug this caught" below)
└── live/                — REQUIRES a deployed environment + real AWS credentials; skipped otherwise
    ├── test_live_logging_config.py            — trail + bucket hardening, against real AWS state
    ├── test_live_detection_flow.py            — end-to-end D-04: real key, real detector/responder logs, real deactivation
    └── test_permission_boundary_simulation.py — iam:SimulatePrincipalPolicy against the deployed boundary (see IAM_DESIGN.md §3.4)
```

`tests/live/conftest.py` reads Terraform outputs (`terraform output -json`) to find what's deployed; if
that fails, or `CLOUDSENTINEL_SKIP_LIVE=1` is set, every live test is skipped rather than erroring —
this is why a full `pytest` run shows skips instead of failures when nothing is deployed.

## Commands

```bash
pip install -r requirements-dev.txt --break-system-packages

# Fast, no AWS needed — run this constantly during development
pytest tests/unit tests/offline

# Everything, including live tests (skips them automatically if nothing is deployed)
pytest

# Only after a real terraform apply, with valid AWS credentials active
pytest tests/live

# Static analysis
checkov -d terraform/
python3 scripts/dev/validate_tf_structure.py

# Convenience wrapper for both of the above, saving output to evidence/checkov/
./scripts/security_scan.sh
```

`Makefile` wraps these as `make test`, `make test-unit`, `make test-offline`, `make test-live`,
`make scan`, and `make demo-local`.

```bash
# Run the real detector + responder code end to end against moto (in-memory fake AWS).
# No AWS account, no Docker, no Terraform needed. NOT a substitute for the live tests.
python3 scripts/dev/local_simulation.py
```

> The shell scripts must have their executable bit set in git (`git ls-files -s scripts/` should show
> `100755`). If you ever see `Permission denied` on `./scripts/…`, run
> `git update-index --chmod=+x scripts/*.sh` and commit — see `CHANGELOG.md` 0.2.2.

## Results — confirmed in this build environment

The build environment this section describes had no `terraform` binary and no AWS credentials — it was used to write and unit
-test the code, not to deploy it. What follows was actually run here, today, and is not projected:

| Check | Command | Result |
|---|---|---|
| Unit tests | `pytest tests/unit -q` | **36 passed**, 0 skipped, 0 failed |
| Offline tests | `pytest tests/offline -q` | **13 passed**, 0 skipped, 0 failed |
| Live tests | `pytest tests/live -q` | 0 passed, **29 skipped** (no deployed environment available here — expected, not a failure). Run against a real deployment on 2026-12-05: see below |
| Full suite | `pytest -q` | **49 passed, 29 skipped, 0 failed** (78 collected) |
| Checkov | `checkov -d terraform/ --compact --quiet` | **59 passed, 0 failed, 23 skipped** (all 23 documented inline — see `SECURITY.md`) |
| Custom structural validator | `python3 scripts/dev/validate_tf_structure.py` | **PASS** — 16 `.tf` files, 8 policy JSON/`.tpl` files, no `templatefile()`/`file()` wiring errors, valid JSON/IAM-statement grammar, balanced braces, valid module sources, no undeclared `var.X` references |
| Static syntax check (`pyflakes`) | `pyflakes lambda/ tests/ scripts/dev/*.py` | Zero output — no unused imports, no undefined names |

Tool versions this was run with: Python 3.11.15, pytest 9.1.1, boto3 1.35.49, moto 5.2.3, checkov 3.3.15.

### Re-verified 2026-12-05 (different machine, Python 3.13, and with Terraform available)

Same commands, same counts, so the original results reproduce. This pass also ran what the original build
sandbox could not:

| Check | Result |
|---|---|
| `pytest tests/unit tests/offline` | **49 passed** (36 + 13) |
| `pytest` (full) | **49 passed, 29 skipped, 0 failed** (78 collected) |
| `terraform fmt -check -recursive terraform/` | **clean** (exit 0, no diff) |
| `terraform init` | OK — `hashicorp/aws` v5.100.0, `hashicorp/archive` v2.8.1 |
| `terraform validate` | **"Success! The configuration is valid."** (Terraform v1.17.3) |
| `./scripts/security_scan.sh` | Checkov **59 passed, 0 failed, 23 skipped**; fmt + validate OK |
| `python3 scripts/dev/local_simulation.py` | **17 / 17** scenario checks (moto — *not* live AWS) |

Evidence files: `evidence/terraform-validate/`, `evidence/test-output/`, `evidence/checkov/`. Per-step
detail and four findings from this pass (a validator bug that broke `pytest` after `terraform init`,
non-executable scripts, an unpinned Checkov, and the D-02/D-05 overlap): `RESULTS.md`.

Checkov count depends on the Checkov version: 3.3.15 and 3.4.14 both give 59 passed; an older 3.2.459 gives 56.
`requirements-dev.txt` now pins `checkov==3.3.15` for that reason.

### Live run — 2026-12-05, AWS project in `ap-southeast-2`

`pytest tests/live -v` against a real deployment (30 resources, applied with Terraform 1.17.3, destroyed afterwards):

| File | Result |
|---|---|
| `test_live_logging_config.py` | **6 / 6 pass** |
| `test_permission_boundary_simulation.py` | **22 / 22 pass** (21 / 22 on the first run — a stale test, fixed; see `RESULTS.md` finding 9) |
| `test_live_detection_flow.py` | **fails**: no `FINDING D-04` within 120 s. The IAM `CreateAccessKey` event is not delivered to this Region's EventBridge (finding 6) |
| Total | **28 passed, 1 failed** in 134 s |

Also run for real: `./scripts/simulate_events.sh` (D-05 needed a fix — finding 8), a post-apply `terraform plan`
(*No changes*), and `./scripts/teardown.sh` (needed a manual bucket empty — finding 10). Evidence: `evidence/test-output/`,
`evidence/terraform-validate/`. **Before deploying** on a brand-new AWS account set `reserved_concurrency = -1` in
`terraform.tfvars` (finding 5); and note that `test_live_detection_flow.py` needs the stack to be in `us-east-1`
to pass.

## A bug this caught

`test_lambda_env_wiring.py` is not a hypothetical safeguard — it caught a real bug during this build.
The detector Lambda's `handler.py` reads `LAB_USER_ARN` from its environment to decide whether a D-04
finding belongs to the lab user before invoking the responder, but `terraform/modules/detection/main.tf`
originally only set `SNS_TOPIC_ARN` and `RESPONDER_FUNCTION_NAME` on that function — `LAB_USER_ARN` was
wired to the *responder's* environment (which does need it) but never the detector's. Every unit test
still passed, because `tests/unit/dispatcher/test_detection_rules.py` sets the module attribute directly
via `monkeypatch` to test `_is_lab_user()`'s logic in isolation — which is correct for what it tests, but
can't see a missing Terraform wire. Left unfixed, the automated-response path (the single most
demonstration-worthy behavior in this project) would have been silently dead on a real deployment: D-04
findings would still detect and alert correctly, but the responder would simply never be invoked. Caught
and fixed before any deployment; `test_lambda_env_wiring.py` now guards against this exact class of
regression recurring. See `terraform/modules/detection/main.tf`'s comment on the detector's `LAB_USER_ARN`
environment entry for the fix itself.

## Explicitly NOT run — requires verification

As of 2026-12-05 `terraform fmt -check`, `init`, `validate`, `plan`, `apply`, `destroy` and `tests/live/` **have**
been run (above, `evidence/`, and `RESULTS.md`) — in one Region, `ap-southeast-2`. Still not run:

- Any deployment in `us-east-1`. That is where AWS delivers IAM events to EventBridge, so it is the only Region in
  which D-03, D-04 and the automated response could trigger from a real event, and where
  `test_live_detection_flow.py` can be expected to pass. Nothing here shows that it does.
- D-01 against real root credentials, and the MFA-gated investigator role / `INCIDENT_RESPONSE.md` triage flow.
- AWS Budget e-mail delivery, and a real bill (billing data was not yet available; see `RESULTS.md` Cost).
- Statistically meaningful latency: two S3 events measured ≈ 7–8 s from CloudTrail `eventTime` to the detector.

The exact command sequence to run all of the above for real, with expected results to compare against,
lives in this repo: `README.md`'s Quickstart plus this file's own Commands section above cover the
sequence itself; `RESULTS.md` records what has actually been verified so far and keeps `[FILL IN]` fields
for what a real deployment will add. (The original author also received a one-time deployment/verification checklist as a chat
deliverable outside this repo — that was a personal handoff artifact for the first deployment, not a
tracked project file, so don't expect to find it here.)
