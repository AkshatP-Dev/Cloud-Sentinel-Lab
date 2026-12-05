# Results

**Last updated:** 2026-12-05 · **Repo state tested:** `057f30c` plus the fixes listed under
[Findings](#findings-from-this-run) · **Evidence:** every file named below is in `evidence/`.

## Status at a glance

| Layer | Status | Where |
|---|---|---|
| Unit tests (detectors + responder, moto) | ✅ **Verified** — 36 / 36 pass | [Offline verification](#offline-verification-no-aws-account-needed) |
| Offline tests (policy semantics, Terraform wiring, Checkov) | ✅ **Verified** — 13 / 13 pass | same |
| `terraform fmt` / `init` / `validate` | ✅ **Verified** — Terraform 1.17.3, AWS provider 5.100.0 | [terraform fmt / validate / plan](#terraform-fmt--validate--plan) |
| Checkov | ✅ **Verified** — 59 passed, 0 failed, 23 skipped (documented) | same section of `SECURITY.md` |
| Local end-to-end simulation (moto) | ✅ **Verified** — 17 / 17 scenario checks | [Detection simulations](#detection-simulations) |
| `terraform plan` / `apply` | ⛔ **Not run** — needs a real AWS account | [Deployment](#deployment) |
| Live test suite (`tests/live`, 29 tests) | ⛔ **Not run** — all 29 skip without a deployment | [Live test suite](#live-test-suite-pytest-testslive) |
| Real alerts / real timings / real cost | ⛔ **Not run** — needs a real AWS account | sections below |

> **Honesty note.** The session that produced this file had no AWS account: the `AWS_*` variables in its
> environment were placeholders for an egress proxy, not credentials. So nothing below claims that a
> CloudTrail event reached EventBridge, that an SNS email was delivered, or that any real IAM state
> changed. Those rows are marked **NOT RUN** instead of being filled with plausible numbers. The sections
> that require a deployment keep their `[FILL IN]` fields so the first real run has somewhere to land.

---

## Offline verification (no AWS account needed)

Run on 2026-12-05 in a clean Linux sandbox. Python 3.13.18, pytest 9.1.1, boto3 1.35.49, botocore 1.35.99,
moto 5.2.6, checkov 3.3.15, Terraform 1.17.3. No AWS credentials present.

| Check | Command | Result | Evidence |
|---|---|---|---|
| Unit tests | `pytest tests/unit` | **36 passed** (27 detector + 9 responder) | `evidence/test-output/unit-offline-20261205T084638Z.txt` |
| Offline tests | `pytest tests/offline` | **13 passed** | same file |
| Live tests | `pytest tests/live` | **29 skipped, 0 failed** (reason: no Terraform outputs / not deployed) | `evidence/test-output/full-suite-live-skipped-20261205T084638Z.txt` |
| Full suite | `pytest` | **49 passed, 29 skipped, 0 failed** (78 collected) | same file |
| Checkov | `./scripts/security_scan.sh` | **59 passed, 0 failed, 23 skipped** (30 resources, 0 parse errors) | `evidence/checkov/checkov-20261205T084754Z.{txt,json}` |
| Structural validator | `python3 scripts/dev/validate_tf_structure.py` | **PASS** — 16 `.tf`, 8 policy files | included in `pytest tests/offline` |
| pyflakes | `pyflakes lambda/ tests/ scripts/dev/*.py` | clean, no output | — |
| EventBridge routing vs rules *(ad-hoc check, not part of the suite)* | compared `local.scoped_event_names` in `terraform/modules/detection/main.tf` with the union of the rules' event sets | **29 = 29**, none unrouted, none unused | — |

These numbers match the ones already recorded in `TESTING.md` (36 / 13 / 29 skipped / 59-0-23), so the
earlier build's results reproduce on a different machine, OS image and Python version (3.11 → 3.13).

**Checkov version matters.** With `checkov==3.3.15` and with the latest release (3.4.14) the result is
59 / 0 / 23. An older `3.2.459` (what an unpinned `pip install -r requirements-dev.txt` resolved to here)
reports 56 passed / 0 failed / 23 skipped — fewer rules, not a regression. `requirements-dev.txt` now pins
3.3.15; see [Findings](#findings-from-this-run) item 3.

## Deployment

- Date deployed: **NOT DEPLOYED** — no AWS account available to this session
- Region: `[FILL IN]` (`terraform.tfvars.example` suggests `us-east-1`)
- `terraform apply` (Phase 1 — budget tripwire) result: `[FILL IN]`
- `terraform apply` (Phase 2 — full stack) result: `[FILL IN]`
- SNS email subscription confirmed: `[FILL IN — yes/no, timestamp]`
- AWS Budget email subscription confirmed: `[FILL IN — yes/no, timestamp]`

## terraform fmt / validate / plan

First time these have been run against this repository (the original build sandbox could not reach
`releases.hashicorp.com` or `registry.terraform.io`; both were reachable on 2026-12-05).

| Step | Command | Result | Evidence |
|---|---|---|---|
| Version | `terraform version` | Terraform **v1.17.3** linux_amd64 (`required_version = ">= 1.5.0"`) | `evidence/terraform-validate/terraform-version-20261205T084638Z.txt` |
| Format | `terraform fmt -check -recursive -diff terraform/` | ✅ **clean** — exit 0, empty output (so the hand-fixed alignment from v0.2.0 was right) | `…/fmt-check-20261205T084638Z.txt` |
| Init | `terraform init` (in `terraform/environments/lab`) | ✅ installed `hashicorp/aws` **v5.100.0** (`~> 5.0`) and `hashicorp/archive` **v2.8.1** (`~> 2.4`), both signed by HashiCorp | `…/init-20261205T084638Z.txt` |
| Validate | `terraform validate` | ✅ **"Success! The configuration is valid."** — checked against the real provider schema, which the custom structural validator cannot do | `…/validate-20261205T084638Z.txt` |
| Lock file | `terraform providers lock` for linux/macOS/windows × amd64/arm64 | ✅ `.terraform.lock.hcl` generated (new file — commit it; `.gitignore` already says it should be tracked) | `…/providers-lock-20261205T084638Z.txt` |
| Plan (post-apply, expect no changes) | `terraform plan` | ⛔ **NOT RUN** — needs real credentials, and the "no changes" claim only means something after an apply | `[FILL IN]` |

## Live test suite (`pytest tests/live`)

**All 29 skipped, 0 failed** — expected without a deployment. None of their assertions have executed.

- `tests/live/test_live_logging_config.py` (6 tests): `[FILL IN — pass/fail, date run]`
- `tests/live/test_live_detection_flow.py` (1 test): `[FILL IN — pass/fail, date run]`
- `tests/live/test_permission_boundary_simulation.py` (22 tests): `[FILL IN — pass/fail, date run]`

## Detection simulations

Two different things are being recorded, and they are deliberately kept apart.

**(a) Local simulation — done.** `scripts/dev/local_simulation.py` pushes synthetic CloudTrail/EventBridge
events through the *real* detector and responder code, backed by moto (in-memory IAM / SNS / SQS). It
verifies rule logic, severity, the alert text, responder gating and a real (fake) IAM key going
`Active → Inactive`. It cannot verify CloudTrail→EventBridge delivery, the real Lambda runtime, email
delivery or timing. Full output: `evidence/test-output/local-simulation-20261205T084638Z.txt`
(**17 / 17 scenario checks passed**).

**(b) Live simulation (`scripts/simulate_events.sh`) — not done.**

| Detection | (a) Local simulation | (b) Live: simulated | (b) Live: alert received | Notes |
|---|---|---|---|---|
| D-01 (root usage) | ✅ fires CRITICAL on a successful root call **and** on a *failed* root `ConsoleLogin` | Not scripted — see `detections/D-01-root-usage.md` | `[FILL IN if manually tested]` | Cosmetic: failed-login summary reads "Root account FAILED performed ConsoleLogin." |
| D-02 (logging tamper) | ✅ `StopLogging` → CRITICAL; failed (`AccessDenied`) call correctly ignored | `[FILL IN — date/time]` | `[FILL IN]` | Expect **1** email (`PutBucketVersioning`). See finding 4 — D-02 also fires for *any* bucket's ACL/policy change |
| D-03 (privilege escalation) | ✅ `AttachUserPolicy` → HIGH; `PutUserPermissionsBoundary` → CRITICAL | `[FILL IN — date/time]` | `[FILL IN]` | Expect **2** emails (`CreateUser`, `AttachUserPolicy`); the cleanup calls aren't in the rule |
| D-04 (access key created) | ✅ lab user: alert **+** containment (see next section); other user: alert only | `[FILL IN — date/time]` | `[FILL IN]` | Expect **2** emails (D-04 alert + `[CONTAINED]`). Full case study template in `INCIDENT_RESPONSE.md` |
| D-05 (bucket exposure) | ✅ fires HIGH — **together with a CRITICAL D-02** | `[FILL IN — date/time]` | `[FILL IN]` | Expect **3** emails from `simulate_events.sh d05`: D-02 + D-05 for `PutBucketAcl`, plus D-02 for the cleanup `DeleteBucket` (finding 4) |

*"Expect N emails" is derived by reading the rule event sets against `scripts/simulate_events.sh` — a prediction to check against the first live run, not an observation.*

Negative controls that correctly produced **no** finding and **no** alert: a benign `DescribeInstances`;
a failed D-02 event; `UpdateAccessKey → Inactive` (so the responder's own action cannot re-trigger D-04).

## D-04 automated response

**Local behaviour — verified (moto, not AWS):**

- `CreateAccessKey` on `cloudsentinel-lab-user` → D-04 HIGH alert, responder invoked with the finding payload,
  key went `Active → Inactive`, and a separate `[CloudSentinel][CONTAINED]` notice was published.
- `CreateAccessKey` on a *different* user → D-04 alert only; responder **not** invoked; that user's key stayed `Active`.
- A forged payload naming a non-lab user sent straight to the responder → `{"action": "refused", …}`; key untouched.
  (This exercises the responder's own safety gate independently of the dispatcher's.)
- Re-running the responder with no `Active` key left → `{"action": "noop"}` (idempotent).

**Live timing — NOT MEASURED.** In-process moto timings say nothing about real EventBridge/Lambda latency, so
none are reported here.

- Time from `CreateAccessKey` to detector log line: `[FILL IN]`
- Time from detector log line to responder deactivation: `[FILL IN]`
- Time from `CreateAccessKey` to key confirmed `Inactive`: `[FILL IN]`

## Permission boundary live verification

⛔ **NOT RUN** — requires `iam:SimulatePrincipalPolicy` against the deployed boundary.

- `iam:SimulatePrincipalPolicy` results for creation-time ARN scoping: `[FILL IN — allowed/denied as expected?]`
- Privilege-escalation primitives all `explicitDeny`: `[FILL IN]`
- Region lock (including the EC2-in-region test): `[FILL IN]`
- Read-only demonstration access still works: `[FILL IN]`

*What* **is** *verified offline,* by asserting directly on the policy JSON (all pass): the boundary has no bare
`Allow */*`; creation allows use ARN prefixes rather than `Resource: "*"`; creation actions don't rely on
`aws:ResourceTag`; every required action is explicitly denied (including `iam:CreatePolicyVersion` /
`iam:SetDefaultPolicyVersion` from v0.2.1); `iam:CreateUser` requires the matching `iam:PermissionsBoundary`
and sits in its own statement; the responder's execution policy never uses a wildcard resource for key actions.
These are static checks of the document text — they do not prove how IAM evaluates it, which is exactly what
the live suite is for.

## Cost

- Actual AWS bill for the evaluation period: **N/A — nothing was deployed** (`[FILL IN]` after a real run)
- Compared to the `COST.md` estimate (well under $1/month): `[FILL IN]`
- Budget tripwire fired?: `[FILL IN — expected: no]`

## Teardown

- `scripts/teardown.sh` run: **N/A — nothing was deployed** (`[FILL IN — date]`)
- Resource Groups Tagging API post-destroy check: `[FILL IN — pass/fail]`
- Manual IAM/S3/Budget console double-check: `[FILL IN]`

---

## Findings from this run

Running the project turned up four things the original build could not have seen. Items 1–3 are fixed in
this change set; item 4 is documented and left as a decision for you.

1. **`pytest` went red after `terraform init` (fixed).** `scripts/dev/validate_tf_structure.py` globbed every
   `*.json` under `terraform/`, so once `init` created `.terraform/modules/modules.json` it was parsed as an IAM
   policy: *"unexpected top-level policy key(s): {'Modules'}"*. That would have broken `make test` straight
   after the first `./scripts/deploy.sh`. The validator now skips `.terraform/` directories.
2. **Shell scripts were not executable (fix = a git command).** `deploy.sh`, `teardown.sh`,
   `security_scan.sh` and `simulate_events.sh` are committed as mode `100644`, so every `./scripts/…` command in
   the README and every `make deploy|scan|simulate|teardown` target fails with *Permission denied* on
   Linux/macOS/WSL. `git update-index --chmod=+x` fixes it.
3. **`pip install -r requirements-dev.txt` was not reproducible (fixed).** With `checkov>=3.2` pip resolved to
   Checkov 3.2.459, which reports 56 passed instead of the documented 59. `checkov>=3.3.15` alone fails with
   "resolution too deep"; the exact pin `checkov==3.3.15` resolves cleanly to boto3 1.35.49 (matching `TESTING.md`).
4. **D-05 can never fire on its own, and D-02 is not scoped to the trail bucket (documented, not changed).**
   Every event name in D-05 (`PutBucketAcl`, `PutBucketPolicy`, both public-access-block spellings and their
   deletes) is also in D-02's set, and D-02 does not check *which* bucket. So any ACL/policy/public-access-block
   change on *any* bucket raises a CRITICAL "possible audit-logging tamper" as well as the HIGH D-05 alert —
   including the throwaway bucket `simulate_events.sh d05` creates (and deletes — `DeleteBucket` is in D-02's set too). Options if you want to change it: scope D-02's
   S3 events to the trail bucket via a `TRAIL_BUCKET_NAME` env var on the detector (needs Terraform env wiring plus
   a test), or keep the behaviour and say so in `DETECTIONS.md` (the "Known limitations" entry in `SECURITY.md`
   now does). Both are legitimate; the current docs implied D-02 was trail-bucket-specific.

---

Once every `[FILL IN]` above has real evidence (command output, timestamps, screenshots saved to
`evidence/`), this project's resume bullets and interview talking points should be written from what is
actually here — not the other way around. Until then the accurate summary is: *"detection and response logic
is unit-tested and statically verified; Terraform formats, validates and passes Checkov; a live deployment
has not yet been exercised."*
