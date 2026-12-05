# Results

**Last updated:** 2026-12-05 · **Repo state tested:** `057f30c` plus the fixes listed under
[Findings](#findings-from-this-run) · **Live run:** 2026-12-05 09:15–09:32 UTC, one AWS project, Region
`ap-southeast-2` · **Evidence:** every file named below is in `evidence/`.

## Status at a glance

| Layer | Status | Where |
|---|---|---|
| Unit tests (detectors + responder, moto) | ✅ **Verified** — 36 / 36 pass | [Offline verification](#offline-verification-no-aws-account-needed) |
| Offline tests (policy semantics, Terraform wiring, Checkov) | ✅ **Verified** — 13 / 13 pass | same |
| `terraform fmt` / `init` / `validate` | ✅ **Verified** — Terraform 1.17.3, AWS provider 5.100.0 | [terraform fmt / validate / plan](#terraform-fmt--validate--plan) |
| Checkov | ✅ **Verified** — 59 passed, 0 failed, 23 skipped (documented) | same section of `SECURITY.md` |
| Local end-to-end simulation (moto) | ✅ **Verified** — 17 / 17 scenario checks | [Detection simulations](#detection-simulations) |
| `terraform apply` (30 resources) + post-apply `plan` | ✅ **Verified live** — needed one change (finding 5); post-apply plan: *No changes* | [Deployment](#deployment) |
| Live test suite (`tests/live`, 29 tests) | ⚠️ **28 / 29 pass.** The one failure is a real limitation, not a flake (finding 6) | [Live test suite](#live-test-suite-pytest-testslive) |
| Real alerts (D-02, D-05) | ✅ **Verified live** — emails received | [Detection simulations](#detection-simulations) |
| Real alerts (D-03, D-04, D-01 sign-in) | ❌ **Do not fire in `ap-southeast-2`** — IAM events never reach this Region (finding 6). D-03 instead alerts on Lambda's own `AssumeRole` (finding 7) | same |
| D-04 containment (real Lambdas, real IAM key) | ✅ **Verified live, but triggered by a direct Lambda invoke**, not by EventBridge | [D-04 automated response](#d-04-automated-response) |
| Permission boundary (`SimulatePrincipalPolicy`) | ✅ **22 / 22** | [Permission boundary](#permission-boundary-live-verification) |
| Teardown | ✅ Clean after one manual step (finding 10) | [Teardown](#teardown) |
| Cost | ⚠️ **Not measurable yet** — billing data for 2026-12-05 isn't published; $0.00 for 12-01…12-04 | [Cost](#cost) |

> **What this run is, and is not.** It is one real deployment in the "new AWS experience" (Free plan, managed
> SCPs, a single selected Region, `ap-southeast-2`), torn down again afterwards. It is **not** evidence about
> a `us-east-1` deployment, which is what `terraform.tfvars.example` defaults to and where AWS delivers IAM
> events to EventBridge. D-01's root console sign-in and the investigator role's MFA flow were not exercised.
> Alert e-mails were received in a real inbox; the D-04 containment test used a synthetic EventBridge payload.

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

- Date deployed: **2026-12-05, 09:15–09:17 UTC** (torn down 09:31 UTC the same day)
- Region: **`ap-southeast-2`** — the one Region this project is allowed to use (all Regional resources must be there).
  Operator identity: the project's federated `AccountFullAccessRole` (AWS CLI `aws login`); `operator_principal_arn`
  set to that role's ARN (it lives under the `/managed/` path, which is fine as a trust principal).
- `terraform apply` (Phase 1 — budget tripwire): ✅ **1 added**, 13.5 s — `evidence/terraform-validate/apply-phase1-budget-20261205T093200Z.txt`
- `terraform apply` (Phase 2 — full stack), attempt 1: ❌ **failed after creating 23 resources, 76 s.** Both Lambda functions were created and then
  rejected (left tainted) with `PutFunctionConcurrency … decreases account's UnreservedConcurrentExecution below its minimum value of [10]`
  (this account's Lambda quota is 10). See finding 5 — `…/apply-phase2-attempt1-FAILED-20261205T093200Z.txt`
- `terraform apply` (Phase 2), attempt 2, with the new `reserved_concurrency = -1` variable: ✅ **6 added, 2 destroyed (the two tainted functions, re-created), 27 s**
  — `…/apply-phase2-attempt2-reserved_concurrency-minus1-20261205T093200Z.txt`. **30 resources in total**, no SCP denial on any of them.
- SNS email subscription confirmed: ✅ **yes** — confirmation e-mail delivered 09:15:45 UTC; confirmed 09:18:09 UTC with
  `aws sns confirm-subscription` using the token from that e-mail (not by clicking the link).
- AWS Budget email subscription confirmed: **no confirmation e-mail arrived** (searched the inbox for AWS/SNS senders). Budget notification
  delivery was not exercised — spend never approached the $5 limit.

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
| Plan (post-apply, expect no changes) | `terraform plan -detailed-exitcode` | ✅ **"No changes. Your infrastructure matches the configuration."** (exit 0), 09:17:49 UTC | `…/plan-post-apply-20261205T093200Z.txt` |

## Live test suite (`pytest tests/live`)

Run from the deployed state, `ap-southeast-2`. **Final run (09:27–09:29 UTC): 28 passed, 1 failed in 134 s.**
`evidence/test-output/live-suite-final-20261205T093200Z.txt`. The first run (09:18–09:20 UTC) was 27 passed / 2 failed
(`…/live-suite-first-run-20261205T093200Z.txt`); the extra failure was a test bug, fixed (finding 9).

- `tests/live/test_live_logging_config.py` (6 tests): ✅ **6 / 6 pass** — multi-region validated trail, actively logging, bucket public-access block,
  versioning, encryption, policy grants only the CloudTrail principal.
- `tests/live/test_live_detection_flow.py` (1 test): ❌ **fails** — `Did not see a 'FINDING D-04' log line … within 120s`. The key was created
  and the test cleaned it up, but the detector was never invoked, because the IAM `CreateAccessKey` event is not delivered to this Region's
  EventBridge. Not a flake; reproduced in both runs. Finding 6.
- `tests/live/test_permission_boundary_simulation.py` (22 tests): ✅ **22 / 22 pass** (21 / 22 on the first run — finding 9).

## Detection simulations

Three different things are recorded, kept apart: **(a)** local moto simulation, **(b)** real events from `scripts/simulate_events.sh`
against the deployment, **(c)** one direct-invoke test of the D-04 chain.

**(a) Local simulation.** `scripts/dev/local_simulation.py` pushes synthetic events through the *real* detector and responder code with moto
(in-memory IAM/SNS/SQS): **17 / 17 scenario checks passed**. `evidence/test-output/local-simulation-20261205T084638Z.txt`.

**(b) Live simulation.** Real CloudTrail events, real EventBridge, real Lambda, real SNS e-mail. Counts below are e-mails received.

| Detection | (a) Local | (b) Simulated (UTC) | (b) Alerts received — predicted vs observed | Notes |
|---|---|---|---|---|
| D-01 (root usage) | ✅ | Not scripted (`detections/D-01-root-usage.md`) | **Not tested** | Root *console sign-in* is a global event; whether it reaches this Region's EventBridge was not checked |
| D-02 (logging tamper) | ✅ | `d02` at 09:21:12; repeated by hand at 09:25:11 | predicted **1**, observed **0 then 1.** The 09:21 `PutBucketVersioning` is in CloudTrail (09:21:15) but the detector was never invoked (cause unknown, not reproduced). The 09:25 repeat alerted in ≈ 8 s: `D-02 CRITICAL PutBucketVersioning` | Also fired for `PutBucketPublicAccessBlock` (D-02 **and** D-05) — finding 4, now seen live |
| D-03 (privilege escalation) | ✅ | `d03` at 09:21:15–21 | predicted **2**, observed **0** for the intended events. `CreateUser`/`AttachUserPolicy`/`DeleteUser` appear in **us-east-1** CloudTrail only. Instead **7** `D-03 HIGH: AssumeRole` alerts arrived, all caused by `lambda.amazonaws.com` | Findings 6 and 7 |
| D-04 (access key created) | ✅ | `d04` at 09:21:21; the live test at 09:18:20 | predicted **2**, observed **0** via the real path. The key stayed `Active` until deleted by hand. Via direct invoke: **2** (alert + `[CONTAINED]`) | Finding 6 |
| D-05 (bucket exposure) | ✅ | `d05` failed at 09:21:31 (finding 8); fixed script re-run at 09:26:27 | predicted **3**, observed **3**: `PutBucketAcl` → `D-02 CRITICAL` + `D-05 HIGH`; `DeleteBucket` → `D-02 CRITICAL` | The prediction in finding 4 held |

Totals in the inbox: **16 alert e-mails + 1 SNS confirmation.** By content: 7 × D-03 `AssumeRole` noise, 5 × D-02, 2 × D-05, 1 × D-04, 1 × `[CONTAINED]`.
Detector: 14 invocations, 15 findings, 0 errors, 0 throttles; ≈ 7.5 s billed in total at 128 MB. Alert texts: `evidence/detection-alerts/`.

**Latency measured on real events** (CloudTrail `eventTime` → detector log line): `DeleteBucket` 09:21:43 → 09:21:49.8 (**6.8 s**);
`DeleteBucket` 09:26:36 → 09:26:43.7 (**7.7 s**); `PutBucketVersioning` API call 09:25:11 → detector 09:25:19.2 (**≈ 8 s**).
Detector log line → e-mail in the inbox: within the same second (Gmail timestamps have 1 s resolution). Two data points, one account, one afternoon —
not a statistic.

Negative controls that correctly produced **no** finding and **no** alert: the failed `PutBucketAcl` (`AccessControlListNotSupported`,
09:21:31) was evaluated and ignored because the call errored; locally, a benign `DescribeInstances`, a failed D-02 event and
`UpdateAccessKey → Inactive`.

## D-04 automated response

**Local behaviour — verified (moto, not AWS):** alert **+** containment for the lab user; alert only for another user; a forged payload for a
non-lab user is `refused`; a second run with no `Active` key is a `noop`.

**Live — verified with a direct invoke, NOT through EventBridge** (`evidence/remediation/d04-direct-invoke-20261205T093200Z.txt`). A real access
key was created on `cloudsentinel-lab-user`; the deployed detector was then invoked synchronously with a synthetic EventBridge/CloudTrail
`CreateAccessKey` payload for that key (the real event never arrives — finding 6). Everything after the invoke is real: the detector's D-04
finding, its async invocation of the responder, the responder's `ListAccessKeys`/`UpdateAccessKey` under its scoped role, the
`[CONTAINED]` e-mail, and the key flipping `Active → Inactive`. The key was deleted afterwards.

| Step | Time (UTC) | Δ |
|---|---|---|
| Key created | 09:24:26.89 | 0 |
| Detector logs `FINDING D-04 HIGH` | 09:24:27.70 | +0.81 s (detector run: 732 ms) |
| Responder starts (cold, 320 ms init) | 09:24:28.91 | +2.02 s |
| Responder logs `Deactivated access key …` | 09:24:32.36 | +5.47 s |
| Key observed `Inactive` (0.5 s polling) | 09:24:32.61 | **+5.72 s** |
| E-mails received: D-04 alert / `[CONTAINED]` | 09:24:28 / 09:24:32 | — |

Most of the responder's 3.8 s is the IAM calls (≈ 3.3 s between "Found credentials" and "Deactivated"); IAM is a global service whose API sits in
us-east-1, so this includes a cross-Region round trip and a cold TLS connection. This is the direct-invoke path, so it does **not** include
CloudTrail→EventBridge delivery; the real-event latency for S3 events is ≈ 7 s (above), and for IAM events it is unmeasurable here.

## Permission boundary live verification

✅ **22 / 22** (`iam:SimulatePrincipalPolicy` against the deployed boundary, final run; first run 21 / 22 — finding 9).

- Creation-time ARN scoping: ✅ 2 / 2 — `iam:CreateUser` is `allowed` inside `cloudsentinel-lab-*` with the right tag **and boundary**; not allowed outside the prefix.
- `iam:CreateUser` boundary requirement (IAM_DESIGN §3.5): ✅ 3 / 3 — allowed with the matching boundary; not allowed with none; not allowed with a wrong one.
- Privilege-escalation primitives `explicitDeny`: ✅ 8 / 8 — `iam:PassRole`, `sts:AssumeRole`, `…WithSAML`, `…WithWebIdentity`, and Put/Delete of user and role permission boundaries.
- Audit logging protections: ✅ 4 / 4 — `StopLogging`, `DeleteTrail`, `UpdateTrail`, and trail-bucket policy changes are `explicitDeny`.
- Region lock (including EC2-in-region): ✅ 2 / 2.
- Read-only demonstration access still works: ✅ 3 / 3 — `cloudtrail:LookupEvents`, `sts:GetCallerIdentity`, `iam:ListUsers`.

**Limit of this check:** `SimulatePrincipalPolicy` evaluates the identity policy and permission boundary only, not the organization's SCPs/RCPs.
In this project those can deny a real call that the simulation reports as allowed.

*Also verified offline,* by asserting on the policy JSON: the boundary has no bare `Allow */*`; creation allows use ARN prefixes; creation actions
don't rely on `aws:ResourceTag`; every required action is explicitly denied; `iam:CreateUser` requires the matching `iam:PermissionsBoundary`;
the responder's execution policy never uses a wildcard resource for key actions.

## Cost

- Actual AWS bill for the evaluation period: **not yet measurable.** Cost Explorer returned **$0.00 for 2026-12-01 … 12-04** (before the deployment);
  data for 12-05 is not published yet (it lags by about a day), and `billing:*` calls are denied in this project. Check Billing in AWS Settings after
  a couple of days. The project is on the Free plan with credits.
- What the stack actually consumed in its 16 minutes: Lambda 15 invocations ≈ 11.6 s billed at 128 MB; 13 small CloudTrail/digest objects in S3;
  17 SNS e-mails; one management-event trail; EventBridge default bus; < 20 KB of logs. All of these are within free allowances or fractions of a cent,
  which is consistent with the `COST.md` estimate, but that is an inference from usage, **not** a measured bill.
- Budget tripwire fired?: **No** (expected; spend ≈ $0 against a $5 limit; its notification path was not exercised).

## Teardown

- `scripts/teardown.sh` run: 2026-12-05 09:30:37 UTC. **First run failed**: `BucketNotEmpty` on the trail bucket (CloudTrail had written 13
  versioned log/digest objects; the bucket has no `force_destroy`). The 13 object versions were deleted by hand and the script re-run at 09:31:02:
  `Destroy complete`. The plan was **30 to destroy** in total. `evidence/terraform-validate/teardown-20261205T093200Z.txt`
- Resource Groups Tagging API post-destroy check: ✅ **PASS** — nothing tagged `project=cloudsentinel`.
- Manual check (`evidence/before-after/post-teardown-check-20261205T093200Z.txt`): no `cloudsentinel` IAM users/roles/policies, no S3 buckets, no Lambda
  functions, no EventBridge rules, no SNS topics, no trails, no budgets, Terraform state empty. **One leftover:** the detector's CloudWatch log group
  had been re-created (09:30:56) by a detector invocation that was still in flight while the first destroy ran; it was not tagged, so the tagging check
  could not see it. Deleted by hand. Finding 11.

---

## Findings from this run

Running the project turned up twelve things the offline build could not have seen. Items 1–3, 5, 8 and 9 are fixed in this change set; 4, 6, 7, 10, 11 and 12 are
documented and **not** changed (they are design decisions or limits of the environment).

1. **`pytest` went red after `terraform init` (fixed).** `scripts/dev/validate_tf_structure.py` globbed every `*.json` under `terraform/`, so once `init`
   created `.terraform/modules/modules.json` it was parsed as an IAM policy: *"unexpected top-level policy key(s): {'Modules'}"*. The validator now skips
   `.terraform/` directories.
2. **Shell scripts were not executable (fix = a git command).** `deploy.sh`, `teardown.sh`, `security_scan.sh` and `simulate_events.sh` were committed as mode
   `100644`, so every `./scripts/…` command failed with *Permission denied* on Linux/macOS/WSL. `git update-index --chmod=+x` fixes it.
3. **`pip install -r requirements-dev.txt` was not reproducible (fixed).** `checkov>=3.2` resolved to 3.2.459 (56 passed instead of 59); now pinned to `checkov==3.3.15`.
4. **D-05 can never fire alone, and D-02 is not scoped to the trail bucket (documented, not changed).** Every D-05 event name is also in D-02's set, and D-02
   does not check which bucket. Any ACL/policy/public-access-block change on *any* bucket raises a CRITICAL "possible audit-logging tamper" as well as the HIGH D-05
   alert. **Seen live:** `PutBucketAcl` on a throwaway bucket → D-02 CRITICAL + D-05 HIGH; `PutBucketPublicAccessBlock` on the trail bucket → D-02 + D-05; the
   throwaway bucket's `DeleteBucket` → D-02. The 3-e-mail prediction for `simulate_events.sh d05` was correct.
5. **`terraform apply` fails on a new AWS account: Lambda reserved concurrency (fixed).** Both functions set `reserved_concurrent_executions = 5`. Lambda will
   not let a reservation leave fewer than 10 unreserved executions, and a new account's quota is exactly 10, so *any* positive value fails
   (`InvalidParameterValueException … below its minimum value of [10]`). The module's `reserved_concurrency` variable existed but was not reachable from the
   environment; it is now exposed as `reserved_concurrency` (default stays `5`, Checkov count unchanged) and `terraform.tfvars.example` says to set `-1` on
   a new account. Check the quota with `aws lambda get-account-settings --query AccountLimit.ConcurrentExecutions`.
6. **IAM events never reach EventBridge outside `us-east-1`, so D-03, D-04 and the automated response do not work in `ap-southeast-2` (documented, not changed).**
   Observed: `CreateAccessKey` (×4), `UpdateAccessKey`, `CreateUser`, `AttachUserPolicy`, `DeleteUser` are in CloudTrail **us-east-1** `LookupEvents` and in **none**
   of `ap-southeast-2`'s; the detector had zero invocations for them; the live detection test failed in both runs; EventBridge's `MatchedEvents` equalled exactly
   the S3 and STS events that were seen. This matches AWS's documented behavior that global-service events are delivered to EventBridge in `us-east-1`. The rules
   in this stack are regional, and this project's SCP explicitly denies `events:*` in `us-east-1` (`events:ListRules` → *explicit deny in a service control policy*),
   so a second rule set there cannot be created either. Consequence: in a non-`us-east-1` deployment the S3/CloudTrail detections (D-02, D-05) work, while the IAM-based
   ones (D-03, D-04, and the sign-in half of D-01) are silently inert — nothing errors. A `us-east-1` deployment was **not** tested here. `terraform.tfvars.example`
   defaulting to `us-east-1` is therefore load-bearing, and the variable description doesn't say so.
7. **D-03 alerts on Lambda's own `AssumeRole` (documented, not changed).** `AssumeRole` is in D-03's escalation set and nothing excludes service principals. Every new
   Lambda execution environment makes `lambda.amazonaws.com` assume the function's execution role, CloudTrail records it, and the detector reports it:
   **7 of the 15 findings (and 7 of the 16 alert e-mails)** in 16 minutes were this, with `Actor: unknown` and `Source IP: lambda.amazonaws.com`. Each alert can
   itself start another execution environment, so it sustains itself at a low rate while the stack is used (it did not run away here; concurrency was unreserved).
8. **`simulate_events.sh d05` failed on current S3 and leaked its bucket (fixed).** New buckets disable ACLs by default (`BucketOwnerEnforced`), so
   `put-bucket-acl` fails with `AccessControlListNotSupported`; with `set -e` the script then exited before its cleanup, leaving
   `cloudsentinel-lab-sim-…` behind (deleted by hand). A failed API call is also ignored by every rule, so even without the exit there would have been no alert.
   The script now creates the bucket with `--object-ownership BucketOwnerPreferred` (throwaway bucket only; Block Public Access stays on) and removes the bucket
   in an `EXIT` trap if any step fails. Verified live (finding 4's three e-mails).
9. **A live test contradicted the boundary it tests (fixed).** `test_create_user_in_lab_prefix_with_tag_is_allowed` sent a tag but no `iam:PermissionsBoundary`, which
   the §3.5 fix correctly turns into `implicitDeny` — while the neighbouring `…no_boundary_specified_is_not_allowed` test asserts exactly that. The policy was right and
   the test was stale; it now passes the boundary ARN too. 22 / 22.
10. **`scripts/teardown.sh` does not complete on a deployed stack.** The trail bucket is versioned, has no `force_destroy`, and CloudTrail writes objects within minutes, so
    `terraform destroy` stops at `BucketNotEmpty`. The 13 versions were emptied by hand and the script re-run. Not changed (it's a choice about deleting audit logs).
11. **Teardown can leave a detector log group behind.** A detector invocation at 09:30:47 — while the first `destroy` was running — wrote a new stream and
    re-created `/aws/lambda/cloudsentinel-detector` (created 09:30:56) after Terraform had deleted it (destroying the stack itself generates events the detector
    is still subscribed to). The group had no tags, so the script's tagging check reported PASS regardless. Deleted by hand.
12. **One simulated D-02 event was never delivered (unexplained).** The first `PutBucketVersioning` (09:21:13) is in CloudTrail but produced no detector invocation, while every
    other event around it did; the repeat at 09:25:11 alerted in about 8 s. One miss out of two, not reproduced, cause unknown. Mentioned because "CloudTrail → EventBridge" is
    best-effort and this is the only evidence in this project about how often it drops.

Also noted: this project's managed SCPs did **not** block anything in this stack. `ProtectManagedRoles` only guards roles under the `/managed/` path, and all 30 resources
(including the weak lab user, its boundary, and three IAM roles) were created without a denial. Cosmetic: a failed root login reads *"Root account FAILED performed ConsoleLogin."*
(`rules/root_usage.py`); service-initiated events show `Actor: unknown`.

---

**Not covered by this run:** a `us-east-1` deployment; D-01 with real root credentials; the investigator role (MFA-gated `AssumeRole`) and the triage flow in `INCIDENT_RESPONSE.md`
(its D-04 case study is left as a template); Budget e-mail delivery; and a real bill. The accurate summary is: *"detection and response logic is unit-tested and statically
verified; the stack deploys, passes 28 of 29 live tests and tears down; D-02 and D-05 alert end to end on real AWS events in ap-southeast-2 within about 7–8 seconds; D-03/D-04 do not trigger
outside us-east-1, and the D-04 containment works when invoked directly, deactivating a real key in about 5.7 seconds."*
