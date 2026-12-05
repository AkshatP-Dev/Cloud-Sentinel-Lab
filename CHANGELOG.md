# Changelog

## [0.3.0] — 2026-12-05 — First real deployment (AWS project, `ap-southeast-2`)

Deployed, tested, simulated and destroyed once. Full evidence and twelve findings in `RESULTS.md`.

**Fixed**
- `terraform apply` failed on a new AWS account: Lambda refuses any reserved concurrency when the account quota is
  the default 10. The module variable `reserved_concurrency` is now exposed by `terraform/environments/lab`
  (default `5`, unchanged); set `-1` on a new account. `terraform.tfvars.example` documents it.
- `scripts/simulate_events.sh d05` failed on current S3 (new buckets have ACLs disabled) and left its throwaway
  bucket behind. The bucket is created with `--object-ownership BucketOwnerPreferred` and removed in an `EXIT` trap.
- `tests/live/test_permission_boundary_simulation.py::…::test_create_user_in_lab_prefix_with_tag_is_allowed` omitted
  `iam:PermissionsBoundary`, contradicting the §3.5 requirement; it now passes the boundary ARN. 22 / 22 pass.

**Verified live (first time)**
- 30 resources apply; post-apply `terraform plan` = *No changes*; 28 of 29 live tests pass; D-02 and D-05 alert by
  e-mail ≈ 7–8 s after the CloudTrail event; the D-04 responder deactivates a real key in ≈ 5.7 s (direct invoke);
  `teardown.sh` leaves nothing tagged behind.

**Found, not changed (documented in `RESULTS.md`, `SECURITY.md`, `TESTING.md`, `README.md`)**
- IAM events never reach EventBridge outside `us-east-1`: D-03, D-04 and the automated response are inert in
  `ap-southeast-2`; `test_live_detection_flow.py` fails there.
- D-03 alerts on Lambda's own `AssumeRole` (7 of 16 alert e-mails).
- `teardown.sh` stops at `BucketNotEmpty` on the versioned trail bucket and can leave the detector's log group behind.
- One simulated `PutBucketVersioning` event never reached the detector.

## [0.2.2] — 2026-12-05 — First run with Terraform available; reproducibility fixes

No behavior change to the detectors, responder, or Terraform. Verification, tooling and docs only.

**Fixed**
- `scripts/dev/validate_tf_structure.py` now skips `.terraform/` directories. Previously, once `terraform init`
  had run, it parsed `.terraform/modules/modules.json` as an IAM policy and failed
  (`unexpected top-level policy key(s): {'Modules'}`), turning `pytest` / `make test` red right after the first
  `./scripts/deploy.sh`.
- `requirements-dev.txt` pins `checkov==3.3.15`. An unpinned `checkov>=3.2` resolved to 3.2.459 (56 passed)
  instead of the documented 59.
- `scripts/*.sh` committed with the executable bit (`git update-index --chmod=+x`); they were `100644`, so
  `./scripts/…` and the `make deploy|scan|simulate|teardown` targets failed with *Permission denied*.
- `TESTING.md` said 26 live tests; there are 29 (since 0.2.0).

**Added**
- `terraform/environments/lab/.terraform.lock.hcl` (aws 5.100.0, archive 2.8.1; hashes for linux/macOS/windows,
  amd64/arm64) — `.gitignore` already intended this file to be tracked.
- `scripts/dev/local_simulation.py` + `make demo-local`: runs the real detector and responder against moto with
  synthetic events (17 scenario checks). Not a substitute for the live tests.
- Evidence: `evidence/terraform-validate/*`, `evidence/test-output/*`, a fresh `evidence/checkov/` capture.
- `SECURITY.md` / `detections/D-05-bucket-exposure.md`: documented the D-02/D-05 overlap (every D-05 event also
  fires D-02, which is not scoped to the trail bucket).

**Verified (first time)**
- `terraform fmt -check`, `init`, `validate` with Terraform 1.17.3 — all pass. `plan`/`apply`/`tests/live`
  still require a real AWS account. Details in `RESULTS.md`.

## [0.2.1] — 2026-10-12 — Boundary can no longer rewrite itself

**Fixed**
- The boundary policy's own name matched the `policy/cloudsentinel-lab-*` prefix on which the lab user
  is allowed `iam:CreatePolicyVersion`, so the lab user could publish a new default version of its own
  boundary and remove its ceiling in one call. Added `DenyRewritingTheBoundaryPolicyItself`, an explicit
  Deny on policy-version and delete actions against the boundary ARN. Writeup: `IAM_DESIGN.md` §3.6.

**Changed**
- `tests/offline/test_iam_policy_documents.py`: `REQUIRED_DENIED_ACTIONS` now includes
  `iam:CreatePolicyVersion` and `iam:SetDefaultPolicyVersion`. Test count unchanged.

## [0.2.0] — 2026-08-30 — Permission-boundary escalation chain closed

**Fixed (found in a resume/repo audit, not during the original build)**
- The permission boundary's `AllowManagingOwnLabScopedIamResources` statement granted `iam:CreateUser`,
  `iam:AttachUserPolicy`, and `iam:CreateAccessKey` together, scoped only to the `cloudsentinel-lab-*`
  ARN prefix, with no requirement that a newly created user carry any permission boundary at all. That
  left the standard `CreateUser` → `AttachUserPolicy` → `CreateAccessKey` privilege-escalation chain open
  entirely inside the allowed resource prefix: mint a new `cloudsentinel-lab-*` user with no boundary,
  attach an admin-equivalent policy to it, mint its access key. Fixed by moving `iam:CreateUser` into its
  own statement with a `StringEquals` condition on `iam:PermissionsBoundary`, forcing every user the lab
  identity creates to carry the exact same boundary it operates under. Full writeup, including why the
  fix has to be its own statement rather than added to the combined one: `IAM_DESIGN.md` §3.5.
- Two `terraform fmt`-style alignment regressions (misaligned `=` signs in `environments/lab/main.tf` and
  `modules/iam-hardened/main.tf`) fixed by hand, since this build environment still has no `terraform`
  binary available (network egress to `releases.hashicorp.com` remains blocked — see `TESTING.md`).

**Added**
- `tests/offline/test_iam_policy_documents.py`: two new regression tests guarding the fix above
  (`test_create_user_requires_matching_permissions_boundary`,
  `test_create_user_statement_is_not_combined_with_other_actions`).
- `tests/live/test_permission_boundary_simulation.py::TestCreateUserRequiresPermissionsBoundary`: three
  new live tests (require a real deployment) proving the fix empirically — correct boundary allowed, no
  boundary denied, wrong boundary denied.
- Test suite total: 36 unit + 13 offline + 29 live = **78 collected** (was 73).

## [0.1.0] — 2026-08-27 — Initial build

Infrastructure, application code, and offline verification complete. Not yet deployed to real AWS from
this build environment — see `RESULTS.md` and `TESTING.md` for what's verified versus what's pending a
real deployment.

**Added**
- Terraform: `logging`, `iam-hardened`, `iam-lab-weak`, and `detection` modules, wired together in the
  `lab` environment, plus an AWS Budget cost tripwire.
- Detector Lambda (`lambda/detectors/dispatcher`) with five detection rules (D-01 through D-05) and a
  responder Lambda (`lambda/responders/quarantine`) with a three-layer defense-in-depth safety gate.
- Full test suite: 36 unit tests (moto-mocked), 11 offline structural/static-analysis tests, 26 live
  tests (require a real deployment).
- Full documentation set (`README.md` plus 9 other docs) and an `evidence/` scaffold for
  post-deployment verification artifacts.

**Fixed (during build, before any deployment)**
- The originally-proposed permission boundary design (an `aws:ResourceTag` condition) would not have
  constrained resource-creation actions — redesigned to use ARN-prefix resource patterns and
  `aws:RequestTag` instead, and verified empirically against `iam:SimulatePrincipalPolicy`. See
  `IAM_DESIGN.md` §3.
- The detector Lambda's Terraform environment block did not set `LAB_USER_ARN`, which would have
  silently disabled the automated D-04 response on a real deployment despite all unit tests passing.
  Caught by a new regression test, `tests/offline/test_lambda_env_wiring.py`. See `TESTING.md`'s
  "A bug this caught" section.
