# evidence/terraform-validate/

**Status: complete for one deployment.** `fmt`, `init` and `validate` ran on 2026-12-05 with Terraform 1.17.3 (no AWS
credentials needed); `apply`, a post-apply `plan` and `destroy` ran the same day against a real AWS project in `ap-southeast-2`.

Live run captures (`20261205T093200Z`; identifiers redacted, progress lines removed):

| File | What it shows |
|---|---|
| `apply-phase1-budget-20261205T093200Z.txt` | `terraform apply -target=aws_budgets_budget.cost_tripwire` — 1 added |
| `apply-phase2-attempt1-FAILED-20261205T093200Z.txt` | full apply — **failed** on Lambda reserved concurrency (account quota 10); 23 resources created |
| `apply-phase2-attempt2-reserved_concurrency-minus1-20261205T093200Z.txt` | same apply with `reserved_concurrency = -1` — 6 added, 2 destroyed; 30 resources in total |
| `plan-post-apply-20261205T093200Z.txt` | `terraform plan -detailed-exitcode` — **No changes** (exit 0) |
| `teardown-20261205T093200Z.txt` | `./scripts/teardown.sh` ×2 — first run `BucketNotEmpty`, second `Destroy complete`, tagging check PASS. The long destroy plan listing was removed |

Captured 2026-12-05 (`20261205T084638Z`):

| File | What it shows |
|---|---|
| `terraform-version-20261205T084638Z.txt` | Terraform v1.17.3 linux_amd64 |
| `fmt-check-20261205T084638Z.txt` | `terraform fmt -check -recursive -diff terraform/` — empty output, exit 0 (clean) |
| `init-20261205T084638Z.txt` | `terraform init` — `hashicorp/aws` v5.100.0, `hashicorp/archive` v2.8.1 |
| `validate-20261205T084638Z.txt` | `terraform validate` — "Success! The configuration is valid." |
| `providers-lock-20261205T084638Z.txt` | `terraform providers lock` for linux/macOS/windows × amd64/arm64 → `terraform/environments/lab/.terraform.lock.hcl` (commit it) |

Commands used (kept for reference):

```bash
terraform fmt -check -recursive terraform/ > evidence/terraform-validate/fmt-check-$(date -u +%Y%m%dT%H%M%SZ).txt 2>&1
cd terraform/environments/lab
terraform validate > ../../../evidence/terraform-validate/validate-$(date -u +%Y%m%dT%H%M%SZ).txt 2>&1
terraform plan > ../../../evidence/terraform-validate/plan-post-apply-$(date -u +%Y%m%dT%H%M%SZ).txt 2>&1
```

The `plan` capture should be taken **after** a completed `terraform apply` — an empty diff
("No changes.") is the meaningful evidence: it shows the deployed state matches the source exactly, not
just that the syntax is valid.

`scripts/dev/validate_tf_structure.py` (see `TESTING.md`) remains a narrower, provider-agnostic offline check
that runs as part of `pytest tests/offline`; `terraform validate` above is the authoritative one. Note that
after any `terraform init` the structural validator must ignore `.terraform/` (fixed in 0.2.2).
