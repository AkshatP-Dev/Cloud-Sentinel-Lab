# evidence/terraform-validate/

**Status: partially available.** `fmt`, `init` and `validate` were run for real on 2026-12-05 with
Terraform 1.17.3 (no AWS credentials needed) and are captured here. `plan` still **REQUIRES VERIFICATION**:
it needs real credentials, and its "No changes" result only means something after a real `terraform apply`.

Captured 2026-12-05 (`20261205T084638Z`):

| File | What it shows |
|---|---|
| `terraform-version-20261205T084638Z.txt` | Terraform v1.17.3 linux_amd64 |
| `fmt-check-20261205T084638Z.txt` | `terraform fmt -check -recursive -diff terraform/` — empty output, exit 0 (clean) |
| `init-20261205T084638Z.txt` | `terraform init` — `hashicorp/aws` v5.100.0, `hashicorp/archive` v2.8.1 |
| `validate-20261205T084638Z.txt` | `terraform validate` — "Success! The configuration is valid." |
| `providers-lock-20261205T084638Z.txt` | `terraform providers lock` for linux/macOS/windows × amd64/arm64 → `terraform/environments/lab/.terraform.lock.hcl` (commit it) |

Still to capture, after a real deployment:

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
