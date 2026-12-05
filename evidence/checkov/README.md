# evidence/checkov/

Auto-populated by `./scripts/security_scan.sh` — each run writes a timestamped
`checkov-<UTC timestamp>.txt` (human-readable) and `.json` (machine-readable) pair into this directory.
Nothing here needs to be hand-authored.

**Status:** two real captures, both 59 passed, 0 failed, 23 skipped, every skip carrying its own inline
reasoning (see `SECURITY.md`). Checkov needs no AWS credentials, so neither had to wait for a deployment.

- `checkov-20260827T141820Z.{txt,json}` — original build, Checkov 3.3.15, unedited.
- `checkov-20261205T084754Z.{txt,json}` — re-run on a different machine via `./scripts/security_scan.sh`,
  Checkov 3.3.15, Terraform 1.17.3 on `PATH` (so the script's fmt + validate steps ran too). The only edit:
  the sandbox's absolute path prefix was rewritten to `/repo` in `file_abs_path` fields. The latest Checkov
  (3.4.14) also gives 59 / 0 / 23; Checkov 3.2.459 gives 56 / 0 / 23 (older ruleset), which is why
  `requirements-dev.txt` pins 3.3.15.

Re-run `./scripts/security_scan.sh` after any change to `terraform/` to regenerate — Checkov results are
only meaningful as of the source at the time they were captured, so don't treat an old capture here as
still authoritative after the Terraform changes. Keep the newest capture; older ones are just history.
