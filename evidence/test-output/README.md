# evidence/test-output/

**Status: partially available — see below.** This folder is for saved `pytest` output, particularly
`tests/live/` runs that could not happen without a real AWS deployment.

Captured 2026-12-05 (`20261205T084638Z`), Python 3.13.18, no AWS credentials:

| File | What it is |
|---|---|
| `unit-offline-20261205T084638Z.txt` | `pytest tests/unit tests/offline -v` — 49 passed |
| `full-suite-live-skipped-20261205T084638Z.txt` | `pytest -v -rs` — 49 passed, **29 skipped** (every `tests/live` test, with its skip reason), 0 failed |
| `local-simulation-20261205T084638Z.txt` | `python3 scripts/dev/local_simulation.py` — real detector/responder code against **moto** (in-memory fake AWS), 17/17 scenario checks. **Not a live AWS run**; its header says exactly what it can and cannot prove. |

The only edit to the two `pytest` captures: the sandbox's absolute paths were replaced with `<venv>` and `/repo`.

To reproduce your own timestamped record:

```bash
pytest tests/unit tests/offline -v > evidence/test-output/unit-offline-$(date -u +%Y%m%dT%H%M%SZ).txt 2>&1
```

What genuinely requires a real deployment and hasn't run yet:

```bash
pytest tests/live -v > evidence/test-output/live-$(date -u +%Y%m%dT%H%M%SZ).txt 2>&1
```

The `tests/live/` capture is the single most important file this folder is waiting on — it's the
automated version of most of the manual evidence collected elsewhere in `evidence/`, including the
permission-boundary `iam:SimulatePrincipalPolicy` checks (`IAM_DESIGN.md` §3.4) and the end-to-end D-04
flow (`INCIDENT_RESPONSE.md`).
