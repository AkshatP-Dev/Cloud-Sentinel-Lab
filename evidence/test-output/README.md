# evidence/test-output/

**Status: available, including the first live run (2026-12-05).** This folder is for saved `pytest` and simulation output.

Live run captures (`20261205T093200Z`, `ap-southeast-2`; identifiers redacted):

| File | What it is |
|---|---|
| `live-suite-first-run-20261205T093200Z.txt` | `pytest tests/live -v -rs` — **27 passed, 2 failed** (one stale test, one IAM-event/region limitation) |
| `live-suite-final-20261205T093200Z.txt` | same, after fixing the stale test — **28 passed, 1 failed** (`test_live_detection_flow`, finding 6) |
| `simulate-events-d02-d05-first-run-20261205T093200Z.txt` | `simulate_events.sh d02`, `d03`, `d04`, `d05` — `d05` aborted on `AccessControlListNotSupported` |
| `simulate-events-d05-fixed-20261205T093200Z.txt` | `simulate_events.sh d05` after the script fix — completed and cleaned up |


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

The live capture command (already run once, above):

```bash
pytest tests/live -v > evidence/test-output/live-$(date -u +%Y%m%dT%H%M%SZ).txt 2>&1
```

The `tests/live/` capture is the most important file in this folder — it's the
automated version of most of the manual evidence collected elsewhere in `evidence/`, including the
permission-boundary `iam:SimulatePrincipalPolicy` checks (`IAM_DESIGN.md` §3.4) and the end-to-end D-04
flow (`INCIDENT_RESPONSE.md`).
