# evidence/before-after/

**Status: partially captured 2026-12-05.** `post-teardown-check-20261205T093200Z.txt` — after `scripts/teardown.sh`, nothing tagged
`project=cloudsentinel`, and no `cloudsentinel` IAM users/roles/policies, S3 buckets, Lambda functions, EventBridge rules, SNS
topics, trails or budgets; one orphaned detector log group was found and deleted by hand (`RESULTS.md` finding 11).

Not saved as files: the D-02 before/after `get-bucket-versioning` pair, and a `NoSuchEntity` check for
`cloudsentinel-lab-sim-user`. (`simulate_events.sh d03` ran to completion and deleted the user; the first D-05 run
leaked its bucket, which was deleted by hand — see the first-run capture in `evidence/test-output/`.)
