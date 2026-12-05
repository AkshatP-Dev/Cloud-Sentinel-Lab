# evidence/cloudtrail-events/

**Status: partially captured 2026-12-05.** `region-lookup-20261205T093200Z.txt` counts, per Region, the CloudTrail `LookupEvents`
records for each simulated event name. It is the evidence for `RESULTS.md` finding 6: IAM events (`CreateAccessKey`,
`UpdateAccessKey`, `CreateUser`, `AttachUserPolicy`, `DeleteUser`) are recorded in **us-east-1** and in **none** of
`ap-southeast-2`'s, while the S3 events are in `ap-southeast-2` only.

Raw per-event JSON records were not saved. If you add them, review them first: they contain account IDs and ARNs.
