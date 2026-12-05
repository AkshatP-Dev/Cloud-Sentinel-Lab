# evidence/remediation/

**Status: captured 2026-12-05, with a caveat.** `d04-direct-invoke-20261205T093200Z.txt` records a real access key being created on
`cloudsentinel-lab-user`, the deployed detector being invoked with a **synthetic** `CreateAccessKey` event for that key,
the responder deactivating it (`Status: Active → Inactive`, +5.72 s), and the key being deleted afterwards.

**Caveat:** the real `CreateAccessKey` event never reached EventBridge in `ap-southeast-2` (`RESULTS.md` finding 6), so this
is *not* an end-to-end EventBridge-triggered containment. It does prove the deployed Lambdas, their environment wiring
(`LAB_USER_ARN`, `RESPONDER_FUNCTION_NAME`), the responder's scoped IAM role and the SNS notice all work against real IAM.

A plain `aws iam list-access-keys` before/after pair was not saved; the status flip is shown by the script's own polling.
