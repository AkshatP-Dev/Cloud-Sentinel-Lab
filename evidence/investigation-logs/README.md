# evidence/investigation-logs/

**Status: partially captured 2026-12-05.** The detector's and responder's CloudWatch Logs for the whole live run:

| File | What it is |
|---|---|
| `detector-cloudwatch-logs-20261205T093200Z.txt` | `/aws/lambda/cloudsentinel-detector`, 09:15–09:31 UTC: 14 invocations, 15 findings (7 × D-03 `AssumeRole` by `lambda.amazonaws.com`, 5 × D-02, 2 × D-05, 1 × D-04) |
| `responder-cloudwatch-logs-20261205T093200Z.txt` | `/aws/lambda/cloudsentinel-responder`: 1 invocation — the D-04 containment (`Deactivated access key …`) |

**Not captured:** the investigator role's own read-only lookups. That role is MFA-gated and its triage flow
(`INCIDENT_RESPONSE.md`) was not exercised; the logs above were read with the project's admin role. Account ID and
session identifiers are redacted.

```bash
aws logs tail /aws/lambda/<detector_function_name> --since 30m > evidence/investigation-logs/detector-<UTC timestamp>.txt
aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventId,AttributeValue=<event id> > evidence/investigation-logs/lookup-<event id>.json
```
