# evidence/detection-alerts/

**Status: captured 2026-12-05** (one live run, `ap-southeast-2`) — `alert-emails-20261205T093200Z.txt` holds the subject list of all
16 alert e-mails and verbatim bodies of four representative ones: a D-03 `AssumeRole` false positive, a D-02, the D-04
alert and the `[CONTAINED]` notice (the pair that shows detection and response are two separate, observable events).

What is **not** here: real D-03 or D-04 alerts caused by a real IAM API call (they never fired in this Region —
`RESULTS.md` finding 6), a D-01 alert, and screenshots. The D-04 pair came from a direct Lambda invoke with a synthetic event.

When you capture more, `d0X-<rule_name>-<UTC timestamp>.txt` is the suggested naming; see `Finding.to_sns_message()` /
`to_sns_subject()` in `lambda/detectors/dispatcher/finding.py` for the exact format.
