#!/usr/bin/env python3
"""
Local end-to-end demonstration of CloudSentinel's detector + responder code.

Usage (from the repo root, with `pip install -r requirements-dev.txt` done):
    python3 scripts/dev/local_simulation.py

NOT a live AWS run. Everything below executes against moto's in-memory fake
AWS (IAM, SNS, SQS). It pushes synthetic CloudTrail/EventBridge events
through the REAL detector handler (lambda/detectors/dispatcher/handler.py)
and, for D-04 on the lab user, the REAL responder handler
(lambda/responders/quarantine/handler.py). The only substitution: the
dispatcher's async Lambda Invoke is shimmed to call the responder handler
in-process, because moto's Lambda emulation needs Docker.

What this proves : rule logic, SNS message format, responder gating, and a
                   real (fake) IAM key state transition Active -> Inactive.
What it cannot   : CloudTrail->EventBridge delivery, real Lambda runtime,
                   real SNS email, real IAM propagation, real timings.
"""
import importlib.util
import json
import os
import sys
from pathlib import Path

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
os.environ.update({
    "AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
    "AWS_SECURITY_TOKEN": "testing", "AWS_SESSION_TOKEN": "testing",
    "AWS_DEFAULT_REGION": "us-east-1",
})
for k in ("AWS_PROFILE", "AWS_CA_BUNDLE"):
    os.environ.pop(k, None)

import boto3  # noqa: E402
from moto import mock_aws  # noqa: E402

DISPATCHER_DIR = REPO / "lambda" / "detectors" / "dispatcher"
RESPONDER_FILE = REPO / "lambda" / "responders" / "quarantine" / "handler.py"

ACCOUNT = "111111111111"          # synthetic
LAB_USER = "cloudsentinel-lab-user"
LAB_ARN = f"arn:aws:iam::{ACCOUNT}:user/{LAB_USER}"
OTHER_USER = "someone-else"
OPERATOR_ARN = f"arn:aws:iam::{ACCOUNT}:user/operator"
IP = "203.0.113.10"               # RFC 5737 documentation range


def banner(t):
    print("\n" + "=" * 78 + f"\n{t}\n" + "=" * 78)


def envelope(name, *, utype="IAMUser", arn=OPERATOR_ARN, source="iam.amazonaws.com",
             req=None, resp=None, error=None, eid=None):
    detail = {
        "eventName": name, "eventSource": source,
        "eventTime": "2026-12-05T10:00:00Z", "awsRegion": "us-east-1",
        "sourceIPAddress": IP, "eventID": eid or f"evt-{name}",
        "userIdentity": {"type": utype, "arn": arn},
        "requestParameters": req or {}, "responseElements": resp or {},
    }
    if error:
        detail["errorCode"] = error
    return {"version": "0", "source": "aws.iam", "detail-type": "AWS API Call via CloudTrail",
            "account": ACCOUNT, "region": "us-east-1", "time": detail["eventTime"], "detail": detail}


@mock_aws
def main():
    sns = boto3.client("sns")
    sqs = boto3.client("sqs")
    iam = boto3.client("iam")

    topic = sns.create_topic(Name="cloudsentinel-alerts")["TopicArn"]
    qurl = sqs.create_queue(QueueName="inbox")["QueueUrl"]
    qarn = sqs.get_queue_attributes(QueueUrl=qurl, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=qarn,
                  Attributes={"RawMessageDelivery": "false"})

    iam.create_user(UserName=LAB_USER)
    iam.create_user(UserName=OTHER_USER)

    def drain():
        out = []
        while True:
            r = sqs.receive_message(QueueUrl=qurl, MaxNumberOfMessages=10, WaitTimeSeconds=0)
            msgs = r.get("Messages", [])
            if not msgs:
                return out
            for m in msgs:
                body = json.loads(m["Body"])
                out.append((body.get("Subject"), body.get("Message")))
                sqs.delete_message(QueueUrl=qurl, ReceiptHandle=m["ReceiptHandle"])

    # ---- load responder under a distinct module name (both packages ship handler.py)
    os.environ.update({"SNS_TOPIC_ARN": topic, "LAB_USER_ARN": LAB_ARN})
    spec = importlib.util.spec_from_file_location("responder_handler", RESPONDER_FILE)
    responder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(responder)

    # ---- load dispatcher
    os.environ.update({"RESPONDER_FUNCTION_NAME": "cloudsentinel-responder"})
    sys.path.insert(0, str(DISPATCHER_DIR))
    import handler as dispatcher  # noqa: E402
    dispatcher.SNS_TOPIC_ARN = topic
    dispatcher.LAB_USER_ARN = LAB_ARN
    dispatcher.RESPONDER_FUNCTION_NAME = "cloudsentinel-responder"

    invoked = []

    class LambdaShim:
        """Stands in for boto3 lambda client: records the async Invoke and runs the
        real responder handler in-process with the exact Payload the dispatcher sent."""
        def invoke(self, FunctionName, InvocationType, Payload):
            invoked.append((FunctionName, InvocationType))
            result = responder.lambda_handler(json.loads(Payload), None)
            invoked.append(("responder-result", result))
            return {"StatusCode": 202}

    dispatcher._lambda_client = LambdaShim()

    # ------------------------------------------------------------------ scenarios
    def run(label, event, expect_rules):
        invoked.clear()
        res = dispatcher.lambda_handler(event, None)
        mails = drain()
        ok = res["rule_ids"] == expect_rules
        print(f"\n--- {label}")
        print(f"    dispatcher result : {res}   expected rule_ids={expect_rules}   -> {'OK' if ok else 'MISMATCH'}")
        for subj, msg in mails:
            print(f"    SNS subject       : {subj}")
            for line in msg.splitlines():
                print(f"    | {line}")
        if invoked:
            print(f"    responder invoked : {invoked}")
        return ok, mails

    results = []
    banner("A. DETECTIONS (one synthetic event per rule) + negative controls")

    results.append(run("D-01 root account usage (successful DescribeInstances)",
                       envelope("DescribeInstances", utype="Root", arn=f"arn:aws:iam::{ACCOUNT}:root",
                                source="ec2.amazonaws.com", eid="evt-d01"), ["D-01"])[0])
    results.append(run("D-01 root account FAILED console sign-in (D-01 must NOT skip errors)",
                       envelope("ConsoleLogin", utype="Root", arn=f"arn:aws:iam::{ACCOUNT}:root",
                                source="signin.amazonaws.com", error="Failed authentication",
                                eid="evt-d01-fail"), ["D-01"])[0])
    results.append(run("D-02 audit-logging tamper (StopLogging)",
                       envelope("StopLogging", source="cloudtrail.amazonaws.com",
                                req={"name": "cloudsentinel-trail"}, eid="evt-d02"), ["D-02"])[0])
    results.append(run("D-03 privilege escalation primitive (AttachUserPolicy)",
                       envelope("AttachUserPolicy", req={"userName": OTHER_USER,
                                "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
                                eid="evt-d03"), ["D-03"])[0])
    results.append(run("D-03 boundary tamper (PutUserPermissionsBoundary -> escalates to CRITICAL)",
                       envelope("PutUserPermissionsBoundary", req={"userName": LAB_USER},
                                eid="evt-d03-boundary"), ["D-03"])[0])
    # NOTE: D-05's event set is a strict subset of D-02's (see TESTING.md / RESULTS.md,
    # "Finding: D-05 never fires alone"), so a PutBucketAcl on ANY bucket raises BOTH
    # a CRITICAL D-02 and a HIGH D-05. This scenario asserts the behaviour as it is today.
    results.append(run("D-05 bucket exposure (PutBucketAcl on a throwaway, non-trail bucket) -> D-02 AND D-05",
                       envelope("PutBucketAcl", source="s3.amazonaws.com",
                                req={"bucketName": "example-bucket"}, eid="evt-d05"), ["D-02", "D-05"])[0])
    results.append(run("D-02 + D-05 on the trail bucket itself (PutBucketPolicy) -> both, as designed",
                       envelope("PutBucketPolicy", source="s3.amazonaws.com",
                                req={"bucketName": "example-trail-bucket"}, eid="evt-overlap"),
                       ["D-02", "D-05"])[0])
    results.append(run("D-02 only: PutBucketVersioning (in D-02's set, not D-05's)",
                       envelope("PutBucketVersioning", source="s3.amazonaws.com",
                                req={"bucketName": "example-trail-bucket"}, eid="evt-d02-only"), ["D-02"])[0])
    print("\n  -- negative controls (expect NO finding, NO alert) --")
    results.append(run("benign read by IAM user (DescribeInstances)",
                       envelope("DescribeInstances", source="ec2.amazonaws.com", eid="evt-benign"), [])[0])
    results.append(run("D-02 event that FAILED (errorCode present) -> ignored",
                       envelope("StopLogging", source="cloudtrail.amazonaws.com",
                                error="AccessDenied", eid="evt-d02-denied"), [])[0])
    results.append(run("UpdateAccessKey -> Inactive (the responder's own action must NOT re-trigger D-04)",
                       envelope("UpdateAccessKey", req={"userName": LAB_USER, "accessKeyId": "AKIAEXAMPLE",
                                "status": "Inactive"}, eid="evt-d04-inactive"), [])[0])

    # ------------------------------------------------------------------ D-04 E2E
    banner("B. D-04 END-TO-END: lab user key created -> detector -> responder -> key deactivated")
    key = iam.create_access_key(UserName=LAB_USER)["AccessKey"]
    kid = key["AccessKeyId"]
    before = iam.list_access_keys(UserName=LAB_USER)["AccessKeyMetadata"]
    print("BEFORE iam:ListAccessKeys:", [(k["AccessKeyId"], k["Status"]) for k in before])

    ev = envelope("CreateAccessKey", req={"userName": LAB_USER},
                  resp={"accessKey": {"userName": LAB_USER, "accessKeyId": kid, "status": "Active"}},
                  eid="evt-d04-lab")
    ok, mails = run("D-04 CreateAccessKey on the LAB user", ev, ["D-04"])
    results.append(ok)
    after = iam.list_access_keys(UserName=LAB_USER)["AccessKeyMetadata"]
    print("AFTER  iam:ListAccessKeys:", [(k["AccessKeyId"], k["Status"]) for k in after])
    flipped = [k["Status"] for k in after if k["AccessKeyId"] == kid] == ["Inactive"]
    print(f"    key flipped Active -> Inactive : {flipped}")
    has_contained_mail = any("CONTAINED" in (s or "") for s, _ in mails)
    print(f"    [CONTAINED] notice published   : {has_contained_mail}")
    results.append(flipped and has_contained_mail)

    banner("C. D-04 SCOPING: key created on a DIFFERENT user -> alert only, responder NOT invoked")
    other_key = iam.create_access_key(UserName=OTHER_USER)["AccessKey"]["AccessKeyId"]
    ok, _ = run("D-04 CreateAccessKey on someone-else",
                envelope("CreateAccessKey", req={"userName": OTHER_USER},
                         resp={"accessKey": {"userName": OTHER_USER, "accessKeyId": other_key,
                                             "status": "Active"}}, eid="evt-d04-other"), ["D-04"])
    results.append(ok)
    st = [k["Status"] for k in iam.list_access_keys(UserName=OTHER_USER)["AccessKeyMetadata"]]
    print(f"    someone-else key status after  : {st}   (expected ['Active'] - untouched)")
    results.append(st == ["Active"] and not invoked)

    banner("D. RESPONDER SAFETY GATE: payload naming a non-lab user is refused by the responder itself")
    r = responder.lambda_handler({"resource_affected": OTHER_USER, "access_key_id": other_key,
                                  "summary": "forged payload"}, None)
    print("    responder returned:", r)
    st = [k["Status"] for k in iam.list_access_keys(UserName=OTHER_USER)["AccessKeyMetadata"]]
    print(f"    someone-else key status after  : {st}   (expected ['Active'])")
    results.append(r.get("action") == "refused" and st == ["Active"])

    banner("E. RESPONDER IDEMPOTENCE: lab user has no Active key left -> noop")
    r = responder.lambda_handler({"resource_affected": LAB_USER, "access_key_id": kid, "summary": "repeat"}, None)
    print("    responder returned:", r)
    results.append(r.get("action") == "noop")

    banner("SUMMARY")
    print(f"scenario checks passed: {sum(bool(x) for x in results)}/{len(results)}")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
