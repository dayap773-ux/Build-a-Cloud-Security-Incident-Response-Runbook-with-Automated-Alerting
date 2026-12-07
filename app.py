"""Publish a minimal SNS alert for suspicious CloudTrail API activity."""
import json
import os
import boto3

sns = boto3.client("sns")
TOPIC_ARN = os.environ["ALERT_TOPIC_ARN"]


def handler(event, context):
    detail = event.get("detail", {})
    identity = detail.get("userIdentity", {})
    request = detail.get("requestParameters") or {}
    response = detail.get("responseElements") or {}
    session = identity.get("sessionContext") or {}
    user = session.get("sessionIssuer") or {}
    principal = identity.get("arn") or user.get("arn") or identity.get("principalId", "unknown")
    resource_ids = {
        "bucket": request.get("bucketName") or request.get("bucket"),
        "securityGroupId": request.get("groupId") or response.get("groupId"),
    }
    payload = {
        "severity": "HIGH",
        "eventTime": detail.get("eventTime") or event.get("time"),
        "eventName": detail.get("eventName"),
        "eventSource": detail.get("eventSource"),
        "account": event.get("account"),
        "region": event.get("region"),
        "principal": principal,
        "sourceIp": detail.get("sourceIPAddress"),
        "resources": {key: value for key, value in resource_ids.items() if value},
        "eventId": detail.get("eventID"),
        "responseElementsPresent": bool(response),
        "caseAction": "Verify against CloudTrail and follow the incident runbook.",
    }
    event_name = (detail.get("eventName") or "security event")[:70]
    sns.publish(
        TopicArn=TOPIC_ARN,
        Subject=f"AWS security alert: {event_name}"[:100],
        Message=json.dumps(payload, sort_keys=True),
    )
    return {"notified": True, "eventId": payload["eventId"]}
