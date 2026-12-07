"""Guarded S3 public-access containment for one tagged demonstration bucket."""
import json
import os
import boto3
from botocore.exceptions import ClientError

s3 = boto3.client("s3")
TARGET_BUCKET = os.environ["DEMO_BUCKET_NAME"]
MODE = os.environ.get("AUTOMATION_MODE", "DRY_RUN").upper()
TAG_KEY = "IRAutoRemediate"
TAG_VALUE = "true"
BLOCK_ALL = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


def _detail(event):
    return event.get("detail", {})


def handler(event, context):
    detail = _detail(event)
    request = detail.get("requestParameters") or {}
    bucket = request.get("bucketName") or request.get("bucket")
    if bucket != TARGET_BUCKET:
        return {"status": "SKIPPED", "reason": "resource is outside the configured demo bucket scope"}

    try:
        tags = s3.get_bucket_tagging(Bucket=bucket).get("TagSet", [])
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "Unknown")
        if code in {"NoSuchTagSet", "NoSuchTagSetError"}:
            return {"status": "SKIPPED", "reason": "required remediation tag is absent"}
        raise
    if not any(tag.get("Key") == TAG_KEY and tag.get("Value") == TAG_VALUE for tag in tags):
        return {"status": "SKIPPED", "reason": "required remediation tag is absent"}

    current = {}
    try:
        current = s3.get_public_access_block(Bucket=bucket).get("PublicAccessBlockConfiguration", {})
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") not in {
            "NoSuchPublicAccessBlockConfiguration",
            "NoSuchPublicAccessBlockConfigurationError",
        }:
            raise

    already_blocked = all(current.get(key) is True for key in BLOCK_ALL)
    if already_blocked:
        return {"status": "NOOP", "bucket": bucket, "reason": "all bucket-level public access blocks are already enabled"}
    if MODE != "AUTO":
        return {"status": "DRY_RUN", "bucket": bucket, "proposed": BLOCK_ALL}

    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=BLOCK_ALL)
    return {
        "status": "CONTAINED",
        "bucket": bucket,
        "control": "bucket-level S3 Block Public Access enabled",
        "followUp": "Review and preserve then remove the public policy/ACL; this function does not delete them.",
    }
