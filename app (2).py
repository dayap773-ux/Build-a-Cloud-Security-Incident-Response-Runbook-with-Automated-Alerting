"""Remove narrowly matched world-open SSH/RDP rules from tagged security groups."""
import os
import boto3
from botocore.exceptions import ClientError

ec2 = boto3.client("ec2")
MODE = os.environ.get("AUTOMATION_MODE", "DRY_RUN").upper()
TAG_KEY = "IRAutoRemediate"
TAG_VALUE = "true"
WORLD_IPV4 = "0.0.0.0/0"
WORLD_IPV6 = "::/0"
ADMIN_PORTS = {22, 3389}


def _security_group_id(event):
    detail = event.get("detail", {})
    request = detail.get("requestParameters") or {}
    response = detail.get("responseElements") or {}
    group_id = request.get("groupId") or request.get("group_id") or response.get("groupId")
    if not group_id:
        groups = request.get("groupIds") or request.get("group_ids") or []
        if groups:
            group_id = groups[0]
    return group_id


def _is_tagged(group):
    return any(tag.get("Key") == TAG_KEY and tag.get("Value") == TAG_VALUE for tag in group.get("Tags", []))


def _permission_for_cidr(permission, cidr_key, cidr):
    rule = {"IpProtocol": permission["IpProtocol"]}
    if permission["IpProtocol"] != "-1":
        rule["FromPort"] = permission.get("FromPort")
        rule["ToPort"] = permission.get("ToPort")
    rule[cidr_key] = [({"CidrIp": cidr} if cidr_key == "IpRanges" else {"CidrIpv6": cidr})]
    return rule


def _target_world_sources(permission):
    protocol = permission.get("IpProtocol", "")
    if protocol == "-1":
        dangerous = True
    elif protocol.lower() == "tcp":
        start, end = permission.get("FromPort"), permission.get("ToPort")
        dangerous = start in ADMIN_PORTS and end == start
        # Broad port ranges are deliberately reported for human review.
    else:
        dangerous = False
    if not dangerous:
        return [], []
    ipv4 = [item.get("CidrIp") for item in permission.get("IpRanges", []) if item.get("CidrIp") == WORLD_IPV4]
    ipv6 = [item.get("CidrIpv6") for item in permission.get("Ipv6Ranges", []) if item.get("CidrIpv6") == WORLD_IPV6]
    return ipv4, ipv6


def handler(event, context):
    group_id = _security_group_id(event)
    if not group_id:
        return {"status": "MANUAL_REVIEW", "reason": "security-group ID not present in event"}
    response = ec2.describe_security_groups(GroupIds=[group_id])
    groups = response.get("SecurityGroups", [])
    if not groups:
        return {"status": "NOOP", "reason": "security group no longer exists", "groupId": group_id}
    group = groups[0]
    if not _is_tagged(group):
        return {"status": "SKIPPED", "groupId": group_id, "reason": "required remediation tag is absent"}

    actions = []
    manual_review = []
    for permission in group.get("IpPermissions", []):
        protocol = permission.get("IpProtocol", "")
        start, end = permission.get("FromPort"), permission.get("ToPort")
        has_world = any(r.get("CidrIp") == WORLD_IPV4 for r in permission.get("IpRanges", [])) or any(
            r.get("CidrIpv6") == WORLD_IPV6 for r in permission.get("Ipv6Ranges", [])
        )
        if protocol.lower() == "tcp" and has_world and start is not None and end is not None and start != end and any(start <= p <= end for p in ADMIN_PORTS):
            manual_review.append({"fromPort": start, "toPort": end, "reason": "world-open range includes SSH or RDP; exact rule removal requires review"})
            continue
        ipv4, ipv6 = _target_world_sources(permission)
        for cidr in ipv4:
            actions.append(_permission_for_cidr(permission, "IpRanges", cidr))
        for cidr in ipv6:
            actions.append(_permission_for_cidr(permission, "Ipv6Ranges", cidr))

    if not actions:
        return {"status": "MANUAL_REVIEW" if manual_review else "NOOP", "groupId": group_id, "review": manual_review}
    if MODE != "AUTO":
        return {"status": "DRY_RUN", "groupId": group_id, "proposedIpPermissions": actions, "review": manual_review}

    removed = []
    for permission in actions:
        try:
            ec2.revoke_security_group_ingress(GroupId=group_id, IpPermissions=[permission])
            removed.append(permission)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "InvalidPermission.NotFound":
                raise
    return {"status": "CONTAINED", "groupId": group_id, "removedIpPermissions": removed, "review": manual_review}
