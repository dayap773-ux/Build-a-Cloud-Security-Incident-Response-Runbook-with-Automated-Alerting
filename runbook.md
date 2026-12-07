# Cloud Security Incident Response Runbook

## AWS S3 public exposure and suspicious API activity

**Purpose:** contain an S3 bucket that may have become publicly accessible, while preserving evidence and checking whether data was accessed. This runbook also covers suspicious security-group changes that expose SSH or RDP. It uses the detection, analysis, containment, eradication, and recovery phases requested for the exercise and follows current NIST incident-response guidance. Assign an incident commander and record all decisions in the case timeline.

## 1. Scope and severity

Treat an unexpected public bucket policy, public ACL, disabled S3 Block Public Access setting, public object access, or unapproved `AuthorizeSecurityGroupIngress` as a security event. Start at **SEV-2 / High**; raise to **SEV-1 / Critical** if regulated or customer data may have been exposed, access is confirmed, credentials are compromised, or exposure spans multiple accounts.

| Role | Responsibility |
|---|---|
| Incident commander | Own severity, timeline, containment approvals, status updates, and closure. |
| Cloud responder | Validate CloudTrail event, inspect resource state, contain and restore configuration. |
| Forensics / SOC | Preserve and correlate CloudTrail, S3 data events, access logs, GuardDuty, DNS, and identity evidence. |
| Data owner / privacy / legal | Classify affected data, assess notification duties, approve communication and recovery. |
| Service owner | Confirm operational impact and validate restored access. |

## 2. Detection and alert flow

CloudTrail records account management activity and EventBridge matches suspicious S3 and EC2 API calls. The alert Lambda sends a compact event summary to the configured SNS email topic. The alert includes event name, account, Region, time, principal, source IP, and bucket/security-group identifiers when available. The remediation functions are separately invoked by EventBridge only when their rules are enabled.

The template covers calls such as `PutBucketPolicy`, `PutBucketAcl`, `DeletePublicAccessBlock`, `PutPublicAccessBlock`, `AuthorizeSecurityGroupIngress`, and `ModifySecurityGroupRules`. These are control-plane events. **S3 object reads are data events and are not enabled by default in this template.** If they were not enabled before the incident, absence of S3 read events is not proof that no reads occurred.

### Initial triage

1. Open a case and record alert time in UTC, account ID, Region, bucket/SG ID, event ID, CloudTrail event name, principal ARN, source IP, user agent, and request parameters.
2. Confirm the event in CloudTrail Event history or the retained trail. Match `eventID`, `requestID` if present, principal, and resource. Treat an SNS email alone as a lead until verified against CloudTrail.
3. Contact the resource owner and incident commander. Do not notify a suspected compromised identity through the potentially compromised channel.
4. Preserve the original event JSON, current bucket policy/access-block configuration or security-group ingress, relevant object versions, and log locations before changing the resource, unless delay would materially increase exposure.
5. Decide whether public access is confirmed, only attempted, or indeterminate. Record the evidence and the decision to contain immediately or preserve briefly for forensics.

## 3. Detection and analysis

### S3 investigation

1. Identify the bucket owner, Region, data classification, public-access path (policy, ACL, access point, CloudFront origin, or account-level configuration), and any replication or application dependencies.
2. Record `GetBucketPolicyStatus`, `GetBucketPolicy`, `GetPublicAccessBlock`, bucket ACL, access-point policy/configuration, versioning, encryption, logging, and relevant bucket tags. Store a protected copy of policy documents and CloudTrail JSON in the incident evidence location.
3. Determine the exposure window by finding the first configuration change and the first successful containment. Review CloudTrail management events for policy/ACL/block changes and IAM role/session activity.
4. If S3 data events were enabled, query `GetObject`, `SelectObjectContent`, and other relevant data events for the exposure period. Correlate with S3 server access logs, CloudFront logs, VPC endpoint logs, application logs, and Macie/GuardDuty findings where available.
5. Inventory objects and versions in scope. Identify sensitive records, downloads, unusual principals, source IPs, user agents, and high-volume reads. Distinguish public configuration from evidence of actual access.
6. Check the acting principal: MFA/session context, role assumption, access key age, recent policy changes, source network, and nearby API calls. Search for the same identity and indicators across accounts and Regions.

### Open SSH/RDP security-group investigation

1. Identify the security group, VPC, attached ENIs/instances, owner, tags, and exact ingress rule IDs/CIDRs/ports. Determine whether the group was attached to an internet-routed subnet and whether an instance had a public IPv4/IPv6 address.
2. Review CloudTrail for `AuthorizeSecurityGroupIngress`, `ModifySecurityGroupRules`, `CreateSecurityGroup`, `RunInstances`, and `AssociateAddress`; correlate the principal and source IP.
3. Check host authentication and EDR telemetry for SSH/RDP logins, new keys/users, process execution, persistence, and outbound connections.

## 4. Containment

Containment should be prompt, reversible, and scoped. Preserve evidence when practical, but do not leave a verified public exposure open merely to collect more telemetry. Confirm customer impact and change authority, then record the exact control and time applied.

### Automated playbook A: S3 public-access block

When enabled in `AUTO` mode, the S3 Lambda verifies the exact configured bucket name and the `IRAutoRemediate=true` tag, then sets all four bucket-level S3 Block Public Access options to true. It is idempotent and does not delete the bucket policy, ACL, or objects. This stops public access through bucket policies/ACLs at the bucket layer, subject to the account’s more restrictive effective settings. A human must still inspect and remove the offending policy/ACL after assessing application dependencies.

If the function reports `DRY_RUN`, missing tag, wrong bucket, access denied, or an error, use the manual S3 procedure below. If public exposure is confirmed and the automated control is unavailable, apply the manual block immediately.

### Automated playbook B: world-open SSH/RDP removal

When enabled in `AUTO` mode, the EC2 Lambda verifies the security-group tag and removes exact world-open TCP/22 or TCP/3389 rules, and world-open all-protocol rules, for that group. It preserves other source CIDRs and application rules. Port ranges that include SSH/RDP are reported for manual review to avoid removing a broader rule without owner review.

If the security group is attached to an actively exploited host, use an approved quarantine security group or isolate the ENI/instance under incident command; removing an ingress rule alone may not stop established sessions or lateral movement.

## 5. Manual intervention when automation fails

### Manual S3 containment

1. Verify account, Region, bucket name, and owner. Save the current policy and public-access configuration to the evidence store.
2. Apply bucket-level public-access blocking:

```bash
aws s3api put-public-access-block --bucket "$BUCKET" \
  --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
```

3. Confirm the setting and public status:

```bash
aws s3api get-public-access-block --bucket "$BUCKET"
aws s3api get-bucket-policy-status --bucket "$BUCKET"
```

4. If access remains possible through an access point, CloudFront origin, replication, or another account-level path, restrict that path too. Do not assume bucket-level settings alone address every delivery path.
5. Remove or rewrite the public bucket policy and ACL only after preserving them and checking service dependencies. Prefer private access through a role, VPC endpoint, or signed delivery path.
6. If an identity change caused the exposure, deactivate/rotate compromised access keys, revoke sessions where supported, restrict role trust, and review all recent changes. Avoid deleting the principal before preserving evidence.

### Manual security-group containment

For a confirmed exact IPv4 SSH exposure, for example:

```bash
aws ec2 revoke-security-group-ingress --group-id "$SG_ID" \
  --ip-permissions '[{"IpProtocol":"tcp","FromPort":22,"ToPort":22,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]'
```

Repeat for TCP/3389, IPv6 `::/0`, and any all-protocol world-open ingress. Prefer `SecurityGroupRuleId` when available so the change removes only the identified rule. Confirm the current rules and attachments before acting. If exploitation is suspected, isolate the workload using the approved incident quarantine procedure and preserve EBS snapshots/volatile evidence as appropriate.

### Escalation if containment is blocked

- **IAM deny / permission failure:** invoke the break-glass role with MFA and ticket reference; capture who approved and used it. Do not broaden the automation role ad hoc.
- **Resource owner unavailable:** incident commander and cloud security lead decide containment based on exposure and business criticality; document the decision.
- **Shared production bucket or SG:** apply the narrowest reversible control, notify the service owner, and use an alternate private path if one is approved.
- **Multi-account or organization-wide compromise:** engage the cloud organization/security operations lead, suspend compromised principals through the approved process, and use account-level containment procedures.
- **Automation loop or repeated rule changes:** disable the relevant EventBridge remediation rule, preserve DLQ events/logs, contain manually, and fix the triggering policy before re-enabling.

## 6. Eradication

1. Remove the unauthorized bucket policy/ACL/access-point policy or restore the intended security-group rules from an approved baseline. Ensure the S3 Block Public Access controls remain enabled unless a documented exception is approved.
2. Remove attacker-created users, keys, roles, trust relationships, policies, Lambda functions, access keys, CloudFormation stacks, or persistence after capturing evidence and checking ownership.
3. Rotate exposed secrets and credentials; invalidate relevant sessions; review KMS grants, secrets, CI/CD credentials, and cross-account trust.
4. Patch or rebuild compromised compute from a trusted image. Scan images, objects, code repositories, and deployment pipelines for the initial access vector and persistence.
5. Hunt across the organization for matching principal IDs, access keys, IPs, user agents, object names, policy statements, and security-group changes.

## 7. Recovery

1. Restore only the required private access path. Use least-privilege roles and explicit principals. Keep public access blocked by default; if an approved public delivery requirement exists, place it behind a documented design (for example a CDN with origin access control) and separate data from the demo bucket.
2. Validate anonymous access is denied, authorized application access works, encryption/versioning/logging are intact, and security-group rules match the approved baseline. Test both IPv4 and IPv6 paths.
3. Review object versions and backups for tampering or deletion. Restore from a known-good copy only after malware and integrity checks.
4. Monitor enhanced alerts and access logs for a defined heightened-monitoring period set by the incident commander. Re-enable automated rules only after dry-run, permissions, tags, and exception behavior are reviewed.
5. Notify data owners, privacy/legal, customers, and regulators according to policy and applicable obligations. Record what was exposed, evidence of access, uncertainty, and actions taken.

## 8. Closure and lessons learned

Close only when exposure is removed, credentials and persistence are addressed, recovery is validated, monitoring is healthy, and owners accept residual risk. Record root cause, dwell/exposure window, data impact, automation outcome, false positives, missed signals, evidence gaps, and control changes. Update detections and runbook steps, then conduct a tabletop or controlled sandbox exercise.

## 9. Automation controls and known limitations

- `AutomationMode=DRY_RUN` and `EnableAutoRemediation=false` are the defaults. To activate actions, both `EnableAutoRemediation=true` and `AutomationMode=AUTO` are required.
- Remediators only act on the named demo resources and require `IRAutoRemediate=true`. Do not copy these settings into a production stack without a scope, tag governance, exception process, and change approval.
- EventBridge delivery failures use the target DLQ; Lambda handler failures use async retries and the Lambda on-failure SQS destination. Inspect message attributes to distinguish them. Alert on queue depth, Lambda errors, CloudTrail delivery, and SNS status.
- The alert Lambda sends a notification; it is not an incident management system. Connect SNS to an approved ticket/on-call integration for production and ensure email subscription confirmation.
- The template logs CloudTrail management events, not S3 object data events. Configure data-event selectors for sensitive buckets before an incident and account for cost and volume.
- Bucket-level Block Public Access blocks public access but leaves the policy/ACL in place; it does not establish whether data was read. Human review remains necessary.
- Removing an SG rule does not terminate existing flows or prove the host is clean; isolate and investigate separately.

## References

1. NIST SP 800-61 Rev. 3, *Incident Response Recommendations and Considerations for Cyber Risk Management* (April 2025): https://csrc.nist.gov/pubs/sp/800/61/r3/final
2. AWS EventBridge, *Create a rule that reacts to AWS API calls via CloudTrail*: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-log-api-call.html
3. AWS S3, *Blocking public access to your Amazon S3 storage*: https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html
4. AWS EC2, *RevokeSecurityGroupIngress API / Boto3*: https://docs.aws.amazon.com/boto3/latest/reference/services/ec2/securitygroup/revoke_ingress.html
5. AWS CloudTrail, *Best practices for security*: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/best-practices-security.html
