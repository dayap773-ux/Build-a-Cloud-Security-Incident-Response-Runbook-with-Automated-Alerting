# Cloud Security Incident Response Runbook and Automation

This package contains an AWS SAM/CloudFormation template, an operator runbook, and three Python Lambda handlers. The stack creates a multi-Region CloudTrail management trail, an encrypted/private log bucket, EventBridge alerting, an SNS notification topic, and two optional remediation playbooks.

## Safety defaults

- The deliberately vulnerable S3 bucket and security group are **not created by default**. Creating them requires `EnableUnsafeDemo=true` and the exact acknowledgment `I_ACKNOWLEDGE_TEST_ONLY`. The bucket starts empty; do not place real data in it.
- Remediation rules are disabled by default. Even when the rules are enabled, each function runs in `DRY_RUN` unless `AutomationMode=AUTO` is separately selected.
- The S3 playbook only handles the exact configured demo bucket and requires the `IRAutoRemediate=true` tag. It enables bucket-level S3 Block Public Access; it does not delete policies or objects.
- The security-group playbook requires the `IRAutoRemediate=true` tag and removes only world-open SSH/RDP rules or all-protocol world-open rules. It leaves port ranges for manual review.

Review the template and IAM permissions with your cloud security team before deployment. This example creates AWS resources and may incur charges. No AWS environment is configured or deployed by this package.

If organization/account-wide S3 Block Public Access or an SCP prohibits public bucket policies, the intentionally unsafe demo bucket may fail to create. Do not weaken organization-wide guardrails to make the exercise work; keep the stack in its safe default mode.

## Files

- `runbook.md` - Detection through recovery procedures and manual fallbacks.
- `template.yaml` - CloudFormation template using the AWS SAM transform.
- `src/alert/app.py` - SNS alert handler for suspicious API calls.
- `src/remediate_s3/app.py` - S3 public-access containment playbook.
- `src/remediate_security_group/app.py` - Open SSH/RDP security-group remediation.

## Prerequisites

1. An isolated AWS sandbox account and a deployment role authorized to create CloudTrail, S3, SNS, EventBridge, Lambda, IAM, and CloudWatch resources.
2. AWS SAM CLI and AWS CLI, configured for the intended sandbox account and Region.
3. A confirmed SNS email subscription for `AlertEmail` after first deployment.
4. Review CloudTrail and S3 data-event logging costs and retention against your organization’s requirements. This template logs management events; add S3 object data events for sensitive buckets if required. Data events can incur additional charges.

EventBridge has a delivery dead-letter queue, and each Lambda has an asynchronous on-failure destination to the same SQS queue. CloudWatch alarms notify the SNS topic on Lambda errors and when the queue has visible messages. Review both EventBridge and Lambda failure records during operations.

## Deploy the monitoring baseline

From this directory, run:

```bash
sam validate --lint --template-file template.yaml
sam build --template-file template.yaml
sam deploy --guided --template-file .aws-sam/build/template.yaml
```

Enter the sandbox account and Region, set `AlertEmail`, leave `EnableUnsafeDemo=false`, `EnableAutoRemediation=false`, and `AutomationMode=DRY_RUN`. Accept IAM role creation only after reviewing the change set. Confirm the SNS subscription email.

The `sam validate` and `sam build` commands are provided for your deployment workflow; they were not run as part of producing this package.

## Optional isolated demonstration

Only after the baseline works in a disposable test account, redeploy with a globally unique empty bucket name and:

```text
EnableUnsafeDemo=true
AcknowledgeUnsafeDemo=I_ACKNOWLEDGE_TEST_ONLY
EnableAutoRemediation=false
AutomationMode=DRY_RUN
```

The test creates an empty bucket with a public-read bucket policy and a security group with world-open TCP/22 and TCP/3389 rules. The demo VPC has no subnet, Internet Gateway, route, or instance, so the security group is not attached to a reachable workload. Review SNS alerts and Lambda dry-run logs.

After reviewing every permission and dry-run action, you can enable remediation in the same sandbox with `EnableAutoRemediation=true` and `AutomationMode=AUTO`. The remediators are narrowly scoped to the named demo resources, but production use requires a separate change review, exception policy, and staged rollout.

## Teardown

Empty the CloudTrail log bucket only after required evidence retention and export are satisfied. Then delete the stack. Because the log bucket has retention protection, CloudFormation intentionally keeps it when the stack is deleted; follow your retention and evidence-handling process before removing it.
