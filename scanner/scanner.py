import json
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError, NoCredentialsError

AWS_REGION = "us-east-1"
FINDINGS_FILE = "findings/findings.json"


def create_finding(severity, resource_type, resource, issue, mitre, status="FAILED"):
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "severity": severity,
        "resource_type": resource_type,
        "resource": resource,
        "issue": issue,
        "mitre": mitre,
        "status": status,
    }


def print_finding(finding):
    print(f"[{finding['severity']}] {finding['issue']}")
    print(f"Resource Type: {finding['resource_type']}")
    print(f"Resource: {finding['resource']}")
    print(f"MITRE: {finding['mitre']}")
    print(f"Status: {finding['status']}")
    print("-" * 50)


def scan_security_groups():
    print("[SCAN] Checking AWS Security Groups for public exposure...\n")

    findings = []
    ec2 = boto3.client("ec2", region_name=AWS_REGION)

    try:
        response = ec2.describe_security_groups()
    except NoCredentialsError:
        print("[ERROR] AWS credentials not found.")
        return findings
    except ClientError as e:
        print(f"[ERROR] AWS API error: {e}")
        return findings

    for sg in response["SecurityGroups"]:
        group_id = sg["GroupId"]
        group_name = sg.get("GroupName", "N/A")

        for rule in sg.get("IpPermissions", []):
            from_port = rule.get("FromPort", "ALL")
            protocol = rule.get("IpProtocol", "N/A")

            for ip_range in rule.get("IpRanges", []):
                cidr = ip_range.get("CidrIp")

                if cidr == "0.0.0.0/0":
                    severity = "HIGH"

                    if from_port in [22, 3389]:
                        severity = "CRITICAL"

                    findings.append(
                        create_finding(
                            severity=severity,
                            resource_type="Security Group",
                            resource=f"{group_id} ({group_name})",
                            issue=f"Security group allows inbound access from 0.0.0.0/0 on port {from_port}",
                            mitre="T1021 - Remote Services",
                        )
                    )

    return findings


def scan_s3_buckets():
    print("\n[SCAN] Checking S3 buckets...\n")

    findings = []
    s3 = boto3.client("s3", region_name=AWS_REGION)

    try:
        buckets = s3.list_buckets()["Buckets"]
    except ClientError as e:
        print(f"[ERROR] Could not list buckets: {e}")
        return findings

    for bucket in buckets:
        bucket_name = bucket["Name"]

        try:
            status = s3.get_bucket_policy_status(Bucket=bucket_name)
            is_public = status["PolicyStatus"]["IsPublic"]

            if is_public:
                findings.append(
                    create_finding(
                        severity="HIGH",
                        resource_type="S3 Bucket",
                        resource=bucket_name,
                        issue="Public S3 bucket detected",
                        mitre="T1530 - Data from Cloud Storage",
                    )
                )

        except ClientError:
            continue

    return findings


def scan_iam_policies():
    print("\n[SCAN] Checking IAM policies...\n")

    findings = []
    iam = boto3.client("iam")

    try:
        paginator = iam.get_paginator("list_policies")
    except ClientError as e:
        print(f"[ERROR] Could not create IAM paginator: {e}")
        return findings

    for page in paginator.paginate(Scope="Local"):
        for policy in page["Policies"]:
            policy_arn = policy["Arn"]
            policy_name = policy["PolicyName"]

            try:
                version = iam.get_policy(PolicyArn=policy_arn)["Policy"]["DefaultVersionId"]

                document = iam.get_policy_version(
                    PolicyArn=policy_arn,
                    VersionId=version,
                )["PolicyVersion"]["Document"]

                statements = document.get("Statement", [])

                if not isinstance(statements, list):
                    statements = [statements]

                for statement in statements:
                    actions = statement.get("Action")
                    resources = statement.get("Resource")

                    if actions == "*" and resources == "*":
                        findings.append(
                            create_finding(
                                severity="CRITICAL",
                                resource_type="IAM Policy",
                                resource=policy_name,
                                issue="Wildcard IAM policy detected",
                                mitre="T1098 - Account Manipulation",
                            )
                        )

            except ClientError:
                continue

    return findings


def save_findings(findings):
    output = {
        "scan_time": datetime.now(timezone.utc).isoformat(),
        "total_findings": len(findings),
        "critical_findings": sum(1 for f in findings if f["severity"] == "CRITICAL"),
        "high_findings": sum(1 for f in findings if f["severity"] == "HIGH"),
        "findings": findings,
    }

    with open(FINDINGS_FILE, "w", encoding="utf-8") as file:
        json.dump(output, file, indent=2)

    print(f"\n[OUTPUT] Findings written to {FINDINGS_FILE}")


def print_summary(findings):
    critical_count = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high_count = sum(1 for f in findings if f["severity"] == "HIGH")

    print("\nScan Summary")
    print(f"Critical findings: {critical_count}")
    print(f"High findings: {high_count}")
    print(f"Total findings: {len(findings)}")


if __name__ == "__main__":
    print("CloudSec Scanner starting...\n")

    all_findings = []

    all_findings.extend(scan_security_groups())
    all_findings.extend(scan_s3_buckets())
    all_findings.extend(scan_iam_policies())

    if not all_findings:
        print("[PASS] No cloud security findings detected.")
    else:
        for finding in all_findings:
            print_finding(finding)

    print_summary(all_findings)
    save_findings(all_findings)