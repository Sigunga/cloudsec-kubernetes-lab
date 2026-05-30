import boto3
from botocore.exceptions import ClientError, NoCredentialsError

AWS_REGION = "us-east-1"

def scan_security_groups():
    print("CloudSec Scanner starting...\n")
    print("[SCAN] Checking AWS Security Groups for public exposure...\n")

    ec2 = boto3.client("ec2", region_name=AWS_REGION)

    try:
        response = ec2.describe_security_groups()
    except NoCredentialsError:
        print("[ERROR] AWS credentials not found.")
        print("Run: aws configure")
        return
    except ClientError as e:
        print(f"[ERROR] AWS API error: {e}")
        return

    findings = []

    for sg in response["SecurityGroups"]:
        group_id = sg["GroupId"]
        group_name = sg.get("GroupName", "N/A")

        for rule in sg.get("IpPermissions", []):
            from_port = rule.get("FromPort", "ALL")
            to_port = rule.get("ToPort", "ALL")
            protocol = rule.get("IpProtocol", "N/A")

            for ip_range in rule.get("IpRanges", []):
                cidr = ip_range.get("CidrIp")

                if cidr == "0.0.0.0/0":
                    severity = "HIGH"

                    if from_port in [22, 3389]:
                        severity = "CRITICAL"

                    findings.append({
                        "severity": severity,
                        "resource": group_id,
                        "group_name": group_name,
                        "issue": f"Security group allows inbound access from 0.0.0.0/0 on port {from_port}",
                        "protocol": protocol,
                        "mitre": "T1021 - Remote Services",
                        "status": "FAILED"
                    })

    if not findings:
        print("[PASS] No publicly exposed security group rules found.")
        return

    critical_count = 0
    high_count = 0

    for finding in findings:
        if finding["severity"] == "CRITICAL":
            critical_count += 1
        elif finding["severity"] == "HIGH":
            high_count += 1

        print(f"[{finding['severity']}] {finding['issue']}")
        print(f"Resource: {finding['resource']} ({finding['group_name']})")
        print(f"Protocol: {finding['protocol']}")
        print(f"MITRE: {finding['mitre']}")
        print(f"Status: {finding['status']}")
        print("-" * 50)

    print("\nScan Summary")
    print(f"Critical findings: {critical_count}")
    print(f"High findings: {high_count}")
    print(f"Total findings: {len(findings)}")

def scan_s3_buckets():
    print("\n[SCAN] Checking S3 buckets...\n")

    s3 = boto3.client("s3", region_name=AWS_REGION)

    try:
        buckets = s3.list_buckets()["Buckets"]
    except Exception as e:
        print(f"[ERROR] Could not list buckets: {e}")
        return

    findings = []

    for bucket in buckets:

        bucket_name = bucket["Name"]

        try:

            status = s3.get_bucket_policy_status(
                Bucket=bucket_name
            )

            is_public = status["PolicyStatus"]["IsPublic"]

            if is_public:

                findings.append({
                    "severity": "HIGH",
                    "resource": bucket_name,
                    "issue": "Public S3 bucket detected",
                    "mitre": "T1530 - Data from Cloud Storage"
                })

        except Exception:
            pass

    if not findings:
        print("[PASS] No public S3 buckets found.")
        return

    for finding in findings:

        print(f"[{finding['severity']}] {finding['issue']}")
        print(f"Resource: {finding['resource']}")
        print(f"MITRE: {finding['mitre']}")
        print("-" * 50)

if __name__ == "__main__":
    scan_security_groups()
    scan_s3_buckets()