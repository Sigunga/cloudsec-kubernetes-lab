import boto3
from botocore.exceptions import ClientError

AWS_REGION = "us-east-1"
TARGET_GROUP_NAME = "cloudsec-lab-intentionally-exposed-sg"
TARGET_BUCKET_PREFIX = "cloudsec-lab-public-bucket"
TARGET_IAM_POLICY_NAME = "CloudSecWildcardPolicy"

print("CloudSec Remediator starting...\n")

ec2 = boto3.client("ec2", region_name=AWS_REGION)
s3 = boto3.client("s3", region_name=AWS_REGION)
iam = boto3.client("iam")


def remediate_security_group():
    print(f"[SAFE MODE] Only remediating security group: {TARGET_GROUP_NAME}\n")

    response = ec2.describe_security_groups()
    remediated_count = 0

    for sg in response["SecurityGroups"]:
        group_id = sg["GroupId"]
        group_name = sg.get("GroupName", "Unknown")

        if group_name != TARGET_GROUP_NAME:
            continue

        print(f"[TARGET] Found lab security group: {group_id} ({group_name})")

        for rule in sg.get("IpPermissions", []):
            public_ranges = [
                ip_range
                for ip_range in rule.get("IpRanges", [])
                if ip_range.get("CidrIp") == "0.0.0.0/0"
            ]

            if not public_ranges:
                continue

            permission_to_remove = {
                "IpProtocol": rule["IpProtocol"],
                "IpRanges": public_ranges,
            }

            if "FromPort" in rule:
                permission_to_remove["FromPort"] = rule["FromPort"]

            if "ToPort" in rule:
                permission_to_remove["ToPort"] = rule["ToPort"]

            try:
                ec2.revoke_security_group_ingress(
                    GroupId=group_id,
                    IpPermissions=[permission_to_remove],
                )

                print("[REMEDIATED] Removed public inbound rule")
                print(f"Resource: {group_id}")
                print(f"Port: {permission_to_remove.get('FromPort', 'ALL')}")
                print(f"Protocol: {permission_to_remove['IpProtocol']}")
                print("-" * 50)

                remediated_count += 1

            except ClientError as e:
                print(f"[ERROR] Could not remediate rule on {group_id}: {e}")

    print("\nSecurity Group Remediation Summary")
    print(f"Rules remediated: {remediated_count}")


def remediate_s3_bucket():
    print(f"\n[SAFE MODE] Only remediating S3 buckets starting with: {TARGET_BUCKET_PREFIX}\n")

    remediated_count = 0

    try:
        buckets = s3.list_buckets()["Buckets"]
    except ClientError as e:
        print(f"[ERROR] Could not list buckets: {e}")
        return

    for bucket in buckets:
        bucket_name = bucket["Name"]

        if not bucket_name.startswith(TARGET_BUCKET_PREFIX):
            continue

        print(f"[TARGET] Found lab public bucket: {bucket_name}")

        try:
            s3.put_public_access_block(
                Bucket=bucket_name,
                PublicAccessBlockConfiguration={
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
            )

            print("[REMEDIATED] Enabled S3 Block Public Access")
            print(f"Resource: {bucket_name}")

        except ClientError as e:
            print(f"[ERROR] Could not enable Block Public Access on {bucket_name}: {e}")

        try:
            s3.delete_bucket_policy(Bucket=bucket_name)
            print("[REMEDIATED] Deleted public bucket policy")
            print("-" * 50)
            remediated_count += 1

        except ClientError as e:
            error_code = e.response["Error"]["Code"]

            if error_code == "NoSuchBucketPolicy":
                print("[INFO] No bucket policy found to delete")
                print("-" * 50)
            else:
                print(f"[ERROR] Could not delete bucket policy on {bucket_name}: {e}")

    print("\nS3 Remediation Summary")
    print(f"Buckets remediated: {remediated_count}")

def remediate_iam_policy():
    print(f"\n[SAFE MODE] Only remediating IAM policy: {TARGET_IAM_POLICY_NAME}\n")

    remediated_count = 0

    try:
        policies = iam.list_policies(Scope="Local")["Policies"]
    except ClientError as e:
        print(f"[ERROR] Could not list IAM policies: {e}")
        return

    for policy in policies:
        policy_name = policy["PolicyName"]
        policy_arn = policy["Arn"]

        if policy_name != TARGET_IAM_POLICY_NAME:
            continue

        print(f"[TARGET] Found risky IAM policy: {policy_name}")

        try:
            entities = iam.list_entities_for_policy(
                PolicyArn=policy_arn
            )

            for role in entities.get("PolicyRoles", []):
                iam.detach_role_policy(
                    RoleName=role["RoleName"],
                    PolicyArn=policy_arn
                )
                print(f"[REMEDIATED] Detached policy from role: {role['RoleName']}")

            for user in entities.get("PolicyUsers", []):
                iam.detach_user_policy(
                    UserName=user["UserName"],
                    PolicyArn=policy_arn
                )
                print(f"[REMEDIATED] Detached policy from user: {user['UserName']}")

            for group in entities.get("PolicyGroups", []):
                iam.detach_group_policy(
                    GroupName=group["GroupName"],
                    PolicyArn=policy_arn
                )
                print(f"[REMEDIATED] Detached policy from group: {group['GroupName']}")

            iam.delete_policy(PolicyArn=policy_arn)

            print("[REMEDIATED] Deleted wildcard IAM policy")
            print(f"Resource: {policy_name}")
            print("-" * 50)

            remediated_count += 1

        except ClientError as e:
            print(f"[ERROR] Could not remediate IAM policy {policy_name}: {e}")

    print("\nIAM Remediation Summary")
    print(f"Policies remediated: {remediated_count}")


if __name__ == "__main__":
    remediate_security_group()
    remediate_s3_bucket()
    remediate_iam_policy()