import boto3
from botocore.exceptions import ClientError

AWS_REGION = "us-east-1"
TARGET_GROUP_NAME = "cloudsec-lab-intentionally-exposed-sg"

print("CloudSec Remediator starting...\n")
print(f"[SAFE MODE] Only remediating security group: {TARGET_GROUP_NAME}\n")

ec2 = boto3.client("ec2", region_name=AWS_REGION)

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

print("\nRemediation Summary")
print(f"Rules remediated: {remediated_count}")