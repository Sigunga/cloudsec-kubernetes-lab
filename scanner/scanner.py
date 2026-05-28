print("CloudSec Scanner starting...\n")

findings = [
    {
        "severity": "HIGH",
        "resource": "sg-demo",
        "issue": "Port 22 open to 0.0.0.0/0",
        "mitre": "T1021 - Remote Services",
        "status": "FAILED"
    },
    {
        "severity": "HIGH",
        "resource": "demo-public-bucket",
        "issue": "S3 bucket allows public access",
        "mitre": "T1530 - Data from Cloud Storage",
        "status": "FAILED"
    },
    {
        "severity": "CRITICAL",
        "resource": "CloudSecTestRole",
        "issue": "IAM policy allows Action * on Resource *",
        "mitre": "T1098 - Account Manipulation",
        "status": "FAILED"
    }
]

for finding in findings:
    print(f"[{finding['severity']}] {finding['issue']}")
    print(f"Resource: {finding['resource']}")
    print(f"MITRE: {finding['mitre']}")
    print(f"Status: {finding['status']}")
    print("-" * 50)