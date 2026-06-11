# CloudSec Kubernetes Lab Architecture

```text
Terraform
   |
   v
AWS Security Lab
(VPC, Security Groups, S3, IAM)
   |
   v
Dockerized CloudSec Scanner
   |
   v
MITRE ATT&CK Mapped Findings
   |
   v
findings.json
   |
   v
FastAPI Dashboard API
   |
   v
Frontend Security Dashboard
   |
   v
Kubernetes Deployment
```

## Detection Coverage

| Resource | Detection | MITRE |
|-----------|-----------|-----------|
| Security Groups | Public inbound access from 0.0.0.0/0 | T1021 Remote Services |
| S3 Buckets | Public bucket policy | T1530 Data from Cloud Storage |
| IAM Policies | Wildcard Action and Resource | T1098 Account Manipulation |

## Remediation

| Resource | Automated Response |
|-----------|-----------|
| Security Groups | Removes public inbound rules |
| S3 Buckets | Enables Block Public Access and removes public policy |
| IAM Policies | Deletes targeted wildcard policy |

## Dashboard Features

- Security findings dashboard
- Risk score calculation
- MITRE ATT&CK summary
- Scan timestamp tracking
- JSON findings export
- Kubernetes deployment

## Technologies Used

- AWS
- Terraform
- Python
- FastAPI
- Docker
- Kubernetes
- MITRE ATT&CK
- GitHub