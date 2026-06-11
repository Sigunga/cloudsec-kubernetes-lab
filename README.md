# CloudSec Kubernetes Lab

A cloud security platform built with AWS, Terraform, Docker, FastAPI, and Kubernetes that detects cloud misconfigurations, maps findings to MITRE ATT&CK techniques, automates remediation actions, and visualizes results through a web dashboard.

## Features

* Detects publicly exposed AWS Security Groups
* Detects public S3 buckets
* Detects overly permissive IAM policies
* Maps findings to MITRE ATT&CK techniques
* Exports findings to JSON
* Automates remediation of vulnerable security groups
* Provides a FastAPI backend for security data
* Visualizes findings through a web dashboard
* Deploys services using Kubernetes

---

## Architecture

```text
Terraform
   |
   v
AWS Security Lab
(VPC, Security Groups, S3, IAM)
   |
   v
CloudSec Scanner
   |
   v
MITRE ATT&CK Findings
   |
   v
findings.json
   |
   v
FastAPI Dashboard API
   |
   v
Frontend Dashboard
   |
   v
Kubernetes Deployment
```

---

## Detection Coverage

| Resource        | Detection                            | MITRE ATT&CK                    |
| --------------- | ------------------------------------ | ------------------------------- |
| Security Groups | Public inbound access from 0.0.0.0/0 | T1021 - Remote Services         |
| S3 Buckets      | Public bucket access                 | T1530 - Data from Cloud Storage |
| IAM Policies    | Wildcard permissions                 | T1098 - Account Manipulation    |

---

## Dashboard Features

* Critical findings counter
* High findings counter
* Total findings counter
* Risk score calculation
* Last scan timestamp
* MITRE ATT&CK summary
* Detailed findings table

---

## Technologies Used

* AWS
* Terraform
* Python
* FastAPI
* Docker
* Kubernetes
* MITRE ATT&CK
* Git

---

## Example Findings

```json
{
  "severity": "CRITICAL",
  "resource_type": "Security Group",
  "issue": "Security group allows inbound access from 0.0.0.0/0 on port 22",
  "mitre": "T1021 - Remote Services"
}
```

---

## Future Enhancements

* Multi-account AWS scanning
* Scheduled scans
* Authentication and RBAC
* Email and Slack alerting
* Findings history and trend analysis
* Additional AWS resource coverage
* CI/CD integration

---

## Author

Mathew Sigunga
