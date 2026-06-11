resource "aws_iam_policy" "cloudsec_wildcard_policy" {
  name        = "CloudSecWildcardPolicy"
  description = "Intentional wildcard policy for CloudSec security testing"

  policy = jsonencode({
    Version = "2012-10-17"

    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}