output "vpc_id" {
  value = aws_vpc.cloudsec_vpc.id
}

output "public_subnet_id" {
  value = aws_subnet.public_subnet.id
}

output "intentionally_exposed_security_group_id" {
  value = aws_security_group.intentionally_exposed_sg.id
}