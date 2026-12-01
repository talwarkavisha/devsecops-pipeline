output "assignments_bucket" {
  value = aws_s3_bucket.assignments.bucket
}

output "web_security_group_id" {
  value = aws_security_group.web.id
}

output "app_role_arn" {
  value = aws_iam_role.app.arn
}
