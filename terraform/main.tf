# Cloud infrastructure for CampusPortal - SECURE VERSION.
# Each fix is marked FIX-IAC-xx, matching IAC-xx in the vulnerable version.

data "aws_caller_identity" "current" {}

# --------------------------------------------------------- Encryption key --
# FIX-IAC-01: customer-managed KMS key, rotated every year, used to encrypt
# everything stored in S3.
resource "aws_kms_key" "storage" {
  description             = "${var.project} storage encryption key"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AccountAdministration"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
      Action    = "kms:*"
      Resource  = "*"
    }]
  })
}

# ---------------------------------------------------------------- Storage --
resource "aws_s3_bucket" "assignments" {
  bucket = "${var.project}-assignments"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "assignments" {
  bucket = aws_s3_bucket.assignments.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.storage.arn
    }
    bucket_key_enabled = true
  }
}

# FIX-IAC-02: versioning keeps old copies if a file is overwritten or deleted
resource "aws_s3_bucket_versioning" "assignments" {
  bucket = aws_s3_bucket.assignments.id
  versioning_configuration {
    status = "Enabled"
  }
}

# FIX-IAC-03: access logs go to a separate log bucket
resource "aws_s3_bucket_logging" "assignments" {
  bucket        = aws_s3_bucket.assignments.id
  target_bucket = aws_s3_bucket.logs.id
  target_prefix = "s3-access/"
}

# FIX-IAC-04: all four public-access protections switched ON
resource "aws_s3_bucket_public_access_block" "assignments" {
  bucket                  = aws_s3_bucket.assignments.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# FIX-IAC-05: no public read. The policy now only DENIES unencrypted (HTTP)
# access; the app reaches the bucket through its IAM role (below).
resource "aws_s3_bucket_policy" "assignments" {
  bucket     = aws_s3_bucket.assignments.id
  depends_on = [aws_s3_bucket_public_access_block.assignments]
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.assignments.arn, "${aws_s3_bucket.assignments.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}

# Note: an aws_s3_bucket_lifecycle_configuration (delete old versions after
# 180 days) belongs here in real AWS. It is left out only because LocalStack's
# free edition cannot round-trip lifecycle rules with AWS provider 5.x, so
# Checkov reports CKV2_AWS_61 (LOW, cost housekeeping - not a security risk).

# Bucket that receives access logs and VPC flow logs.
resource "aws_s3_bucket" "logs" {
  bucket = "${var.project}-logs"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.storage.arn
    }
  }
}

resource "aws_s3_bucket_versioning" "logs" {
  bucket = aws_s3_bucket.logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ---------------------------------------------------------------- Network --
resource "aws_vpc" "main" {
  cidr_block = "10.10.0.0/16"
}

# FIX-IAC-06: VPC flow logs record all network traffic for investigations
resource "aws_flow_log" "main" {
  vpc_id               = aws_vpc.main.id
  traffic_type         = "ALL"
  log_destination_type = "s3"
  log_destination      = "${aws_s3_bucket.logs.arn}/vpc-flow/"
}

# The VPC's default security group allows nothing
resource "aws_default_security_group" "default" {
  vpc_id = aws_vpc.main.id
}

resource "aws_security_group" "web" {
  name        = "${var.project}-web"
  description = "CampusPortal web server"
  vpc_id      = aws_vpc.main.id

  # FIX-IAC-07 / FIX-IAC-08: no SSH and no database port exposed.
  # Only HTTPS is reachable from the internet.
  ingress {
    description = "HTTPS from the internet"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # FIX-IAC-09: outbound limited to HTTPS (package updates, AWS APIs)
  egress {
    description = "HTTPS to AWS services and package mirrors"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# ------------------------------------------------------------------- IAM --
# FIX-IAC-10: no IAM user and no long-lived access keys. The app runs with a
# role that AWS hands short-lived credentials to automatically.
resource "aws_iam_role" "app" {
  name = "${var.project}-app"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

# FIX-IAC-11: least privilege - only read/write assignment files and use the
# encryption key. Nothing else in the account.
resource "aws_iam_role_policy" "app" {
  name = "${var.project}-app-least-privilege"
  role = aws_iam_role.app.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "AssignmentFiles"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject"]
        Resource = "${aws_s3_bucket.assignments.arn}/*"
      },
      {
        Sid      = "EncryptionKey"
        Effect   = "Allow"
        Action   = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource = aws_kms_key.storage.arn
      }
    ]
  })
}
