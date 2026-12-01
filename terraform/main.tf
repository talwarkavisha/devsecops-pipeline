# Cloud infrastructure for CampusPortal.
# !!! DELIBERATELY INSECURE - every problem is marked with an IAC-xx comment
# and is meant to be caught by Checkov before deployment.

# ---------------------------------------------------------------- Storage --
# Bucket that stores students' assignment uploads.
resource "aws_s3_bucket" "assignments" {
  bucket = "${var.project}-assignments"
  # IAC-01: no server-side encryption configured
  # IAC-02: no versioning (deleted/overwritten files cannot be recovered)
  # IAC-03: no access logging
}

# IAC-04: public access block is switched OFF, so the bucket can be made public
resource "aws_s3_bucket_public_access_block" "assignments" {
  bucket                  = aws_s3_bucket.assignments.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

# IAC-05: bucket policy lets ANYONE on the internet read every assignment
resource "aws_s3_bucket_policy" "assignments_public" {
  bucket     = aws_s3_bucket.assignments.id
  depends_on = [aws_s3_bucket_public_access_block.assignments]
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "PublicRead"
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "${aws_s3_bucket.assignments.arn}/*"
    }]
  })
}

# ---------------------------------------------------------------- Network --
resource "aws_vpc" "main" {
  cidr_block = "10.10.0.0/16"
  # IAC-06: no VPC flow logs, so network traffic is not recorded
}

resource "aws_security_group" "web" {
  name        = "${var.project}-web"
  description = "CampusPortal web server"
  vpc_id      = aws_vpc.main.id

  # IAC-07: SSH open to the whole internet
  ingress {
    description = "SSH"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # IAC-08: database port open to the whole internet
  ingress {
    description = "MySQL"
    from_port   = 3306
    to_port     = 3306
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "App"
    from_port   = 5000
    to_port     = 5000
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # IAC-09: all outbound traffic allowed to anywhere
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# ------------------------------------------------------------------- IAM --
resource "aws_iam_user" "deployer" {
  name = "${var.project}-deployer"
}

# IAC-10: long-lived access key for a user (should use roles instead)
resource "aws_iam_access_key" "deployer" {
  user = aws_iam_user.deployer.name
}

# IAC-11: "*:*" admin rights attached directly to a user - the opposite of
# least privilege. A leaked key gives full control of the account.
resource "aws_iam_user_policy" "deployer_admin" {
  name = "${var.project}-full-admin"
  user = aws_iam_user.deployer.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}
