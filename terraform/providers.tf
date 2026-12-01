terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
  }
}

# The AWS provider is pointed at LocalStack, a free local copy of AWS.
# Nothing here touches a real AWS account, so it costs nothing.
# "test"/"test" are LocalStack's standard dummy credentials, not real keys.
provider "aws" {
  region                      = var.region
  access_key                  = "test"
  secret_key                  = "test"
  s3_use_path_style           = true
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true

  endpoints {
    s3  = var.localstack_endpoint
    iam = var.localstack_endpoint
    ec2 = var.localstack_endpoint
    sts = var.localstack_endpoint
    kms = var.localstack_endpoint
  }
}
