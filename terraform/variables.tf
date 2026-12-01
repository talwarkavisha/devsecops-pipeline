variable "region" {
  description = "AWS region (LocalStack accepts any region)"
  type        = string
  default     = "ap-south-1"
}

variable "localstack_endpoint" {
  description = "URL of the LocalStack container"
  type        = string
  default     = "http://localhost:4566"
}

variable "project" {
  description = "Name prefix for all resources"
  type        = string
  default     = "campusportal"
}
