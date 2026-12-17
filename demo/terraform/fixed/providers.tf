terraform {
  required_version = ">= 1.17.0"

  required_providers {
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.7"
    }
    aws = {
      source  = "hashicorp/aws"
      version = "6.74.0"
    }
  }
}

variable "mode" {
  description = "Use aws to deploy for real, plan to make a plan without an account, and localstack to deploy the part that LocalStack supports."
  type        = string
  default     = "aws"

  validation {
    condition     = contains(["aws", "plan", "localstack"], var.mode)
    error_message = "Use aws, plan or localstack."
  }
}

locals {
  offline = var.mode != "aws"
  full    = var.mode == "localstack" ? 0 : 1

  # The provider calls AWS for some checks even during a plan. In plan mode
  # every endpoint is a closed port of this machine, so nothing can leave it.
  endpoints = var.mode == "localstack" ? ["http://127.0.0.1:4566"] : var.mode == "plan" ? ["http://127.0.0.1:1"] : []
}

provider "aws" {
  region                      = "us-east-1"
  access_key                  = local.offline ? "test" : null
  secret_key                  = local.offline ? "test" : null
  skip_credentials_validation = local.offline
  skip_metadata_api_check     = local.offline
  skip_requesting_account_id  = local.offline

  dynamic "endpoints" {
    for_each = local.endpoints
    content {
      apigatewayv2 = endpoints.value
      autoscaling  = endpoints.value
      cloudwatch   = endpoints.value
      dynamodb     = endpoints.value
      ec2          = endpoints.value
      iam          = endpoints.value
      kms          = endpoints.value
      lambda       = endpoints.value
      route53      = endpoints.value
      sfn          = endpoints.value
      sts          = endpoints.value
    }
  }
}

provider "aws" {
  alias                       = "west"
  region                      = "us-west-2"
  access_key                  = local.offline ? "test" : null
  secret_key                  = local.offline ? "test" : null
  skip_credentials_validation = local.offline
  skip_metadata_api_check     = local.offline
  skip_requesting_account_id  = local.offline

  dynamic "endpoints" {
    for_each = local.endpoints
    content {
      apigatewayv2 = endpoints.value
      autoscaling  = endpoints.value
      cloudwatch   = endpoints.value
      dynamodb     = endpoints.value
      ec2          = endpoints.value
      iam          = endpoints.value
      kms          = endpoints.value
      lambda       = endpoints.value
      route53      = endpoints.value
      sfn          = endpoints.value
      sts          = endpoints.value
    }
  }
}
