variable "primary" {
  default = "us-east-1"
}

locals {
  table_arn = aws_dynamodb_table.payments.arn
}

provider "aws" {
  region = var.primary
}

provider "aws" {
  alias  = "west"
  region = "us-west-2"
}

resource "aws_kms_key" "main" {
  multi_region = true
}

resource "aws_kms_replica_key" "west" {
  provider        = aws.west
  primary_key_arn = aws_kms_key.main.arn
}

resource "aws_dynamodb_table" "payments" {
  name = "payments"

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.main.arn
  }
}

resource "aws_secretsmanager_secret" "api" {
  name = "api"

  replica {
    region = "us-west-2"
  }
}

resource "aws_s3_bucket" "code" {
  bucket = "code"
}

resource "aws_lambda_function" "failover" {
  function_name = "failover-orchestrator"
  role          = aws_iam_role.failover.arn
  handler       = "app.handler"
  runtime       = "python3.13"
  s3_bucket     = aws_s3_bucket.code.id
  s3_key        = "app.zip"

  environment {
    variables = {
      TABLE    = aws_dynamodb_table.payments.name
      PASSWORD = "not-a-real-password"
    }
  }

  tags = {
    "ssc:recovery" = "true"
  }
}

resource "aws_iam_role" "failover" {
  name               = "failover"
  assume_role_policy = "{}"
}

resource "aws_iam_role_policy" "inline" {
  role = aws_iam_role.failover.id
  policy = jsonencode({
    Statement = [{ Effect = "Allow", Action = "dynamodb:PutItem", Resource = local.table_arn }]
  })
}

resource "aws_iam_policy" "secrets" {
  name   = "secrets"
  policy = data.aws_iam_policy_document.secrets.json
}

data "aws_iam_policy_document" "secrets" {
  statement {
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.api.arn]
  }
}

resource "aws_iam_role_policy_attachment" "secrets" {
  role       = aws_iam_role.failover.name
  policy_arn = aws_iam_policy.secrets.arn
}

resource "aws_iam_role_policy_attachment" "logs" {
  role       = "failover"
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_sfn_state_machine" "drain" {
  name       = "drain-and-promote"
  definition = jsonencode({ StartAt = "A", States = { A = { Type = "Task", Resource = aws_lambda_function.failover.arn } } })
}

resource "aws_route53_record" "primary" {
  name            = "api.example.com"
  type            = "A"
  set_identifier  = "primary"
  health_check_id = aws_route53_health_check.primary.id

  failover_routing_policy {
    type = "PRIMARY"
  }
}

resource "aws_route53_health_check" "primary" {
  type = "RECOVERY_CONTROL"
}

module "dns" {
  source = "./modules/dns"
  bucket = aws_s3_bucket.code.id

  providers = {
    aws = aws.west
  }
}
