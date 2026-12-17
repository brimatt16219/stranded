# Larkspur Payments, a fictional company. This variant is broken on purpose: its
# failover needs control planes that can be down during the outage.

data "archive_file" "api" {
  type        = "zip"
  source_dir  = "${path.module}/../../app/api"
  output_path = "${path.module}/.terraform/api.zip"
}

data "archive_file" "failover" {
  type        = "zip"
  source_file = "${path.module}/../../app/broken/failover.py"
  output_path = "${path.module}/.terraform/failover.zip"
}

# Data

resource "aws_kms_key" "payments" {
  description         = "Encrypts the payments table"
  enable_key_rotation = true
}

resource "aws_dynamodb_table" "payments" {
  name         = "larkspur-payments"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"

  attribute {
    name = "id"
    type = "S"
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.payments.arn
  }
}

# The API in both regions

module "api_east" {
  source = "../modules/api"
  count  = local.full

  table_name = aws_dynamodb_table.payments.name
  role_arn   = aws_iam_role.api.arn
  package    = { path = data.archive_file.api.output_path, hash = data.archive_file.api.output_base64sha256 }
}

module "api_west" {
  source = "../modules/api"
  count  = local.full

  providers = {
    aws = aws.west
  }

  table_name = aws_dynamodb_table.payments.name
  role_arn   = aws_iam_role.api.arn
  package    = { path = data.archive_file.api.output_path, hash = data.archive_file.api.output_base64sha256 }
}

# DNS

resource "aws_route53_zone" "public" {
  name = "payments.larkspur.example"
}

# Failover rewrites this record, which needs the Route 53 control plane.
resource "aws_route53_record" "api" {
  count = local.full

  zone_id = aws_route53_zone.public.zone_id
  name    = "api"
  type    = "CNAME"
  ttl     = 60
  records = [module.api_east[0].endpoint]
}

# Standby capacity for the settlement workers

resource "aws_vpc" "standby" {
  count    = local.full
  provider = aws.west

  cidr_block = "10.20.0.0/16"
}

resource "aws_subnet" "standby" {
  count    = 2 * local.full
  provider = aws.west

  vpc_id            = aws_vpc.standby[0].id
  cidr_block        = "10.20.${count.index}.0/24"
  availability_zone = ["us-west-2a", "us-west-2b"][count.index]
}

resource "aws_launch_template" "standby" {
  count    = local.full
  provider = aws.west

  name          = "larkspur-settlement"
  image_id      = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
  instance_type = "t4g.nano"
}

# The group starts empty, so failover has to launch instances.
resource "aws_autoscaling_group" "standby" {
  count    = local.full
  provider = aws.west

  name                = "larkspur-settlement-standby"
  min_size            = 0
  max_size            = 4
  vpc_zone_identifier = aws_subnet.standby[*].id

  launch_template {
    id      = aws_launch_template.standby[0].id
    version = "$Latest"
  }
}

# Failover

resource "aws_lambda_function" "failover" {
  count    = local.full
  provider = aws.west

  function_name    = "failover-orchestrator"
  role             = aws_iam_role.failover.arn
  runtime          = "python3.13"
  handler          = "failover.handler"
  timeout          = 60
  filename         = data.archive_file.failover.output_path
  source_code_hash = data.archive_file.failover.output_base64sha256

  environment {
    variables = {
      API_RECORD       = "api.payments.larkspur.example"
      HOSTED_ZONE_ID   = aws_route53_zone.public.zone_id
      PAYMENTS_TABLE   = aws_dynamodb_table.payments.name
      STANDBY_ENDPOINT = module.api_west[0].endpoint
      STANDBY_GROUP    = aws_autoscaling_group.standby[0].name
    }
  }

  tags = {
    "ssc:recovery" = "true"
  }
}

resource "aws_sfn_state_machine" "failover" {
  count    = local.full
  provider = aws.west

  name     = "drain-and-promote"
  role_arn = aws_iam_role.state_machine.arn

  definition = jsonencode({
    StartAt = "FailOver"
    States = {
      FailOver = {
        Type       = "Task"
        Resource   = "arn:aws:states:::lambda:invoke"
        Parameters = { FunctionName = aws_lambda_function.failover[0].arn }
        End        = true
      }
    }
  })
}

# Roles

resource "aws_iam_role" "api" {
  name               = "larkspur-api"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }] })
}

resource "aws_iam_role_policy" "api" {
  name   = "api"
  role   = aws_iam_role.api.id
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = ["dynamodb:PutItem"], Resource = "arn:aws:dynamodb:*:*:table/larkspur-payments" }] })
}

resource "aws_iam_role" "failover" {
  name               = "larkspur-failover"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }] })
}

resource "aws_iam_role_policy" "failover" {
  name = "failover"
  role = aws_iam_role.failover.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["dynamodb:PutItem"], Resource = "arn:aws:dynamodb:*:*:table/larkspur-payments" },
      { Effect = "Allow", Action = ["autoscaling:SetDesiredCapacity", "route53:ChangeResourceRecordSets"], Resource = "*" },
    ]
  })
}

resource "aws_iam_role" "state_machine" {
  name               = "larkspur-drain-and-promote"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "states.amazonaws.com" } }] })
}

resource "aws_iam_role_policy" "state_machine" {
  name   = "invoke"
  role   = aws_iam_role.state_machine.id
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = ["lambda:InvokeFunction"], Resource = "arn:aws:lambda:us-west-2:*:function:failover-orchestrator" }] })
}
