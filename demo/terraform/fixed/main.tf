# Larkspur Payments, a fictional company. In this variant everything that
# failover needs exists before the outage, and failover itself is data plane.

data "archive_file" "api" {
  type        = "zip"
  source_dir  = "${path.module}/../../app/api"
  output_path = "${path.module}/.terraform/api.zip"
}

data "archive_file" "failover" {
  type        = "zip"
  source_file = "${path.module}/../../app/fixed/failover.py"
  output_path = "${path.module}/.terraform/failover.zip"
}

# Data

resource "aws_kms_key" "payments" {
  description         = "Encrypts the payments table"
  enable_key_rotation = true
  multi_region        = true
}

resource "aws_kms_replica_key" "payments" {
  provider = aws.west

  description     = "Encrypts the payments table in the standby region"
  primary_key_arn = aws_kms_key.payments.arn
}

resource "aws_dynamodb_table" "payments" {
  name             = "larkspur-payments"
  billing_mode     = "PAY_PER_REQUEST"
  hash_key         = "id"
  stream_enabled   = true
  stream_view_type = "NEW_AND_OLD_IMAGES"

  attribute {
    name = "id"
    type = "S"
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.payments.arn
  }

  replica {
    region_name = "us-west-2"
    kms_key_arn = aws_kms_replica_key.payments.arn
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

# The failover function, or a person, publishes this metric. The alarm is in the
# standby region, so that losing the primary region does not silence it.
resource "aws_cloudwatch_metric_alarm" "failover" {
  provider = aws.west

  alarm_name          = "larkspur-primary-region-down"
  namespace           = "Larkspur/Failover"
  metric_name         = "PrimaryRegionDown"
  statistic           = "Maximum"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  threshold           = 1
  period              = 60
  evaluation_periods  = 1
  treat_missing_data  = "ignore"
}

resource "aws_route53_health_check" "primary" {
  type                            = "CLOUDWATCH_METRIC"
  cloudwatch_alarm_name           = aws_cloudwatch_metric_alarm.failover.alarm_name
  cloudwatch_alarm_region         = "us-west-2"
  insufficient_data_health_status = "LastKnownStatus"
}

resource "aws_route53_record" "primary" {
  count = local.full

  zone_id         = aws_route53_zone.public.zone_id
  name            = "api"
  type            = "CNAME"
  ttl             = 60
  records         = [module.api_east[0].endpoint]
  set_identifier  = "primary"
  health_check_id = aws_route53_health_check.primary.id

  failover_routing_policy {
    type = "PRIMARY"
  }
}

resource "aws_route53_record" "secondary" {
  count = local.full

  zone_id        = aws_route53_zone.public.zone_id
  name           = "api"
  type           = "CNAME"
  ttl            = 60
  records        = [module.api_west[0].endpoint]
  set_identifier = "secondary"

  failover_routing_policy {
    type = "SECONDARY"
  }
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

# The group already has the size that it needs to take the work.
resource "aws_autoscaling_group" "standby" {
  count    = local.full
  provider = aws.west

  name                = "larkspur-settlement-standby"
  min_size            = 2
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
      PAYMENTS_TABLE = aws_dynamodb_table.payments.name
      SIGNAL_REGION  = "us-west-2"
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
      { Effect = "Allow", Action = ["cloudwatch:PutMetricData"], Resource = "*" },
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

# Created ahead of time, so that no incident has to create it.
resource "aws_iam_role" "emergency" {
  name               = "larkspur-failover-emergency"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ec2.amazonaws.com" } }] })
}
