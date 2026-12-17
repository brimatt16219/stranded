# The payments API in one region.

variable "table_name" {
  description = "Name of the payments table."
  type        = string
}

variable "role_arn" {
  description = "Role of the function."
  type        = string
}

variable "package" {
  description = "Zip file with the code, and its hash."
  type        = object({ path = string, hash = string })
}

resource "aws_lambda_function" "api" {
  function_name    = "larkspur-payments-api"
  role             = var.role_arn
  runtime          = "python3.13"
  handler          = "handler.handler"
  filename         = var.package.path
  source_code_hash = var.package.hash

  environment {
    variables = {
      PAYMENTS_TABLE = var.table_name
    }
  }
}

resource "aws_apigatewayv2_api" "api" {
  name          = "larkspur-payments"
  protocol_type = "HTTP"
}

resource "aws_apigatewayv2_integration" "api" {
  api_id                 = aws_apigatewayv2_api.api.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.api.invoke_arn
  payload_format_version = "2.0"
}

resource "aws_apigatewayv2_route" "pay" {
  api_id    = aws_apigatewayv2_api.api.id
  route_key = "POST /payments"
  target    = "integrations/${aws_apigatewayv2_integration.api.id}"
}

resource "aws_apigatewayv2_stage" "live" {
  api_id      = aws_apigatewayv2_api.api.id
  name        = "$default"
  auto_deploy = true
}

resource "aws_lambda_permission" "api" {
  statement_id  = "AllowApiGateway"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.api.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.api.execution_arn}/*/*"
}

output "endpoint" {
  description = "Host name of the API."
  value       = trimprefix(aws_apigatewayv2_api.api.api_endpoint, "https://")
}
