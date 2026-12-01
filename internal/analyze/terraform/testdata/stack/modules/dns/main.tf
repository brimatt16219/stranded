variable "bucket" {}

resource "aws_s3_bucket" "logs" {
  bucket = "logs"
}

resource "aws_ssm_document" "runbook" {
  name    = "Failover"
  content = "bucket: ${var.bucket}"
}

output "logs" {
  value = aws_s3_bucket.logs.arn
}
