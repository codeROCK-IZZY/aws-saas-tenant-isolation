data "archive_file" "api" {
  type        = "zip"
  source_dir  = "${path.module}/../src"
  output_path = "${path.module}/.build/api.zip"
  excludes    = ["**/__pycache__/**"]
}

resource "aws_cloudwatch_log_group" "api_fn" {
  #checkov:skip=CKV_AWS_338:Retention is a variable (default 30 days) to keep costs predictable; raise it for compliance.
  kms_key_id        = aws_kms_key.data.arn
  name              = "/aws/lambda/${var.name}-api"
  retention_in_days = var.log_retention_days
}

resource "aws_lambda_function" "api" {
  #checkov:skip=CKV_AWS_117:The function only calls AWS APIs; a VPC would add NAT cost and latency with no isolation benefit.
  #checkov:skip=CKV_AWS_116:Invoked synchronously by API Gateway; a dead-letter queue only applies to async invocations.
  #checkov:skip=CKV_AWS_272:Code signing needs a Signer profile; out of scope for this reference stack.
  reserved_concurrent_executions = var.reserved_concurrency
  kms_key_arn                    = aws_kms_key.data.arn
  function_name                  = "${var.name}-api"
  role                           = aws_iam_role.api.arn
  runtime                        = "python3.13"
  architectures                  = ["arm64"]
  handler                        = "tenantsaas.lambda_entry.handler"
  filename                       = data.archive_file.api.output_path
  source_code_hash               = data.archive_file.api.output_base64sha256
  memory_size                    = 512
  timeout                        = 10

  environment {
    variables = {
      TABLE_NAME      = aws_dynamodb_table.data.name
      BUCKET_NAME     = aws_s3_bucket.files.bucket
      TENANT_ROLE_ARN = aws_iam_role.tenant_access.arn
      TABLE_ARN       = aws_dynamodb_table.data.arn
      ENFORCE_LOCALLY = "false"
    }
  }

  tracing_config {
    mode = "Active"
  }

  depends_on = [aws_cloudwatch_log_group.api_fn]
}
