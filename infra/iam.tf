# The function's own role has NO data permissions. All data access goes through the tenant-access role,
# assumed per request with a session tag tenant_id=<tenant from the verified token>. The tenant-access
# role's policy (policies/tenant-data.json.tftpl) limits DynamoDB to partition TENANT#<tag> and S3 to
# tenants/<tag>/, so even buggy function code cannot reach another tenant's data.

data "aws_iam_policy_document" "lambda_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "api" {
  name               = "${var.name}-api"
  assume_role_policy = data.aws_iam_policy_document.lambda_trust.json
}

data "aws_iam_policy_document" "api" {
  statement {
    sid       = "VendTenantCredentials"
    actions   = ["sts:AssumeRole", "sts:TagSession"]
    resources = [aws_iam_role.tenant_access.arn]
  }
  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.api_fn.arn}:*"]
  }
}

resource "aws_iam_role_policy" "api" {
  role   = aws_iam_role.api.id
  policy = data.aws_iam_policy_document.api.json
}

data "aws_iam_policy_document" "tenant_access_trust" {
  statement {
    actions = ["sts:AssumeRole", "sts:TagSession"]
    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.api.arn]
    }
    # The caller must tag the session with a tenant, and may set no other tag.
    condition {
      test     = "StringLike"
      variable = "aws:RequestTag/tenant_id"
      values   = ["?*"]
    }
    condition {
      test     = "ForAllValues:StringEquals"
      variable = "aws:TagKeys"
      values   = ["tenant_id"]
    }
  }
}

resource "aws_iam_role" "tenant_access" {
  name                 = "${var.name}-tenant-access"
  assume_role_policy   = data.aws_iam_policy_document.tenant_access_trust.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy" "tenant_access" {
  role = aws_iam_role.tenant_access.id
  policy = templatefile("${path.module}/../policies/tenant-data.json.tftpl", {
    table_arn  = aws_dynamodb_table.data.arn
    bucket_arn = aws_s3_bucket.files.arn
  })
}

# Encrypted data needs the key too, for this tenant role only.
data "aws_iam_policy_document" "tenant_kms" {
  statement {
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [aws_kms_key.data.arn]
  }
}

resource "aws_iam_role_policy" "tenant_kms" {
  role   = aws_iam_role.tenant_access.id
  policy = data.aws_iam_policy_document.tenant_kms.json
}
