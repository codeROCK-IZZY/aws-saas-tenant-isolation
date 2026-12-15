# Runs with mocked providers: no AWS credentials needed and nothing is created.

mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111122223333" }
  }
  mock_data "aws_region" {
    defaults = { region = "us-east-1", name = "us-east-1" }
  }
  mock_data "aws_iam_policy_document" {
    defaults = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"
    }
  }
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:us-east-1:111122223333:key/00000000-0000-0000-0000-000000000000" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:us-east-1:111122223333:log-group:mock" }
  }
  mock_resource "aws_dynamodb_table" {
    defaults = { arn = "arn:aws:dynamodb:us-east-1:111122223333:table/saas-data" }
  }
  mock_resource "aws_s3_bucket" {
    defaults = { arn = "arn:aws:s3:::saas-tenant-files-mock", bucket = "saas-tenant-files-mock" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::111122223333:role/mock" }
  }
  mock_resource "aws_lambda_function" {
    defaults = {
      arn        = "arn:aws:lambda:us-east-1:111122223333:function:saas-api"
      invoke_arn = "arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/arn:aws:lambda:us-east-1:111122223333:function:saas-api/invocations"
    }
  }
  mock_resource "aws_apigatewayv2_api" {
    defaults = { execution_arn = "arn:aws:execute-api:us-east-1:111122223333:abc123" }
  }
  mock_resource "aws_cognito_user_pool" {
    defaults = { endpoint = "cognito-idp.us-east-1.amazonaws.com/us-east-1_mock", arn = "arn:aws:cognito-idp:us-east-1:111122223333:userpool/us-east-1_mock" }
  }
}

run "function_role_has_no_data_access" {
  command = apply

  assert {
    condition     = toset(data.aws_iam_policy_document.api.statement[0].actions) == toset(["sts:AssumeRole", "sts:TagSession"])
    error_message = "the function role may only vend tenant credentials"
  }
  assert {
    condition     = length([for s in data.aws_iam_policy_document.api.statement : s if anytrue([for a in s.actions : startswith(a, "s3:") || startswith(a, "dynamodb:")])]) == 0
    error_message = "no statement on the function role may grant S3 or DynamoDB"
  }
}

run "tenant_role_is_scoped_by_session_tag" {
  command = apply

  assert {
    condition     = strcontains(aws_iam_role_policy.tenant_access.policy, "TENANT#$${aws:PrincipalTag/tenant_id}")
    error_message = "DynamoDB access must be limited to the tenant's partition via dynamodb:LeadingKeys"
  }
  assert {
    condition     = strcontains(aws_iam_role_policy.tenant_access.policy, "/tenants/$${aws:PrincipalTag/tenant_id}/*")
    error_message = "S3 access must be limited to the tenant's prefix"
  }
  assert {
    condition     = !strcontains(aws_iam_role_policy.tenant_access.policy, "dynamodb:Scan")
    error_message = "tenant credentials must not be able to scan the whole table"
  }
  assert {
    condition     = contains(data.aws_iam_policy_document.tenant_access_trust.statement[0].condition[*].variable, "aws:RequestTag/tenant_id")
    error_message = "assuming the tenant role must require a tenant_id session tag"
  }
}

run "tenant_identity_cannot_be_edited_by_users" {
  command = apply

  assert {
    condition     = one([for s in aws_cognito_user_pool.users.schema : s.mutable if s.name == "tenant_id"]) == false
    error_message = "custom:tenant_id must be immutable"
  }
  assert {
    condition     = !contains(aws_cognito_user_pool_client.web.write_attributes, "custom:tenant_id")
    error_message = "the web client must not be able to write custom:tenant_id"
  }
  assert {
    condition     = aws_cognito_user_pool.users.admin_create_user_config[0].allow_admin_create_user_only
    error_message = "users must be created by onboarding, not self sign-up"
  }
}

run "every_route_requires_a_verified_jwt" {
  command = apply

  assert {
    condition     = alltrue([for r in aws_apigatewayv2_route.api : r.authorization_type == "JWT"])
    error_message = "every route must use the JWT authorizer"
  }
  assert {
    condition     = aws_apigatewayv2_authorizer.jwt.authorizer_type == "JWT"
    error_message = "the authorizer must be a JWT authorizer"
  }
}

run "data_is_encrypted_private_and_recoverable" {
  command = apply

  assert {
    condition     = aws_s3_bucket_public_access_block.files.block_public_policy && aws_s3_bucket_public_access_block.files.restrict_public_buckets
    error_message = "the files bucket must block public access"
  }
  assert {
    condition     = aws_dynamodb_table.data.point_in_time_recovery[0].enabled && aws_dynamodb_table.data.server_side_encryption[0].enabled
    error_message = "the table needs point-in-time recovery and KMS encryption"
  }
  assert {
    condition     = aws_kms_key.data.enable_key_rotation
    error_message = "the KMS key must rotate"
  }
}
