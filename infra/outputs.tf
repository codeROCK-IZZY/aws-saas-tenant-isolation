output "api_url" {
  value = aws_apigatewayv2_stage.default.invoke_url
}

output "user_pool_id" {
  value = aws_cognito_user_pool.users.id
}

output "tenant_role_arn" {
  value = aws_iam_role.tenant_access.arn
}
