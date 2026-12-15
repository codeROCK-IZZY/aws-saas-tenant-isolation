variable "region" {
  type    = string
  default = "us-east-1"
}

variable "name" {
  description = "Prefix for every resource name."
  type        = string
  default     = "saas"
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,20}$", var.name))
    error_message = "name must be 2-21 lowercase letters, digits or hyphens."
  }
}

variable "callback_urls" {
  description = "OAuth callback URLs for the web client."
  type        = list(string)
  default     = ["https://localhost:3000/callback"]
}

variable "stage_rate_limit" {
  description = "Whole-API steady-state requests per second (per-tenant limits are enforced in the function)."
  type        = number
  default     = 500
}

variable "log_retention_days" {
  type    = number
  default = 30
}

variable "reserved_concurrency" {
  description = "Upper bound on concurrent executions, so a traffic spike cannot exhaust the account's Lambda concurrency."
  type        = number
  default     = 50
}
