variable "account_id" {
  description = "The separate, empty AWS account for this project. Its workspace has the same name."
  type        = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "An AWS account ID has 12 digits."
  }
  # Each account has its own state. A validation stops plan, apply and destroy;
  # a check block would only warn.
  validation {
    condition     = local.workspace == var.account_id
    error_message = "Workspace \"${local.workspace}\" does not belong to account ${var.account_id}. Run: terraform workspace select ${var.account_id}"
  }
}

variable "test_workspace" {
  description = "For terraform test only, which cannot select a workspace. Ignored outside \"default\"."
  type        = string
  default     = null
}

locals {
  workspace = (
    terraform.workspace == "default" && var.test_workspace != null
    ? var.test_workspace
    : terraform.workspace
  )
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "alert_email" {
  description = "Gets the budget alerts."
  type        = string
}

variable "monthly_budget_usd" {
  type    = number
  default = 5
}

variable "github_subject" {
  description = <<-EOT
    The workflow allowed to write to AWS. Leave empty until the GitHub repository exists.
    Repositories created after 2026-07-15 use permanent IDs:
    repo:OWNER@OWNER_ID/REPO@REPO_ID:ref:refs/heads/main
  EOT
  type        = string
  default     = null
  validation {
    condition = var.github_subject == null || can(regex(
      "^repo:[^@*/:]+@[0-9]+/[^@*/:]+@[0-9]+:ref:refs/heads/main$", var.github_subject
    ))
    error_message = "Use the format with IDs, on the main branch, without wildcards."
  }
}

variable "github_oidc_provider_arn" {
  description = <<-EOT
    The GitHub OIDC provider this account already has. An account can have only one.
    Leave empty to create it.
  EOT
  type        = string
  default     = null
  validation {
    condition = var.github_oidc_provider_arn == null || var.github_oidc_provider_arn == (
      "arn:aws:iam::${var.account_id}:oidc-provider/token.actions.githubusercontent.com"
    )
    error_message = "Use the ARN of this account's provider for token.actions.githubusercontent.com."
  }
}
