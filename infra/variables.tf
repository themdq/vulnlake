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

variable "airflow_enabled" {
  description = "Creates the Airflow server, which costs money for every hour it exists."
  type        = bool
  default     = false
}

variable "airflow_instance_type" {
  description = "An Arm or Intel type with at least 4 GB. The Free plan may only allow m7i-flex.large."
  type        = string
  default     = "t4g.medium"
}

variable "airflow_commit" {
  description = "The pushed commit that the server runs. A new value replaces the server."
  type        = string
  default     = null
  validation {
    condition     = var.airflow_commit == null || can(regex("^[0-9a-f]{40}$", var.airflow_commit))
    error_message = "Use the full commit hash, 40 characters: git rev-parse HEAD."
  }
  validation {
    condition     = !var.airflow_enabled || var.airflow_commit != null
    error_message = "The Airflow server needs airflow_commit."
  }
}
