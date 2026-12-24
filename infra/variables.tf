variable "account_id" {
  description = "The separate, empty AWS account for this project."
  type        = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "An AWS account ID has 12 digits."
  }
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
