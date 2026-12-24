# Runs against a mock AWS: no credentials, no account, no cost.
mock_provider "aws" {
  override_during = plan
  mock_resource "aws_s3_bucket" {
    defaults = {
      id  = "vulnlake-123456789012"
      arn = "arn:aws:s3:::vulnlake-123456789012"
    }
  }
  mock_resource "aws_athena_workgroup" {
    defaults = { arn = "arn:aws:athena:us-east-1:123456789012:workgroup/vulnlake" }
  }
  mock_resource "aws_iam_openid_connect_provider" {
    defaults = { arn = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }
  }
}

variables {
  account_id  = "123456789012"
  alert_email = "alerts@example.com"
}

run "without_github" {
  command = plan
  assert {
    condition     = length(aws_iam_role.pipeline) == 0
    error_message = "No role should exist before the repository does."
  }
  assert {
    condition     = aws_budgets_budget.monthly.limit_amount == "5"
    error_message = "The budget is $5."
  }
}

run "with_github" {
  command = plan
  variables {
    github_subject = "repo:someone@1/vulnlake@2:ref:refs/heads/main"
  }
  assert {
    condition = (
      jsondecode(aws_iam_role.pipeline[0].assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"]
      == var.github_subject
    )
    error_message = "Only the exact subject may assume the role."
  }
  assert {
    condition = alltrue([
      for statement in jsondecode(aws_iam_role_policy.pipeline[0].policy).Statement :
      !contains(flatten([statement.Resource]), "*")
    ])
    error_message = "No statement may cover every resource."
  }
  assert {
    condition = alltrue([
      for statement in jsondecode(aws_iam_role_policy.pipeline[0].policy).Statement : alltrue([
        for resource in flatten([statement.Resource]) :
        endswith(resource, "/warehouse/*") || endswith(resource, "/athena-results/*")
      ]) if contains(flatten([statement.Action]), "s3:DeleteObject")
    ])
    error_message = "The pipeline must not be able to delete raw files."
  }
}

run "old_subject_format_is_refused" {
  command = plan
  variables {
    github_subject = "repo:someone/vulnlake:ref:refs/heads/main"
  }
  expect_failures = [var.github_subject]
}

run "wildcard_subject_is_refused" {
  command = plan
  variables {
    github_subject = "repo:someone@1/*@2:ref:refs/heads/main"
  }
  expect_failures = [var.github_subject]
}
