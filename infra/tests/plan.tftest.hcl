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

# Tests run in the "default" workspace and cannot select another, so test_workspace stands in.
variables {
  account_id     = "123456789012"
  alert_email    = "alerts@example.com"
  test_workspace = "123456789012"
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
    condition     = aws_iam_openid_connect_provider.github[0].url == "https://token.actions.githubusercontent.com"
    error_message = "Without an existing provider, one is created."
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

run "default_workspace_is_refused" {
  command = plan
  variables {
    test_workspace = null
  }
  expect_failures = [var.account_id]
}

run "workspace_of_another_account_is_refused" {
  command = plan
  variables {
    test_workspace = "210987654321"
  }
  expect_failures = [var.account_id]
}

# The same configuration for another account and region. Nothing of the first one may show up.
run "second_account" {
  command = plan
  variables {
    account_id     = "210987654321"
    test_workspace = "210987654321"
    region         = "eu-west-1"
    alert_email    = "other@example.org"
    github_subject = "repo:other@3/vulnlake@4:ref:refs/heads/main"
  }
  override_resource {
    target          = aws_s3_bucket.lake
    override_during = plan
    values = {
      id  = "vulnlake-210987654321"
      arn = "arn:aws:s3:::vulnlake-210987654321"
    }
  }
  override_resource {
    target          = aws_athena_workgroup.lake
    override_during = plan
    values          = { arn = "arn:aws:athena:eu-west-1:210987654321:workgroup/vulnlake" }
  }
  override_resource {
    target          = aws_iam_openid_connect_provider.github
    override_during = plan
    values          = { arn = "arn:aws:iam::210987654321:oidc-provider/token.actions.githubusercontent.com" }
  }
  assert {
    condition     = aws_s3_bucket.lake.bucket == "vulnlake-210987654321"
    error_message = "The bucket is named after the account."
  }
  assert {
    condition = alltrue([
      for first in ["123456789012", "us-east-1", "alerts@example.com", "someone@1"] : !strcontains(
        jsonencode([
          aws_s3_bucket.lake.bucket,
          aws_s3_bucket_policy.lake.policy,
          aws_athena_workgroup.lake.configuration,
          [for database in aws_glue_catalog_database.lake : database.location_uri],
          aws_budgets_budget.monthly.notification,
          aws_iam_role.pipeline[0].assume_role_policy,
          aws_iam_role_policy.pipeline[0].policy,
        ]), first
      )
    ])
    error_message = "A value of the first account appears in the second."
  }
  assert {
    condition     = strcontains(aws_iam_role_policy.pipeline[0].policy, "arn:aws:glue:eu-west-1:210987654321:catalog")
    error_message = "The catalog ARN follows the region and the account."
  }
}

run "existing_oidc_provider_is_reused" {
  command = plan
  variables {
    github_subject           = "repo:someone@1/vulnlake@2:ref:refs/heads/main"
    github_oidc_provider_arn = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
  }
  assert {
    condition     = length(aws_iam_openid_connect_provider.github) == 0
    error_message = "An account has at most one provider, so none may be created."
  }
  assert {
    condition = (
      jsondecode(aws_iam_role.pipeline[0].assume_role_policy).Statement[0].Principal.Federated
      == var.github_oidc_provider_arn
    )
    error_message = "The role trusts the existing provider."
  }
}

run "oidc_provider_of_another_account_is_refused" {
  command = plan
  variables {
    github_subject           = "repo:someone@1/vulnlake@2:ref:refs/heads/main"
    github_oidc_provider_arn = "arn:aws:iam::210987654321:oidc-provider/token.actions.githubusercontent.com"
  }
  expect_failures = [var.github_oidc_provider_arn]
}
