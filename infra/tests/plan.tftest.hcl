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
  mock_data "aws_ec2_instance_type" {
    defaults = { supported_architectures = ["arm64"] }
  }
  mock_data "aws_subnets" {
    defaults = { ids = ["subnet-b", "subnet-a"] }
  }
  mock_data "aws_ssm_parameter" {
    defaults = { insecure_value = "ami-11111111111111111" }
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
  assert {
    condition = !anytrue([
      for action in flatten([
        for statement in jsondecode(aws_iam_role_policy.pipeline[0].policy).Statement : statement.Action
      ]) : strcontains(action, "*")
    ])
    error_message = "Every action is named."
  }
  assert {
    condition     = strcontains(aws_iam_role_policy.pipeline[0].policy, "glue:BatchGetTable")
    error_message = "Athena calls BatchGetTable as the caller."
  }
  assert {
    condition = toset(flatten([
      for statement in jsondecode(aws_iam_role_policy.pipeline[0].policy).Statement : statement.Action
      if contains(flatten([statement.Resource]), "arn:aws:glue:us-east-1:123456789012:database/default")
    ])) == toset(["glue:GetDatabase"])
    error_message = "Athena looks up the default database. The roles may read it, and nothing more."
  }
  assert {
    condition     = !strcontains(aws_iam_role_policy.pipeline[0].policy, "table/default/")
    error_message = "The roles have no rights on tables in the default database."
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

run "airflow_is_off_by_default" {
  command = plan
  assert {
    condition = (
      length(aws_instance.airflow) + length(aws_security_group.airflow)
      + length(aws_iam_role.airflow) + length(aws_iam_instance_profile.airflow) == 0
    )
    error_message = "The server costs money, so it exists only when asked for."
  }
  assert {
    condition     = output.airflow_instance_id == null
    error_message = "There is no server to name."
  }
}

run "airflow_needs_a_commit" {
  command = plan
  variables {
    airflow_enabled = true
  }
  expect_failures = [var.airflow_commit]
}

run "short_airflow_commit_is_refused" {
  command = plan
  variables {
    airflow_enabled = true
    airflow_commit  = "e6ba28a"
  }
  expect_failures = [var.airflow_commit]
}

run "airflow_server" {
  command = plan
  variables {
    airflow_enabled = true
    airflow_commit  = "0123456789abcdef0123456789abcdef01234567"
    github_subject  = "repo:someone@1/vulnlake@2:ref:refs/heads/main"
  }
  assert {
    condition     = length(aws_security_group.airflow[0].ingress) == 0
    error_message = "Nothing may connect to the server."
  }
  assert {
    condition = (
      aws_instance.airflow[0].metadata_options[0].http_tokens == "required"
      && aws_instance.airflow[0].metadata_options[0].http_put_response_hop_limit == 1
    )
    error_message = "IMDSv2 is required, and only from the server itself."
  }
  assert {
    condition = (
      aws_instance.airflow[0].root_block_device[0].encrypted
      && aws_instance.airflow[0].root_block_device[0].volume_type == "gp3"
      && aws_instance.airflow[0].root_block_device[0].volume_size == 30
    )
    error_message = "The disk is 30 GB of encrypted gp3."
  }
  assert {
    condition     = aws_instance.airflow[0].instance_type == "t4g.medium"
    error_message = "The default is t4g.medium."
  }
  assert {
    condition     = strcontains(data.aws_ssm_parameter.ubuntu[0].name, "/24.04/stable/current/arm64/")
    error_message = "An Arm instance type gets the Arm image."
  }
  assert {
    condition     = aws_iam_role_policy.airflow[0].policy == aws_iam_role_policy.pipeline[0].policy
    error_message = "Both roles have the same rights on the lake."
  }
  assert {
    condition = (
      aws_iam_role_policy_attachment.airflow_ssm[0].policy_arn
      == "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
    )
    error_message = "Session Manager needs its managed policy."
  }
  assert {
    condition = alltrue([
      for setting in [
        "export COMMIT=0123456789abcdef0123456789abcdef01234567",
        "export BUCKET=vulnlake-123456789012",
        "export REGION=us-east-1",
      ] : strcontains(aws_instance.airflow[0].user_data, setting)
    ])
    error_message = "The server runs this commit on this account's lake."
  }
  assert {
    condition     = aws_instance.airflow[0].user_data_replace_on_change
    error_message = "User data runs once, so a new commit needs a new server."
  }
  assert {
    condition     = length(aws_instance.airflow[0].user_data) < 16384
    error_message = "EC2 refuses more than 16 KB of user data."
  }
}

run "airflow_without_github" {
  command = plan
  variables {
    airflow_enabled = true
    airflow_commit  = "0123456789abcdef0123456789abcdef01234567"
  }
  assert {
    condition     = length(aws_iam_role_policy.airflow) == 1 && length(aws_iam_role.pipeline) == 0
    error_message = "The server does not depend on the GitHub role."
  }
}
