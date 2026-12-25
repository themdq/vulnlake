# GitHub Actions gets short-lived credentials. There is no access key anywhere.
locals {
  github_enabled = var.github_subject == null ? 0 : 1
  # An account that already has GitHub's provider keeps it, outside this state.
  create_oidc_provider = var.github_subject != null && var.github_oidc_provider_arn == null
  oidc_provider_arn = (
    var.github_oidc_provider_arn != null
    ? var.github_oidc_provider_arn
    : one(aws_iam_openid_connect_provider.github[*].arn)
  )
}

resource "aws_iam_openid_connect_provider" "github" {
  count          = local.create_oidc_provider ? 1 : 0
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

resource "aws_iam_role" "pipeline" {
  count                = local.github_enabled
  name                 = "vulnlake-pipeline"
  max_session_duration = 3600
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = local.oidc_provider_arn }
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = var.github_subject
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "pipeline" {
  count  = local.github_enabled
  name   = "lake"
  role   = aws_iam_role.pipeline[0].id
  policy = local.lake_policy
}
