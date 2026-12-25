# Invented values. Copy to accounts/<account_id>.tfvars and replace them.
account_id  = "000000000000"
alert_email = "alerts@example.com"

# region             = "us-east-1"
# monthly_budget_usd = 5

# The GitHub Actions role is created only when this is set.
# github_subject = "repo:OWNER@111111/REPO@222222:ref:refs/heads/main"

# Set only if the account already has GitHub's OIDC provider.
# github_oidc_provider_arn = "arn:aws:iam::000000000000:oidc-provider/token.actions.githubusercontent.com"

# The Airflow server costs money for every hour it exists. See "The Airflow server" in README.md.
# airflow_enabled       = true
# airflow_commit        = "0000000000000000000000000000000000000000"
# airflow_instance_type = "m7i-flex.large"
