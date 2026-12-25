# AWS setup

Builds the AWS side of the project in an account: one S3 bucket, four Glue databases, an Athena workgroup, a budget alert and, once there is a GitHub repository, a role for GitHub Actions. A new account needs only a new variables file and the commands below. No tracked file changes.

Run every command from the repository root, in one shell, in this order.

## Before you start

- You need [uv](https://docs.astral.sh/uv/), the AWS CLI, Docker and, for the last steps, the GitHub CLI. Run `uv sync`.
- Check the account's plan. An account on the AWS Free plan closes when the plan ends unless it is upgraded. See [Choosing a plan](https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/free-tier-plans.html).
- Each account has its own Terraform workspace, named after its ID, so it has its own state. The old account stays untouched while you set up the new one.
- The state is in `infra/terraform.tfstate.d/` on this machine only, and is not in git. Back it up. Without it, every resource has to be imported again.

## 1. Sign in

Replace each `<...>`. The account ID has 12 digits, the profile is an AWS CLI profile for that account, and the region is the one in the variables file.

```
export ACCOUNT=<account_id>
export PROFILE=<profile>
export AWS_REGION=us-east-1
export VULNLAKE_BUCKET=vulnlake-$ACCOUNT

aws login --profile $PROFILE
aws sts get-caller-identity --profile $PROFILE --query Account --output text
```

The last command must print the account ID.

Use the profile of an IAM user or role rather than the root login when possible.

Temporary credentials from `aws login` last about 15 minutes. Load them again before each step that needs AWS:

```
eval "$(aws configure export-credentials --profile $PROFILE --format env)"
```

Terraform is not installed. It runs in a container, with the version that `.github/workflows/ci.yml` uses. The credentials are passed by name, so no value appears in the command:

```
tf() {
  docker run --rm -i -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
    -v "$PWD/infra:/infra" -w /infra hashicorp/terraform:1.17.3 "$@"
}
```

## 2. Write the variables file

```
mkdir -p infra/accounts
cp infra/example.tfvars infra/accounts/$ACCOUNT.tfvars
```

Edit the copy. It is git-ignored, like the state.

There must be no `infra/terraform.tfvars`. Terraform loads that file in every workspace, so a second account would silently get the first account's values.

**GitHub.** Set `github_subject` to create the role. This prints the value:

```
gh api repos/<owner>/<repo> --jq '"repo:\(.owner.login)@\(.owner.id)/\(.name)@\(.id):ref:refs/heads/main"'
```

**OIDC provider.** An account can have only one provider for GitHub. Look for it:

```
aws iam list-open-id-connect-providers --profile $PROFILE
```

If `token.actions.githubusercontent.com` is listed, set `github_oidc_provider_arn` to its ARN. Its audience must include `sts.amazonaws.com`. Do not set this for a provider that this workspace created: Terraform would delete it.

## 3. Create the workspace

```
tf init -lockfile=readonly
tf workspace new $ACCOUNT
```

In a later session, use `tf workspace select $ACCOUNT` instead.

A plan, apply or destroy in a workspace that does not match `account_id` stops with an error.

## 4. Plan

```
eval "$(aws configure export-credentials --profile $PROFILE --format env)"
tf plan -var-file=accounts/$ACCOUNT.tfvars -out=$ACCOUNT.tfplan
```

Read the plan. In an empty account it only adds: 14 resources with `github_subject`, 13 with an existing OIDC provider, 11 without `github_subject`.

## 5. Apply

This creates resources in AWS.

```
eval "$(aws configure export-credentials --profile $PROFILE --format env)"
tf apply $ACCOUNT.tfplan
```

## 6. Upload the raw files

Raw files cannot all be fetched again, so they come from the local `data/` folder or from the old bucket.

If this machine has no `data/raw`, copy them from the old bucket first. Do not copy over an existing folder.

```
export OLD_ACCOUNT=<old_account_id> OLD_PROFILE=<old_profile>
eval "$(aws configure export-credentials --profile $OLD_PROFILE --format env)"
test ! -e data/raw && aws s3 sync s3://vulnlake-$OLD_ACCOUNT/raw/ data/raw/
```

Then upload. This also fetches new KEV versions, and uploads every raw file that is not in the new bucket yet:

```
eval "$(aws configure export-credentials --profile $PROFILE --format env)"
uv run vulnlake --lake aws extract kev
```

If the credentials expire, load them again and rerun the command. Uploaded files are skipped.

## 7. Load

The warehouse is rebuilt from the raw files and never copied: Iceberg metadata holds absolute S3 paths. A first load needs about 5 GB of memory.

```
eval "$(aws configure export-credentials --profile $PROFILE --format env)"
uv run vulnlake --lake aws load
```

## 8. Build

```
eval "$(aws configure export-credentials --profile $PROFILE --format env)"
uv run vulnlake --lake aws build
```

## 9. Compare

`compare` reads the local lake. If raw files are newer than the local tables, as after step 6, update them first:

```
uv run vulnlake load
uv run vulnlake build
```

```
eval "$(aws configure export-credentials --profile $PROFILE --format env)"
uv run vulnlake compare
```

Continue only when it prints `compare: the lakes are the same`.

## 10. Switch GitHub

Needs `github_subject`. From here on, GitHub Actions writes to the new account.

```
gh variable set AWS_ROLE_ARN --body "$(tf output -raw pipeline_role_arn)"
gh variable set VULNLAKE_BUCKET --body "$(tf output -raw bucket)"
```

## 11. Retire the old account

A separate decision, made by hand, once the new account has proven itself. **This permanently deletes the old bucket, with every raw file in it, and the old warehouse.** First check that the raw files are in the new bucket and in `data/raw`.

The old account needs its state and `infra/accounts/<old_account_id>.tfvars`. Read the plan before running anything after it.

```
export OLD_ACCOUNT=<old_account_id> OLD_PROFILE=<old_profile>
eval "$(aws configure export-credentials --profile $OLD_PROFILE --format env)"
tf workspace select $OLD_ACCOUNT
tf plan -destroy -var-file=accounts/$OLD_ACCOUNT.tfvars
```

The plan includes the OIDC provider if this state created it. Other roles in that account may use it too.

Terraform cannot delete a bucket or a workgroup that still has content, so empty them first:

The first command deletes every version of every object. There is no undo. `<old_region>` is the old account's region.

```
uv run python -c 'import boto3, os; boto3.Session().resource("s3").Bucket("vulnlake-" + os.environ["OLD_ACCOUNT"]).object_versions.delete()'
aws athena delete-work-group --work-group vulnlake --recursive-delete-option --region <old_region>

eval "$(aws configure export-credentials --profile $OLD_PROFILE --format env)"
tf destroy -var-file=accounts/$OLD_ACCOUNT.tfvars
tf workspace select $ACCOUNT
tf workspace delete $OLD_ACCOUNT
```

`tf destroy` asks you to type `yes`.

## Tests

They use a mock AWS and need no credentials.

```
docker run --rm -v "$PWD/infra:/infra" -w /infra hashicorp/terraform:1.17.3 init -backend=false -lockfile=readonly
docker run --rm -e TF_WORKSPACE=default -v "$PWD/infra:/infra" -w /infra hashicorp/terraform:1.17.3 test
```

`TF_WORKSPACE=default` is needed once an account workspace is selected, because tests stand in for the workspace only in `default`.
