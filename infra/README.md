# AWS setup

Builds the AWS side of the project in an account: one S3 bucket, four Glue databases, an Athena workgroup, a budget alert and, once there is a GitHub repository, a role for GitHub Actions. It can also build a server that runs Airflow, which is off by default. A new account needs only a new variables file and the commands below. No tracked file changes.

Run every command from the repository root, in one zsh or bash shell, in this order. A new shell loses `tf`, `creds`, `ACCOUNT`, `PROFILE`, `AWS_REGION` and `VULNLAKE_BUCKET`, so repeat step 1 first, and the `export` lines of the step you are in.

## Before you start

- You need [uv](https://docs.astral.sh/uv/), the AWS CLI, Docker and, for the last steps, the GitHub CLI. Run `uv sync`.
- `aws login` needs AWS CLI 2.32.0 or later. Check with `aws --version`. An IAM user or role also needs the `SignInLocalDevelopmentAccess` managed policy.
- Check the account's plan. An account on the AWS Free plan closes when the plan ends unless it is upgraded. See [Choosing a plan](https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/free-tier-plans.html).
- Each account has its own Terraform workspace, named after its ID, so it has its own state. The old account stays untouched while you set up the new one.
- The state is in `infra/terraform.tfstate.d/` on this machine only, and is not in git. Back it up. Without it, every resource has to be imported again.

## 1. Sign in

Replace each `<...>`. The account ID has 12 digits, the profile is an AWS CLI profile for that account, and the region is the one the account is, or will be, set up in.

```
export ACCOUNT=<account_id>
export PROFILE=<profile>
export AWS_REGION=<region>
export VULNLAKE_BUCKET=vulnlake-$ACCOUNT

aws login --profile $PROFILE
```

Use the profile of an IAM user or role rather than the root login when possible.

Temporary credentials from `aws login` last about 15 minutes. `creds <profile> <account_id>` loads new ones and fails, leaving none loaded, unless they belong to that account. Every command below that needs AWS starts with it, joined by `&&`. Keep them joined: without credentials, `aws` and `uv` fall back to your default profile.

```
creds() {
  unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_CREDENTIAL_EXPIRATION
  local exported found
  exported=$(aws configure export-credentials --profile "$1" --format env) &&
    eval "$exported" &&
    [ -n "$AWS_ACCESS_KEY_ID" ] &&
    found=$(aws sts get-caller-identity --query Account --output text) &&
    [ "$found" = "$2" ] &&
    return 0
  unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_CREDENTIAL_EXPIRATION
  echo "creds: no credentials for account $2 from profile $1 (got: ${found:-none})" >&2
  return 1
}
```

Terraform is not installed. It runs in a container, with the version that `.github/workflows/ci.yml` uses. The credentials are passed by name, so no value appears in the command:

```
tf() {
  docker run --rm -i -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
    -v "$PWD/infra:/infra" -w /infra hashicorp/terraform:1.17.3 "$@"
}
```

Then check the sign-in:

```
creds $PROFILE $ACCOUNT && echo "signed in to $ACCOUNT"
```

## An account set up before workspaces

Do this once, before anything else, if an account was applied in the `default` workspace: its state is in `infra/terraform.tfstate`. Step 11 needs its own workspace, and `default` refuses to plan. Run step 1 with that account's values, then:

```
mkdir -p infra/accounts &&
  cp -p infra/terraform.tfstate <backup_folder_outside_the_repository>/ &&
  tf init -lockfile=readonly &&
  tf workspace new -state=terraform.tfstate $ACCOUNT &&
  mv -n infra/terraform.tfvars infra/accounts/$ACCOUNT.tfvars &&
  tf state list
```

If it stops before the workspace exists, fix the cause and paste it again. If it stops later, run the `mv` line only if `infra/terraform.tfvars` still exists, and then `tf state list`.

`tf state list` must show every resource of that account. Then check that nothing would change. The old copy of the state is set aside only if the plan is empty:

```
creds $PROFILE $ACCOUNT &&
  tf plan -var-file=accounts/$ACCOUNT.tfvars -detailed-exitcode &&
  mv -n infra/terraform.tfstate infra/terraform.tfstate.pre-workspaces
```

If the plan shows changes, do not apply it. To go back: `tf workspace select default`, then `tf workspace delete -force $ACCOUNT`, which removes only the copy of the state, and move the variables file back to `infra/terraform.tfvars`.

Afterwards, run step 1 again with the new account's values.

## 2. Write the variables file

```
mkdir -p infra/accounts
cp infra/example.tfvars infra/accounts/$ACCOUNT.tfvars
```

Edit the copy. It is git-ignored, like the state. `region` in it must equal the `AWS_REGION` of step 1. The default is `us-east-1`.

There must be no `infra/terraform.tfvars`. Terraform loads that file in every workspace, so a second account would silently get the first account's values.

**GitHub.** Set `github_subject` to create the role. This prints the value:

```
gh api repos/<owner>/<repo> --jq '"repo:\(.owner.login)@\(.owner.id)/\(.name)@\(.id):ref:refs/heads/main"'
```

**OIDC provider.** An account can have only one provider for GitHub. Look for it:

```
creds $PROFILE $ACCOUNT && aws iam list-open-id-connect-providers --profile $PROFILE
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
creds $PROFILE $ACCOUNT &&
  tf plan -var-file=accounts/$ACCOUNT.tfvars -out=$ACCOUNT.tfplan
```

Read the plan. In an empty account it only adds: 14 resources with `github_subject`, 13 with an existing OIDC provider, 11 without `github_subject`. The Airflow server adds 7 more.

## 5. Apply

This creates resources in AWS.

```
creds $PROFILE $ACCOUNT &&
  tf apply $ACCOUNT.tfplan
```

## 6. Upload the raw files

Raw files cannot all be fetched again, so they come from the local `data/` folder and from the old bucket. Hosted runs write files that only the old bucket has.

First stop everything that writes to the old bucket, and wait for running jobs to finish: disable the GitHub workflow (`gh workflow disable daily.yml`), and pause the DAG on the Airflow server, if there is one.

Then, whenever the old bucket is reachable, merge it into `data/raw`, even if this machine already has one. `pull` downloads only files that are missing and checks each against its recorded hash, so nothing in `data/raw` is overwritten. If it is interrupted, or the credentials expire, run it again.

```
export OLD_ACCOUNT=<old_account_id> OLD_PROFILE=<old_profile> OLD_REGION=<old_region>
aws login --profile $OLD_PROFILE
```

```
creds $OLD_PROFILE $OLD_ACCOUNT &&
  VULNLAKE_BUCKET=vulnlake-$OLD_ACCOUNT AWS_REGION=$OLD_REGION uv run vulnlake --lake aws pull &&
  echo merged
```

Continue only when it prints `merged`. Then upload. This also fetches new KEV versions, and uploads every raw file that is not in the new bucket yet:

```
creds $PROFILE $ACCOUNT &&
  uv run vulnlake --lake aws extract kev
```

If the credentials expire, rerun the command. Uploaded files are skipped.

## 7. Load

The warehouse is rebuilt from the raw files and never copied: Iceberg metadata holds absolute S3 paths. A first load of the local lake fit in a 2.5 GB container on 2026-12-25.

```
creds $PROFILE $ACCOUNT &&
  uv run vulnlake --lake aws load
```

## 8. Build

```
creds $PROFILE $ACCOUNT &&
  uv run vulnlake --lake aws build
```

## 9. Compare

`compare` reads the local lake. If raw files are newer than the local tables, as after step 6, update them first:

```
uv run vulnlake load
uv run vulnlake build
```

```
creds $PROFILE $ACCOUNT &&
  uv run vulnlake compare
```

Continue only when it prints `compare: the lakes are the same`.

## 10. Switch GitHub

Needs `github_subject`. From here on, GitHub Actions writes to the new account. Nothing is set unless the role and the bucket are those of the new account. The workflow uses `us-east-1` if `AWS_REGION` is not set.

```
role=$(tf output -raw pipeline_role_arn) &&
  bucket=$(tf output -raw bucket) &&
  [[ $role == arn:aws:iam::${ACCOUNT}:role/* ]] &&
  [[ $bucket == vulnlake-$ACCOUNT ]] &&
  gh variable set AWS_ROLE_ARN --body "$role" &&
  gh variable set VULNLAKE_BUCKET --body "$bucket" &&
  gh variable set AWS_REGION --body "$AWS_REGION" &&
  echo switched
```

If it does not print `switched`, stop and check `tf workspace show` and `tf output`. After it does, enable the workflow that step 6 disabled: `gh workflow enable daily.yml`. Leave it disabled if the Airflow server will do the daily run. Start a run with `gh workflow run daily.yml`: it has no schedule yet.

## 11. Retire the old account

A separate decision, made by hand, once the new account has proven itself. **This permanently deletes the old bucket, with every raw file in it, and the old warehouse.** Also check that `data/raw` holds the raw files.

The old account needs its own workspace and `infra/accounts/<old_account_id>.tfvars`. Run step 1 with the new account's values, then set the old ones and define these helpers:

```
export OLD_ACCOUNT=<old_account_id> OLD_PROFILE=<old_profile> OLD_REGION=<old_region>
aws login --profile $OLD_PROFILE

old_is_old() {
  [ -n "$OLD_ACCOUNT" ] && [ -n "$ACCOUNT" ] && [ "$OLD_ACCOUNT" != "$ACCOUNT" ] && return 0
  echo "stop: set ACCOUNT and OLD_ACCOUNT to two different accounts" >&2
  return 1
}

raw_list() {
  creds "$1" "$2" &&
    aws s3api list-objects-v2 --bucket "vulnlake-$2" --prefix raw/ \
      --query 'Contents[].[Key,Size]' --output text
}

raw_check() {
  old_is_old || return 1
  local dir missing
  dir=$(mktemp -d) || return 1
  raw_list "$OLD_PROFILE" "$OLD_ACCOUNT" > "$dir/old" ||
    { echo "stop: could not list the old bucket" >&2; return 1; }
  raw_list "$PROFILE" "$ACCOUNT" > "$dir/new" ||
    { echo "stop: could not list the new bucket" >&2; return 1; }
  grep -q '^raw/' "$dir/old" || { echo "stop: the old listing is empty" >&2; return 1; }
  grep -q '^raw/' "$dir/new" || { echo "stop: the new listing is empty" >&2; return 1; }
  LC_ALL=C sort "$dir/old" > "$dir/old.sorted" && LC_ALL=C sort "$dir/new" > "$dir/new.sorted" &&
    missing=$(LC_ALL=C comm -23 "$dir/old.sorted" "$dir/new.sorted") || return 1
  if [ -n "$missing" ]; then
    echo "$missing" | head -20
    echo "stop: these old raw files are missing or differ in size in the new bucket (first 20)" >&2
    return 1
  fi
  echo "raw_check: every old raw file is in the new bucket, with the same size"
}

empty_old_bucket() {
  uv run python -c '
import os, sys, boto3
bucket = boto3.Session().resource("s3").Bucket("vulnlake-" + os.environ["OLD_ACCOUNT"])
errors = [error for page in bucket.object_versions.delete() for error in page.get("Errors", [])]
if errors:
    print(*errors[:20], sep="\n")
    sys.exit(f"{len(errors)} object versions were not deleted")
'
}
```

Check the raw files, and read the destroy plan:

```
raw_check &&
  tf workspace select $OLD_ACCOUNT &&
  creds $OLD_PROFILE $OLD_ACCOUNT &&
  tf plan -destroy -var-file=accounts/$OLD_ACCOUNT.tfvars
```

The plan includes the OIDC provider if this state created it. Other roles in that account may use it too.

**The next command cannot be undone.** It deletes every version of every object in the old bucket, then the workgroup with its query history, then everything Terraform created there. Terraform cannot delete a bucket or a workgroup that still has content, which is why they are emptied first. It checks the raw files again, and stops at the first failure.

```
old_is_old &&
  raw_check &&
  tf workspace select $OLD_ACCOUNT &&
  creds $OLD_PROFILE $OLD_ACCOUNT &&
  empty_old_bucket &&
  aws athena delete-work-group --work-group vulnlake --recursive-delete-option \
    --profile $OLD_PROFILE --region $OLD_REGION &&
  creds $OLD_PROFILE $OLD_ACCOUNT &&
  tf destroy -var-file=accounts/$OLD_ACCOUNT.tfvars &&
  tf workspace select $ACCOUNT &&
  tf workspace delete $OLD_ACCOUNT
```

`tf destroy` asks you to type `yes`. If the chain stops after the bucket was emptied, fix the cause and run it again without the `raw_check &&` line, which now finds nothing to compare. If the bucket itself is already gone, leave out `empty_old_bucket &&` too, and if the workgroup is already gone, the `aws athena` lines.

## The Airflow server

Optional. It runs the DAG in `airflow/` every day at 15:30 UTC, in place of the GitHub workflow.

**Only one of the two may be in use.** The lake allows one writer at a time, and neither knows about the other. The same goes for `uv run vulnlake --lake aws` on your machine: do not write while either of them runs. If two writers overlap anyway, one of them fails, and its next run loads what is missing. After such a command, the local lake may lack raw files: `uv run vulnlake --lake aws pull` downloads them.

It costs, in us-east-1 in December 2026:

| Type | Per hour | Per 730-hour month |
|---|---|---|
| `t4g.medium` (4 GB, the default) | $0.0336 | about $25 |
| `m7i-flex.large` (8 GB) | $0.09576 | about $70 |

The disk and the public IPv4 address add about $6 a month. That is over the $5 budget, so expect its alert or raise `monthly_budget_usd`. An account on the Free plan may refuse `t4g.medium`. Then use `m7i-flex.large`.

### From GitHub to Airflow

Do steps 6 to 8 first, so that the server only has to catch up: a full first load on it has not been tried. The server starts its first run as soon as it is up, so stop the other writer before:

```
gh workflow disable daily.yml
gh run list --workflow daily.yml --limit 5
```

Continue only when no run is queued or in progress. Then set these in `infra/accounts/$ACCOUNT.tfvars`. The commit must be pushed, because the server clones it from GitHub. `git rev-parse origin/main` prints it.

```
airflow_enabled = true
airflow_commit  = "<full_commit_hash>"
```

Run steps 4 and 5. The first boot takes some minutes. To follow it, open a shell as shown below and run `cloud-init status --wait`.

A new `airflow_commit` replaces the server, so do that only when no run is in progress. The run history and the logs on it are lost. The lake is not affected.

### From Airflow to GitHub

Pause the DAG in the UI and wait until no run is in progress. Then set `airflow_enabled = false` and run steps 4 and 5. The plan destroys the 7 resources of the server and nothing else. After the apply:

```
gh workflow enable daily.yml
```

### Reach it

Nothing can connect to the server from outside. **Do not open inbound rules on its security group.** Airflow's log server listens on every address, port 8793, and only the security group blocks it. Access is through SSM Session Manager, which needs the [Session Manager plugin](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-install-plugin.html). For a shell:

```
server=$(tf output -raw airflow_instance_id) &&
  creds $PROFILE $ACCOUNT &&
  aws ssm start-session --region $AWS_REGION --target $server
```

For the UI, keep this running and open http://localhost:8080:

```
server=$(tf output -raw airflow_instance_id) &&
  creds $PROFILE $ACCOUNT &&
  aws ssm start-session --region $AWS_REGION --target $server \
    --document-name AWS-StartPortForwardingSession \
    --parameters '{"portNumber":["8080"],"localPortNumber":["8080"]}'
```

The user is `admin`. The password was made on the server. Read it in the shell:

```
sudo cat /etc/vulnlake/ui-passwords.json
```

### Logs

Task logs are in the UI, and are deleted after 30 days. In the shell:

```
sudo less /var/log/cloud-init-output.log         # the first boot
systemctl status 'airflow@*'                     # the scheduler, DAG processor and API server
sudo journalctl -u airflow@scheduler --since today
```

If the first boot failed, for example because a download did, run it again. That is safe:

```
sudo bash /var/lib/cloud/instance/scripts/part-001
```

## Tests

They use a mock AWS and need no credentials.

```
docker run --rm -v "$PWD/infra:/infra" -w /infra hashicorp/terraform:1.17.3 init -backend=false -lockfile=readonly
docker run --rm -e TF_WORKSPACE=default -v "$PWD/infra:/infra" -w /infra hashicorp/terraform:1.17.3 test
```

`TF_WORKSPACE=default` is needed once an account workspace is selected, because tests stand in for the workspace only in `default`.
