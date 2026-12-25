# 12. AWS layout and access

Status: accepted, 2026-12-24. Applied to one account.

**Context.** Milestone 4 puts the lake on AWS for under $5 a month, in a separate empty account. GitHub Actions needs access without a stored key.

**Decision.**
- One private S3 bucket, four Glue databases with the same names as in DuckDB, and one Athena workgroup that stops any query over 10 GB (about $0.05).
- GitHub Actions gets short-lived credentials through OIDC, only for the `main` branch of one repository.
- The pipeline's role cannot delete raw files.
- Terraform is applied by hand, with local state and one workspace per account, so the setup can move to another account. CI only tests it against a mock.

**Why.** Raw files are the only thing that cannot be rebuilt. OSV matches in particular have no public history. Letting CI apply Terraform would give it rights to change its own permissions.

**The GitHub subject needs IDs.** Repositories created after 2026-07-15 identify themselves as `repo:OWNER@OWNER_ID/REPO@REPO_ID:...`. The older format in most examples would be refused, so the variable accepts only the new one. The role is not created until the repository exists.

**Trade-offs.** Local state means one person can apply, and losing it means importing the resources again. The role can still overwrite a raw object; bucket versions keep the old one for 7 days. The budget is an alert, not a hard stop.
