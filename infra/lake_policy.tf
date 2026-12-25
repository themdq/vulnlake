# What a daily run may do. The GitHub role and the Airflow server both get exactly this.
locals {
  glue = "arn:aws:glue:${var.region}:${var.account_id}"

  # The Glue and Athena actions were recorded from real runs, except two that dbt-athena calls
  # only at times: DeleteTableVersion for old view versions, StopQueryExecution on a cancel.
  # The S3 calls of Athena and PyArrow could not be observed. A multipart upload, and its abort
  # by whoever started it, needs only s3:PutObject.
  lake_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ListBucket"
        Effect   = "Allow"
        Action   = ["s3:ListBucket", "s3:GetBucketLocation"]
        Resource = aws_s3_bucket.lake.arn
      },
      {
        Sid      = "ReadAndWriteObjects"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject"]
        Resource = "${aws_s3_bucket.lake.arn}/*"
      },
      {
        # Raw files are left out: the pipeline can never delete one.
        Sid    = "DeleteTableFiles"
        Effect = "Allow"
        Action = "s3:DeleteObject"
        Resource = [
          "${aws_s3_bucket.lake.arn}/warehouse/*",
          "${aws_s3_bucket.lake.arn}/athena-results/*",
        ]
      },
      {
        Sid    = "Catalog"
        Effect = "Allow"
        Action = [
          "glue:GetDatabase", "glue:GetDatabases", "glue:GetTable", "glue:GetTables",
          "glue:BatchGetTable", "glue:GetTableVersions", "glue:CreateTable", "glue:UpdateTable",
          "glue:DeleteTable", "glue:DeleteTableVersion",
        ]
        Resource = concat(
          ["${local.glue}:catalog"],
          [for name in local.databases : "${local.glue}:database/${name}"],
          [for name in local.databases : "${local.glue}:table/${name}/*"],
        )
      },
      {
        # Athena looks up "default" at the first DDL statement in an account, and has Glue create
        # it if it is missing. CreateDatabase is left out on purpose: in a new account the first
        # build runs with the admin login (README step 8), which creates it.
        Sid      = "DefaultDatabase"
        Effect   = "Allow"
        Action   = "glue:GetDatabase"
        Resource = ["${local.glue}:catalog", "${local.glue}:database/default"]
      },
      {
        Sid    = "Query"
        Effect = "Allow"
        Action = [
          "athena:StartQueryExecution", "athena:StopQueryExecution", "athena:GetQueryExecution",
          "athena:GetQueryResults", "athena:GetWorkGroup",
        ]
        Resource = aws_athena_workgroup.lake.arn
      },
    ]
  })
}
