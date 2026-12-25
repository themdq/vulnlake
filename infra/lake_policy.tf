# What a daily run may do. The GitHub role and the Airflow server both get exactly this.
locals {
  glue = "arn:aws:glue:${var.region}:${var.account_id}"

  # The Glue and Athena actions were recorded from real runs, except two that dbt-athena calls
  # only at times: DeleteTableVersion for old view versions, StopQueryExecution on a cancel.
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
