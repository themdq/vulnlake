locals {
  databases = toset(["ops", "bronze", "silver", "gold"]) # the same names as in DuckDB
}

resource "aws_glue_catalog_database" "lake" {
  for_each     = local.databases
  name         = each.key
  location_uri = "s3://${aws_s3_bucket.lake.id}/warehouse/${each.key}"
}

resource "aws_athena_workgroup" "lake" {
  name = "vulnlake"
  configuration {
    enforce_workgroup_configuration    = true
    publish_cloudwatch_metrics_enabled = false
    # A query that would scan more than 10 GB (about $0.05) is stopped.
    bytes_scanned_cutoff_per_query = 10 * 1000 * 1000 * 1000
    result_configuration {
      output_location       = "s3://${aws_s3_bucket.lake.id}/athena-results/"
      expected_bucket_owner = var.account_id
    }
  }
}
