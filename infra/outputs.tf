output "bucket" {
  value = aws_s3_bucket.lake.id
}

output "pipeline_role_arn" {
  value = one(aws_iam_role.pipeline[*].arn)
}

output "airflow_instance_id" {
  value = one(aws_instance.airflow[*].id)
}
