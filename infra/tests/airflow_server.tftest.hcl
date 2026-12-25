# Applies to a mock AWS, to see what a later plan does to a running server. A separate file,
# because the mock of plan.tftest.hcl gives new values on every plan and cannot be applied.
mock_provider "aws" {
  mock_resource "aws_s3_bucket" {
    defaults = {
      id  = "vulnlake-123456789012"
      arn = "arn:aws:s3:::vulnlake-123456789012"
    }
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

variables {
  account_id      = "123456789012"
  alert_email     = "alerts@example.com"
  test_workspace  = "123456789012"
  airflow_enabled = true
  airflow_commit  = "0123456789abcdef0123456789abcdef01234567"
}

run "airflow_is_running" {}

run "a_newer_image_keeps_the_server" {
  override_data {
    target = data.aws_ssm_parameter.ubuntu
    values = { insecure_value = "ami-22222222222222222" }
  }
  assert {
    condition = (
      aws_instance.airflow[0].id == run.airflow_is_running.airflow_instance_id
      && aws_instance.airflow[0].ami == "ami-11111111111111111"
    )
    error_message = "A newer image must not touch a running server."
  }
}

run "another_architecture_replaces_the_server" {
  variables {
    airflow_instance_type = "m7i-flex.large"
  }
  override_data {
    target = data.aws_ec2_instance_type.airflow
    values = { supported_architectures = ["x86_64"] }
  }
  override_data {
    target = data.aws_ssm_parameter.ubuntu
    values = { insecure_value = "ami-33333333333333333" }
  }
  assert {
    condition     = strcontains(data.aws_ssm_parameter.ubuntu[0].name, "/24.04/stable/current/amd64/")
    error_message = "An Intel instance type gets the amd64 image."
  }
  assert {
    condition = (
      aws_instance.airflow[0].id != run.airflow_is_running.airflow_instance_id
      && aws_instance.airflow[0].ami == "ami-33333333333333333"
    )
    error_message = "An Arm disk does not start on an Intel server, so it is replaced."
  }
}
