# An optional server that runs the daily DAG. It exists only while airflow_enabled is true.
locals {
  airflow_count = var.airflow_enabled ? 1 : 0
  airflow_architecture = (
    var.airflow_enabled
    ? contains(data.aws_ec2_instance_type.airflow[0].supported_architectures, "arm64") ? "arm64" : "amd64"
    : null
  )
}

data "aws_ec2_instance_type" "airflow" {
  count         = local.airflow_count
  instance_type = var.airflow_instance_type
}

data "aws_ssm_parameter" "ubuntu" {
  count = local.airflow_count
  name  = "/aws/service/canonical/ubuntu/server/24.04/stable/current/${local.airflow_architecture}/hvm/ebs-gp3/ami-id"
}

# The default VPC, and a public IP for outbound traffic only: a NAT gateway would cost more
# than the server. Nothing can connect to that IP, because no inbound traffic is allowed.
data "aws_vpc" "default" {
  count   = local.airflow_count
  default = true
}

# Not every availability zone offers every instance type.
data "aws_ec2_instance_type_offerings" "airflow" {
  count         = local.airflow_count
  location_type = "availability-zone"
  filter {
    name   = "instance-type"
    values = [var.airflow_instance_type]
  }
}

data "aws_subnets" "airflow" {
  count = local.airflow_count
  filter {
    name   = "vpc-id"
    values = [data.aws_vpc.default[0].id]
  }
  filter {
    name   = "map-public-ip-on-launch"
    values = ["true"]
  }
  filter {
    name   = "availability-zone"
    values = data.aws_ec2_instance_type_offerings.airflow[0].locations
  }
}

resource "aws_security_group" "airflow" {
  count       = local.airflow_count
  name        = "vulnlake-airflow"
  description = "No inbound traffic. Access is through SSM Session Manager."
  vpc_id      = data.aws_vpc.default[0].id
  ingress     = [] # written out, so that a rule added by hand is removed again
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_iam_role" "airflow" {
  count = local.airflow_count
  name  = "vulnlake-airflow"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "ec2.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy" "airflow" {
  count  = local.airflow_count
  name   = "lake"
  role   = aws_iam_role.airflow[0].id
  policy = local.lake_policy
}

resource "aws_iam_role_policy_attachment" "airflow_ssm" {
  count      = local.airflow_count
  role       = aws_iam_role.airflow[0].name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "airflow" {
  count = local.airflow_count
  name  = "vulnlake-airflow"
  role  = aws_iam_role.airflow[0].name
}

resource "terraform_data" "airflow_architecture" {
  count = local.airflow_count
  input = local.airflow_architecture
}

resource "aws_instance" "airflow" {
  count                  = local.airflow_count
  ami                    = data.aws_ssm_parameter.ubuntu[0].insecure_value
  instance_type          = var.airflow_instance_type
  iam_instance_profile   = aws_iam_instance_profile.airflow[0].name
  subnet_id              = sort(data.aws_subnets.airflow[0].ids)[0]
  vpc_security_group_ids = [aws_security_group.airflow[0].id]

  # Anyone who can read the instance can read this, so it holds no secret.
  user_data = join("\n", [
    "#!/bin/bash",
    "export COMMIT=${var.airflow_commit}",
    "export BUCKET=${aws_s3_bucket.lake.id}",
    "export REGION=${var.region}",
    file("${path.module}/airflow/user_data.sh"),
  ])
  # It runs on the first boot only, so a new commit needs a new server. The lake is not on it.
  user_data_replace_on_change = true

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_type = "gp3"
    volume_size = 30
    encrypted   = true
  }

  tags = { Name = "vulnlake-airflow" }

  lifecycle {
    # A newer image or another subnet must not replace a running server.
    ignore_changes = [ami, subnet_id]
    # The disk of an Arm server does not start on an Intel one.
    replace_triggered_by = [terraform_data.airflow_architecture]
  }

  # The first boot already needs the lake and Session Manager.
  depends_on = [aws_iam_role_policy.airflow, aws_iam_role_policy_attachment.airflow_ssm]
}
