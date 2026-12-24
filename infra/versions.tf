terraform {
  required_version = "~> 1.17"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
  }
  # State stays on the owner's machine: one person applies, by hand. It holds no secrets,
  # but it is git-ignored because it names the account and the alert address.
}

provider "aws" {
  region              = var.region
  allowed_account_ids = [var.account_id] # stops an apply to the wrong account
  default_tags {
    tags = { project = "vulnlake" }
  }
}
