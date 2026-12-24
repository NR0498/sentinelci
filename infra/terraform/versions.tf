terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.70"
    }
  }

  # Configure remote encrypted state via -backend-config at init time.
  backend "s3" {
    encrypt        = true
    dynamodb_table = "sentinelci-terraform-locks"
  }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = "sentinelci"
      Environment = var.environment
      ManagedBy   = "terraform"
    }
  }
}
