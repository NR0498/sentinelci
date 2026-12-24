bucket         = "sentinelci-tfstate-production"
key            = "production/terraform.tfstate"
region         = "us-east-1"
dynamodb_table = "sentinelci-terraform-locks-production"
encrypt        = true
