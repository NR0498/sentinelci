bucket         = "sentinelci-tfstate-staging"
key            = "staging/terraform.tfstate"
region         = "us-east-1"
dynamodb_table = "sentinelci-terraform-locks-staging"
encrypt        = true
