# SentinelCI Production AWS Terraform Modules

This directory contains production AWS Infrastructure as Code (distinct from the credential-free `terraform/` portfolio simulation).

## Provisioned Resources
- Isolated VPC with private application and database subnets (no public DB exposure)
- KMS customer-managed key with annual automatic key rotation (`enable_key_rotation = true`)
- Private, versioned, SSE-KMS encrypted S3 bucket for artifacts, logs, and SBOMs with public access blocked and lifecycle expiration
- Multi-AZ encrypted RDS PostgreSQL 16 with managed master credentials and automated PITR backups
- KMS-encrypted SNS topic and SQS queue with Dead-Letter Queue (`maxReceiveCount = 3`)
- Least-privilege IAM policy scoped exclusively to this environment's bucket, KMS key, and queues

## Usage

### Staging
```bash
cd infra/terraform
terraform init -backend-config=environments/staging.backend.hcl
terraform plan -var-file=environments/staging.tfvars
terraform apply -var-file=environments/staging.tfvars
```

### Production
```bash
cd infra/terraform
terraform init -reconfigure -backend-config=environments/production.backend.hcl
terraform plan -var-file=environments/production.tfvars
terraform apply -var-file=environments/production.tfvars
```
