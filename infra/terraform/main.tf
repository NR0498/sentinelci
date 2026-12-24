data "aws_availability_zones" "available" {
  state = "available"
}

locals {
  name_prefix = "sentinelci-${var.environment}"
  azs         = slice(data.aws_availability_zones.available.names, 0, 2)
}

# --- KMS Customer-Managed Key (with automatic annual rotation) ---

resource "aws_kms_key" "platform" {
  description             = "SentinelCI ${var.environment} encryption key for S3, RDS, SQS, and secrets"
  deletion_window_in_days = 30
  enable_key_rotation     = true
}

resource "aws_kms_alias" "platform" {
  name          = "alias/${local.name_prefix}-platform"
  target_key_id = aws_kms_key.platform.key_id
}

# --- Isolated Network Topology (Private DB & Worker Subnets) ---

resource "aws_vpc" "main" {
  cidr_block           = var.vpc_cidr
  enable_dns_hostnames = true
  enable_dns_support   = true
  tags                 = { Name = "${local.name_prefix}-vpc" }
}

resource "aws_subnet" "private_app" {
  count             = 2
  vpc_id            = aws_vpc.main.id
  cidr_block        = cidrsubnet(var.vpc_cidr, 4, count.index)
  availability_zone = local.azs[count.index]
  tags              = { Name = "${local.name_prefix}-private-app-${count.index}" }
}

resource "aws_subnet" "private_db" {
  count             = 2
  vpc_id            = aws_vpc.main.id
  cidr_block        = cidrsubnet(var.vpc_cidr, 4, count.index + 4)
  availability_zone = local.azs[count.index]
  tags              = { Name = "${local.name_prefix}-private-db-${count.index}" }
}

resource "aws_security_group" "api" {
  name        = "${local.name_prefix}-api-sg"
  description = "Control-plane API security group"
  vpc_id      = aws_vpc.main.id
}

resource "aws_security_group" "postgres" {
  name        = "${local.name_prefix}-postgres-sg"
  description = "Allow PostgreSQL strictly from API control plane"
  vpc_id      = aws_vpc.main.id

  ingress {
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.api.id]
  }
}

# --- Encrypted Private S3 Bucket for Evidence, Logs & SBOMs ---

resource "aws_s3_bucket" "artifacts" {
  bucket = "${local.name_prefix}-artifacts"
}

resource "aws_s3_bucket_public_access_block" "artifacts" {
  bucket                  = aws_s3_bucket.artifacts.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.platform.arn
      sse_algorithm     = "aws:kms"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  rule {
    id     = "expire-old-evidence"
    status = "Enabled"
    expiration {
      days = var.artifact_retention_days
    }
  }
}

# --- Multi-AZ Encrypted RDS PostgreSQL 16 with Automated PITR Backups ---

resource "aws_db_subnet_group" "postgres" {
  name       = "${local.name_prefix}-db-subnets"
  subnet_ids = aws_subnet.private_db[*].id
}

resource "aws_db_instance" "postgres" {
  identifier                  = "${local.name_prefix}-pg"
  engine                      = "postgres"
  engine_version              = "16.4"
  instance_class              = var.db_instance_class
  allocated_storage           = 50
  max_allocated_storage       = 250
  storage_type                = "gp3"
  storage_encrypted           = true
  kms_key_id                  = aws_kms_key.platform.arn
  db_name                     = "sentinelci"
  username                    = var.db_master_username
  manage_master_user_password = true
  multi_az                    = var.environment == "production"
  publicly_accessible         = false
  db_subnet_group_name        = aws_db_subnet_group.postgres.name
  vpc_security_group_ids      = [aws_security_group.postgres.id]
  backup_retention_period     = var.environment == "production" ? 14 : 3
  deletion_protection         = var.environment == "production"
  skip_final_snapshot         = var.environment != "production"
}

# --- Encrypted SNS/SQS Event Pipeline with Dead-Letter Queue ---

resource "aws_sns_topic" "events" {
  name              = "${local.name_prefix}-notifications"
  kms_master_key_id = aws_kms_key.platform.id
}

resource "aws_sqs_queue" "events_dlq" {
  name                      = "${local.name_prefix}-events-dlq"
  kms_master_key_id         = aws_kms_key.platform.id
  message_retention_seconds = 1209600
}

resource "aws_sqs_queue" "events" {
  name                       = "${local.name_prefix}-events"
  kms_master_key_id          = aws_kms_key.platform.id
  visibility_timeout_seconds = 30
  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.events_dlq.arn
    maxReceiveCount     = 3
  })
}

# --- Least-Privilege IAM Policy for SentinelCI API Control Plane ---

data "aws_iam_policy_document" "api_least_privilege" {
  statement {
    sid = "ArtifactBucketAccess"
    actions = [
      "s3:GetObject",
      "s3:PutObject",
      "s3:HeadObject",
      "s3:ListBucket"
    ]
    resources = [
      aws_s3_bucket.artifacts.arn,
      "${aws_s3_bucket.artifacts.arn}/*"
    ]
  }

  statement {
    sid       = "KmsEnvelopeCrypto"
    actions   = ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey"]
    resources = [aws_kms_key.platform.arn]
  }

  statement {
    sid       = "EventPublishConsume"
    actions   = ["sns:Publish", "sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:SendMessage"]
    resources = [aws_sns_topic.events.arn, aws_sqs_queue.events.arn, aws_sqs_queue.events_dlq.arn]
  }
}

resource "aws_iam_policy" "api_least_privilege" {
  name   = "${local.name_prefix}-api-policy"
  policy = data.aws_iam_policy_document.api_least_privilege.json
}
