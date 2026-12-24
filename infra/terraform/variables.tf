variable "aws_region" {
  description = "Target AWS region for SentinelCI infrastructure."
  type        = string
  default     = "us-east-1"
}

variable "environment" {
  description = "Deployment environment (staging or production)."
  type        = string

  validation {
    condition     = contains(["staging", "production"], var.environment)
    error_message = "Environment must be either 'staging' or 'production'."
  }
}

variable "vpc_cidr" {
  description = "Primary CIDR block for SentinelCI VPC."
  type        = string
  default     = "10.40.0.0/16"
}

variable "db_instance_class" {
  description = "RDS PostgreSQL instance class."
  type        = string
  default     = "db.t4g.medium"
}

variable "db_master_username" {
  description = "Master username for RDS PostgreSQL."
  type        = string
  default     = "sentinelci_admin"
}

variable "artifact_retention_days" {
  description = "Lifecycle expiration for archived CI evidence objects."
  type        = number
  default     = 90
}
