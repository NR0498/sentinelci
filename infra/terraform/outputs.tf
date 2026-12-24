output "vpc_id" {
  value = aws_vpc.main.id
}

output "kms_key_arn" {
  value = aws_kms_key.platform.arn
}

output "artifact_bucket_name" {
  value = aws_s3_bucket.artifacts.bucket
}

output "rds_endpoint" {
  value     = aws_db_instance.postgres.endpoint
  sensitive = true
}

output "sns_topic_arn" {
  value = aws_sns_topic.events.arn
}

output "sqs_queue_url" {
  value = aws_sqs_queue.events.url
}

output "sqs_dlq_url" {
  value = aws_sqs_queue.events_dlq.url
}

output "api_iam_policy_arn" {
  value = aws_iam_policy.api_least_privilege.arn
}
