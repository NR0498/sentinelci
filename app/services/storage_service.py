import hashlib
import json
import logging
import os
import uuid
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
from typing import Any, BinaryIO

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.artifact_analysis import analyze_artifact
from app.db.models import Artifact
from sentinelci_core.scoring import sanitize_filename

logger = logging.getLogger("sentinelci.storage")

DEFAULT_MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MiB


class AwsServiceError(RuntimeError):
    """Raised when AWS/object-storage services cannot complete a request."""


class ArtifactTooLargeError(ValueError):
    """Raised when an uploaded artifact exceeds the configured byte limit."""


class StorageConfigurationError(RuntimeError):
    """Raised when production storage configuration is missing or insecure."""


class StorageService:
    def __init__(self) -> None:
        self.env = os.getenv(
            "APP_ENV", os.getenv("SENTINELCI_ENV", "local")
        ).strip().lower()
        is_local = self.env == "local"
        on_vercel = os.getenv("VERCEL") == "1"
        default_backend = (
            "local"
            if on_vercel and not os.getenv("S3_BUCKET", "").strip()
            else "s3"
        )
        self.backend = os.getenv("STORAGE_BACKEND", default_backend).strip().lower()
        default_storage_dir = (
            "/tmp/sentinelci-storage" if on_vercel else "./sentinelci-storage"
        )
        self.local_root = Path(
            os.getenv("LOCAL_STORAGE_DIR", default_storage_dir)
        ).resolve()

        self.endpoint_url = (
            os.getenv("AWS_ENDPOINT_URL", "http://localhost:4566" if is_local else "").strip()
            or None
        )
        self.region = os.getenv("AWS_DEFAULT_REGION", "us-east-1").strip()
        self.bucket = os.getenv(
            "S3_BUCKET",
            "local-disk"
            if self.backend == "local"
            else ("sentinelci-artifacts" if is_local else ""),
        ).strip()
        self.topic_arn = os.getenv(
            "SNS_TOPIC_ARN",
            (
                "arn:aws:sns:us-east-1:000000000000:sentinelci-notifications"
                if is_local
                else ""
            ),
        ).strip()
        self.queue_url = os.getenv(
            "SQS_QUEUE_URL",
            (
                "http://localhost:4566/000000000000/sentinelci-events"
                if is_local
                else ""
            ),
        ).strip()
        self.dlq_url = os.getenv("SQS_DLQ_URL", "").strip() or None
        self.max_upload_bytes = int(
            os.getenv("MAX_ARTIFACT_UPLOAD_BYTES", str(DEFAULT_MAX_UPLOAD_BYTES))
        )

        self._access_key = os.getenv(
            "AWS_ACCESS_KEY_ID", "test" if is_local else ""
        ).strip() or None
        self._secret_key = os.getenv(
            "AWS_SECRET_ACCESS_KEY", "test" if is_local else ""
        ).strip() or None

        if not is_local and self.backend != "local":
            self._validate_production_config()

        self._client_config = Config(
            connect_timeout=2,
            read_timeout=5,
            max_pool_connections=20,
            retries={"max_attempts": 3, "mode": "standard"},
            s3={"addressing_style": "path" if self.endpoint_url else "auto"},
        )
        self._clients: dict[str, Any] = {}

    def _validate_production_config(self) -> None:
        if not self.bucket:
            raise StorageConfigurationError(
                "S3_BUCKET must be configured when APP_ENV is not 'local'."
            )
        if self._access_key == "test" or self._secret_key == "test":
            raise StorageConfigurationError(
                "Hardcoded 'test' AWS credentials are forbidden outside APP_ENV=local."
            )

    def _client(self, service_name: str):
        client = self._clients.get(service_name)
        if client is None:
            kwargs: dict[str, Any] = {
                "region_name": self.region,
                "config": self._client_config,
            }
            if self.endpoint_url:
                kwargs["endpoint_url"] = self.endpoint_url
            if self._access_key and self._secret_key:
                kwargs["aws_access_key_id"] = self._access_key
                kwargs["aws_secret_access_key"] = self._secret_key
            client = boto3.client(service_name, **kwargs)
            self._clients[service_name] = client
        return client

    def _local_path(self, object_key: str) -> Path:
        target = (self.local_root / object_key.lstrip("/")).resolve()
        if self.local_root not in target.parents and target != self.local_root:
            raise AwsServiceError("Invalid artifact object key path.")
        return target

    def read_local_object(self, object_key: str) -> bytes:
        path = self._local_path(object_key)
        if not path.is_file():
            raise AwsServiceError("Stored artifact object not found.")
        return path.read_bytes()

    def status(self, expose_details: bool = False) -> dict[str, Any]:
        if self.backend == "local":
            self.local_root.mkdir(parents=True, exist_ok=True)
            return {
                "connected": True,
                "bucket": self.bucket,
                "backend": "local",
            }
        try:
            self._client("s3").head_bucket(Bucket=self.bucket)
            topic_arn = self.topic_arn
            if self.topic_arn:
                topic = self._client("sns").get_topic_attributes(
                    TopicArn=self.topic_arn
                )
                topic_arn = topic["Attributes"]["TopicArn"]
        except (BotoCoreError, ClientError, OSError) as exc:
            logger.warning("Storage connectivity check failed: %s", type(exc).__name__)
            result: dict[str, Any] = {
                "connected": False,
                "bucket": self.bucket,
                "error": "Storage service unavailable",
            }
            if expose_details or self.env == "local":
                result["endpoint"] = self.endpoint_url
                result["topic_arn"] = self.topic_arn
            return result

        payload: dict[str, Any] = {
            "connected": True,
            "bucket": self.bucket,
        }
        if expose_details or self.env == "local":
            payload["endpoint"] = self.endpoint_url
            payload["topic_arn"] = topic_arn
        return payload

    def _read_bounded(self, file_object: BinaryIO) -> bytes:
        content, _ = self._read_bounded_with_sha256(file_object)
        return content

    def _read_bounded_with_sha256(self, file_object: BinaryIO) -> tuple[bytes, str]:
        chunks: list[bytes] = []
        hasher = hashlib.sha256()
        total = 0
        chunk_size = 64 * 1024
        while True:
            chunk = file_object.read(chunk_size)
            if not chunk:
                break
            total += len(chunk)
            if total > self.max_upload_bytes:
                raise ArtifactTooLargeError(
                    f"Artifact exceeds maximum allowed size of "
                    f"{self.max_upload_bytes} bytes."
                )
            hasher.update(chunk)
            chunks.append(chunk)
        return b"".join(chunks), hasher.hexdigest()

    def upload(
        self,
        file_object: BinaryIO,
        filename: str,
        content_type: str,
        project_id: uuid.UUID | None = None,
        run_id: uuid.UUID | None = None,
        db: Session | None = None,
    ) -> dict[str, Any]:
        safe_name = sanitize_filename(filename, fallback="artifact.bin")
        prefix = f"projects/{project_id}/uploads" if project_id else "uploads"
        object_key = f"{prefix}/{uuid.uuid4().hex[:12]}-{safe_name}"
        uploaded_at = datetime.now(timezone.utc).isoformat()
        content, sha256_hex = self._read_bounded_with_sha256(file_object)
        size_bytes = len(content)
        normalized_content_type = content_type or "application/octet-stream"

        analysis = analyze_artifact(
            content,
            safe_name,
            normalized_content_type,
        )
        counts = analysis["vulnerabilities"]
        metadata = {
            "uploaded-at": uploaded_at,
            "sha256": sha256_hex,
            "analysis-status": analysis["status"],
            "analysis-score": (
                str(analysis["score"])
                if analysis["score"] is not None
                else "na"
            ),
            "analysis-analyzer": analysis["analyzer"],
            **{
                f"analysis-{severity}": str(count)
                for severity, count in counts.items()
            },
        }

        message = {
            "event": "artifact.uploaded",
            "bucket": self.bucket,
            "key": object_key,
            "filename": safe_name,
            "content_type": normalized_content_type,
            "size_bytes": size_bytes,
            "sha256": sha256_hex,
            "uploaded_at": uploaded_at,
            "analysis": analysis,
        }
        message_id: str | None = None

        if self.backend == "local":
            try:
                dest = self._local_path(object_key)
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(content)
            except OSError as exc:
                raise AwsServiceError(str(exc)) from exc
            s3_uri = f"local://{self.bucket}/{object_key}"
        else:
            try:
                self._client("s3").upload_fileobj(
                    BytesIO(content),
                    self.bucket,
                    object_key,
                    ExtraArgs={
                        "ContentType": normalized_content_type,
                        "Metadata": metadata,
                    },
                )
                if self.topic_arn:
                    publish = self._client("sns").publish(
                        TopicArn=self.topic_arn,
                        Subject="SentinelCI artifact uploaded",
                        Message=json.dumps(message),
                    )
                    message_id = publish["MessageId"]
            except (BotoCoreError, ClientError, OSError) as exc:
                raise AwsServiceError(str(exc)) from exc
            s3_uri = f"s3://{self.bucket}/{object_key}"

        result: dict[str, Any] = {
            **message,
            "message_id": message_id,
            "s3_uri": s3_uri,
        }

        if db is not None:
            record = self.persist_artifact_record(
                db=db,
                upload_result=result,
                project_id=project_id,
                run_id=run_id,
            )
            result["artifact_id"] = str(record.id)

        return result

    def persist_artifact_record(
        self,
        db: Session,
        upload_result: dict[str, Any],
        project_id: uuid.UUID | None = None,
        run_id: uuid.UUID | None = None,
    ) -> Artifact:
        analysis = upload_result.get("analysis") or {}
        record = Artifact(
            project_id=project_id,
            run_id=run_id,
            object_key=upload_result["key"],
            bucket=upload_result["bucket"],
            filename=upload_result["filename"],
            content_type=upload_result["content_type"],
            size_bytes=int(upload_result["size_bytes"]),
            sha256=upload_result["sha256"],
            analysis_status=str(analysis.get("status", "REVIEW")),
            analysis_score=analysis.get("score"),
            analysis_json=analysis,
            s3_uri=upload_result["s3_uri"],
            sns_message_id=upload_result.get("message_id"),
        )
        db.add(record)
        db.commit()
        db.refresh(record)
        return record

    def list_artifacts_from_db(
        self,
        db: Session,
        project_id: uuid.UUID | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> tuple[list[Artifact], int]:
        filters = []
        if project_id is not None:
            filters.append(Artifact.project_id == project_id)

        total = (
            db.scalar(select(func.count()).select_from(Artifact).where(*filters)) or 0
        )
        rows = list(
            db.scalars(
                select(Artifact)
                .where(*filters)
                .order_by(Artifact.created_at.desc(), Artifact.id.desc())
                .limit(limit)
                .offset(offset)
            ).all()
        )
        return rows, int(total)

    def generate_download_url(self, object_key: str, expires_in: int = 60) -> str:
        ttl = max(10, min(int(expires_in), 300))
        try:
            return self._client("s3").generate_presigned_url(
                "get_object",
                Params={"Bucket": self.bucket, "Key": object_key},
                ExpiresIn=ttl,
            )
        except (BotoCoreError, ClientError, OSError) as exc:
            raise AwsServiceError(str(exc)) from exc

    def list_artifacts(self, limit: int = 20) -> list[dict[str, Any]]:
        """Fallback S3 listing when DB indexing is bypassed (uses paginator, pooled client)."""
        s3_client = self._client("s3")
        objects: list[dict[str, Any]] = []
        try:
            paginator = s3_client.get_paginator("list_objects_v2")
            for page in paginator.paginate(Bucket=self.bucket, Prefix="uploads/"):
                objects.extend(page.get("Contents", []))
        except (BotoCoreError, ClientError, OSError) as exc:
            raise AwsServiceError(str(exc)) from exc

        objects.sort(key=lambda item: item["LastModified"], reverse=True)
        artifacts: list[dict[str, Any]] = []
        for item in objects[:limit]:
            head = s3_client.head_object(Bucket=self.bucket, Key=item["Key"])
            metadata = head.get("Metadata", {})
            score_value = metadata.get("analysis-score", "na")
            artifacts.append(
                {
                    "key": item["Key"],
                    "size": item["Size"],
                    "sha256": metadata.get("sha256"),
                    "last_modified": item["LastModified"].isoformat(),
                    "s3_uri": f"s3://{self.bucket}/{item['Key']}",
                    "analysis": {
                        "status": metadata.get("analysis-status", "REVIEW"),
                        "score": (
                            int(score_value) if score_value.isdigit() else None
                        ),
                        "analyzer": metadata.get(
                            "analysis-analyzer", "legacy-artifact"
                        ),
                        "vulnerabilities": {
                            severity: (
                                int(metadata[f"analysis-{severity}"])
                                if metadata.get(f"analysis-{severity}", "").isdigit()
                                else 0
                            )
                            for severity in ("critical", "high", "medium", "low")
                        },
                    },
                }
            )
        return artifacts

    def _send_to_dlq(self, raw_body: str, reason: str) -> None:
        if not self.dlq_url:
            return
        try:
            self._client("sqs").send_message(
                QueueUrl=self.dlq_url,
                MessageBody=json.dumps({"reason": reason, "raw_body": raw_body}),
            )
        except (BotoCoreError, ClientError, OSError) as exc:
            logger.error("Failed routing poison SQS message to DLQ: %s", exc)

    def receive_notifications(
        self,
        limit: int = 10,
        acknowledge: bool = True,
    ) -> list[dict[str, Any]]:
        sqs_client = self._client("sqs")
        try:
            response = sqs_client.receive_message(
                QueueUrl=self.queue_url,
                MaxNumberOfMessages=max(1, min(limit, 10)),
                WaitTimeSeconds=1,
                VisibilityTimeout=5,
            )
        except (BotoCoreError, ClientError, OSError) as exc:
            raise AwsServiceError(str(exc)) from exc

        notifications: list[dict[str, Any]] = []
        for message in response.get("Messages", []):
            receipt = message.get("ReceiptHandle")
            raw_body = message.get("Body", "")
            try:
                body = json.loads(raw_body)
                if not isinstance(body, dict):
                    raise ValueError("SQS body must be a JSON object")
                inner_raw = body.get("Message", "{}")
                payload = (
                    json.loads(inner_raw)
                    if isinstance(inner_raw, str)
                    else inner_raw
                )
            except (json.JSONDecodeError, ValueError, TypeError) as exc:
                logger.warning("Malformed SQS notification payload: %s", exc)
                self._send_to_dlq(raw_body, f"malformed_json: {exc}")
                if acknowledge and receipt:
                    try:
                        sqs_client.delete_message(
                            QueueUrl=self.queue_url, ReceiptHandle=receipt
                        )
                    except (BotoCoreError, ClientError, OSError):
                        pass
                continue

            notifications.append(
                {
                    "message_id": body.get("MessageId"),
                    "subject": body.get("Subject"),
                    "published_at": body.get("Timestamp"),
                    "payload": payload,
                }
            )
            if acknowledge and receipt:
                try:
                    sqs_client.delete_message(
                        QueueUrl=self.queue_url, ReceiptHandle=receipt
                    )
                except (BotoCoreError, ClientError, OSError) as exc:
                    logger.warning("Failed to acknowledge SQS message: %s", exc)
        return notifications


AwsArtifactService = StorageService
