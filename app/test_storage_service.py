import hashlib
import json
from io import BytesIO
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.db.session import SessionLocal, init_db, reset_db_engine
from app.main import app, aws_service
from app.services.storage_service import (
    ArtifactTooLargeError,
    StorageConfigurationError,
    StorageService,
)


class _FakeS3:
    def __init__(self) -> None:
        self.uploads: list[dict] = []
        self.head_calls = 0

    def upload_fileobj(self, fileobj, bucket, key, ExtraArgs=None):
        self.uploads.append(
            {
                "bucket": bucket,
                "key": key,
                "data": fileobj.read(),
                "extra": ExtraArgs or {},
            }
        )

    def generate_presigned_url(self, operation, Params=None, ExpiresIn=60):
        return (
            f"https://s3.example.test/{Params['Bucket']}/{Params['Key']}"
            f"?expires={ExpiresIn}"
        )


class _FakeSNS:
    def __init__(self) -> None:
        self.published: list[dict] = []

    def publish(self, TopicArn, Subject, Message):
        msg_id = f"sns-{len(self.published) + 1}"
        self.published.append(
            {"TopicArn": TopicArn, "Subject": Subject, "Message": Message}
        )
        return {"MessageId": msg_id}


class _FakeSQS:
    def __init__(self, messages: list[dict]) -> None:
        self._messages = messages
        self.deleted: list[str] = []
        self.dlq_sent: list[dict] = []

    def receive_message(self, **_kwargs):
        return {"Messages": self._messages}

    def delete_message(self, QueueUrl, ReceiptHandle):
        self.deleted.append(ReceiptHandle)

    def send_message(self, QueueUrl, MessageBody):
        self.dlq_sent.append({"QueueUrl": QueueUrl, "MessageBody": MessageBody})
        return {"MessageId": "dlq-1"}


def test_storage_service_fails_fast_in_non_local_mode(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("S3_BUCKET", raising=False)
    monkeypatch.delenv("AWS_ACCESS_KEY_ID", raising=False)
    monkeypatch.delenv("AWS_SECRET_ACCESS_KEY", raising=False)

    with pytest.raises(StorageConfigurationError, match="S3_BUCKET"):
        StorageService()

    monkeypatch.setenv("S3_BUCKET", "prod-sentinelci-artifacts")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "test")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test")
    with pytest.raises(StorageConfigurationError, match="Hardcoded 'test'"):
        StorageService()

    # Valid production configuration using IAM Role (no static keys) succeeds.
    monkeypatch.delenv("AWS_ACCESS_KEY_ID", raising=False)
    monkeypatch.delenv("AWS_SECRET_ACCESS_KEY", raising=False)
    svc = StorageService()
    assert svc.bucket == "prod-sentinelci-artifacts"
    assert svc.endpoint_url is None


def test_storage_service_pools_boto3_clients(monkeypatch):
    monkeypatch.setenv("APP_ENV", "local")
    svc = StorageService()
    c1 = svc._client("s3")
    c2 = svc._client("s3")
    assert c1 is c2


def test_upload_computes_sha256_enforces_limit_and_paginates_55_artifacts_in_db(
    tmp_path: Path,
    monkeypatch,
):
    db_url = f"sqlite:///{(tmp_path / 'storage_test.db').as_posix()}"
    monkeypatch.setenv("APP_ENV", "local")
    monkeypatch.setenv("DATABASE_URL", db_url)
    reset_db_engine(db_url)
    init_db()

    svc = StorageService()
    fake_s3 = _FakeS3()
    fake_sns = _FakeSNS()
    svc._clients["s3"] = fake_s3
    svc._clients["sns"] = fake_sns

    with TestClient(app) as client:
        reg = client.post(
            "/api/v1/auth/register",
            json={"email": "storage@acme.test", "display_name": "Storage Owner"},
        )
        client.headers["Authorization"] = f"Bearer {reg.json()['access_token']}"
        org_id = client.post(
            "/api/v1/organizations", json={"name": "Org", "slug": "org-art"}
        ).json()["id"]
        proj_id = client.post(
            "/api/v1/projects",
            json={
                "organization_id": org_id,
                "name": "Proj",
                "slug": "proj-art",
                "repository_full_name": "org/proj",
            },
        ).json()["id"]

        # Wire fake S3/SNS onto app's shared service too.
        monkeypatch.setattr(aws_service, "_clients", {"s3": fake_s3, "sns": fake_sns})

        # Upload 55 artifacts via DB-backed storage service.
        with SessionLocal() as db:
            from uuid import UUID

            proj_uuid = UUID(proj_id)
            for idx in range(55):
                payload = f"Critical: 0\nHigh: 0\nRun: {idx}\n".encode("utf-8")
                res = svc.upload(
                    BytesIO(payload),
                    f"report-{idx}.txt",
                    "text/plain",
                    project_id=proj_uuid,
                    db=db,
                )
                assert res["sha256"] == hashlib.sha256(payload).hexdigest()
                assert res["size_bytes"] == len(payload)

        # Verify paginated DB listing (0 S3 head_object calls).
        page1 = client.get(f"/api/v1/projects/{proj_id}/artifacts?limit=20&offset=0")
        page2 = client.get(f"/api/v1/projects/{proj_id}/artifacts?limit=20&offset=20")
        page3 = client.get(f"/api/v1/projects/{proj_id}/artifacts?limit=20&offset=40")

        assert page1.status_code == 200
        assert page1.json()["total"] == 55
        assert len(page1.json()["items"]) == 20
        assert len(page2.json()["items"]) == 20
        assert len(page3.json()["items"]) == 15
        assert fake_s3.head_calls == 0

        # Verify presigned download URL endpoint.
        first_artifact_id = page1.json()["items"][0]["id"]
        dl = client.get(f"/api/v1/artifacts/{first_artifact_id}/download-url?expires_in=90")
        assert dl.status_code == 200
        assert "expires=90" in dl.json()["download_url"]
        assert len(dl.json()["sha256"]) == 64

    # Verify oversize upload is rejected cleanly.
    svc.max_upload_bytes = 32
    with pytest.raises(ArtifactTooLargeError):
        svc.upload(BytesIO(b"x" * 33), "too-big.txt", "text/plain")

    reset_db_engine("sqlite:///:memory:")


def test_sqs_consumer_acknowledges_valid_and_routes_malformed_to_dlq(monkeypatch):
    monkeypatch.setenv("APP_ENV", "local")
    monkeypatch.setenv("SQS_DLQ_URL", "http://localhost:4566/000000000000/dlq")
    svc = StorageService()

    valid_body = json.dumps(
        {
            "MessageId": "m-1",
            "Subject": "SentinelCI artifact uploaded",
            "Timestamp": "2026-12-24T00:00:00Z",
            "Message": json.dumps({"event": "artifact.uploaded"}),
        }
    )
    fake_sqs = _FakeSQS(
        [
            {"ReceiptHandle": "rh-valid", "Body": valid_body},
            {"ReceiptHandle": "rh-poison", "Body": "NOT-JSON{{{"},
        ]
    )
    svc._clients["sqs"] = fake_sqs

    notifications = svc.receive_notifications(limit=10, acknowledge=True)
    assert len(notifications) == 1
    assert notifications[0]["message_id"] == "m-1"
    assert notifications[0]["payload"]["event"] == "artifact.uploaded"
    assert fake_sqs.deleted == ["rh-valid", "rh-poison"]
    assert len(fake_sqs.dlq_sent) == 1
    assert "malformed_json" in fake_sqs.dlq_sent[0]["MessageBody"]
