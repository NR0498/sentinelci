import gzip
import json
import os
import threading
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.base import utc_now
from app.db.models import PipelineJob, PipelineStep
from app.services.storage_service import AwsServiceError, StorageService
from worker.redactor import SecretRedactor

DEFAULT_MAX_STEP_LOG_BYTES = 50 * 1024 * 1024  # 50 MiB
TRUNCATION_NOTICE = (
    "\n[SENTINELCI] Step log exceeded maximum size limit; output truncated.\n"
)


@dataclass
class LogChunk:
    seq: int
    timestamp: str
    content: str


class StepLogService:
    def __init__(self, max_step_log_bytes: int | None = None) -> None:
        self.max_step_log_bytes = max_step_log_bytes or int(
            os.getenv("MAX_STEP_LOG_BYTES", str(DEFAULT_MAX_STEP_LOG_BYTES))
        )
        self._lock = threading.Lock()
        self._buffers: dict[uuid.UUID, list[LogChunk]] = {}
        self._byte_totals: dict[uuid.UUID, int] = {}
        self._truncated: set[uuid.UUID] = set()

    def append_chunk(
        self,
        step_id: uuid.UUID,
        content: str,
        timestamp: str | None = None,
        secrets_to_redact: list[str] | None = None,
    ) -> dict[str, Any]:
        ts = timestamp or utc_now().isoformat()
        if secrets_to_redact:
            content = SecretRedactor(secrets_to_redact).redact(content)
        with self._lock:
            chunks = self._buffers.setdefault(step_id, [])
            current_bytes = self._byte_totals.get(step_id, 0)

            if step_id in self._truncated:
                return {
                    "step_id": str(step_id),
                    "accepted": False,
                    "truncated": True,
                    "total_bytes": current_bytes,
                    "seq": len(chunks),
                }

            encoded = content.encode("utf-8")
            remaining = self.max_step_log_bytes - current_bytes
            truncated_now = False

            if len(encoded) > remaining:
                clipped = encoded[: max(remaining, 0)].decode("utf-8", errors="ignore")
                chunk_text = clipped + TRUNCATION_NOTICE
                self._truncated.add(step_id)
                truncated_now = True
                self._byte_totals[step_id] = self.max_step_log_bytes
            else:
                chunk_text = content
                self._byte_totals[step_id] = current_bytes + len(encoded)

            seq = len(chunks) + 1
            chunks.append(LogChunk(seq=seq, timestamp=ts, content=chunk_text))
            return {
                "step_id": str(step_id),
                "accepted": True,
                "truncated": truncated_now,
                "total_bytes": self._byte_totals[step_id],
                "seq": seq,
            }

    def get_live_chunks(self, step_id: uuid.UUID) -> list[LogChunk]:
        with self._lock:
            return list(self._buffers.get(step_id, []))

    def clear_live_buffer(self, step_id: uuid.UUID) -> None:
        with self._lock:
            self._buffers.pop(step_id, None)
            self._byte_totals.pop(step_id, None)
            self._truncated.discard(step_id)

    def finalize_step_logs(
        self,
        db: Session,
        step: PipelineStep,
        storage: StorageService,
        flush_live_buffer: bool = True,
    ) -> dict[str, Any]:
        job = db.get(PipelineJob, step.job_id)
        if job is None:
            raise LookupError("Parent job not found for step.")

        chunks = self.get_live_chunks(step.id)
        full_text = "".join(c.content for c in chunks)
        compressed = gzip.compress(full_text.encode("utf-8"))
        object_key = (
            f"logs/runs/{job.run_id}/jobs/{job.id}/step-{step.step_index}.log.gz"
        )

        try:
            storage._client("s3").put_object(
                Bucket=storage.bucket,
                Key=object_key,
                Body=compressed,
                ContentType="text/plain; charset=utf-8",
                ContentEncoding="gzip",
            )
        except (BotoCoreError, ClientError, OSError) as exc:
            raise AwsServiceError(str(exc)) from exc

        step.log_s3_key = object_key
        db.commit()
        db.refresh(step)

        if flush_live_buffer:
            self.clear_live_buffer(step.id)

        return {
            "step_id": str(step.id),
            "log_s3_key": object_key,
            "compressed_bytes": len(compressed),
            "uncompressed_bytes": len(full_text.encode("utf-8")),
            "chunk_count": len(chunks),
        }

    def read_step_log_text(
        self,
        step: PipelineStep,
        storage: StorageService,
    ) -> tuple[str, str]:
        live_chunks = self.get_live_chunks(step.id)
        if live_chunks:
            return "".join(c.content for c in live_chunks), "live"

        if not step.log_s3_key:
            return "", "empty"

        try:
            obj = storage._client("s3").get_object(
                Bucket=storage.bucket,
                Key=step.log_s3_key,
            )
            raw = obj["Body"].read()
            text = gzip.decompress(raw).decode("utf-8", errors="replace")
            return text, "archived"
        except (BotoCoreError, ClientError, OSError) as exc:
            raise AwsServiceError(str(exc)) from exc

    def iter_run_sse_events(
        self,
        db: Session,
        run_id: uuid.UUID,
        storage: StorageService,
    ) -> Iterator[str]:
        jobs = list(
            db.scalars(
                select(PipelineJob)
                .where(PipelineJob.run_id == run_id)
                .order_by(PipelineJob.created_at.asc(), PipelineJob.attempt.asc())
            ).all()
        )
        event_id = 0
        for job in jobs:
            steps = list(
                db.scalars(
                    select(PipelineStep)
                    .where(PipelineStep.job_id == job.id)
                    .order_by(PipelineStep.step_index.asc())
                ).all()
            )
            for step in steps:
                live_chunks = self.get_live_chunks(step.id)
                if live_chunks:
                    for chunk in live_chunks:
                        event_id += 1
                        payload = json.dumps(
                            {
                                "job_id": str(job.id),
                                "job_key": job.job_key,
                                "step_id": str(step.id),
                                "step_name": step.name,
                                "seq": chunk.seq,
                                "timestamp": chunk.timestamp,
                                "content": chunk.content,
                                "source": "live",
                            }
                        )
                        yield f"id: {event_id}\nevent: log\ndata: {payload}\n\n"
                elif step.log_s3_key:
                    archived_text, _ = self.read_step_log_text(step, storage)
                    for idx, line in enumerate(
                        archived_text.splitlines(keepends=True), start=1
                    ):
                        event_id += 1
                        payload = json.dumps(
                            {
                                "job_id": str(job.id),
                                "job_key": job.job_key,
                                "step_id": str(step.id),
                                "step_name": step.name,
                                "seq": idx,
                                "content": line,
                                "source": "archived",
                            }
                        )
                        yield f"id: {event_id}\nevent: log\ndata: {payload}\n\n"

        yield 'event: end\ndata: {"status":"complete"}\n\n'
