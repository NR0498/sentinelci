import hashlib
import re
import uuid
from datetime import timedelta

from botocore.exceptions import BotoCoreError, ClientError
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.db.base import utc_now
from app.db.models import CacheEntry, Project
from app.services.storage_service import AwsServiceError, StorageService

_CACHE_KEY_RE = re.compile(r"^[a-zA-Z0-9._:/-]{1,128}$")
DEFAULT_CACHE_TTL_HOURS = 168  # 7 days
DEFAULT_MAX_CACHE_BYTES = 100 * 1024 * 1024  # 100 MiB


class CacheScopePermissionError(PermissionError):
    """Raised when an untrusted fork attempts to write to a trusted branch cache."""


class CacheIntegrityError(RuntimeError):
    """Raised when a retrieved cache blob fails SHA-256 integrity verification."""


def validate_cache_key(key: str) -> str:
    cleaned = (key or "").strip()
    if not _CACHE_KEY_RE.fullmatch(cleaned) or ".." in cleaned:
        raise ValueError(
            "Invalid cache key. Allowed: ^[a-zA-Z0-9._:/-]{1,128}$ without '..'."
        )
    return cleaned


class ScopedCacheService:
    def __init__(self, max_cache_bytes: int = DEFAULT_MAX_CACHE_BYTES) -> None:
        self.max_cache_bytes = max_cache_bytes

    def put_cache(
        self,
        db: Session,
        storage: StorageService,
        project: Project,
        cache_key: str,
        payload: bytes,
        trust_level: str = "trusted",
        target_scope: str | None = None,
        ttl_hours: int = DEFAULT_CACHE_TTL_HOURS,
    ) -> CacheEntry:
        clean_key = validate_cache_key(cache_key)
        if len(payload) > self.max_cache_bytes:
            raise ValueError(
                f"Cache blob exceeds maximum allowed size of {self.max_cache_bytes} bytes."
            )

        if trust_level == "untrusted_fork":
            if target_scope == "trusted":
                raise CacheScopePermissionError(
                    "Untrusted fork runs cannot write to the 'trusted' cache scope."
                )
            scope = "fork"
        else:
            scope = target_scope if target_scope in {"trusted", "fork"} else "trusted"

        sha256_hex = hashlib.sha256(payload).hexdigest()
        safe_key_hash = hashlib.sha256(clean_key.encode("utf-8")).hexdigest()[:24]
        object_key = (
            f"cache/orgs/{project.organization_id}/projects/{project.id}/"
            f"{scope}/{safe_key_hash}.bin"
        )

        try:
            storage._client("s3").put_object(
                Bucket=storage.bucket,
                Key=object_key,
                Body=payload,
                ContentType="application/octet-stream",
                Metadata={"sha256": sha256_hex, "trust-scope": scope},
            )
        except (BotoCoreError, ClientError, OSError) as exc:
            raise AwsServiceError(str(exc)) from exc

        now = utc_now()
        expires_at = now + timedelta(hours=max(1, min(int(ttl_hours), 720)))

        existing = db.scalar(
            select(CacheEntry).where(
                CacheEntry.project_id == project.id,
                CacheEntry.trust_scope == scope,
                CacheEntry.cache_key == clean_key,
            )
        )
        if existing is not None:
            existing.object_key = object_key
            existing.size_bytes = len(payload)
            existing.sha256 = sha256_hex
            existing.expires_at = expires_at
            existing.last_accessed_at = now
            entry = existing
        else:
            entry = CacheEntry(
                organization_id=project.organization_id,
                project_id=project.id,
                trust_scope=scope,
                cache_key=clean_key,
                object_key=object_key,
                size_bytes=len(payload),
                sha256=sha256_hex,
                expires_at=expires_at,
                last_accessed_at=now,
            )
            db.add(entry)

        db.commit()
        db.refresh(entry)
        return entry

    def get_cache(
        self,
        db: Session,
        storage: StorageService,
        project: Project,
        cache_key: str,
        trust_level: str = "trusted",
    ) -> tuple[CacheEntry, bytes] | None:
        clean_key = validate_cache_key(cache_key)
        now = utc_now()

        # Trusted runs read 'trusted' only; forks read 'fork' with read-only 'trusted' fallback.
        scopes_to_check = (
            ("fork", "trusted") if trust_level == "untrusted_fork" else ("trusted",)
        )

        entry: CacheEntry | None = None
        for scope in scopes_to_check:
            candidate = db.scalar(
                select(CacheEntry).where(
                    CacheEntry.project_id == project.id,
                    CacheEntry.trust_scope == scope,
                    CacheEntry.cache_key == clean_key,
                    CacheEntry.expires_at > now,
                )
            )
            if candidate is not None:
                entry = candidate
                break

        if entry is None:
            return None

        try:
            obj = storage._client("s3").get_object(
                Bucket=storage.bucket,
                Key=entry.object_key,
            )
            data = obj["Body"].read()
        except (BotoCoreError, ClientError, OSError) as exc:
            raise AwsServiceError(str(exc)) from exc

        actual_sha = hashlib.sha256(data).hexdigest()
        if actual_sha != entry.sha256:
            raise CacheIntegrityError(
                f"Cache integrity mismatch for key '{clean_key}'."
            )

        entry.last_accessed_at = now
        db.commit()
        db.refresh(entry)
        return entry, data

    def evict_expired(
        self,
        db: Session,
        project_id: uuid.UUID | None = None,
    ) -> int:
        filters = [CacheEntry.expires_at <= utc_now()]
        if project_id is not None:
            filters.append(CacheEntry.project_id == project_id)
        result = db.execute(delete(CacheEntry).where(*filters))
        db.commit()
        return int(result.rowcount or 0)
