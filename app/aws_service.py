"""Backward-compatible exports for SentinelCI's hardened StorageService."""

from app.services.storage_service import (
    ArtifactTooLargeError,
    AwsArtifactService,
    AwsServiceError,
    DEFAULT_MAX_UPLOAD_BYTES,
    StorageConfigurationError,
    StorageService,
)

__all__ = [
    "ArtifactTooLargeError",
    "AwsArtifactService",
    "AwsServiceError",
    "DEFAULT_MAX_UPLOAD_BYTES",
    "StorageConfigurationError",
    "StorageService",
]
