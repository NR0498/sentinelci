import base64
import hashlib
import json
import os
import re
import uuid

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.base import utc_now
from app.db.models import AuditLog, Environment, Project, Secret

_SECRET_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,127}$")
_LOCAL_DEV_MASTER_SEED = "sentinelci-local-dev-kms-master-key-do-not-use-in-prod"


class SecretsConfigurationError(RuntimeError):
    """Raised when KMS master key configuration is missing outside local mode."""


class SecretsService:
    """AES-256-GCM envelope encryption vault (unique DEK per secret wrapped by KEK)."""

    def __init__(self) -> None:
        self.env = os.getenv(
            "APP_ENV", os.getenv("SENTINELCI_ENV", "local")
        ).strip().lower()
        self.kms_key_id = os.getenv(
            "SENTINELCI_KMS_KEY_ID",
            "local-dev-kek-v1" if self.env == "local" else "",
        ).strip()
        raw_kek = os.getenv("SENTINELCI_KMS_MASTER_KEY", "").strip()

        if self.env != "local" and (not raw_kek or not self.kms_key_id):
            raise SecretsConfigurationError(
                "SENTINELCI_KMS_MASTER_KEY and SENTINELCI_KMS_KEY_ID are required "
                "when APP_ENV is not 'local'."
            )

        seed = raw_kek or _LOCAL_DEV_MASTER_SEED
        self._kek = hashlib.sha256(seed.encode("utf-8")).digest()
        if not self.kms_key_id:
            self.kms_key_id = "local-dev-kek-v1"

    def encrypt(self, plaintext: str, aad: str = "") -> tuple[str, str]:
        """Envelope-encrypt plaintext and return (serialized_envelope, kms_key_id)."""
        dek = os.urandom(32)
        kek_nonce = os.urandom(12)
        data_nonce = os.urandom(12)
        aad_bytes = aad.encode("utf-8")

        wrapped_dek = AESGCM(self._kek).encrypt(kek_nonce, dek, aad_bytes)
        ciphertext = AESGCM(dek).encrypt(data_nonce, plaintext.encode("utf-8"), aad_bytes)

        envelope = {
            "v": 1,
            "alg": "AES-256-GCM-ENVELOPE",
            "kms_key_id": self.kms_key_id,
            "kek_nonce": base64.b64encode(kek_nonce).decode("ascii"),
            "wrapped_dek": base64.b64encode(wrapped_dek).decode("ascii"),
            "data_nonce": base64.b64encode(data_nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        }
        return json.dumps(envelope, separators=(",", ":")), self.kms_key_id

    def decrypt(self, serialized_envelope: str, aad: str = "") -> str:
        envelope = json.loads(serialized_envelope)
        aad_bytes = aad.encode("utf-8")
        kek_nonce = base64.b64decode(envelope["kek_nonce"])
        wrapped_dek = base64.b64decode(envelope["wrapped_dek"])
        data_nonce = base64.b64decode(envelope["data_nonce"])
        ciphertext = base64.b64decode(envelope["ciphertext"])

        dek = AESGCM(self._kek).decrypt(kek_nonce, wrapped_dek, aad_bytes)
        plaintext = AESGCM(dek).decrypt(data_nonce, ciphertext, aad_bytes)
        return plaintext.decode("utf-8")

    @staticmethod
    def validate_secret_name(name: str) -> str:
        cleaned = (name or "").strip().upper()
        if not _SECRET_NAME_RE.fullmatch(cleaned):
            raise ValueError(
                "Secret name must match ^[A-Z][A-Z0-9_]{0,127}$ (uppercase env var format)."
            )
        return cleaned

    def upsert_secret(
        self,
        db: Session,
        project: Project,
        name: str,
        value: str,
        actor: str,
        environment_id: uuid.UUID | None = None,
    ) -> Secret:
        clean_name = self.validate_secret_name(name)
        if not value:
            raise ValueError("Secret value cannot be empty.")

        if environment_id is not None:
            env = db.get(Environment, environment_id)
            if env is None or env.project_id != project.id:
                raise LookupError("Environment not found for this project.")

        aad = f"{project.organization_id}:{project.id}:{environment_id or 'project'}:{clean_name}"
        encrypted_blob, key_id = self.encrypt(value, aad=aad)

        existing = db.scalar(
            select(Secret).where(
                Secret.project_id == project.id,
                Secret.environment_id == environment_id,
                Secret.name == clean_name,
            )
        )
        now = utc_now()
        if existing is not None:
            existing.encrypted_value = encrypted_blob
            existing.kms_key_id = key_id
            existing.rotated_at = now
            secret_row = existing
            action = "secret.rotated"
        else:
            secret_row = Secret(
                project_id=project.id,
                environment_id=environment_id,
                name=clean_name,
                encrypted_value=encrypted_blob,
                kms_key_id=key_id,
                created_by=actor,
            )
            db.add(secret_row)
            db.flush()
            action = "secret.created"

        db.add(
            AuditLog(
                organization_id=project.organization_id,
                project_id=project.id,
                actor=actor,
                action=action,
                resource_type="secret",
                resource_id=str(secret_row.id),
                details={
                    "name": clean_name,
                    "environment_id": str(environment_id) if environment_id else None,
                    "kms_key_id": key_id,
                },
            )
        )
        db.commit()
        db.refresh(secret_row)
        return secret_row

    def resolve_runtime_secrets(
        self,
        db: Session,
        project: Project,
        trust_level: str = "trusted",
        environment_name: str | None = None,
    ) -> dict[str, str]:
        """Decrypt project + environment secrets in memory only. Never yields secrets to forks."""
        if trust_level == "untrusted_fork":
            return {}

        env_id: uuid.UUID | None = None
        if environment_name:
            env = db.scalar(
                select(Environment).where(
                    Environment.project_id == project.id,
                    Environment.name == environment_name,
                )
            )
            if env is not None:
                env_id = env.id

        rows = list(
            db.scalars(
                select(Secret).where(
                    Secret.project_id == project.id,
                    Secret.environment_id.is_(None),
                )
            ).all()
        )
        if env_id is not None:
            rows.extend(
                db.scalars(
                    select(Secret).where(
                        Secret.project_id == project.id,
                        Secret.environment_id == env_id,
                    )
                ).all()
            )

        resolved: dict[str, str] = {}
        for row in rows:
            aad = (
                f"{project.organization_id}:{project.id}:"
                f"{row.environment_id or 'project'}:{row.name}"
            )
            resolved[row.name] = self.decrypt(row.encrypted_value, aad=aad)
        return resolved
