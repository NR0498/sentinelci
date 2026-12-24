import base64
import hashlib
import hmac
import json
import re
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

_REQ_PIN_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*==\s*(?P<version>[A-Za-z0-9._+-]+)"
)


class AttestationError(ValueError):
    """Raised when artifact or SBOM cryptographic verification fails."""


def compute_file_sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(64 * 1024)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def verify_file_sha256(path: Path, expected_sha256: str) -> bool:
    actual = compute_file_sha256(path)
    return hmac.compare_digest(actual.lower(), expected_sha256.strip().lower())


def _parse_requirements_recursive(
    req_path: Path, seen: set[Path] | None = None
) -> list[tuple[str, str]]:
    visited = seen if seen is not None else set()
    resolved = req_path.resolve()
    if resolved in visited or not resolved.exists():
        return []
    visited.add(resolved)

    packages: list[tuple[str, str]] = []
    for raw_line in resolved.read_text(encoding="utf-8").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("-r "):
            nested = (resolved.parent / line[3:].strip()).resolve()
            packages.extend(_parse_requirements_recursive(nested, visited))
            continue
        match = _REQ_PIN_RE.match(line)
        if match:
            packages.append((match.group("name"), match.group("version")))
    return packages


def generate_cyclonedx_sbom(
    component_name: str,
    component_version: str = "latest",
    image_digest: str = "",
    requirements_path: Path | None = None,
    trivy_report_path: Path | None = None,
) -> dict[str, Any]:
    """Generate a CycloneDX 1.5 JSON SBOM linked to the built image/digest."""
    components_map: dict[tuple[str, str, str], dict[str, Any]] = {}

    if requirements_path is not None and requirements_path.exists():
        for pkg_name, version in _parse_requirements_recursive(requirements_path):
            purl = f"pkg:pypi/{pkg_name.lower()}@{version}"
            key = ("pypi", pkg_name.lower(), version)
            components_map[key] = {
                "type": "library",
                "name": pkg_name,
                "version": version,
                "purl": purl,
                "bom-ref": purl,
            }

    if trivy_report_path is not None and trivy_report_path.exists():
        payload = json.loads(trivy_report_path.read_text(encoding="utf-8"))
        for result in payload.get("Results", []):
            ecosystem = "deb" if result.get("Class") == "os-pkgs" else "pypi"
            for vuln in result.get("Vulnerabilities") or []:
                pkg_name = str(vuln.get("PkgName") or "").strip()
                version = str(vuln.get("InstalledVersion") or "").strip()
                if not pkg_name or not version:
                    continue
                purl = f"pkg:{ecosystem}/{pkg_name.lower()}@{version}"
                key = (ecosystem, pkg_name.lower(), version)
                components_map[key] = {
                    "type": "library",
                    "name": pkg_name,
                    "version": version,
                    "purl": purl,
                    "bom-ref": purl,
                }

    subject_component: dict[str, Any] = {
        "type": "container",
        "name": component_name,
        "version": component_version,
    }
    if image_digest:
        clean_digest = image_digest.removeprefix("sha256:")
        subject_component["hashes"] = [{"alg": "SHA-256", "content": clean_digest}]

    components = sorted(
        components_map.values(),
        key=lambda c: (c["name"].lower(), c["version"]),
    )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [
                {
                    "vendor": "SentinelCI",
                    "name": "sentinelci-sbom",
                    "version": "1.0.0",
                }
            ],
            "component": subject_component,
        },
        "components": components,
    }


def validate_cyclonedx_sbom(sbom: Any) -> list[str]:
    """Return list of validation errors (empty list means valid CycloneDX 1.5 SBOM)."""
    errors: list[str] = []
    if not isinstance(sbom, dict):
        return ["SBOM root must be a JSON object."]
    if sbom.get("bomFormat") != "CycloneDX":
        errors.append("bomFormat must be 'CycloneDX'.")
    if str(sbom.get("specVersion")) not in {"1.4", "1.5", "1.6"}:
        errors.append("specVersion must be 1.4, 1.5, or 1.6.")
    serial = str(sbom.get("serialNumber") or "")
    if not serial.startswith("urn:uuid:"):
        errors.append("serialNumber must start with 'urn:uuid:'.")
    metadata = sbom.get("metadata")
    if not isinstance(metadata, dict) or not isinstance(metadata.get("component"), dict):
        errors.append("metadata.component must be present.")
    components = sbom.get("components")
    if not isinstance(components, list):
        errors.append("components must be a list.")
    else:
        for idx, comp in enumerate(components):
            if not isinstance(comp, dict):
                errors.append(f"components[{idx}] must be an object.")
                continue
            if not comp.get("name") or not comp.get("version"):
                errors.append(f"components[{idx}] requires name and version.")
            purl = str(comp.get("purl") or "")
            if purl and not purl.startswith("pkg:"):
                errors.append(f"components[{idx}].purl must start with 'pkg:'.")
    return errors


class AttestationSigner:
    """ECDSA P-256 cryptographic attestation signer/verifier for build provenance."""

    def __init__(self, private_key_pem: str | None = None) -> None:
        if private_key_pem:
            self._private_key = serialization.load_pem_private_key(
                private_key_pem.encode("utf-8"), password=None
            )
        else:
            self._private_key = ec.generate_private_key(ec.SECP256R1())

    def public_key_pem(self) -> str:
        return self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")

    def sign_statement(
        self,
        subject_name: str,
        subject_sha256: str,
        sbom_sha256: str,
        result_sha256: str,
        gate_passed: bool,
    ) -> dict[str, Any]:
        statement = {
            "_type": "https://in-toto.io/Statement/v1",
            "predicateType": "https://sentinelci.dev/attestation/release-evidence/v1",
            "subject": [
                {
                    "name": subject_name,
                    "digest": {"sha256": subject_sha256.removeprefix("sha256:")},
                }
            ],
            "predicate": {
                "sbom_sha256": sbom_sha256,
                "result_sha256": result_sha256,
                "gate_passed": bool(gate_passed),
                "signed_at": datetime.now(timezone.utc).isoformat(),
            },
        }
        canonical_payload = json.dumps(
            statement, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        signature = self._private_key.sign(canonical_payload, ec.ECDSA(hashes.SHA256()))
        return {
            "payloadType": "application/vnd.in-toto+json",
            "payload": base64.b64encode(canonical_payload).decode("ascii"),
            "signature": base64.b64encode(signature).decode("ascii"),
            "algorithm": "ECDSA-P256-SHA256",
        }

    @staticmethod
    def verify_envelope(
        envelope: dict[str, Any],
        public_key_pem: str,
        expected_subject_sha256: str | None = None,
    ) -> dict[str, Any]:
        try:
            pub_key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
            payload_bytes = base64.b64decode(envelope["payload"])
            sig_bytes = base64.b64decode(envelope["signature"])
            pub_key.verify(sig_bytes, payload_bytes, ec.ECDSA(hashes.SHA256()))
        except (InvalidSignature, KeyError, ValueError, TypeError) as exc:
            raise AttestationError(f"Attestation signature verification failed: {exc}") from exc

        statement = json.loads(payload_bytes.decode("utf-8"))
        if expected_subject_sha256:
            clean_expected = expected_subject_sha256.removeprefix("sha256:").lower()
            actual = (
                statement.get("subject", [{}])[0]
                .get("digest", {})
                .get("sha256", "")
                .lower()
            )
            if not hmac.compare_digest(actual, clean_expected):
                raise AttestationError(
                    "Attestation subject SHA-256 digest does not match target artifact."
                )
        return statement


class CosignSigner:
    """Safe Cosign CLI wrapper (shell=False) for keyless or KMS container signing."""

    @staticmethod
    def build_sign_command(image_digest_ref: str, key_ref: str | None = None) -> list[str]:
        cmd = ["cosign", "sign", "--yes"]
        if key_ref:
            cmd.extend(["--key", key_ref])
        cmd.append(image_digest_ref)
        return cmd

    @staticmethod
    def build_attest_command(
        image_digest_ref: str,
        sbom_path: Path,
        key_ref: str | None = None,
    ) -> list[str]:
        cmd = [
            "cosign",
            "attest",
            "--yes",
            "--predicate",
            str(sbom_path),
            "--type",
            "cyclonedx",
        ]
        if key_ref:
            cmd.extend(["--key", key_ref])
        cmd.append(image_digest_ref)
        return cmd

    @staticmethod
    def build_verify_command(
        image_digest_ref: str,
        key_ref: str | None = None,
        certificate_identity_regexp: str | None = None,
        certificate_oidc_issuer: str | None = None,
    ) -> list[str]:
        cmd = ["cosign", "verify"]
        if key_ref:
            cmd.extend(["--key", key_ref])
        else:
            if certificate_identity_regexp:
                cmd.extend(["--certificate-identity-regexp", certificate_identity_regexp])
            if certificate_oidc_issuer:
                cmd.extend(["--certificate-oidc-issuer", certificate_oidc_issuer])
        cmd.append(image_digest_ref)
        return cmd

    @staticmethod
    def execute(cmd: list[str], timeout_seconds: int = 120) -> tuple[int, str, str]:
        completed = subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        return completed.returncode, completed.stdout, completed.stderr
