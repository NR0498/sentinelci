import re
from typing import Mapping


SEVERITIES = ("critical", "high", "medium", "low")
ALL_SEVERITIES = ("critical", "high", "medium", "low", "unknown")

SEVERITY_ORDER: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "unknown": 4,
}

SEVERITY_WEIGHTS: dict[str, int] = {
    "critical": 20,
    "high": 10,
    "medium": 3,
    "low": 1,
}

IMAGE_TAG_PATTERN = re.compile(r"^[a-zA-Z0-9._-]{1,64}$")
_SAFE_FILENAME_RE = re.compile(r"[^a-zA-Z0-9._-]+")


def empty_counts(include_unknown: bool = False) -> dict[str, int]:
    keys = ALL_SEVERITIES if include_unknown else SEVERITIES
    return {severity: 0 for severity in keys}


def calculate_score(counts: Mapping[str, int]) -> int:
    deduction = sum(
        max(int(counts.get(severity, 0)), 0) * weight
        for severity, weight in SEVERITY_WEIGHTS.items()
    )
    return max(100 - deduction, 0)


def validate_image_tag(tag: str) -> str:
    cleaned = (tag or "").strip()
    if not IMAGE_TAG_PATTERN.fullmatch(cleaned) or cleaned.startswith((".", "-")):
        raise ValueError(
            "Invalid image tag. Allowed pattern: ^[a-zA-Z0-9._-]{1,64}$ "
            "and must not start with '.' or '-'."
        )
    return cleaned


def sanitize_filename(
    filename: str | None,
    fallback: str = "artifact.bin",
    max_length: int = 120,
) -> str:
    raw = (filename or "").strip()
    if not raw:
        return fallback
    # Handle both POSIX and Windows path separators regardless of host OS.
    basename = re.split(r"[/\\]", raw)[-1].strip()
    cleaned = _SAFE_FILENAME_RE.sub("_", basename).lstrip(".")
    if not cleaned or cleaned in {".", ".."}:
        return fallback
    return cleaned[:max_length]
