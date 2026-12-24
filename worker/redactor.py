import base64
import json
from collections.abc import Iterable
from urllib.parse import quote, quote_plus

REDACTION_MASK = "[REDACTED]"


class SecretRedactor:
    """Scrubs verbatim, Base64, URL-encoded, and JSON-escaped secret variants."""

    def __init__(self, secrets: Iterable[str], min_length: int = 4) -> None:
        variants: set[str] = set()
        for raw in secrets:
            if not raw or len(raw) < min_length:
                continue
            variants.add(raw)
            encoded_b64 = base64.b64encode(raw.encode("utf-8")).decode("ascii")
            variants.add(encoded_b64)
            variants.add(encoded_b64.rstrip("="))
            variants.add(quote(raw, safe=""))
            variants.add(quote_plus(raw))
            json_escaped = json.dumps(raw)[1:-1]
            variants.add(json_escaped)

        # Longest variants first prevent partial-overlap residue.
        self._variants = sorted(
            (v for v in variants if len(v) >= min_length),
            key=len,
            reverse=True,
        )

    def redact(self, text: str) -> str:
        if not text or not self._variants:
            return text
        scrubbed = text
        for variant in self._variants:
            if variant in scrubbed:
                scrubbed = scrubbed.replace(variant, REDACTION_MASK)
        return scrubbed
