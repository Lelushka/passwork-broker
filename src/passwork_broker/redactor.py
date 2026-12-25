"""Output redaction engine that scrubs raw and encoded secret variants."""

from __future__ import annotations

import base64
import html
import json
import re
import urllib.parse
from typing import Any

GENERIC_REDACTION = "[REDACTED]"
MIN_SECRET_LEN = 4
MIN_MULTILINE_LINE_LEN = 12
_AUTH_SCHEMES = ("basic", "bearer", "token", "apikey", "api-key", "oauth", "bot", "digest")
_PCT_ESCAPE_RE = re.compile(r"%[0-9A-F]{2}")


def _lower_pct_escapes(encoded: str) -> str:
    return _PCT_ESCAPE_RE.sub(lambda m: m.group(0).lower(), encoded)


class SecretRedactor:
    """Tracks secrets used during an MCP call and scrubs them from any output."""

    def __init__(self) -> None:
        self._variants: dict[str, str] = {}

    def _add_variant(self, variant: str, replacement: str) -> None:
        if len(variant) < MIN_SECRET_LEN:
            return
        existing = self._variants.get(variant)
        if existing is None or (
            existing == GENERIC_REDACTION and replacement != GENERIC_REDACTION
        ):
            self._variants[variant] = replacement

    def register(self, secret: str | None, replacement: str = GENERIC_REDACTION) -> None:
        """Register a secret and its common encodings for scrubbing."""
        if not secret or not isinstance(secret, str):
            return
        stripped = secret.strip()
        if len(stripped) < MIN_SECRET_LEN:
            return

        candidates = {secret, stripped}
        parts = stripped.split(None, 1)
        if len(parts) == 2 and parts[0].lower() in _AUTH_SCHEMES:
            payload = parts[1].strip()
            if len(payload) >= MIN_SECRET_LEN:
                candidates.add(payload)

        if "\n" in secret or "\r" in secret:
            lf_norm = secret.replace("\r\n", "\n").replace("\r", "\n")
            candidates.add(lf_norm)
            candidates.add(lf_norm.replace("\n", "\r\n"))
            candidates.add(lf_norm.strip())
            candidates.add(lf_norm.strip().replace("\n", "\r\n"))

        for val in list(candidates):
            q_std = urllib.parse.quote(val, safe="")
            q_plus = urllib.parse.quote_plus(val)
            candidates.add(q_std)
            candidates.add(q_plus)
            if "%" in q_std:
                candidates.add(_lower_pct_escapes(q_std))
            if "%" in q_plus:
                candidates.add(_lower_pct_escapes(q_plus))
            candidates.add(html.escape(val, quote=True))
            raw_bytes = val.encode("utf-8")
            b64 = base64.b64encode(raw_bytes).decode("ascii")
            candidates.add(b64)
            candidates.add(b64.rstrip("="))
            b64_url = base64.urlsafe_b64encode(raw_bytes).decode("ascii")
            candidates.add(b64_url)
            candidates.add(b64_url.rstrip("="))
            candidates.add(json.dumps(val)[1:-1])
            candidates.add(json.dumps(val, ensure_ascii=False)[1:-1])

        if "\n" in secret or "\r" in secret:
            for raw_line in secret.splitlines():
                line = raw_line.strip()
                if len(line) < MIN_MULTILINE_LINE_LEN:
                    continue
                if line.startswith("-----BEGIN ") or line.startswith("-----END "):
                    continue
                candidates.add(line)

        for variant in candidates:
            self._add_variant(variant, replacement)

    def register_basic_pair(
        self,
        login: str | None,
        password: str | None,
        replacement: str = GENERIC_REDACTION,
    ) -> None:
        """Register combined login:password and Basic base64(login:password) variants."""
        if not login or not password:
            return
        if not isinstance(login, str) or not isinstance(password, str):
            return
        pair = f"{login}:{password}"
        url_pair = f"{urllib.parse.quote(login, safe='')}:{urllib.parse.quote(password, safe='')}"
        b64 = base64.b64encode(pair.encode("utf-8")).decode("ascii")
        self.register(pair, replacement=replacement)
        if url_pair != pair:
            self.register(url_pair, replacement=replacement)
        self.register(f"Basic {b64}", replacement=replacement)

    def scrub(self, text: str) -> str:
        """Replace all registered secret variants in a string."""
        if not text or not self._variants:
            return text
        result = text
        for variant in sorted(self._variants.keys(), key=len, reverse=True):
            if variant in result:
                result = result.replace(variant, self._variants[variant])
        return result

    def scrub_obj(self, obj: Any) -> Any:
        """Recursively scrub strings inside dicts, lists, and tuples."""
        if isinstance(obj, str):
            return self.scrub(obj)
        if isinstance(obj, dict):
            return {
                self.scrub_obj(k): self.scrub_obj(v)
                for k, v in obj.items()
            }
        if isinstance(obj, list):
            return [self.scrub_obj(item) for item in obj]
        if isinstance(obj, tuple):
            return tuple(self.scrub_obj(item) for item in obj)
        return obj
