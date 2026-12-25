"""Secret overwrite detection, optimistic concurrency, and confirmation store."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DEFAULT_CONFIRM_TTL_SECONDS = 300.0
DEFAULT_CONFIRM_MAX_ENTRIES = 128


@dataclass(frozen=True)
class StagedAction:
    """Decrypted staged confirmation action consumed by passwork_confirm_action."""

    operation: str
    payload: dict[str, Any]
    expected_fingerprint: str | None = None


def detect_secret_overwrite(
    existing: dict[str, Any],
    *,
    new_password: str | None = None,
    new_customs: list[dict[str, str]] | None = None,
) -> list[str]:
    """Return list of existing secret fields that would be overwritten or removed."""
    changes: list[str] = []

    if new_password is not None:
        if "password" in existing:
            old_pw = str(existing.get("password") or "")
            if old_pw != "" and new_password != old_pw:
                changes.append("password")
        elif "has_password" in existing:
            if existing.get("has_password"):
                changes.append("password")
        else:
            changes.append("password")

    if new_customs is not None:
        if "customs" in existing and isinstance(existing.get("customs"), list):
            old_customs = existing["customs"]
            new_by_name: dict[str, dict[str, str]] = {}
            for entry in new_customs:
                if not isinstance(entry, dict):
                    continue
                k = str(entry.get("name") or "").strip().lower()
                if k:
                    new_by_name[k] = {
                        "name": str(entry.get("name") or "").strip(),
                        "value": str(entry.get("value") or ""),
                        "type": str(entry.get("type") or "text").strip().lower(),
                    }

            for old in old_customs:
                if not isinstance(old, dict):
                    continue
                old_type = str(old.get("type") or "text").strip().lower()
                old_val = str(old.get("value") or "")
                old_name = str(old.get("name") or "").strip()
                if old_type not in ("password", "totp") or not old_val or not old_name:
                    continue
                key = old_name.lower()
                if key not in new_by_name:
                    changes.append(f"custom.{old_name} (removed)")
                elif new_by_name[key]["value"] != old_val:
                    changes.append(f"custom.{old_name}")
                elif new_by_name[key]["type"] == "text":
                    changes.append(f"custom.{old_name} (downgraded to text)")
        elif "custom_fields" in existing:
            for cf in existing.get("custom_fields") or []:
                if isinstance(cf, dict) and str(cf.get("type") or "").lower() in (
                    "password",
                    "totp",
                ):
                    changes.append(f"custom.{cf.get('name', 'unknown')}")
        elif any(
            isinstance(c, dict)
            and str(c.get("type") or "text").lower() in ("password", "totp")
            for c in new_customs
        ):
            changes.append("customs")

    return changes


def existing_secret_fingerprint(existing: dict[str, Any]) -> str:
    """Hash current secret state of an item for optimistic concurrency on confirmation."""
    pw = (
        str(existing.get("password") or "")
        if "password" in existing
        else str(bool(existing.get("has_password")))
    )
    secret_customs: list[tuple[str, str, str]] = []
    if isinstance(existing.get("customs"), list):
        for c in existing["customs"]:
            if not isinstance(c, dict):
                continue
            ctype = str(c.get("type") or "text").strip().lower()
            if ctype in ("password", "totp"):
                secret_customs.append(
                    (
                        str(c.get("name") or "").strip().lower(),
                        ctype,
                        str(c.get("value") or ""),
                    )
                )
    elif isinstance(existing.get("custom_fields"), list):
        for cf in existing["custom_fields"]:
            if not isinstance(cf, dict):
                continue
            ctype = str(cf.get("type") or "text").strip().lower()
            if ctype in ("password", "totp"):
                secret_customs.append(
                    (str(cf.get("name") or "").strip().lower(), ctype, "<present>")
                )
    secret_customs.sort()
    raw = json.dumps(
        {"pw": pw, "customs": secret_customs},
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class ConfirmationStore:
    """In-memory single-use, TTL-limited, bounded confirmation manager.

    Supports both:
    - Digest-only confirmation tokens (``issue`` / ``consume``) storing SHA-256 digests.
    - Staged action tokens (``stage`` / ``consume_staged``) storing payloads encrypted in
      memory with an ephemeral per-instance AES-256-GCM key (never plaintext secrets).
    """

    def __init__(
        self,
        *,
        ttl_seconds: float = DEFAULT_CONFIRM_TTL_SECONDS,
        max_entries: int = DEFAULT_CONFIRM_MAX_ENTRIES,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._ttl_seconds = float(ttl_seconds)
        self._max_entries = max(1, int(max_entries))
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[str, str, float]] = {}
        self._cipher = AESGCM(os.urandom(32))
        self._staged: dict[str, tuple[str, bytes, bytes, str | None, float]] = {}

    @property
    def ttl_seconds(self) -> int:
        return int(self._ttl_seconds)

    @staticmethod
    def compute_digest(operation: str, payload: dict[str, Any]) -> str:
        """Compute canonical SHA-256 digest binding a token to exact operation + payload."""
        canonical = json.dumps(
            {"op": operation, "payload": payload},
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _purge_expired(self, now: float) -> None:
        expired_entries = [tok for tok, (_, _, exp) in self._entries.items() if exp <= now]
        for tok in expired_entries:
            del self._entries[tok]
        expired_staged = [tok for tok, (*_, exp) in self._staged.items() if exp <= now]
        for tok in expired_staged:
            del self._staged[tok]

    def issue(self, operation: str, digest: str) -> str:
        """Issue a new random single-use confirmation token for (operation, digest)."""
        with self._lock:
            now = self._clock()
            self._purge_expired(now)
            while len(self._entries) >= self._max_entries:
                oldest_tok = next(iter(self._entries))
                del self._entries[oldest_tok]
            token = f"cfm_{secrets.token_hex(8)}"
            self._entries[token] = (operation, digest, now + self._ttl_seconds)
            return token

    def consume(self, token: str, operation: str, digest: str) -> tuple[bool, str]:
        """Validate and consume a digest-bound confirmation token (single-use)."""
        if not isinstance(token, str):
            return False, "Confirmation token is invalid."
        clean_tok = token.strip()
        if not clean_tok:
            return False, "Confirmation token is empty."
        if len(clean_tok) > 128 or not clean_tok.startswith("cfm_"):
            return False, "Confirmation token is invalid or expired."

        with self._lock:
            now = self._clock()
            self._purge_expired(now)
            entry = self._entries.get(clean_tok)
            if entry is None:
                return False, "Confirmation token is invalid or expired."
            stored_op, stored_digest, _ = entry
            if stored_op != operation:
                return False, "Confirmation token was issued for a different operation."
            if not secrets.compare_digest(stored_digest, digest):
                return (
                    False,
                    "Confirmation token does not match the current parameters (or target item changed).",
                )
            del self._entries[clean_tok]
            return True, ""

    def stage(
        self,
        operation: str,
        payload: dict[str, Any],
        *,
        expected_fingerprint: str | None = None,
    ) -> str:
        """Encrypt and stage a pending action in memory; return a single-use confirm token."""
        raw_bytes = json.dumps(
            payload, ensure_ascii=False, separators=(",", ":")
        ).encode("utf-8")
        with self._lock:
            now = self._clock()
            self._purge_expired(now)
            while len(self._staged) >= self._max_entries:
                oldest_tok = next(iter(self._staged))
                del self._staged[oldest_tok]
            token = f"cfm_{secrets.token_hex(8)}"
            nonce = os.urandom(12)
            aad = f"{token}:{operation}".encode()
            ciphertext = self._cipher.encrypt(nonce, raw_bytes, aad)
            self._staged[token] = (
                operation,
                nonce,
                ciphertext,
                expected_fingerprint,
                now + self._ttl_seconds,
            )
            return token

    def consume_staged(self, token: str) -> tuple[StagedAction | None, str]:
        """Atomically pop, expire-check, and decrypt a staged action (single-use)."""
        if not isinstance(token, str):
            return None, "Confirmation token is invalid."
        clean_tok = token.strip()
        if not clean_tok:
            return None, "Confirmation token is empty."
        if len(clean_tok) > 128 or not clean_tok.startswith("cfm_"):
            return None, "Confirmation token is invalid or expired."

        with self._lock:
            now = self._clock()
            self._purge_expired(now)
            entry = self._staged.pop(clean_tok, None)

        if entry is None:
            return None, "Confirmation token is invalid or expired."

        operation, nonce, ciphertext, expected_fp, _ = entry
        aad = f"{clean_tok}:{operation}".encode()
        try:
            plaintext = self._cipher.decrypt(nonce, ciphertext, aad)
            payload = json.loads(plaintext.decode("utf-8"))
        except (InvalidTag, ValueError, UnicodeDecodeError):
            return None, "Confirmation token could not be verified."
        if not isinstance(payload, dict):
            return None, "Confirmation token payload is invalid."
        return (
            StagedAction(
                operation=operation,
                payload=payload,
                expected_fingerprint=expected_fp,
            ),
            "",
        )
