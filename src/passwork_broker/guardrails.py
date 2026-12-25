"""Guardrails for placeholder parsing, domain binding, and secret capture."""

from __future__ import annotations

import ipaddress
import re
import urllib.parse
from typing import Any

from passwork_broker.redactor import SecretRedactor

PLACEHOLDER_RE = re.compile(r"\{\{pw:([A-Za-z0-9_\-]+):([A-Za-z0-9_.\-]+)\}\}")
_SEGMENT_RE = re.compile(r"^([^\[\]]+)(?:\[(\d+)\])?$")
_INDEX_ONLY_RE = re.compile(r"^\[(\d+)\]$")


class DomainBindingError(ValueError):
    """Raised when an HTTP request tries to send a secret to an unauthorized host."""


def _is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _normalize_hostname(host: str) -> str | None:
    clean = host.strip().lower().rstrip(".")
    if not clean:
        return None
    if _is_ip_address(clean):
        return clean
    if not clean.isascii():
        try:
            clean = clean.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return None
    return clean


def _extract_host(url_str: str) -> str | None:
    if not url_str or not isinstance(url_str, str):
        return None
    candidate = url_str.strip()
    if not candidate:
        return None
    if "://" not in candidate:
        candidate = f"https://{candidate}"
    try:
        parsed = urllib.parse.urlsplit(candidate)
    except ValueError:
        return None
    if not parsed.hostname:
        return None
    return _normalize_hostname(parsed.hostname)


def get_allowed_hosts(item_meta: dict[str, Any]) -> set[str]:
    """Collect allowed hosts from an item's url field and allow-host:* tags."""
    allowed: set[str] = set()
    url_host = _extract_host(str(item_meta.get("url") or ""))
    if url_host:
        allowed.add(url_host)

    for tag in item_meta.get("tags") or []:
        if not isinstance(tag, str):
            continue
        stripped = tag.strip()
        if stripped.lower().startswith("allow-host:"):
            raw_host = stripped[len("allow-host:") :].strip()
            host = _extract_host(raw_host)
            if host:
                allowed.add(host)

    return allowed


def validate_http_target(
    target_url: str, referenced_items: list[dict[str, Any]]
) -> None:
    """Validate scheme and enforce domain binding for referenced Passwork items."""
    try:
        parsed = urllib.parse.urlsplit(target_url.strip())
        _ = parsed.port
    except ValueError as exc:
        raise DomainBindingError(f"Invalid target URL: {exc}") from exc

    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise DomainBindingError(
            f"Unsupported URL scheme '{parsed.scheme}'. Only http and https are allowed."
        )
    target_host = _normalize_hostname(parsed.hostname) if parsed.hostname else None
    if not target_host:
        raise DomainBindingError("Target URL must include a valid hostname.")

    for item in referenced_items:
        allowed = get_allowed_hosts(item)
        if not allowed:
            continue
        if any(
            target_host == host
            or (not _is_ip_address(host) and target_host.endswith(f".{host}"))
            for host in allowed
        ):
            continue
        item_id = item.get("id", "unknown")
        item_name = item.get("name", "unnamed")
        raise DomainBindingError(
            f"Domain binding blocked sending secrets from item '{item_name}' (id={item_id}) "
            f"to host '{target_host}'. Allowed hosts: {sorted(allowed)}."
        )


def extract_json_path(data: Any, path: str) -> str | None:
    """Extract a scalar value from parsed JSON using dotted/bracket path syntax."""
    if not path or not isinstance(path, str):
        return None
    normalized = path.strip()
    if normalized.startswith("$."):
        normalized = normalized[2:]
    elif normalized.startswith("$"):
        normalized = normalized[1:]
    normalized = normalized.lstrip(".")
    if not normalized:
        return None

    current = data
    for segment in normalized.split("."):
        if current is None:
            return None
        idx_only = _INDEX_ONLY_RE.match(segment)
        if idx_only:
            idx = int(idx_only.group(1))
            if not isinstance(current, list) or idx >= len(current):
                return None
            current = current[idx]
            continue

        match = _SEGMENT_RE.match(segment)
        if not match:
            return None
        key, idx_str = match.group(1), match.group(2)
        if not isinstance(current, dict) or key not in current:
            return None
        current = current[key]
        if idx_str is not None:
            idx = int(idx_str)
            if not isinstance(current, list) or idx >= len(current):
                return None
            current = current[idx]

    if current is None or isinstance(current, (dict, list)):
        return None
    return str(current)


def extract_regex_group(text: str, pattern: str, group: int = 1) -> str | None:
    """Extract a secret from text using a regular expression."""
    if not text or not pattern:
        return None
    compiled = re.compile(pattern, re.MULTILINE)
    match = compiled.search(text)
    if not match:
        return None
    if compiled.groups == 0 and group == 1:
        return match.group(0)
    try:
        return match.group(group)
    except IndexError:
        return None


def apply_capture(
    raw_payload: Any,
    capture_spec: dict[str, Any],
    adapter: Any,
    redactor: SecretRedactor,
    is_json: bool,
) -> dict[str, Any]:
    """Capture a newly issued secret from response/stdout and save it to Passwork."""
    vault_id = capture_spec.get("vault_id")
    name = capture_spec.get("name")
    if not vault_id or not name:
        raise ValueError("capture_to_passwork requires 'vault_id' and 'name'.")

    extracted: str | None = None
    if is_json and capture_spec.get("json_path"):
        extracted = extract_json_path(raw_payload, str(capture_spec["json_path"]))
    elif capture_spec.get("regex"):
        text_payload = (
            raw_payload if isinstance(raw_payload, str) else str(raw_payload or "")
        )
        group = int(capture_spec.get("group", 1))
        extracted = extract_regex_group(text_payload, str(capture_spec["regex"]), group)
    elif not is_json and capture_spec.get("json_path"):
        raise ValueError("json_path capture requires a JSON response payload.")
    else:
        raise ValueError(
            "capture_to_passwork requires 'json_path' (for JSON) or 'regex'."
        )

    if not extracted:
        return {"captured": False, "reason": "Pattern did not match"}

    # Register BEFORE create_item so any error raised by Passwork never echoes the captured secret
    redactor.register(extracted)
    created = adapter.create_item(
        vault_id=str(vault_id),
        name=str(name),
        folder_id=capture_spec.get("folder_id"),
        login=str(capture_spec.get("login") or ""),
        password=extracted,
        url=str(capture_spec.get("url") or ""),
        tags=capture_spec.get("tags"),
        description=str(capture_spec.get("description") or ""),
    )
    redactor.register(extracted, replacement=f"[SAVED -> pw:{created['id']}]")
    return {
        "captured": True,
        "item_id": created["id"],
        "name": created["name"],
    }
