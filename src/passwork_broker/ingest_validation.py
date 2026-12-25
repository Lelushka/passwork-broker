"""Field-level and payload-level validation for passwork-ingest."""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass
from typing import Any

from passwork_broker.dedup import _WORD_SPLIT_RE, _norm_text
from passwork_broker.secret_detection import (
    _GENERIC_LOGIN_PLACEHOLDERS,
    _SSH_PUBKEY_PREFIXES,
    _contains_embedded_secret,
    _extract_secret_values,
    _is_valid_hostname,
    detect_secret_like_string,
    suggest_logical_login,
)

MIN_NAME_LEN = 4
MAX_NAME_LEN = 140
MIN_DESCRIPTION_LEN = 10
MAX_LOGIN_LEN = 128
MIN_TAGS_COUNT = 2
MAX_TAGS_COUNT = 20
MAX_TAG_LEN = 64

ALLOWED_CUSTOM_TYPES = frozenset({"text", "password", "totp"})
_BLOCKED_URL_SCHEMES = frozenset(
    {"javascript", "data", "file", "vbscript", "mailto", "about", "blob"}
)
_RFC_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*$")

_GENERIC_NAMES = frozenset(
    {
        "api key",
        "api token",
        "access token",
        "new item",
        "new secret",
        "my secret",
        "my password",
        "my token",
        "login password",
        "secret key",
        "test item",
        "user credentials",
    }
)

_SAFE_CUSTOM_NAMES = frozenset(
    {
        "public_key",
        "pubkey",
        "ssh_public_key",
        "token_type",
        "token_url",
        "token_endpoint",
        "auth_type",
        "auth_mode",
        "auth_method",
        "auth_url",
        "auth_header",
        "header_name",
        "key_id",
        "kid",
        "key_name",
        "secret_name",
        "secret_arn",
        "secret_id",
        "secret_path",
        "password_policy",
        "client_id",
        "tenant_id",
        "org_id",
        "project_id",
        "account_id",
        "app_id",
    }
)
_SENSITIVE_CUSTOM_NAME_RE = re.compile(
    r"(?:^|[_\-\s.])(?:secret|password|passwd|pwd|private[_\-]?key|privkey|api[_\-]?key|"
    r"apikey|access[_\-]?key|token|pat|bearer|cookie|session[_\-]?key|signing[_\-]?key|"
    r"encryption[_\-]?key|master[_\-]?key|client[_\-]?secret|refresh[_\-]?token|"
    r"access[_\-]?token|auth[_\-]?token)(?:$|[_\-\s.])",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ValidationIssue:
    """Single actionable validation error."""

    field: str
    code: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"field": self.field, "code": self.code, "message": self.message}


def _is_sensitive_custom_name(field_name: str) -> bool:
    norm = field_name.strip().lower()
    if norm in _SAFE_CUSTOM_NAMES:
        return False
    return bool(_SENSITIVE_CUSTOM_NAME_RE.search(norm))


def validate_customs(
    customs: list[dict[str, Any]] | None,
    *,
    secret_values: list[str] | None = None,
) -> tuple[list[dict[str, str]], list[ValidationIssue]]:
    """Validate and normalize Passwork custom fields."""
    if customs is None:
        return [], []
    if not isinstance(customs, list):
        return [], [
            ValidationIssue(
                "customs",
                "invalid_type",
                "customs must be a list of {'name','value','type'} objects.",
            )
        ]

    issues: list[ValidationIssue] = []
    normalized: list[dict[str, str]] = []
    seen_names: set[str] = set()
    extra_secrets = list(secret_values or [])

    parsed_entries: list[tuple[int, str, str, str]] = []
    for idx, entry in enumerate(customs):
        if not isinstance(entry, dict):
            issues.append(
                ValidationIssue(
                    f"customs[{idx}]",
                    "invalid_entry",
                    "Each custom field must be an object with 'name', 'value', and 'type'.",
                )
            )
            continue

        raw_name = entry.get("name")
        fname = str(raw_name).strip() if isinstance(raw_name, str) else ""
        ftype_raw = entry.get("type")
        ftype = str(ftype_raw if ftype_raw is not None else "text").strip().lower() or "text"

        if not fname:
            issues.append(
                ValidationIssue(
                    f"customs[{idx}].name",
                    "required",
                    "Custom field 'name' must not be empty.",
                )
            )
            continue

        lower_name = fname.lower()
        if lower_name in seen_names:
            issues.append(
                ValidationIssue(
                    f"customs[{idx}].name",
                    "duplicate_custom",
                    f"Duplicate custom field name '{fname}'.",
                )
            )
            continue
        seen_names.add(lower_name)

        raw_val = entry.get("value")
        if raw_val is None or isinstance(raw_val, (dict, list)):
            issues.append(
                ValidationIssue(
                    f"customs[{idx}].value",
                    "required",
                    f"Custom field '{fname}' must have a non-empty scalar value.",
                )
            )
            continue

        if isinstance(raw_val, bool):
            fval = "true" if raw_val else "false"
        elif isinstance(raw_val, str):
            fval = raw_val if ftype == "password" else raw_val.strip()
        else:
            fval = str(raw_val).strip()

        if not fval.strip():
            issues.append(
                ValidationIssue(
                    f"customs[{idx}].value",
                    "required",
                    f"Custom field '{fname}' must have a non-empty value.",
                )
            )
            continue

        if ftype not in ALLOWED_CUSTOM_TYPES:
            issues.append(
                ValidationIssue(
                    f"customs[{idx}].type",
                    "invalid_custom_type",
                    f"Custom field '{fname}' has unsupported type '{ftype}'. Use 'text', 'password', or 'totp'.",
                )
            )
            continue

        parsed_entries.append((idx, fname, fval, ftype))

    all_secrets = extra_secrets + _extract_secret_values(
        None,
        [{"name": n, "value": v, "type": t} for _, n, v, t in parsed_entries],
    )

    for idx, fname, fval, ftype in parsed_entries:
        lower_name = fname.lower()
        if ftype == "text":
            if _is_sensitive_custom_name(fname):
                issues.append(
                    ValidationIssue(
                        f"customs[{idx}].type",
                        "secret_custom_as_text",
                        f"Custom field '{fname}' looks sensitive; set type='password' instead of 'text'.",
                    )
                )
            elif (
                any(fval.strip().lower() == sec.lower() for sec in all_secrets)
                or _contains_embedded_secret(fval, all_secrets)
                or (
                    detect_secret_like_string(fval) is not None
                    and lower_name not in _SAFE_CUSTOM_NAMES
                )
            ):
                issues.append(
                    ValidationIssue(
                        f"customs[{idx}].type",
                        "secret_value_as_text",
                        f"Custom field '{fname}' value looks like or contains a secret/token; set type='password'.",
                    )
                )

        normalized.append({"name": fname, "value": fval, "type": ftype})

    return normalized, issues


def validate_name(name: str, secret_values: list[str]) -> tuple[str, list[ValidationIssue]]:
    """Validate item name: service + role, no rigid regex, no raw secrets."""
    clean = (name or "").strip()
    issues: list[ValidationIssue] = []

    if not clean:
        issues.append(
            ValidationIssue(
                "name",
                "required",
                "name is required. Include service and role/purpose, e.g. 'GitLab — CI Deploy Token (prod)'.",
            )
        )
        return clean, issues

    if len(clean) < MIN_NAME_LEN:
        issues.append(
            ValidationIssue(
                "name",
                "too_short",
                f"name is too short (min {MIN_NAME_LEN} chars). Include service and role/purpose.",
            )
        )
    elif len(clean) > MAX_NAME_LEN:
        issues.append(
            ValidationIssue(
                "name",
                "too_long",
                f"name exceeds {MAX_NAME_LEN} chars.",
            )
        )

    words = [w for w in _WORD_SPLIT_RE.split(clean) if w]
    if len(words) < 2:
        issues.append(
            ValidationIssue(
                "name",
                "missing_role",
                "name should include both service and role/purpose (at least 2 words), "
                "e.g. 'GitLab — CI API Token (prod)' or 'Billing Postgres RO'.",
            )
        )
    elif " ".join(w.lower() for w in words) in _GENERIC_NAMES:
        issues.append(
            ValidationIssue(
                "name",
                "too_generic",
                "name is too generic. Include the specific service name and role/purpose.",
            )
        )

    if _contains_embedded_secret(clean, secret_values):
        issues.append(
            ValidationIssue(
                "name",
                "secret_in_name",
                "name must never contain raw passwords or tokens.",
            )
        )
    elif detect_secret_like_string(clean) is not None:
        issues.append(
            ValidationIssue(
                "name",
                "secret_in_name",
                "name looks like a raw secret/token instead of a human-readable service title.",
            )
        )

    return clean, issues


def validate_login(
    login: str,
    secret_values: list[str],
    *,
    name: str = "",
    url: str = "",
) -> tuple[str, list[ValidationIssue], str | None]:
    """Validate login: required, never a token/password, logical identifier for token creds."""
    clean = (login or "").strip()
    issues: list[ValidationIssue] = []
    suggested: str | None = None

    def _suggest() -> str:
        nonlocal suggested
        if suggested is None:
            suggested = suggest_logical_login(name, url)
        return suggested

    if not clean:
        hint = _suggest()
        issues.append(
            ValidationIssue(
                "login",
                "required",
                f"login is required. For token-only credentials, invent a clear logical identifier (e.g. '{hint}').",
            )
        )
        return clean, issues, suggested

    if "\n" in clean or "\r" in clean or "\t" in clean:
        hint = _suggest()
        issues.append(
            ValidationIssue(
                "login",
                "invalid_chars",
                f"login must be a single-line identifier without control characters (e.g. '{hint}').",
            )
        )
        return clean, issues, suggested

    if len(clean) > MAX_LOGIN_LEN:
        hint = _suggest()
        issues.append(
            ValidationIssue(
                "login",
                "too_long",
                f"login exceeds {MAX_LOGIN_LEN} chars and looks like a key/token. Use a logical identifier (e.g. '{hint}').",
            )
        )
        return clean, issues, suggested

    if "://" in clean:
        hint = _suggest()
        issues.append(
            ValidationIssue(
                "login",
                "url_in_login",
                f"login must be a username or logical identifier, not a URL (e.g. '{hint}'). Put URLs in 'url'.",
            )
        )
        return clean, issues, suggested

    lower = clean.lower()
    if lower.startswith(_SSH_PUBKEY_PREFIXES):
        hint = _suggest()
        issues.append(
            ValidationIssue(
                "login",
                "key_in_login",
                f"login must not contain an SSH public key; store it in customs (name='public_key', type='text') "
                f"and use a logical login (e.g. '{hint}').",
            )
        )
        return clean, issues, suggested

    if lower in _GENERIC_LOGIN_PLACEHOLDERS:
        hint = _suggest()
        issues.append(
            ValidationIssue(
                "login",
                "generic_placeholder",
                f"login '{clean}' is a generic placeholder. Use the real username or a descriptive service identifier (e.g. '{hint}').",
            )
        )
        return clean, issues, suggested

    if any(lower == sec.lower() for sec in secret_values):
        hint = _suggest()
        issues.append(
            ValidationIssue(
                "login",
                "login_duplicates_secret",
                f"login must not duplicate password/secret. Store the secret only in 'password' and use a logical login (e.g. '{hint}').",
            )
        )
        return clean, issues, suggested

    for sec in secret_values:
        if len(sec) >= 6 and sec in clean:
            hint = _suggest()
            issues.append(
                ValidationIssue(
                    "login",
                    "login_contains_secret",
                    f"login must not contain the password/secret. Use a logical identifier (e.g. '{hint}').",
                )
            )
            return clean, issues, suggested
        if len(clean) >= 12 and clean in sec:
            hint = _suggest()
            issues.append(
                ValidationIssue(
                    "login",
                    "login_part_of_secret",
                    f"login appears to be copied from the secret/token. Use a logical identifier (e.g. '{hint}').",
                )
            )
            return clean, issues, suggested

    secret_reason = detect_secret_like_string(clean)
    if secret_reason is not None:
        hint = _suggest()
        issues.append(
            ValidationIssue(
                "login",
                "login_looks_like_secret",
                f"login looks like a secret ({secret_reason}). Put tokens/keys in 'password' (or password custom field) "
                f"and use a logical service identifier in 'login' (e.g. '{hint}').",
            )
        )
        return clean, issues, suggested

    return clean, issues, suggested


def validate_url(url: str, secret_values: list[str]) -> tuple[str, list[ValidationIssue]]:
    """Validate URL: required, valid scheme + hostname + port, no embedded credentials/secrets."""
    clean = (url or "").strip()
    issues: list[ValidationIssue] = []

    if not clean:
        issues.append(
            ValidationIssue(
                "url",
                "required",
                "url is required for Domain Binding (e.g. 'https://gitlab.example.com' or 'postgres://db.internal.example:5432').",
            )
        )
        return clean, issues

    if _contains_embedded_secret(clean, secret_values) or (
        "://" not in clean and detect_secret_like_string(clean) is not None
    ):
        issues.append(
            ValidationIssue(
                "url",
                "secret_in_url",
                "url must not contain raw tokens or secrets.",
            )
        )
        if "://" not in clean:
            return clean, issues

    if any(ch.isspace() for ch in clean):
        issues.append(
            ValidationIssue(
                "url",
                "invalid_url",
                "url must not contain whitespace.",
            )
        )
        return clean, issues

    if "://" not in clean:
        issues.append(
            ValidationIssue(
                "url",
                "missing_scheme",
                f"url must include an explicit scheme (e.g. 'https://{clean}' or 'postgres://host:5432').",
            )
        )
        return clean, issues

    try:
        parsed = urllib.parse.urlsplit(clean)
        _ = parsed.port
    except ValueError:
        issues.append(
            ValidationIssue(
                "url",
                "invalid_url",
                "url could not be parsed (check syntax and port number). Provide a valid URL like 'https://service.example.com'.",
            )
        )
        return clean, issues

    scheme = (parsed.scheme or "").lower()
    if not _RFC_SCHEME_RE.match(scheme) or scheme in _BLOCKED_URL_SCHEMES:
        issues.append(
            ValidationIssue(
                "url",
                "invalid_scheme",
                f"Unsupported URL scheme '{parsed.scheme}'. Use https://, http://, postgres://, redis://, ssh://, etc.",
            )
        )

    host = (parsed.hostname or "").lower().rstrip(".")
    if not _is_valid_hostname(host):
        issues.append(
            ValidationIssue(
                "url",
                "invalid_host",
                "url must include a valid hostname (e.g. 'https://gitlab.example.com' or 'postgres://db.internal.example:5432').",
            )
        )

    if parsed.username is not None or parsed.password is not None:
        issues.append(
            ValidationIssue(
                "url",
                "credentials_in_url",
                "url must not embed credentials (user:password@host). Store username in 'login' and secret in 'password'.",
            )
        )

    return clean, issues


def validate_tags(
    tags: list[str] | None, secret_values: list[str]
) -> tuple[list[str], list[ValidationIssue]]:
    """Validate tags: required >=2 lowercase descriptive tags without spaces or raw secrets."""
    issues: list[ValidationIssue] = []

    if tags is None or not isinstance(tags, list):
        issues.append(
            ValidationIssue(
                "tags",
                "required",
                "tags is required: provide at least 2 lowercase tags (service + type + env, e.g. ['gitlab','pat','prod']).",
            )
        )
        return [], issues

    cleaned: list[str] = []
    seen: set[str] = set()
    descriptive_count = 0

    for idx, raw_tag in enumerate(tags):
        if not isinstance(raw_tag, str):
            issues.append(
                ValidationIssue(
                    f"tags[{idx}]",
                    "invalid_type",
                    "Each tag must be a lowercase string.",
                )
            )
            continue
        tag = raw_tag.strip()
        if not tag:
            issues.append(
                ValidationIssue(
                    f"tags[{idx}]",
                    "empty_tag",
                    "Tags must not be empty.",
                )
            )
            continue

        is_allow_host = tag.lower().startswith("allow-host:")
        if (
            _contains_embedded_secret(tag, secret_values)
            or (not is_allow_host and detect_secret_like_string(tag) is not None)
        ):
            issues.append(
                ValidationIssue(
                    f"tags[{idx}]",
                    "secret_in_tag",
                    "Tags must never contain raw passwords or tokens.",
                )
            )
            continue

        if len(tag) > MAX_TAG_LEN:
            issues.append(
                ValidationIssue(
                    f"tags[{idx}]",
                    "too_long",
                    f"Tag at index {idx} exceeds {MAX_TAG_LEN} chars.",
                )
            )
            continue
        if any(ch.isspace() for ch in tag):
            suggested_tag = re.sub(r"\s+", "-", tag.lower())
            issues.append(
                ValidationIssue(
                    f"tags[{idx}]",
                    "whitespace_in_tag",
                    f"Tag '{tag}' must not contain spaces (use '{suggested_tag}').",
                )
            )
            continue
        if tag != tag.lower():
            issues.append(
                ValidationIssue(
                    f"tags[{idx}]",
                    "tag_not_lowercase",
                    f"Tag '{tag}' must be lowercase ('{tag.lower()}').",
                )
            )
            continue
        if is_allow_host:
            raw_host = tag[len("allow-host:") :].strip()
            host_candidate = (
                raw_host.strip("[]")
                if raw_host.startswith("[") and raw_host.endswith("]")
                else raw_host
            )
            if (
                "://" in raw_host
                or "/" in raw_host
                or "@" in raw_host
                or not _is_valid_hostname(host_candidate)
            ):
                issues.append(
                    ValidationIssue(
                        f"tags[{idx}]",
                        "invalid_allow_host",
                        f"Tag '{tag}' must specify a clean hostname/IP after 'allow-host:' (e.g. 'allow-host:api2.example.com').",
                    )
                )
                continue

        if tag not in seen:
            seen.add(tag)
            cleaned.append(tag)
            if not is_allow_host:
                descriptive_count += 1

    if descriptive_count < MIN_TAGS_COUNT:
        issues.append(
            ValidationIssue(
                "tags",
                "too_few_tags",
                f"Provide at least {MIN_TAGS_COUNT} unique lowercase descriptive tags "
                "(service + type + env, e.g. ['gitlab','pat','prod']; allow-host:* does not count).",
            )
        )
    elif len(cleaned) > MAX_TAGS_COUNT:
        issues.append(
            ValidationIssue(
                "tags",
                "too_many_tags",
                f"Too many tags (max {MAX_TAGS_COUNT}).",
            )
        )

    return cleaned, issues


def validate_description(
    description: str,
    secret_values: list[str],
    *,
    name: str = "",
) -> tuple[str, list[ValidationIssue]]:
    """Validate description: required >=10 meaningful chars, no raw secrets."""
    clean = (description or "").strip()
    issues: list[ValidationIssue] = []

    if not clean:
        issues.append(
            ValidationIssue(
                "description",
                "required",
                "description is required (min 10 chars): explain purpose and auth format "
                "(e.g. 'CI deploy token; Auth: Header PRIVATE-TOKEN: <password>').",
            )
        )
        return clean, issues

    if len(clean) < MIN_DESCRIPTION_LEN:
        issues.append(
            ValidationIssue(
                "description",
                "too_short",
                f"description must be at least {MIN_DESCRIPTION_LEN} chars and explain purpose + auth format.",
            )
        )

    words = [w for w in _WORD_SPLIT_RE.split(clean) if w]
    if len(words) < 2 or not any(ch.isalpha() for ch in clean):
        issues.append(
            ValidationIssue(
                "description",
                "not_meaningful",
                "description must be a meaningful phrase (purpose + auth format), not a single token or numbers.",
            )
        )

    if name and (
        clean.lower() == name.strip().lower()
        or (_norm_text(clean) and _norm_text(clean) == _norm_text(name))
    ):
        issues.append(
            ValidationIssue(
                "description",
                "duplicates_name",
                "description must add context (purpose + auth format) instead of repeating 'name'.",
            )
        )

    if _contains_embedded_secret(clean, secret_values):
        issues.append(
            ValidationIssue(
                "description",
                "secret_in_description",
                "description must never contain raw passwords or tokens "
                "(use placeholders like '<password>' or '<token>' to document auth format).",
            )
        )

    return clean, issues


def validate_save_payload(
    *,
    vault_id: str,
    name: str,
    login: str,
    password: str,
    url: str,
    tags: list[str] | None,
    description: str,
    folder_id: str | None = None,
    customs: list[dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], list[ValidationIssue], str | None]:
    """Validate all required fields for passwork_save_item and return normalized values."""
    issues: list[ValidationIssue] = []

    clean_vault = (vault_id or "").strip()
    if not clean_vault:
        issues.append(ValidationIssue("vault_id", "required", "vault_id is required."))

    clean_folder = (
        folder_id.strip() if isinstance(folder_id, str) and folder_id.strip() else None
    )
    raw_password = password if isinstance(password, str) else ""
    is_whitespace_only_password = bool(raw_password) and not raw_password.strip()
    clean_password = "" if is_whitespace_only_password else raw_password

    primary_secrets = _extract_secret_values(clean_password, None)
    norm_customs, custom_issues = validate_customs(customs, secret_values=primary_secrets)
    issues.extend(custom_issues)

    has_secret_custom = any(
        c["type"] in ("password", "totp") and c["value"].strip() for c in norm_customs
    )
    if is_whitespace_only_password and has_secret_custom:
        issues.append(
            ValidationIssue(
                "password",
                "whitespace_only",
                "password must not be whitespace-only; pass '' to omit it when using a secret custom field.",
            )
        )
    elif not clean_password.strip() and not has_secret_custom:
        issues.append(
            ValidationIssue(
                "password",
                "required",
                "At least one secret is required: provide 'password' or a custom field with type='password'.",
            )
        )

    secret_values = _extract_secret_values(clean_password, norm_customs)

    clean_name, name_issues = validate_name(name, secret_values)
    issues.extend(name_issues)

    clean_url, url_issues = validate_url(url, secret_values)
    issues.extend(url_issues)

    clean_login, login_issues, suggested_login = validate_login(
        login, secret_values, name=clean_name, url=clean_url
    )
    issues.extend(login_issues)

    clean_tags, tag_issues = validate_tags(tags, secret_values)
    issues.extend(tag_issues)

    clean_desc, desc_issues = validate_description(
        description, secret_values, name=clean_name
    )
    issues.extend(desc_issues)

    normalized = {
        "vault_id": clean_vault,
        "folder_id": clean_folder,
        "name": clean_name,
        "login": clean_login,
        "password": clean_password,
        "url": clean_url,
        "tags": clean_tags,
        "description": clean_desc,
        "customs": norm_customs if customs is not None else None,
    }
    return normalized, issues, suggested_login


def validate_update_payload(
    existing: dict[str, Any],
    *,
    name: str | None = None,
    login: str | None = None,
    password: str | None = None,
    url: str | None = None,
    tags: list[str] | None = None,
    description: str | None = None,
    customs: list[dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], list[ValidationIssue], str | None]:
    """Validate updated fields for passwork_update_item against existing + new item state."""
    issues: list[ValidationIssue] = []
    suggested_login: str | None = None

    if all(v is None for v in (name, login, password, url, tags, description, customs)):
        issues.append(
            ValidationIssue(
                "fields",
                "no_changes",
                "Provide at least one field to update (name, login, password, url, tags, description, or customs).",
            )
        )
        return {}, issues, None

    is_whitespace_only_password = (
        isinstance(password, str) and bool(password) and not password.strip()
    )
    clean_new_password = (
        "" if is_whitespace_only_password else (password if isinstance(password, str) else None)
    )

    existing_password = str(existing.get("password") or "") if "password" in existing else ""
    existing_customs = (
        existing.get("customs") if isinstance(existing.get("customs"), list) else []
    )
    pre_secrets = _extract_secret_values(
        existing_password, existing_customs
    ) + _extract_secret_values(clean_new_password, None)

    norm_customs: list[dict[str, str]] | None = None
    if customs is not None:
        norm_customs, custom_issues = validate_customs(customs, secret_values=pre_secrets)
        issues.extend(custom_issues)

    effective_password = (
        clean_new_password if clean_new_password is not None else existing_password
    )
    effective_customs = norm_customs if customs is not None else existing_customs

    if password is not None or customs is not None:
        has_pw = (
            bool(effective_password.strip())
            if ("password" in existing or password is not None)
            else bool(existing.get("has_password"))
        )
        if customs is not None or "customs" in existing:
            has_secret_custom = any(
                isinstance(c, dict)
                and str(c.get("type") or "text").strip().lower() in ("password", "totp")
                and str(c.get("value") or "").strip()
                for c in (effective_customs or [])
            )
        else:
            has_secret_custom = any(
                isinstance(cf, dict)
                and str(cf.get("type") or "text").strip().lower() in ("password", "totp")
                for cf in (existing.get("custom_fields") or [])
            )
        if is_whitespace_only_password and has_secret_custom:
            issues.append(
                ValidationIssue(
                    "password",
                    "whitespace_only",
                    "password must not be whitespace-only; pass '' to clear it when a secret custom field is present.",
                )
            )
        elif not has_pw and not has_secret_custom:
            issues.append(
                ValidationIssue(
                    "password",
                    "cannot_clear_last_secret",
                    "Cannot remove the last secret from an item. Keep 'password' or a type='password' custom field.",
                )
            )

    secret_values = _extract_secret_values(
        existing_password, existing_customs
    ) + _extract_secret_values(clean_new_password, norm_customs)

    effective_name = name if name is not None else str(existing.get("name") or "")
    effective_url = url if url is not None else str(existing.get("url") or "")

    updates: dict[str, Any] = {}

    if name is not None:
        clean_name, name_issues = validate_name(name, secret_values)
        issues.extend(name_issues)
        updates["name"] = clean_name
        effective_name = clean_name

    if url is not None:
        clean_url, url_issues = validate_url(url, secret_values)
        issues.extend(url_issues)
        updates["url"] = clean_url
        effective_url = clean_url

    if login is not None:
        clean_login, login_issues, suggested_login = validate_login(
            login, secret_values, name=effective_name, url=effective_url
        )
        issues.extend(login_issues)
        updates["login"] = clean_login
    elif clean_new_password is not None and "login" in existing:
        existing_login = str(existing.get("login") or "").strip()
        new_pw_variants = _extract_secret_values(clean_new_password, None)
        if existing_login and any(
            existing_login.lower() == v.lower() for v in new_pw_variants
        ):
            issues.append(
                ValidationIssue(
                    "password",
                    "password_duplicates_login",
                    "New password must not equal the item's existing login.",
                )
            )

    if tags is not None:
        clean_tags, tag_issues = validate_tags(tags, secret_values)
        issues.extend(tag_issues)
        updates["tags"] = clean_tags

    if description is not None:
        clean_desc, desc_issues = validate_description(
            description, secret_values, name=effective_name
        )
        issues.extend(desc_issues)
        updates["description"] = clean_desc

    if clean_new_password is not None:
        updates["password"] = clean_new_password

    if customs is not None:
        updates["customs"] = norm_customs

    return updates, issues, suggested_login
