"""Backwards-compatible facade for passwork-ingest policy modules.

Implementation is split across cohesive modules:
- ``secret_detection``: token/secret heuristics, hostname validation, logical login suggestions
- ``ingest_validation``: field and payload validators for save/update
- ``dedup``: target-vault item and sibling-folder duplicate detection
- ``confirmation``: secret overwrite detection, fingerprinting, and encrypted confirmation store
"""

from __future__ import annotations

from passwork_broker.confirmation import (
    DEFAULT_CONFIRM_MAX_ENTRIES,
    DEFAULT_CONFIRM_TTL_SECONDS,
    ConfirmationStore,
    StagedAction,
    detect_secret_overwrite,
    existing_secret_fingerprint,
)
from passwork_broker.dedup import (
    extract_dedup_hints,
    find_duplicate_sibling_folder,
    find_duplicates,
    normalize_folder_name,
)
from passwork_broker.ingest_validation import (
    ALLOWED_CUSTOM_TYPES,
    MAX_LOGIN_LEN,
    MAX_NAME_LEN,
    MAX_TAG_LEN,
    MAX_TAGS_COUNT,
    MIN_DESCRIPTION_LEN,
    MIN_NAME_LEN,
    MIN_TAGS_COUNT,
    ValidationIssue,
    validate_customs,
    validate_description,
    validate_login,
    validate_name,
    validate_save_payload,
    validate_tags,
    validate_update_payload,
    validate_url,
)
from passwork_broker.secret_detection import (
    _is_valid_hostname,
    detect_secret_like_string,
    suggest_logical_login,
)

__all__ = [
    "ALLOWED_CUSTOM_TYPES",
    "ConfirmationStore",
    "DEFAULT_CONFIRM_MAX_ENTRIES",
    "DEFAULT_CONFIRM_TTL_SECONDS",
    "MAX_LOGIN_LEN",
    "MAX_NAME_LEN",
    "MAX_TAG_LEN",
    "MAX_TAGS_COUNT",
    "MIN_DESCRIPTION_LEN",
    "MIN_NAME_LEN",
    "MIN_TAGS_COUNT",
    "StagedAction",
    "ValidationIssue",
    "_is_valid_hostname",
    "detect_secret_like_string",
    "detect_secret_overwrite",
    "existing_secret_fingerprint",
    "extract_dedup_hints",
    "find_duplicate_sibling_folder",
    "find_duplicates",
    "normalize_folder_name",
    "suggest_logical_login",
    "validate_customs",
    "validate_description",
    "validate_login",
    "validate_name",
    "validate_save_payload",
    "validate_tags",
    "validate_update_payload",
    "validate_url",
]
