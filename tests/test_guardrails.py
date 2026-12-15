"""Tests for guardrails: domain binding, path/regex extraction, and capture."""

from __future__ import annotations

import pytest

from passwork_broker.guardrails import (
    DomainBindingError,
    apply_capture,
    extract_json_path,
    extract_regex_group,
    validate_http_target,
)
from passwork_broker.redactor import SecretRedactor


class _StubCaptureAdapter:
    def __init__(self) -> None:
        self.created_items: list[dict] = []

    def create_item(self, **kwargs):
        item_id = f"cap_{len(self.created_items) + 1}"
        record = {"id": item_id, **kwargs}
        self.created_items.append(record)
        return {"id": item_id, "name": kwargs["name"]}


def test_validate_http_target_exact_and_subdomain():
    items = [
        {"id": "1", "name": "GitLab", "url": "https://gitlab.company.ru/api/v4", "tags": []},
        {"id": "2", "name": "Multi", "url": "", "tags": ["allow-host:api.example.com"]},
        {"id": "3", "name": "Unbound", "url": "", "tags": ["prod"]},
    ]
    validate_http_target("https://gitlab.company.ru/api/v4/projects", [items[0], items[2]])
    validate_http_target("https://sub.gitlab.company.ru/v1", [items[0], items[2]])
    validate_http_target("https://api.example.com/data", [items[1], items[2]])
    validate_http_target("https://anything.org/ping", [items[2]])


def test_validate_http_target_blocks_mismatch_and_bad_scheme():
    items = [{"id": "1", "name": "GitLab", "url": "https://gitlab.company.ru", "tags": []}]
    with pytest.raises(DomainBindingError, match="evil.attacker.com"):
        validate_http_target("https://evil.attacker.com/steal", items)

    with pytest.raises(DomainBindingError, match="Unsupported URL scheme"):
        validate_http_target("file:///C:/Windows/win.ini", items)


def test_extract_json_path():
    payload = {"data": {"tokens": [{"access_token": "tok_abc123"}]}}
    assert extract_json_path(payload, "$.data.tokens[0].access_token") == "tok_abc123"
    assert extract_json_path(payload, "data.tokens[0].access_token") == "tok_abc123"
    assert extract_json_path(payload, "$.data.missing") is None
    assert extract_json_path(payload, "$.data.tokens") is None


def test_extract_regex_group():
    text = "Created token: glpat-9988776655\nDone."
    assert extract_regex_group(text, r"token:\s*(\S+)") == "glpat-9988776655"
    assert extract_regex_group(text, r"glpat-\d+") == "glpat-9988776655"
    assert extract_regex_group(text, r"missing:\s*(\S+)") is None


def test_apply_capture_json_and_text():
    adapter = _StubCaptureAdapter()
    redactor = SecretRedactor()

    res = apply_capture(
        {"auth": {"token": "super_secret_token_99"}},
        {"vault_id": "v1", "name": "New API Token", "json_path": "$.auth.token"},
        adapter,
        redactor,
        is_json=True,
    )
    assert res == {"captured": True, "item_id": "cap_1", "name": "New API Token"}
    assert adapter.created_items[0]["password"] == "super_secret_token_99"
    assert redactor.scrub("tok=super_secret_token_99") == "tok=[SAVED -> pw:cap_1]"

    miss = apply_capture(
        "no token here",
        {"vault_id": "v1", "name": "Missed", "regex": r"TOKEN=(\S+)"},
        adapter,
        redactor,
        is_json=False,
    )
    assert miss == {"captured": False, "reason": "Pattern did not match"}
