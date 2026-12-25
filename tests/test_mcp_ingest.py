"""Integration tests for passwork-ingest MCP server."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest
from mcp import types
from mcp.client.session import ClientSession
from mcp.server.mcpserver.exceptions import ToolError
from mcp.shared.memory import create_client_server_memory_streams

from passwork_broker.keystore import PassworkConfig
from passwork_broker.mcp_ingest import create_ingest_mcp
from passwork_broker.passwork_adapter import sanitize_item_metadata


class FakeKeystore:
    """In-memory replacement for the OS keyring during tests."""

    def __init__(self) -> None:
        self.saved: PassworkConfig | None = None

    def save_config(self, cfg: PassworkConfig) -> None:
        self.saved = cfg

    def load_config(self) -> PassworkConfig | None:
        return self.saved


class FakeIngestAdapter:
    """In-memory adapter supporting save, update, search, dedup candidates, and connection check."""

    def __init__(self) -> None:
        self.items: dict[str, dict[str, Any]] = {}
        self.folders: dict[str, list[dict[str, Any]]] = {
            "v2": [{"id": "f10", "name": "Databases", "parent_id": None, "vault_id": "v2"}]
        }
        self._seq = 1
        self.connection_error: str | None = None

    def list_vaults(self) -> list[dict[str, Any]]:
        return [
            {"id": "v2", "name": "AI-Inbox", "access": "write"},
            {"id": "v3", "name": "Staging", "access": "write"},
        ]

    def list_folders(
        self,
        vault_id: str,
        parent_folder_id: str | None = None,
        recursive: bool = True,
    ) -> list[dict[str, Any]]:
        folders = list(self.folders.get(vault_id, []))
        if not recursive:
            return [f for f in folders if f.get("parent_id") == parent_folder_id]
        return folders

    def create_folder(
        self,
        vault_id: str,
        name: str,
        parent_folder_id: str | None = None,
    ) -> dict[str, Any]:
        fid = f"f_{self._seq}"
        self._seq += 1
        folder = {
            "id": fid,
            "name": name,
            "parent_id": parent_folder_id,
            "vault_id": vault_id,
        }
        self.folders.setdefault(vault_id, []).append(folder)
        return dict(folder)

    def rename_folder(self, folder_id: str, name: str) -> dict[str, Any]:
        for folders in self.folders.values():
            for f in folders:
                if f["id"] == folder_id:
                    f["name"] = name
                    return dict(f)
        raise KeyError(folder_id)

    def move_folder(
        self,
        folder_id: str,
        target_vault_id: str | None = None,
        target_parent_folder_id: str | None = None,
    ) -> dict[str, Any]:
        for folders in self.folders.values():
            for f in folders:
                if f["id"] == folder_id:
                    if target_vault_id:
                        f["vault_id"] = target_vault_id
                    f["parent_id"] = target_parent_folder_id
                    return dict(f)
        raise KeyError(folder_id)

    def move_item(
        self,
        item_id: str,
        vault_id: str | None = None,
        folder_id: str | None = None,
    ) -> dict[str, Any]:
        item = self.items[item_id]
        if vault_id is not None:
            item["vaultId"] = vault_id
        item["folderId"] = folder_id
        return sanitize_item_metadata(item)

    def search_metadata(
        self,
        query: str = "",
        vault_id: str | None = None,
        folder_id: str | None = None,
        tags: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        out = []
        for item in self.items.values():
            if vault_id and item["vaultId"] != vault_id:
                continue
            if folder_id and item.get("folderId") != folder_id:
                continue
            if tags and not set(tags).issubset(set(item.get("tags") or [])):
                continue
            if query and query.lower() not in item["name"].lower():
                continue
            summary_raw = {
                "id": item["id"],
                "vaultId": item["vaultId"],
                "folderId": item.get("folderId"),
                "name": item["name"],
                "login": item.get("login", ""),
                "url": item.get("url", ""),
                "tags": list(item.get("tags") or []),
            }
            out.append(sanitize_item_metadata(summary_raw, summary=True))
        return out

    def list_vault_dedup_candidates(
        self, vault_id: str, *, hints: list[str] | None = None
    ) -> list[dict[str, Any]]:
        out = []
        for item in self.items.values():
            if item["vaultId"] != vault_id:
                continue
            out.append(
                {
                    "id": item["id"],
                    "name": item["name"],
                    "vault_id": item["vaultId"],
                    "folder_id": item.get("folderId"),
                    "url": item.get("url", ""),
                    "tags": list(item.get("tags") or []),
                    "login": item.get("login", ""),
                }
            )
        return out

    def get_raw_item(self, item_id: str) -> dict[str, Any]:
        raw = self.items[item_id]
        return {
            **raw,
            "tags": list(raw.get("tags") or []),
            "customs": [dict(c) for c in (raw.get("customs") or [])],
        }

    def get_metadata(self, item_id: str) -> dict[str, Any]:
        return sanitize_item_metadata(self.items[item_id])

    def create_item(
        self,
        vault_id: str,
        name: str,
        folder_id: str | None = None,
        login: str = "",
        password: str = "",
        url: str = "",
        tags: list[str] | None = None,
        description: str = "",
        customs: list[dict[str, str]] | None = None,
    ) -> dict[str, Any]:
        item_id = f"ing_{self._seq}"
        self._seq += 1
        self.items[item_id] = {
            "id": item_id,
            "vaultId": vault_id,
            "folderId": folder_id,
            "name": name,
            "login": login,
            "password": password,
            "url": url,
            "tags": list(tags or []),
            "description": description,
            "customs": list(customs or []),
        }
        return sanitize_item_metadata(self.items[item_id])

    def update_item(
        self,
        item_id: str,
        name: str | None = None,
        login: str | None = None,
        password: str | None = None,
        url: str | None = None,
        tags: list[str] | None = None,
        description: str | None = None,
        customs: list[dict[str, str]] | None = None,
    ) -> dict[str, Any]:
        item = self.items[item_id]
        if name is not None:
            item["name"] = name
        if login is not None:
            item["login"] = login
        if password is not None:
            item["password"] = password
        if url is not None:
            item["url"] = url
        if tags is not None:
            item["tags"] = list(tags)
        if description is not None:
            item["description"] = description
        if customs is not None:
            item["customs"] = list(customs)
        return sanitize_item_metadata(item)

    def check_connection(self) -> dict[str, Any]:
        if self.connection_error:
            raise RuntimeError(self.connection_error)
        return {"ok": True, "host": "https://cloud.passwork.test", "vault_count": 2}


def _parse_tool_json(result: Any) -> Any:
    return json.loads(result.content[0].text)


@pytest.mark.asyncio
async def test_ingest_tools_save_update_and_configure_connection():
    adapter = FakeIngestAdapter()
    fake_ks = FakeKeystore()
    mcp = create_ingest_mcp(
        adapter_factory=lambda: adapter,
        keystore_module=fake_ks,
    )

    tools = await mcp.list_tools()
    tool_names = {t.name for t in tools}
    assert tool_names == {
        "passwork_list_vaults",
        "passwork_list_folders",
        "passwork_create_folder",
        "passwork_rename_folder",
        "passwork_move_folder",
        "passwork_move_item",
        "passwork_search",
        "passwork_get_metadata",
        "passwork_save_item",
        "passwork_update_item",
        "passwork_confirm_action",
        "passwork_configure_connection",
    }
    assert not any("delete" in name for name in tool_names)

    # Configure Passwork connection into keystore without echoing secrets
    cfg_raw = await mcp.call_tool(
        "passwork_configure_connection",
        {
            "host": "https://cloud.passwork.test/",
            "access_token": "pw_access_secret",
            "refresh_token": "pw_refresh_secret",
            "master_key": "pw_master_secret",
        },
    )
    assert cfg_raw.is_error is False
    cfg_res = _parse_tool_json(cfg_raw)
    assert cfg_res == {
        "saved": True,
        "connection": {"ok": True, "host": "https://cloud.passwork.test", "vault_count": 2},
    }
    dumped_cfg = json.dumps(cfg_res)
    assert "pw_access_secret" not in dumped_cfg
    assert "pw_refresh_secret" not in dumped_cfg
    assert "pw_master_secret" not in dumped_cfg
    assert fake_ks.saved is not None
    assert fake_ks.saved.access_token == "pw_access_secret"

    # Save structured item via passwork-ingest
    saved_raw = await mcp.call_tool(
        "passwork_save_item",
        {
            "vault_id": "v2",
            "folder_id": "f10",
            "name": "Billing Postgres",
            "login": "billing_ro",
            "password": "PgSecretPassword!42",
            "url": "https://db.internal.example",
            "tags": ["postgres", "billing"],
            "description": "Read-only billing DB access",
            "customs": [
                {"name": "port", "value": "5432", "type": "text"},
                {"name": "database", "value": "billing", "type": "text"},
            ],
        },
    )
    assert saved_raw.is_error is False
    saved = _parse_tool_json(saved_raw)
    assert saved["id"] == "ing_1"
    assert "PgSecretPassword!42" not in json.dumps(saved)
    assert "{{pw:ing_1:custom.port}}" in saved["placeholders"]
    assert adapter.items["ing_1"]["password"] == "PgSecretPassword!42"

    # Updating password requires two-step confirmation; step 1 must NOT mutate password
    upd_challenge_raw = await mcp.call_tool(
        "passwork_update_item",
        {
            "item_id": "ing_1",
            "password": "PgNewPassword!99",
            "tags": ["postgres", "billing", "updated"],
        },
    )
    assert upd_challenge_raw.is_error is False
    upd_challenge = _parse_tool_json(upd_challenge_raw)
    assert upd_challenge["status"] == "confirmation_required"
    assert upd_challenge["reason"] == "secret_overwrite"
    assert upd_challenge["secret_changes"] == ["password"]
    assert "PgSecretPassword!42" not in json.dumps(upd_challenge)
    assert "PgNewPassword!99" not in json.dumps(upd_challenge)
    assert adapter.items["ing_1"]["password"] == "PgSecretPassword!42"

    # Step 2 via dedicated passwork_confirm_action commits update without re-sending payload
    upd_ok_raw = await mcp.call_tool(
        "passwork_confirm_action",
        {"confirm_token": upd_challenge["confirm_token"]},
    )
    assert upd_ok_raw.is_error is False
    updated = _parse_tool_json(upd_ok_raw)
    assert updated["tags"] == ["postgres", "billing", "updated"]
    assert "PgNewPassword!99" not in json.dumps(updated)
    assert adapter.items["ing_1"]["password"] == "PgNewPassword!99"

    # passwork_get_metadata exposes full sanitized metadata without raw secrets or login
    meta_raw = await mcp.call_tool("passwork_get_metadata", {"item_id": "ing_1"})
    assert meta_raw.is_error is False
    meta = _parse_tool_json(meta_raw)
    assert meta["metadata_complete"] is True
    assert meta["description"] == "Read-only billing DB access"
    assert meta["url"] == "https://db.internal.example"
    assert "PgNewPassword!99" not in json.dumps(meta)
    assert "billing_ro" not in json.dumps(meta)

    # Folder lifecycle and move item
    created_f = _parse_tool_json(
        await mcp.call_tool(
            "passwork_create_folder",
            {"vault_id": "v2", "name": "Archive"},
        )
    )
    renamed_f = _parse_tool_json(
        await mcp.call_tool(
            "passwork_rename_folder",
            {"folder_id": created_f["id"], "name": "Postgres Archive"},
        )
    )
    assert renamed_f["name"] == "Postgres Archive"

    moved_f = _parse_tool_json(
        await mcp.call_tool(
            "passwork_move_folder",
            {"folder_id": created_f["id"], "target_parent_folder_id": "f10"},
        )
    )
    assert moved_f["parent_id"] == "f10"

    moved_item = _parse_tool_json(
        await mcp.call_tool(
            "passwork_move_item",
            {"item_id": "ing_1", "vault_id": "v2", "folder_id": created_f["id"]},
        )
    )
    assert moved_item["folder_id"] == created_f["id"]
    assert "PgNewPassword!99" not in json.dumps(moved_item)


@pytest.mark.asyncio
async def test_ingest_strict_validation_blocks_bad_entries_and_supports_custom_secret():
    adapter = FakeIngestAdapter()
    mcp = create_ingest_mcp(adapter_factory=lambda: adapter)

    # Omitting schema-required fields fails at MCP schema validation
    with pytest.raises(ToolError):
        await mcp.call_tool("passwork_save_item", {"vault_id": "v2", "name": "GitLab API"})

    # Token duplicated in login + uppercase tag + short description + no scheme in url
    bad_raw = await mcp.call_tool(
        "passwork_save_item",
        {
            "vault_id": "v2",
            "name": "GitLab — CI Token (prod)",
            "login": "glpat-SuperSecretToken12345",
            "password": "glpat-SuperSecretToken12345",
            "url": "gitlab.example.com",
            "tags": ["GitLab", "PAT"],
            "description": "token",
        },
    )
    assert bad_raw.is_error is True
    bad = _parse_tool_json(bad_raw)
    assert bad["error"] == "validation_failed"
    assert bad["suggested_login"] == "gitlab-ci-token"
    assert "glpat-SuperSecretToken12345" not in json.dumps(bad)
    issue_codes = {i["code"] for i in bad["issues"]}
    assert "login_duplicates_secret" in issue_codes
    assert "missing_scheme" in issue_codes
    assert "tag_not_lowercase" in issue_codes
    assert "too_short" in issue_codes
    assert adapter.items == {}

    # Random high-entropy token in login (even when different from password) is blocked
    bad_ent_raw = await mcp.call_tool(
        "passwork_save_item",
        {
            "vault_id": "v2",
            "name": "MinIO — Backup S3 (prod)",
            "login": "aB3k9Lm2pQ7xR4vN8wZ1cY5tH0jF",
            "password": "zQ8wE4rT6yU2iO9pA1sD3fG5hJ7k",
            "url": "https://s3.example.com",
            "tags": ["minio", "s3", "prod"],
            "description": "MinIO backup credentials; Auth: S3 access/secret key",
        },
    )
    assert bad_ent_raw.is_error is True
    bad_ent = _parse_tool_json(bad_ent_raw)
    assert any(i["code"] == "login_looks_like_secret" for i in bad_ent["issues"])
    assert adapter.items == {}

    # Custom-secret-only save (empty password, secret in customs with type='password') succeeds
    custom_ok_raw = await mcp.call_tool(
        "passwork_save_item",
        {
            "vault_id": "v2",
            "name": "OAuth — Billing Client (prod)",
            "login": "oauth-billing-client",
            "password": "",
            "url": "https://auth.example.com/oauth/token",
            "tags": ["oauth", "billing", "prod"],
            "description": "OAuth2 client credentials; Auth: client_id + client_secret",
            "customs": [
                {"name": "client_id", "value": "550e8400-e29b-41d4-a716-446655440000", "type": "text"},
                {"name": "client_secret", "value": "OAuthClientSecret!9988", "type": "password"},
            ],
        },
    )
    assert custom_ok_raw.is_error is False
    custom_ok = _parse_tool_json(custom_ok_raw)
    assert custom_ok["id"] == "ing_1"
    assert "OAuthClientSecret!9988" not in json.dumps(custom_ok)
    assert "{{pw:ing_1:custom.client_secret}}" in custom_ok["placeholders"]


@pytest.mark.asyncio
async def test_ingest_duplicate_detection_target_vault_only_and_confirm_lifecycle():
    now = [100.0]
    adapter = FakeIngestAdapter()
    mcp = create_ingest_mcp(
        adapter_factory=lambda: adapter,
        confirmation_ttl_seconds=60.0,
        confirmation_clock=lambda: now[0],
    )

    base_item = {
        "vault_id": "v2",
        "name": "GitLab — CI Deploy Token (prod)",
        "login": "gitlab-ci-deploy",
        "password": "glpat-InitialToken123456",
        "url": "https://gitlab.example.com",
        "tags": ["gitlab", "pat", "prod"],
        "description": "CI deploy token; Auth: Header PRIVATE-TOKEN: <password>",
    }

    # First save in v2 succeeds cleanly
    first_raw = await mcp.call_tool("passwork_save_item", base_item)
    assert first_raw.is_error is False
    assert _parse_tool_json(first_raw)["id"] == "ing_1"

    # Saving identical entry in a DIFFERENT vault v3 succeeds without confirmation (target vault only)
    other_vault_raw = await mcp.call_tool(
        "passwork_save_item", {**base_item, "vault_id": "v3"}
    )
    assert other_vault_raw.is_error is False
    assert _parse_tool_json(other_vault_raw)["id"] == "ing_2"

    # Saving a suspected duplicate in v2 triggers confirmation_required and does NOT save
    dup_payload = {
        **base_item,
        "name": "GitLab — Release Token (prod)",
        "password": "glpat-SecondToken654321",
    }
    dup_raw = await mcp.call_tool("passwork_save_item", dup_payload)
    assert dup_raw.is_error is False
    dup = _parse_tool_json(dup_raw)
    assert dup["status"] == "confirmation_required"
    assert dup["reason"] == "possible_duplicate"
    assert dup["duplicates"][0]["id"] == "ing_1"
    assert "login" not in dup["duplicates"][0]
    assert "gitlab-ci-deploy" not in json.dumps(dup["duplicates"])
    assert "glpat-InitialToken123456" not in json.dumps(dup)
    assert "glpat-SecondToken654321" not in json.dumps(dup)
    assert len(adapter.items) == 2

    tok = dup["confirm_token"]
    assert "passwork_confirm_action" in dup["next_action"]

    # Invalid / fabricated confirm_token fails without mutating
    bad_tok_raw = await mcp.call_tool(
        "passwork_confirm_action",
        {"confirm_token": "cfm_0000000000000000"},
    )
    assert bad_tok_raw.is_error is True
    assert _parse_tool_json(bad_tok_raw)["error"] == "invalid_confirm_token"
    assert len(adapter.items) == 2

    # Calling dedicated passwork_confirm_action with exact token commits creation without resending payload
    confirmed_raw = await mcp.call_tool(
        "passwork_confirm_action", {"confirm_token": tok}
    )
    assert confirmed_raw.is_error is False
    assert _parse_tool_json(confirmed_raw)["id"] == "ing_3"
    assert "glpat-SecondToken654321" not in confirmed_raw.content[0].text
    assert len(adapter.items) == 3

    # Reusing already-consumed token is rejected (single-use)
    reuse_raw = await mcp.call_tool(
        "passwork_confirm_action", {"confirm_token": tok}
    )
    assert reuse_raw.is_error is True
    assert _parse_tool_json(reuse_raw)["error"] == "invalid_confirm_token"
    assert len(adapter.items) == 3

    # Expired token is rejected
    fresh_chal = _parse_tool_json(await mcp.call_tool("passwork_save_item", dup_payload))
    fresh_tok = fresh_chal["confirm_token"]
    now[0] += 61.0
    expired_raw = await mcp.call_tool(
        "passwork_confirm_action", {"confirm_token": fresh_tok}
    )
    assert expired_raw.is_error is True
    assert "expired" in _parse_tool_json(expired_raw)["detail"].lower()
    assert len(adapter.items) == 3


@pytest.mark.asyncio
async def test_ingest_update_metadata_immediate_and_secret_overwrite_concurrency():
    adapter = FakeIngestAdapter()
    mcp = create_ingest_mcp(adapter_factory=lambda: adapter)

    await mcp.call_tool(
        "passwork_save_item",
        {
            "vault_id": "v2",
            "name": "Jenkins — MCP Access (prod)",
            "login": "jenkins-mcp-bot",
            "password": "OldJenkinsSecret!111",
            "url": "https://jenkins.example.com",
            "tags": ["jenkins", "mcp", "prod"],
            "description": "Jenkins MCP user; Auth: Basic base64(login:password)",
        },
    )

    # Metadata-only update executes immediately without confirmation
    meta_raw = await mcp.call_tool(
        "passwork_update_item",
        {
            "item_id": "ing_1",
            "tags": ["jenkins", "mcp", "prod", "ci"],
            "description": "Jenkins MCP service account; Auth: Basic auth header",
        },
    )
    assert meta_raw.is_error is False
    assert _parse_tool_json(meta_raw)["tags"] == ["jenkins", "mcp", "prod", "ci"]

    # Setting login to existing password is blocked even when password is not passed
    leak_login_raw = await mcp.call_tool(
        "passwork_update_item",
        {"item_id": "ing_1", "login": "OldJenkinsSecret!111"},
    )
    assert leak_login_raw.is_error is True
    assert any(
        i["code"] == "login_duplicates_secret"
        for i in _parse_tool_json(leak_login_raw)["issues"]
    )

    # Start secret overwrite confirmation
    chal = _parse_tool_json(
        await mcp.call_tool(
            "passwork_update_item",
            {"item_id": "ing_1", "password": "NewJenkinsSecret!222"},
        )
    )
    assert chal["status"] == "confirmation_required"
    stale_tok = chal["confirm_token"]

    # Simulate concurrent external rotation of existing secret
    adapter.items["ing_1"]["password"] = "ExternallyRotated!333"

    # Stale token must be rejected because target secret state changed (optimistic concurrency)
    stale_raw = await mcp.call_tool(
        "passwork_confirm_action",
        {"confirm_token": stale_tok},
    )
    assert stale_raw.is_error is True
    stale_res = _parse_tool_json(stale_raw)
    assert stale_res["error"] == "stale_confirmation"
    assert "ExternallyRotated!333" not in stale_raw.content[0].text
    assert "NewJenkinsSecret!222" not in stale_raw.content[0].text
    assert adapter.items["ing_1"]["password"] == "ExternallyRotated!333"

    # Re-staging via passwork_update_item and confirming with fresh token succeeds
    fresh_chal = _parse_tool_json(
        await mcp.call_tool(
            "passwork_update_item",
            {"item_id": "ing_1", "password": "NewJenkinsSecret!222"},
        )
    )
    assert fresh_chal["status"] == "confirmation_required"
    ok_raw = await mcp.call_tool(
        "passwork_confirm_action",
        {"confirm_token": fresh_chal["confirm_token"]},
    )
    assert ok_raw.is_error is False
    assert adapter.items["ing_1"]["password"] == "NewJenkinsSecret!222"


@pytest.mark.asyncio
async def test_ingest_token_optimization_search_compaction_and_error_redaction():
    adapter = FakeIngestAdapter()
    fake_ks = FakeKeystore()
    mcp = create_ingest_mcp(adapter_factory=lambda: adapter, keystore_module=fake_ks)

    # Schema optimization: no outputSchema, no decorative 'title' keys, required fields exposed
    tools = await mcp.list_tools()
    by_name = {t.name: t for t in tools}
    assert all(t.output_schema is None for t in tools)
    tools_dump = json.dumps(
        [t.model_dump(by_alias=True, exclude_none=True) for t in tools],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    assert '"title"' not in tools_dump
    assert set(by_name["passwork_save_item"].input_schema["required"]) == {
        "vault_id",
        "name",
        "login",
        "url",
        "tags",
        "description",
    }
    assert by_name["passwork_search"].annotations.read_only_hint is True
    assert by_name["passwork_get_metadata"].annotations.read_only_hint is True
    assert by_name["passwork_update_item"].annotations.destructive_hint is True
    assert by_name["passwork_confirm_action"].annotations.destructive_hint is True
    # Confirm tokens are NOT accepted on save/update tools (prevents weak LLM self-confirmation)
    assert "confirm_token" not in by_name["passwork_save_item"].input_schema["properties"]
    assert "confirm_token" not in by_name["passwork_update_item"].input_schema["properties"]

    # Cyrillic saved & returned as compact unescaped UTF-8 without structured_content bloat
    saved_raw = await mcp.call_tool(
        "passwork_save_item",
        {
            "vault_id": "v2",
            "name": "Яндекс Облако — Деплой (prod)",
            "login": "yandex-deploy-bot",
            "password": "YcSecretPassword!55",
            "url": "https://iam.api.cloud.yandex.net",
            "tags": ["yandex", "облако", "prod"],
            "description": "Сервисный аккаунт деплоя; Auth: Bearer <password>",
        },
    )
    assert saved_raw.structured_content is None
    raw_text = saved_raw.content[0].text
    assert "\n  " not in raw_text
    assert "Яндекс Облако" in raw_text

    # Ingest search omits null summary-only fields to save tokens
    search_raw = await mcp.call_tool("passwork_search", {"vault_id": "v2", "limit": 999})
    assert search_raw.structured_content is None
    search_res = _parse_tool_json(search_raw)
    assert search_res["count"] == 1
    item_summary = search_res["items"][0]
    assert "description" not in item_summary
    assert "placeholders" not in item_summary
    assert item_summary["metadata_complete"] is False

    # passwork_configure_connection validates host and scrubs tokens from connection errors
    bad_host = await mcp.call_tool(
        "passwork_configure_connection",
        {"host": "not-a-url", "access_token": "tok_secret_999"},
    )
    assert bad_host.is_error is True
    assert "tok_secret_999" not in bad_host.content[0].text

    adapter.connection_error = "Auth failed for token pw_acc_secret_777 and master pw_mk_secret_888"
    conn_err_raw = await mcp.call_tool(
        "passwork_configure_connection",
        {
            "host": "https://cloud.passwork.test",
            "access_token": "pw_acc_secret_777",
            "master_key": "pw_mk_secret_888",
        },
    )
    conn_err_text = conn_err_raw.content[0].text
    assert "pw_acc_secret_777" not in conn_err_text
    assert "pw_mk_secret_888" not in conn_err_text
    assert "[REDACTED]" in conn_err_text


@pytest.mark.asyncio
async def test_ingest_cross_operation_token_rejected_and_secret_custom_overwrite():
    adapter = FakeIngestAdapter()
    mcp = create_ingest_mcp(adapter_factory=lambda: adapter)

    item_payload = {
        "vault_id": "v2",
        "name": "Stripe — Billing Webhook (prod)",
        "login": "stripe-billing-webhook",
        "password": "StripePrimarySecret!11",
        "url": "https://api.stripe.com/v1",
        "tags": ["stripe", "webhook", "prod"],
        "description": "Stripe webhook signing; Auth: Header Authorization: Bearer <password>",
        "customs": [
            {"name": "signing_secret", "value": "whsec_OriginalSecret12345", "type": "password"},
            {"name": "region", "value": "eu-west-1", "type": "text"},
        ],
    }
    first = await mcp.call_tool("passwork_save_item", item_payload)
    assert first.is_error is False

    # Issue a save_duplicate confirm_token
    dup_chal = _parse_tool_json(await mcp.call_tool("passwork_save_item", item_payload))
    save_token = dup_chal["confirm_token"]

    # Overwriting secret custom field requires confirmation via passwork_confirm_action
    upd_args = {
        "item_id": "ing_1",
        "customs": [
            {"name": "signing_secret", "value": "whsec_RotatedSecret99999", "type": "password"},
            {"name": "region", "value": "eu-west-1", "type": "text"},
        ],
    }
    upd_chal_raw = await mcp.call_tool("passwork_update_item", upd_args)
    assert upd_chal_raw.is_error is False
    upd_chal = _parse_tool_json(upd_chal_raw)
    assert upd_chal["status"] == "confirmation_required"
    assert upd_chal["secret_changes"] == ["custom.signing_secret"]
    assert adapter.items["ing_1"]["customs"][0]["value"] == "whsec_OriginalSecret12345"

    # Committing the staged overwrite via passwork_confirm_action succeeds and never leaks secrets
    ok_raw = await mcp.call_tool(
        "passwork_confirm_action", {"confirm_token": upd_chal["confirm_token"]}
    )
    assert ok_raw.is_error is False
    assert adapter.items["ing_1"]["customs"][0]["value"] == "whsec_RotatedSecret99999"
    assert "whsec_RotatedSecret99999" not in ok_raw.content[0].text

    # Earlier save_duplicate token still works only for its own staged save operation
    dup_ok = await mcp.call_tool("passwork_confirm_action", {"confirm_token": save_token})
    assert dup_ok.is_error is False
    assert _parse_tool_json(dup_ok)["id"] == "ing_2"


@pytest.mark.asyncio
async def test_ingest_fallback_adapter_without_dedup_method_and_diverse_urls():
    class MinimalAdapter:
        """Adapter exposing only search_metadata/create_item (no list_vault_dedup_candidates)."""

        def __init__(self) -> None:
            self.items: dict[str, dict[str, Any]] = {}

        def search_metadata(
            self,
            query: str = "",
            vault_id: str | None = None,
            folder_id: str | None = None,
            tags: list[str] | None = None,
        ) -> list[dict[str, Any]]:
            return [sanitize_item_metadata(x, summary=True) for x in self.items.values()]

        def create_item(self, **kwargs: Any) -> dict[str, Any]:
            iid = f"min_{len(self.items) + 1}"
            self.items[iid] = {
                "id": iid,
                "vaultId": kwargs["vault_id"],
                "folderId": kwargs.get("folder_id"),
                "name": kwargs["name"],
                "login": kwargs.get("login", ""),
                "password": kwargs.get("password", ""),
                "url": kwargs.get("url", ""),
                "tags": list(kwargs.get("tags") or []),
                "description": kwargs.get("description", ""),
                "customs": list(kwargs.get("customs") or []),
            }
            return sanitize_item_metadata(self.items[iid])

    adapter = MinimalAdapter()
    mcp = create_ingest_mcp(adapter_factory=lambda: adapter)

    for idx, valid_url in enumerate(
        (
            "http://localhost:8080/api",
            "https://10.0.0.5:8443/v1",
            "ssh://prod-web-01.internal:22",
            "http://[::1]:9000/health",
        ),
        start=1,
    ):
        res = await mcp.call_tool(
            "passwork_save_item",
            {
                "vault_id": "v2",
                "name": f"Service{idx} — Node Access (prod)",
                "login": f"svc-node-{idx}",
                "password": f"NodeSecret!{idx}999",
                "url": valid_url,
                "tags": [f"svc{idx}", "node", "prod"],
                "description": f"Node {idx} service account; Auth: login+password",
            },
        )
        assert res.is_error is False, res.content[0].text

    # Duplicate check still works on MinimalAdapter via search_metadata fallback (target vault only)
    dup_res = await mcp.call_tool(
        "passwork_save_item",
        {
            "vault_id": "v2",
            "name": "Service1 — Node Access (prod)",
            "login": "svc-node-other",
            "password": "AnotherSecret!111",
            "url": "http://localhost:8080/api",
            "tags": ["svc1", "node", "prod"],
            "description": "Duplicate node access; Auth: login+password",
        },
    )
    assert dup_res.is_error is False
    assert _parse_tool_json(dup_res)["status"] == "confirmation_required"


@pytest.mark.asyncio
async def test_ingest_pydantic_hides_secrets_compacts_schemas_and_accepts_scalar_customs():
    adapter = FakeIngestAdapter()
    mcp = create_ingest_mcp(adapter_factory=lambda: adapter)

    # Tool schemas strip decorative title, default:null, additionalProperties:true, and never expose ctx
    tools = await mcp.list_tools()
    tools_dump = json.dumps(
        [t.model_dump(by_alias=True, exclude_none=True) for t in tools],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    assert '"title"' not in tools_dump
    assert '"default":null' not in tools_dump
    assert '"additionalProperties":true' not in tools_dump
    assert '"ctx"' not in tools_dump

    # Missing schema-required fields must NOT echo raw password in Pydantic ToolError
    with pytest.raises(ToolError) as exc_info:
        await mcp.call_tool(
            "passwork_save_item",
            {"vault_id": "v2", "password": "SUPER_RAW_SECRET_NEVER_ECHO_999"},
        )
    assert "SUPER_RAW_SECRET_NEVER_ECHO_999" not in str(exc_info.value)

    # Scalar int / 0 custom values are accepted and normalized to strings cleanly
    res = await mcp.call_tool(
        "passwork_save_item",
        {
            "vault_id": "v2",
            "name": "Postgres — Billing DB (prod)",
            "login": "billing_ro",
            "password": "PgSecretPassword!42",
            "url": "postgres://db.internal.example:5432",
            "tags": ["postgres", "billing", "prod"],
            "description": "Billing DB read-only credentials; Auth: login+password",
            "customs": [
                {"name": "port", "value": 5432, "type": "text"},
                {"name": "retries", "value": 0, "type": "text"},
            ],
        },
    )
    assert res.is_error is False
    assert adapter.items["ing_1"]["customs"] == [
        {"name": "port", "value": "5432", "type": "text"},
        {"name": "retries", "value": "0", "type": "text"},
    ]

    # passwork_configure_connection rejects embedded credentials and invalid ports
    for bad_host in (
        "https://user:pass@cloud.passwork.test",
        "https://cloud.passwork.test:99999",
        "https://cloud.passwork.test:abc",
    ):
        bad_cfg = await mcp.call_tool(
            "passwork_configure_connection",
            {"host": bad_host, "access_token": "tok_secret_12345"},
        )
        assert bad_cfg.is_error is True
        assert "tok_secret_12345" not in bad_cfg.content[0].text


@pytest.mark.asyncio
async def test_ingest_hybrid_native_mcp_elicitation_and_fallback():
    adapter = FakeIngestAdapter()
    srv = create_ingest_mcp(adapter_factory=lambda: adapter)
    decision: dict[str, Any] = {"action": "decline", "confirm": False, "messages": []}

    async def elicit_cb(context: Any, params: Any) -> types.ElicitResult:
        decision["messages"].append(params.message)
        if decision["action"] == "error":
            raise RuntimeError("client form unsupported")
        if decision["action"] == "accept":
            return types.ElicitResult(
                action="accept", content={"confirm": decision["confirm"]}
            )
        return types.ElicitResult(action=decision["action"])

    base = {
        "vault_id": "v2",
        "name": "GitLab — CI Token (prod)",
        "login": "gitlab-ci-token",
        "password": "glpat-InitialToken123456",
        "url": "https://gitlab.example.com",
        "tags": ["gitlab", "pat", "prod"],
        "description": "CI deploy token; Auth: Header PRIVATE-TOKEN: <password>",
    }

    async with create_client_server_memory_streams() as (client_streams, server_streams):
        c_read, c_write = client_streams
        s_read, s_write = server_streams
        server_task = asyncio.create_task(
            srv._lowlevel_server.run(
                s_read, s_write, srv._lowlevel_server.create_initialization_options()
            )
        )
        try:
            async with ClientSession(
                c_read, c_write, elicitation_callback=elicit_cb
            ) as client:
                await client.initialize()

                # Initial save needs no elicitation
                r1 = await client.call_tool("passwork_save_item", base)
                assert r1.is_error is False
                assert decision["messages"] == []

                # Duplicate declined via native elicitation -> cancelled, no mutation, no secret in prompt
                decision["action"] = "decline"
                r2 = await client.call_tool(
                    "passwork_save_item", {**base, "password": "glpat-SecondToken654321"}
                )
                j2 = json.loads(r2.content[0].text)
                assert j2["status"] == "cancelled"
                assert j2["reason"] == "possible_duplicate"
                assert len(adapter.items) == 1
                assert "glpat-SecondToken654321" not in decision["messages"][-1]
                assert "glpat-InitialToken123456" not in decision["messages"][-1]

                # Duplicate approved via native elicitation -> created immediately
                decision["action"] = "accept"
                decision["confirm"] = True
                r3 = await client.call_tool(
                    "passwork_save_item", {**base, "password": "glpat-SecondToken654321"}
                )
                assert r3.is_error is False
                assert json.loads(r3.content[0].text)["id"] == "ing_2"
                assert len(adapter.items) == 2

                # Secret overwrite rejected with confirm=False -> cancelled
                decision["action"] = "accept"
                decision["confirm"] = False
                r4 = await client.call_tool(
                    "passwork_update_item",
                    {"item_id": "ing_1", "password": "glpat-RotatedToken999999"},
                )
                j4 = json.loads(r4.content[0].text)
                assert j4["status"] == "cancelled"
                assert j4["reason"] == "secret_overwrite"
                assert adapter.items["ing_1"]["password"] == "glpat-InitialToken123456"

                # Secret overwrite approved with confirm=True -> updated immediately
                decision["action"] = "accept"
                decision["confirm"] = True
                r5 = await client.call_tool(
                    "passwork_update_item",
                    {"item_id": "ing_1", "password": "glpat-RotatedToken999999"},
                )
                assert r5.is_error is False
                assert adapter.items["ing_1"]["password"] == "glpat-RotatedToken999999"

                # Elicitation transport failure gracefully falls back to confirm_token
                decision["action"] = "error"
                r6 = await client.call_tool(
                    "passwork_update_item",
                    {"item_id": "ing_1", "password": "glpat-FallbackToken111111"},
                )
                j6 = json.loads(r6.content[0].text)
                assert j6["status"] == "confirmation_required"
                assert j6["confirm_token"].startswith("cfm_")
                assert adapter.items["ing_1"]["password"] == "glpat-RotatedToken999999"
        finally:
            server_task.cancel()
            try:
                await server_task
            except asyncio.CancelledError:
                pass

    # Client without elicitation capability gets confirm_token directly
    async with create_client_server_memory_streams() as (client_streams, server_streams):
        c_read, c_write = client_streams
        s_read, s_write = server_streams
        server_task = asyncio.create_task(
            srv._lowlevel_server.run(
                s_read, s_write, srv._lowlevel_server.create_initialization_options()
            )
        )
        try:
            async with ClientSession(c_read, c_write) as plain_client:
                await plain_client.initialize()
                r7 = await plain_client.call_tool(
                    "passwork_update_item",
                    {"item_id": "ing_1", "password": "glpat-PlainClient999999"},
                )
                j7 = json.loads(r7.content[0].text)
                assert j7["status"] == "confirmation_required"
                assert j7["confirm_token"].startswith("cfm_")
        finally:
            server_task.cancel()
            try:
                await server_task
            except asyncio.CancelledError:
                pass


@pytest.mark.asyncio
async def test_ingest_create_folder_blocks_duplicate_siblings_and_allows_other_parents():
    adapter = FakeIngestAdapter()
    mcp = create_ingest_mcp(adapter_factory=lambda: adapter)

    # Existing root folder in v2 is "Databases" (id="f10")
    dup_exact = await mcp.call_tool(
        "passwork_create_folder",
        {"vault_id": "v2", "name": "Databases"},
    )
    assert dup_exact.is_error is True
    dup_exact_data = _parse_tool_json(dup_exact)
    assert dup_exact_data["error"] == "duplicate_folder"
    assert dup_exact_data["existing_folder"]["id"] == "f10"

    # Case-insensitive + extra whitespace match is also blocked
    dup_ws = await mcp.call_tool(
        "passwork_create_folder",
        {"vault_id": "v2", "name": "  DATABASES  "},
    )
    assert dup_ws.is_error is True
    assert _parse_tool_json(dup_ws)["error"] == "duplicate_folder"

    # Same name under a DIFFERENT parent folder IS allowed
    sub = await mcp.call_tool(
        "passwork_create_folder",
        {"vault_id": "v2", "name": "Databases", "parent_folder_id": "f10"},
    )
    assert sub.is_error is False
    sub_data = _parse_tool_json(sub)
    assert sub_data["parent_id"] == "f10"

    # Creating a second duplicate under that parent IS blocked
    dup_sub = await mcp.call_tool(
        "passwork_create_folder",
        {"vault_id": "v2", "name": "databases", "parent_folder_id": "f10"},
    )
    assert dup_sub.is_error is True
    assert _parse_tool_json(dup_sub)["existing_folder"]["id"] == sub_data["id"]

    # Same name in a DIFFERENT vault IS allowed
    other_vault = await mcp.call_tool(
        "passwork_create_folder",
        {"vault_id": "v3", "name": "Databases"},
    )
    assert other_vault.is_error is False

    # Cyrillic case-insensitive + whitespace duplicate check
    cyr1 = await mcp.call_tool(
        "passwork_create_folder",
        {"vault_id": "v3", "name": "Базы Данных"},
    )
    assert cyr1.is_error is False
    cyr_dup = await mcp.call_tool(
        "passwork_create_folder",
        {"vault_id": "v3", "name": "базы   данных"},
    )
    assert cyr_dup.is_error is True
    assert _parse_tool_json(cyr_dup)["error"] == "duplicate_folder"


@pytest.mark.asyncio
async def test_ingest_confirm_action_error_redaction_and_whitespace_password_guard():
    adapter = FakeIngestAdapter()
    mcp = create_ingest_mcp(adapter_factory=lambda: adapter)

    # Whitespace-only password with secret custom field rejected end-to-end
    ws_save = await mcp.call_tool(
        "passwork_save_item",
        {
            "vault_id": "v2",
            "name": "Stripe — Webhook Key (prod)",
            "login": "stripe-webhook-prod",
            "password": "   ",
            "url": "https://api.stripe.com",
            "tags": ["stripe", "webhook", "prod"],
            "description": "Stripe webhook HMAC secret; Auth: header signature",
            "customs": [
                {"name": "signing_secret", "value": "whsec_ValidSecret123456", "type": "password"}
            ],
        },
    )
    assert ws_save.is_error is True
    assert any(
        i["code"] == "whitespace_only"
        for i in _parse_tool_json(ws_save)["issues"]
    )
    assert adapter.items == {}

    # Empty item_id rejected on passwork_get_metadata
    bad_meta = await mcp.call_tool("passwork_get_metadata", {"item_id": "   "})
    assert bad_meta.is_error is True
    assert _parse_tool_json(bad_meta)["error"] == "validation_failed"

    # Save valid item, trigger duplicate stage, then make create_item echo secret in exception
    base = {
        "vault_id": "v2",
        "name": "GitLab — CI Token (prod)",
        "login": "gitlab-ci-token",
        "password": "glpat-OriginalSecret11111",
        "url": "https://gitlab.example.com",
        "tags": ["gitlab", "pat", "prod"],
        "description": "CI deploy token; Auth: Header PRIVATE-TOKEN: <password>",
    }
    assert (await mcp.call_tool("passwork_save_item", base)).is_error is False

    chal = _parse_tool_json(
        await mcp.call_tool(
            "passwork_save_item",
            {**base, "password": "glpat-StagedLeakSecret99999"},
        )
    )
    assert chal["status"] == "confirmation_required"

    def fail_create(**kwargs: Any) -> dict[str, Any]:
        raise RuntimeError(f"Rejected staged secret={kwargs['password']}")

    adapter.create_item = fail_create  # type: ignore[method-assign]
    err_res = await mcp.call_tool(
        "passwork_confirm_action",
        {"confirm_token": chal["confirm_token"]},
    )
    assert err_res.is_error is True
    assert "glpat-StagedLeakSecret99999" not in err_res.content[0].text
    assert "secret=[REDACTED]" in err_res.content[0].text


@pytest.mark.asyncio
async def test_ingest_scrubs_bootstrap_tokens_on_all_tool_errors():
    acc = "pw_ing_access_SECRET_111"
    ref = "pw_ing_refresh_SECRET_222"
    mk = "pw_ing_master_SECRET_333"

    fake_ks = FakeKeystore()
    fake_ks.saved = PassworkConfig(
        host="https://passwork.example.com",
        access_token=acc,
        refresh_token=ref,
        master_key=mk,
    )

    class _FailingIngestAdapter:
        def __init__(self) -> None:
            self._config = fake_ks.saved

        def _boom(self, *_args: Any, **_kwargs: Any) -> Any:
            raise RuntimeError(
                f"Upstream error access={acc} refresh={ref} master={mk}"
            )

        list_vaults = _boom
        list_folders = _boom
        create_folder = _boom
        rename_folder = _boom
        move_folder = _boom
        move_item = _boom
        search_metadata = _boom
        get_metadata = _boom
        get_raw_item = _boom
        list_vault_dedup_candidates = _boom
        create_item = _boom
        update_item = _boom
        check_connection = _boom

    mcp = create_ingest_mcp(
        adapter_factory=_FailingIngestAdapter,
        keystore_module=fake_ks,
    )

    calls = [
        ("passwork_list_vaults", {}),
        ("passwork_list_folders", {"vault_id": "v2"}),
        ("passwork_create_folder", {"vault_id": "v2", "name": "Ops"}),
        ("passwork_rename_folder", {"folder_id": "f1", "name": "Ops2"}),
        ("passwork_move_folder", {"folder_id": "f1"}),
        ("passwork_move_item", {"item_id": "i1"}),
        ("passwork_search", {"query": "x"}),
        ("passwork_get_metadata", {"item_id": "i1"}),
        (
            "passwork_save_item",
            {
                "vault_id": "v2",
                "name": "GitLab — CI Token (prod)",
                "login": "gitlab-ci-token",
                "password": "glpat-PayloadSecret77777",
                "url": "https://gitlab.example.com",
                "tags": ["gitlab", "pat", "prod"],
                "description": "CI deploy token; Auth: PRIVATE-TOKEN: <password>",
            },
        ),
        (
            "passwork_update_item",
            {"item_id": "i1", "name": "GitLab — CI Token (prod)"},
        ),
        (
            "passwork_configure_connection",
            {
                "host": "https://passwork.example.com",
                "access_token": acc,
                "refresh_token": ref,
                "master_key": mk,
            },
        ),
    ]
    for tool_name, arguments in calls:
        res = await mcp.call_tool(tool_name, arguments)
        raw = res.content[0].text
        assert acc not in raw, tool_name
        assert ref not in raw, tool_name
        assert mk not in raw, tool_name
        assert "[REDACTED]" in raw, tool_name

    # Also verify passwork_confirm_action (12th tool) scrubs bootstrap tokens on adapter error
    staging_adapter = FakeIngestAdapter()
    staging_adapter._config = fake_ks.saved  # type: ignore[attr-defined]
    mcp_confirm = create_ingest_mcp(
        adapter_factory=lambda: staging_adapter,
        keystore_module=fake_ks,
    )
    base_item = {
        "vault_id": "v2",
        "name": "GitLab — CI Token (prod)",
        "login": "gitlab-ci-token",
        "password": "glpat-InitialSecret11111",
        "url": "https://gitlab.example.com",
        "tags": ["gitlab", "pat", "prod"],
        "description": "CI deploy token; Auth: PRIVATE-TOKEN: <password>",
    }
    assert (await mcp_confirm.call_tool("passwork_save_item", base_item)).is_error is False
    chal = _parse_tool_json(
        await mcp_confirm.call_tool(
            "passwork_save_item",
            {**base_item, "password": "glpat-StagedSecret22222"},
        )
    )

    def _boom_create(**_kwargs: Any) -> dict[str, Any]:
        raise RuntimeError(f"Confirm failed access={acc} refresh={ref} master={mk}")

    staging_adapter.create_item = _boom_create  # type: ignore[method-assign]
    confirm_err = await mcp_confirm.call_tool(
        "passwork_confirm_action",
        {"confirm_token": chal["confirm_token"]},
    )
    assert confirm_err.is_error is True
    raw_confirm = confirm_err.content[0].text
    assert acc not in raw_confirm
    assert ref not in raw_confirm
    assert mk not in raw_confirm
    assert "[REDACTED]" in raw_confirm


@pytest.mark.asyncio
async def test_ingest_concurrent_confirm_legacy_login_and_elicitation_concurrency():
    adapter = FakeIngestAdapter()
    mcp = create_ingest_mcp(adapter_factory=lambda: adapter)

    base = {
        "vault_id": "v2",
        "name": "GitLab — CI Token (prod)",
        "login": "gitlab-ci-token",
        "password": "glpat-InitialToken123456",
        "url": "https://gitlab.example.com",
        "tags": ["gitlab", "pat", "prod"],
        "description": "CI deploy token; Auth: Header PRIVATE-TOKEN: <password>",
    }
    assert (await mcp.call_tool("passwork_save_item", base)).is_error is False

    # Concurrent passwork_confirm_action calls with the same token commit at most once
    chal = _parse_tool_json(
        await mcp.call_tool(
            "passwork_save_item", {**base, "password": "glpat-ConcurrentToken999"}
        )
    )
    tok = chal["confirm_token"]
    results = await asyncio.gather(
        *[mcp.call_tool("passwork_confirm_action", {"confirm_token": tok}) for _ in range(8)]
    )
    assert sum(1 for r in results if not r.is_error) == 1
    assert sum(1 for r in results if r.is_error) == 7
    assert len(adapter.items) == 2

    # Legacy item with a raw token stored in login: scrub it on errors, but never redact normal logins
    adapter.items["legacy_1"] = {
        "id": "legacy_1",
        "vaultId": "v2",
        "folderId": None,
        "name": "Legacy Admin Portal",
        "login": "glpat-LegacyLoginToken77777",
        "password": "LegacyPassword!123",
        "url": "https://portal.example.com",
        "tags": ["portal", "admin"],
        "description": "Legacy item with token mistakenly in login",
        "customs": [],
    }
    adapter.items["normal_1"] = {
        "id": "normal_1",
        "vaultId": "v2",
        "folderId": None,
        "name": "Portal — Admin Access (prod)",
        "login": "admin",
        "password": "AdminPassword!123",
        "url": "https://admin.example.com",
        "tags": ["portal", "admin", "prod"],
        "description": "Admin portal access; Auth: login+password",
        "customs": [],
    }

    # Normal login ("admin") must NOT be redacted from item name/tags on update response
    norm_upd = await mcp.call_tool(
        "passwork_update_item",
        {"item_id": "normal_1", "tags": ["portal", "admin", "prod", "ops"]},
    )
    assert norm_upd.is_error is False
    assert _parse_tool_json(norm_upd)["tags"] == ["portal", "admin", "prod", "ops"]

    # Legacy token-in-login MUST be scrubbed if adapter raises an error echoing it
    orig_update = adapter.update_item

    def _leaky_update(**kwargs: Any) -> dict[str, Any]:
        item = adapter.items[kwargs["item_id"]]
        raise RuntimeError(f"Update failed for login={item['login']}")

    adapter.update_item = _leaky_update  # type: ignore[method-assign]
    leak_res = await mcp.call_tool(
        "passwork_update_item",
        {"item_id": "legacy_1", "tags": ["portal", "admin", "prod"]},
    )
    adapter.update_item = orig_update  # type: ignore[method-assign]
    assert leak_res.is_error is True
    assert "glpat-LegacyLoginToken77777" not in leak_res.content[0].text
    assert "login=[REDACTED]" in leak_res.content[0].text

    # Client-side encrypted PassworkClient user_private_key, master_key_hash, and rotated token scrubbed
    enc_adapter = FakeIngestAdapter()
    enc_adapter._last_access = "rotated_prev_access_SECRET_111"  # type: ignore[attr-defined]
    enc_adapter._client = type(  # type: ignore[attr-defined]
        "_EncClient",
        (),
        {
            "access_token": "rotated_live_access_SECRET_222",
            "refresh_token": "rotated_live_refresh_SECRET_333",
            "master_key": "live_master_key_SECRET_444",
            "master_key_hash": "deadbeef_mk_hash_SECRET_555",
            "user_private_key": "rsa_user_priv_key_SECRET_666",
        },
    )()

    def _boom_get_raw(_item_id: str) -> dict[str, Any]:
        raise RuntimeError(
            "Decrypt failed prev=rotated_prev_access_SECRET_111 "
            "live=rotated_live_access_SECRET_222 ref=rotated_live_refresh_SECRET_333 "
            "mk=live_master_key_SECRET_444 hash=deadbeef_mk_hash_SECRET_555 "
            "priv=rsa_user_priv_key_SECRET_666"
        )

    enc_adapter.get_raw_item = _boom_get_raw  # type: ignore[method-assign]
    mcp_enc = create_ingest_mcp(adapter_factory=lambda: enc_adapter)
    enc_err = await mcp_enc.call_tool(
        "passwork_update_item",
        {"item_id": "ing_1", "password": "NewPassword!999"},
    )
    assert enc_err.is_error is True
    enc_text = enc_err.content[0].text
    for leaked in (
        "rotated_prev_access_SECRET_111",
        "rotated_live_access_SECRET_222",
        "rotated_live_refresh_SECRET_333",
        "live_master_key_SECRET_444",
        "deadbeef_mk_hash_SECRET_555",
        "rsa_user_priv_key_SECRET_666",
    ):
        assert leaked not in enc_text

    # Native MCP Elicitation also enforces optimistic concurrency if secret rotates while awaiting approval
    async def rotate_during_elicit(_ctx: Any, _params: Any) -> types.ElicitResult:
        adapter.items["ing_1"]["password"] = "glpat-ExternallyRotatedWhilePromptOpen"
        return types.ElicitResult(action="accept", content={"confirm": True})

    async with create_client_server_memory_streams() as (client_streams, server_streams):
        c_read, c_write = client_streams
        s_read, s_write = server_streams
        server_task = asyncio.create_task(
            mcp._lowlevel_server.run(
                s_read, s_write, mcp._lowlevel_server.create_initialization_options()
            )
        )
        try:
            async with ClientSession(
                c_read, c_write, elicitation_callback=rotate_during_elicit
            ) as client:
                await client.initialize()
                stale_elicited = await client.call_tool(
                    "passwork_update_item",
                    {"item_id": "ing_1", "password": "glpat-ShouldNotClobber999"},
                )
                assert stale_elicited.is_error is True
                stale_data = json.loads(stale_elicited.content[0].text)
                assert stale_data["error"] == "stale_confirmation"
                assert "ExternallyRotatedWhilePromptOpen" not in stale_elicited.content[0].text
                assert adapter.items["ing_1"]["password"] == "glpat-ExternallyRotatedWhilePromptOpen"
        finally:
            server_task.cancel()
            try:
                await server_task
            except asyncio.CancelledError:
                pass
