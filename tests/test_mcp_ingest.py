"""Integration tests for passwork-ingest MCP server (for Kilo Code local LLM)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from passwork_broker.keystore import PassworkConfig
from passwork_broker.mcp_ingest import create_ingest_mcp
from passwork_broker.passwork_adapter import sanitize_item_metadata


class FakeKeystore:
    """In-memory replacement for Windows Credential Manager during tests."""

    def __init__(self) -> None:
        self.saved: PassworkConfig | None = None

    def save_config(self, cfg: PassworkConfig) -> None:
        self.saved = cfg


class FakeIngestAdapter:
    """In-memory adapter supporting save, update, search, and connection check."""

    def __init__(self) -> None:
        self.items: dict[str, dict[str, Any]] = {}
        self.folders: dict[str, list[dict[str, Any]]] = {
            "v2": [{"id": "f10", "name": "Databases", "parent_id": None, "vault_id": "v2"}]
        }
        self._seq = 1

    def list_vaults(self) -> list[dict[str, Any]]:
        return [{"id": "v2", "name": "AI-Inbox", "access": "write"}]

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
            if query and query.lower() not in item["name"].lower():
                continue
            out.append(sanitize_item_metadata(item))
        return out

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
        return {"ok": True, "host": "https://cloud.passwork.test", "vault_count": 1}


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
        "passwork_save_item",
        "passwork_update_item",
        "passwork_configure_connection",
    }
    assert not any("delete" in name for name in tool_names)

    # Configure Passwork connection into keystore without echoing secrets
    cfg_res = _parse_tool_json(
        await mcp.call_tool(
            "passwork_configure_connection",
            {
                "host": "https://cloud.passwork.test/",
                "access_token": "pw_access_secret",
                "refresh_token": "pw_refresh_secret",
                "master_key": "pw_master_secret",
            },
        )
    )
    assert cfg_res == {
        "saved": True,
        "connection": {"ok": True, "host": "https://cloud.passwork.test", "vault_count": 1},
    }
    dumped_cfg = json.dumps(cfg_res)
    assert "pw_access_secret" not in dumped_cfg
    assert "pw_refresh_secret" not in dumped_cfg
    assert "pw_master_secret" not in dumped_cfg
    assert fake_ks.saved is not None
    assert fake_ks.saved.access_token == "pw_access_secret"

    # Save structured item from Kilo Code
    saved = _parse_tool_json(
        await mcp.call_tool(
            "passwork_save_item",
            {
                "vault_id": "v2",
                "folder_id": "f10",
                "name": "Billing Postgres",
                "login": "billing_ro",
                "password": "PgSecretPassword!42",
                "url": "https://db.internal.ru",
                "tags": ["postgres", "billing"],
                "description": "Read-only billing DB access",
                "customs": [
                    {"name": "port", "value": "5432", "type": "text"},
                    {"name": "database", "value": "billing", "type": "text"},
                ],
            },
        )
    )
    assert saved["id"] == "ing_1"
    assert "PgSecretPassword!42" not in json.dumps(saved)
    assert "{{pw:ing_1:custom.port}}" in saved["placeholders"]
    assert adapter.items["ing_1"]["password"] == "PgSecretPassword!42"

    # Update item
    updated = _parse_tool_json(
        await mcp.call_tool(
            "passwork_update_item",
            {
                "item_id": "ing_1",
                "password": "PgNewPassword!99",
                "tags": ["postgres", "billing", "updated"],
            },
        )
    )
    assert updated["tags"] == ["postgres", "billing", "updated"]
    assert "PgNewPassword!99" not in json.dumps(updated)
    assert adapter.items["ing_1"]["password"] == "PgNewPassword!99"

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
