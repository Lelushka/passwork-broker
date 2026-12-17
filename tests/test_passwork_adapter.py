"""Unit tests for PassworkAdapter folder/move operations and guardrails."""

from __future__ import annotations

from typing import Any

import pytest
from passwork_client.exceptions import PassworkResponseError

from passwork_broker.keystore import PassworkConfig
from passwork_broker.passwork_adapter import PassworkAdapter


class StubClient:
    """Minimal fake PassworkClient recording API calls."""

    def __init__(self, *, is_encrypt: bool = False) -> None:
        self.access_token = "acc_1"
        self.refresh_token = "ref_1"
        self.is_encrypt = is_encrypt
        self.calls: list[tuple[str, str, dict[str, Any] | None]] = []
        self.folders: dict[str, dict[str, Any]] = {
            "f_root": {
                "id": "f_root",
                "name": "Jenkins",
                "vaultId": "v1",
                "parentFolderId": None,
            },
            "f_child": {
                "id": "f_child",
                "name": "NEW Jenkins",
                "vaultId": "v1",
                "parentFolderId": "f_root",
            },
        }
        self.items: dict[str, dict[str, Any]] = {
            "it_1": {
                "id": "it_1",
                "name": "Jenkins Token",
                "vaultId": "v1",
                "folderId": "f_child",
                "login": "user1",
                "password": "SuperSecretValue123",
                "url": "https://jenkins.example",
                "tags": ["jenkins"],
                "description": "Token",
                "customs": [],
            }
        }
        self.fail_vault_detail = False

    def set_tokens(self, access: str, refresh: str | None) -> None:
        self.access_token = access
        self.refresh_token = refresh

    def set_master_key(self, mk: str) -> None:
        pass

    def get_item(self, item_id: str) -> dict[str, Any]:
        return dict(self.items[item_id])

    def call(
        self, method: str, endpoint: str, payload: dict[str, Any] | None = None
    ) -> Any:
        self.calls.append((method, endpoint, payload))
        if method == "GET" and endpoint == "/api/v1/vaults":
            return {
                "items": [
                    {"id": "v1", "name": "Lelush"},
                    {"id": "v2", "name": "Shared"},
                ]
            }
        if method == "GET" and endpoint.startswith("/api/v1/vaults/"):
            if self.fail_vault_detail:
                raise PassworkResponseError("Forbidden", endpoint, method, 403)
            vid = endpoint.rsplit("/", 1)[-1]
            return {
                "id": vid,
                "name": "Lelush" if vid == "v1" else "Shared",
                "directoryAccess": {"access": "admin" if vid == "v1" else "read"},
            }
        if method == "GET" and endpoint == "/api/v1/folders":
            parent_id = (payload or {}).get("parentFolderId")
            return {
                "items": [
                    f
                    for f in self.folders.values()
                    if f["vaultId"] == (payload or {}).get("vaultId")
                    and f["parentFolderId"] == parent_id
                ]
            }
        if method == "GET" and endpoint.startswith("/api/v1/folders/"):
            fid = endpoint.rsplit("/", 1)[-1]
            return dict(self.folders[fid])
        if method == "POST" and endpoint == "/api/v1/folders":
            fid = "f_new"
            self.folders[fid] = {
                "id": fid,
                "name": payload["name"],
                "vaultId": payload["vaultId"],
                "parentFolderId": payload.get("parentFolderId"),
            }
            return {"id": fid}
        if method == "POST" and endpoint.endswith("/move") and "/folders/" in endpoint:
            fid = endpoint.split("/")[4]
            self.folders[fid]["vaultId"] = payload["vaultId"]
            self.folders[fid]["parentFolderId"] = payload.get("parentFolderId")
            return []
        if method == "POST" and endpoint.startswith("/api/v1/folders/"):
            fid = endpoint.rsplit("/", 1)[-1]
            self.folders[fid]["name"] = payload["name"]
            return []
        if method == "POST" and endpoint.endswith("/move") and "/items/" in endpoint:
            iid = endpoint.split("/")[4]
            self.items[iid]["vaultId"] = payload["vaultId"]
            self.items[iid]["folderId"] = payload.get("folderId")
            return []
        raise AssertionError(f"Unexpected call: {method} {endpoint} {payload}")


def _make_adapter(*, is_encrypt: bool = False) -> tuple[PassworkAdapter, StubClient]:
    adapter = PassworkAdapter.__new__(PassworkAdapter)
    client = StubClient(is_encrypt=is_encrypt)
    adapter._config = PassworkConfig(
        host="https://passwork.test",
        access_token="acc_1",
        refresh_token="ref_1",
    )
    adapter._client = client
    adapter._last_access = "acc_1"
    adapter._last_refresh = "ref_1"
    return adapter, client


def test_list_vaults_enriches_access_and_handles_detail_errors():
    adapter, client = _make_adapter()
    vaults = adapter.list_vaults()
    assert vaults == [
        {"id": "v1", "name": "Lelush", "access": "admin"},
        {"id": "v2", "name": "Shared", "access": "read"},
    ]

    client.fail_vault_detail = True
    vaults_fallback = adapter.list_vaults()
    assert vaults_fallback == [
        {"id": "v1", "name": "Lelush", "access": None},
        {"id": "v2", "name": "Shared", "access": None},
    ]


def test_list_folders_recursive_parent_folder_id_and_cycle_guard():
    adapter, client = _make_adapter()
    # Introduce a cycle to verify visited guard prevents infinite loop
    client.folders["f_root"]["parentFolderId"] = None
    client.folders["f_cycle"] = {
        "id": "f_cycle",
        "name": "Cycle",
        "vaultId": "v1",
        "parentFolderId": "f_child",
    }
    folders = adapter.list_folders("v1", recursive=True)
    by_id = {f["id"]: f for f in folders}
    assert by_id["f_root"]["parent_id"] is None
    assert by_id["f_root"]["path"] == "Jenkins"
    assert by_id["f_child"]["parent_id"] == "f_root"
    assert by_id["f_child"]["path"] == "Jenkins / NEW Jenkins"
    assert by_id["f_cycle"]["path"] == "Jenkins / NEW Jenkins / Cycle"

    top_only = adapter.list_folders("v1", recursive=False)
    assert [f["id"] for f in top_only] == ["f_root"]


def test_create_rename_move_folder_and_move_item_endpoints():
    adapter, client = _make_adapter()

    created = adapter.create_folder("v1", "01. Accounts")
    assert created == {
        "id": "f_new",
        "name": "01. Accounts",
        "parent_id": None,
        "vault_id": "v1",
        "path": "01. Accounts",
    }
    assert ("POST", "/api/v1/folders", {"vaultId": "v1", "name": "01. Accounts"}) in client.calls

    renamed = adapter.rename_folder("f_new", "01. Учётные записи")
    assert renamed["name"] == "01. Учётные записи"
    assert ("POST", "/api/v1/folders/f_new", {"name": "01. Учётные записи"}) in client.calls

    moved_folder = adapter.move_folder("f_child", target_parent_folder_id="f_new")
    assert moved_folder["parent_id"] == "f_new"
    assert (
        "POST",
        "/api/v1/folders/f_child/move",
        {"vaultId": "v1", "parentFolderId": "f_new"},
    ) in client.calls

    moved_item = adapter.move_item("it_1", folder_id="f_new")
    assert moved_item["folder_id"] == "f_new"
    assert "SuperSecretValue123" not in str(moved_item)
    assert (
        "POST",
        "/api/v1/items/it_1/move",
        {"vaultId": "v1", "folderId": "f_new"},
    ) in client.calls


def test_folder_and_item_move_guardrails():
    adapter, _ = _make_adapter(is_encrypt=True)

    with pytest.raises(ValueError, match="itself"):
        adapter.move_folder("f_root", target_parent_folder_id="f_root")

    with pytest.raises(ValueError, match="client-side encryption"):
        adapter.move_folder("f_root", target_vault_id="v2")

    with pytest.raises(ValueError, match="client-side encryption"):
        adapter.move_item("it_1", vault_id="v2")

    # Moving within the same vault is allowed even when client-side encryption is enabled
    moved_same_vault = adapter.move_item("it_1", vault_id="v1", folder_id="f_root")
    assert moved_same_vault["folder_id"] == "f_root"
