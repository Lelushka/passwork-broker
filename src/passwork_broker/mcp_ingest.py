"""Ingest MCP server profile for local models (e.g. Kilo Code in VS Code)."""

from __future__ import annotations

from typing import Any, Callable

from mcp.server import MCPServer

from passwork_broker import keystore
from passwork_broker.keystore import PassworkConfig
from passwork_broker.passwork_adapter import PassworkAdapter


def create_ingest_mcp(
    adapter_factory: Callable[[], Any] | None = None,
    keystore_module: Any = keystore,
) -> MCPServer:
    """Create the ingest MCP server for local models that structure and save credentials."""
    get_adapter = adapter_factory or PassworkAdapter.from_keystore

    mcp = MCPServer(
        name="passwork-ingest",
        instructions=(
            "Local Passwork credential ingest server for local LLMs (Kilo Code). "
            "Use this to inspect vaults/folders, check duplicates via passwork_search, "
            "store structured credentials (with url, tags, and description so cloud "
            "agents can discover and domain-bind them), and configure Windows Credential "
            "Manager connection tokens.\n"
            "Field convention:\n"
            "- Store API tokens, PATs, passwords, private keys, and full auth headers in "
            "'password' (never put tokens into 'login').\n"
            "- Reserve 'login' for usernames/emails (so {{pw:<id>:basic_auth}} works cleanly).\n"
            "- Always populate 'url' (or 'allow-host:<host>' tags) for Domain Binding.\n"
            "- You can organize folders (create, rename, move) and move items between folders; "
            "deleting folders or items is strictly disallowed."
        ),
    )

    @mcp.tool()
    def passwork_list_vaults() -> dict[str, Any]:
        """List accessible Passwork vaults to choose where to store credentials."""
        vaults = get_adapter().list_vaults()
        return {"vaults": vaults, "count": len(vaults)}

    @mcp.tool()
    def passwork_list_folders(
        vault_id: str,
        parent_folder_id: str | None = None,
        recursive: bool = True,
    ) -> dict[str, Any]:
        """List folders inside a Passwork vault (recursively by default)."""
        folders = get_adapter().list_folders(
            vault_id=vault_id,
            parent_folder_id=parent_folder_id,
            recursive=recursive,
        )
        return {"folders": folders, "count": len(folders)}

    @mcp.tool()
    def passwork_create_folder(
        vault_id: str,
        name: str,
        parent_folder_id: str | None = None,
    ) -> dict[str, Any]:
        """Create a new folder inside a Passwork vault (optionally nested under parent_folder_id)."""
        return get_adapter().create_folder(
            vault_id=vault_id,
            name=name,
            parent_folder_id=parent_folder_id,
        )

    @mcp.tool()
    def passwork_rename_folder(folder_id: str, name: str) -> dict[str, Any]:
        """Rename an existing Passwork folder."""
        return get_adapter().rename_folder(folder_id=folder_id, name=name)

    @mcp.tool()
    def passwork_move_folder(
        folder_id: str,
        target_vault_id: str | None = None,
        target_parent_folder_id: str | None = None,
    ) -> dict[str, Any]:
        """Move a Passwork folder to another parent folder or vault."""
        return get_adapter().move_folder(
            folder_id=folder_id,
            target_vault_id=target_vault_id,
            target_parent_folder_id=target_parent_folder_id,
        )

    @mcp.tool()
    def passwork_move_item(
        item_id: str,
        vault_id: str | None = None,
        folder_id: str | None = None,
    ) -> dict[str, Any]:
        """Move a Passwork item into a target folder or vault root (returns sanitized metadata)."""
        return get_adapter().move_item(
            item_id=item_id,
            vault_id=vault_id,
            folder_id=folder_id,
        )

    @mcp.tool()
    def passwork_search(
        query: str = "",
        vault_id: str | None = None,
        folder_id: str | None = None,
        tags: list[str] | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """Search existing Passwork items (summary metadata only) to avoid duplicates."""
        items = get_adapter().search_metadata(
            query=query,
            vault_id=vault_id,
            folder_id=folder_id,
            tags=tags,
        )
        total = len(items)
        sliced = items[:limit] if limit > 0 else items
        return {
            "items": sliced,
            "count": len(sliced),
            "total_count": total,
            "truncated": len(sliced) < total,
        }

    @mcp.tool()
    def passwork_save_item(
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
        """Save a new structured credential entry into Passwork.

        Field convention: put API tokens/PATs/passwords/keys in 'password', usernames in 'login',
        and populate 'url' for Domain Binding. customs items use
        {'name': ..., 'value': ..., 'type': 'text'|'password'}. Returns sanitized metadata only.
        """
        return get_adapter().create_item(
            vault_id=vault_id,
            name=name,
            folder_id=folder_id,
            login=login,
            password=password,
            url=url,
            tags=tags,
            description=description,
            customs=customs,
        )

    @mcp.tool()
    def passwork_update_item(
        item_id: str,
        name: str | None = None,
        login: str | None = None,
        password: str | None = None,
        url: str | None = None,
        tags: list[str] | None = None,
        description: str | None = None,
        customs: list[dict[str, str]] | None = None,
    ) -> dict[str, Any]:
        """Update an existing Passwork item (Passwork preserves password history)."""
        return get_adapter().update_item(
            item_id=item_id,
            name=name,
            login=login,
            password=password,
            url=url,
            tags=tags,
            description=description,
            customs=customs,
        )

    @mcp.tool()
    def passwork_configure_connection(
        host: str,
        access_token: str,
        refresh_token: str | None = None,
        master_key: str | None = None,
    ) -> dict[str, Any]:
        """Save Passwork connection tokens into Windows Credential Manager and verify access."""
        keystore_module.save_config(
            PassworkConfig(
                host=host,
                access_token=access_token,
                refresh_token=refresh_token,
                master_key=master_key,
            )
        )
        try:
            conn = get_adapter().check_connection()
        except Exception as exc:
            conn = {"ok": False, "error": str(exc)}
        return {"saved": True, "connection": conn}

    return mcp
