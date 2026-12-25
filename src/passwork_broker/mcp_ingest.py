"""Ingest MCP server profile for validated credential storage and updates in any MCP host."""

from __future__ import annotations

import functools
import secrets
import urllib.parse
from collections.abc import Callable
from typing import Any

import anyio
from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context
from mcp.types import CallToolResult
from pydantic import BaseModel, Field

from passwork_broker import keystore
from passwork_broker.ingest_policy import (
    DEFAULT_CONFIRM_TTL_SECONDS,
    ConfirmationStore,
    _is_valid_hostname,
    detect_secret_like_string,
    detect_secret_overwrite,
    existing_secret_fingerprint,
    extract_dedup_hints,
    find_duplicate_sibling_folder,
    find_duplicates,
    validate_save_payload,
    validate_update_payload,
)
from passwork_broker.keystore import PassworkConfig
from passwork_broker.mcp_common import (
    OPEN_WORLD_ANNOTATIONS,
    OVERWRITE_ANNOTATIONS,
    READ_ONLY_ANNOTATIONS,
    WRITE_ANNOTATIONS,
    WRITE_IDEMPOTENT_ANNOTATIONS,
    clamp_limit,
    compact_registered_tool_schemas,
    compact_search_item,
    error_result,
    json_result,
    register_bootstrap_secrets,
)
from passwork_broker.passwork_adapter import PassworkAdapter
from passwork_broker.redactor import SecretRedactor


class _ConfirmAction(BaseModel):
    confirm: bool = Field(default=False, description="Approve this Passwork action")


def _supports_form_elicitation(ctx: Context[Any, Any] | None) -> bool:
    if ctx is None:
        return False
    try:
        caps = ctx.client_capabilities
    except Exception:
        return False
    if caps is None or caps.elicitation is None:
        return False
    if caps.elicitation.form is not None:
        return True
    return caps.elicitation.url is None


async def _try_elicit_confirmation(
    ctx: Context[Any, Any] | None,
    message: str,
) -> bool | None:
    """Attempt native MCP form elicitation if client supports it.

    Returns True (approved), False (declined/cancelled), or None (unsupported -> fallback to passwork_confirm_action).
    """
    if not _supports_form_elicitation(ctx):
        return None
    assert ctx is not None
    try:
        result = await ctx.elicit(message=message, schema=_ConfirmAction)
    except Exception:
        return None
    if result.action == "accept" and getattr(result, "data", None) is not None:
        return bool(result.data.confirm)
    return False


def _register_payload_secrets(
    redactor: SecretRedactor,
    *,
    password: str | None = None,
    customs: list[dict[str, Any]] | None = None,
    existing_login: str | None = None,
) -> None:
    if password:
        redactor.register(password)
    if (
        isinstance(existing_login, str)
        and existing_login.strip()
        and detect_secret_like_string(existing_login) is not None
    ):
        redactor.register(existing_login)
    for entry in customs or []:
        if not isinstance(entry, dict):
            continue
        ctype = str(entry.get("type") or "text").strip().lower()
        if ctype in ("password", "totp"):
            val = entry.get("value")
            if isinstance(val, str) and val:
                redactor.register(val)


def _fetch_vault_candidates(
    adapter: Any,
    vault_id: str,
    *,
    name: str,
    url: str,
    login: str = "",
) -> list[dict[str, Any]]:
    if hasattr(adapter, "list_vault_dedup_candidates"):
        hints = extract_dedup_hints(name=name, url=url, login=login)
        return adapter.list_vault_dedup_candidates(vault_id, hints=hints)
    return adapter.search_metadata(query="", vault_id=vault_id)


def _fetch_existing_item(adapter: Any, item_id: str) -> dict[str, Any]:
    if hasattr(adapter, "get_raw_item"):
        return adapter.get_raw_item(item_id)
    if hasattr(adapter, "get_metadata"):
        return adapter.get_metadata(item_id)
    return {"id": item_id}


def create_ingest_mcp(
    adapter_factory: Callable[[], Any] | None = None,
    keystore_module: Any = keystore,
    *,
    confirmation_ttl_seconds: float = DEFAULT_CONFIRM_TTL_SECONDS,
    confirmation_clock: Callable[[], float] | None = None,
) -> MCPServer:
    """Create the ingest MCP server for validated credential structuring, saving, and updates."""
    get_adapter = adapter_factory or PassworkAdapter.from_keystore
    effective_ks = (
        keystore_module
        if (adapter_factory is None or keystore_module is not keystore)
        else None
    )
    confirm_store = ConfirmationStore(
        ttl_seconds=confirmation_ttl_seconds,
        clock=confirmation_clock,
    )

    mcp = MCPServer(
        name="passwork-ingest",
        instructions=(
            "Passwork ingest broker for validated credential storage and updates. Delete is forbidden.\n"
            "1. Passwork bootstrap tokens -> passwork_configure_connection.\n"
            "2. Check vaults/folders, passwork_search, and passwork_get_metadata before saving or updating.\n"
            "3. passwork_save_item requires ALL fields:\n"
            "   - name: '<Service> — <Role> (<env>)' (e.g. 'GitLab — CI Token (prod)').\n"
            "   - login: username/email, or logical service ID for tokens (e.g. 'gitlab-ci-token'). Never tokens/passwords/stubs.\n"
            "   - password (or custom type='password'): tokens, PATs, passwords, keys.\n"
            "   - url: scheme+host for Domain Binding (e.g. 'https://gitlab.example.com', 'postgres://db:5432'). Never user:pass@.\n"
            "   - tags: >=2 lowercase no-space tags: service + type + env (e.g. ['gitlab','pat','prod']). Extra hosts: 'allow-host:<host>'.\n"
            "   - description: >=10 chars with purpose + auth format (e.g. 'CI token; Auth: PRIVATE-TOKEN: <password>'). Never raw secrets.\n"
            "   - customs: [{'name':...,'value':...,'type':'text'|'password'}].\n"
            "4. If status='confirmation_required' (duplicate or secret overwrite), STOP and explain the target/duplicates to the user; "
            "only after explicit approval, call passwork_confirm_action(confirm_token).\n"
            "5. Reply with id, vault, folder, name only; never echo secrets."
        ),
    )

    @mcp.tool(structured_output=False, annotations=READ_ONLY_ANNOTATIONS)
    def passwork_list_vaults() -> CallToolResult:
        """List accessible Passwork vaults."""
        adapter: Any = None
        try:
            adapter = get_adapter()
            vaults = adapter.list_vaults()
            return json_result({"vaults": vaults, "count": len(vaults)})
        except Exception as exc:
            return error_result(exc, adapter=adapter, keystore_module=effective_ks)

    @mcp.tool(structured_output=False, annotations=READ_ONLY_ANNOTATIONS)
    def passwork_list_folders(
        vault_id: str,
        parent_folder_id: str | None = None,
        recursive: bool = True,
    ) -> CallToolResult:
        """List folders in a vault (recursive by default)."""
        adapter: Any = None
        try:
            adapter = get_adapter()
            folders = adapter.list_folders(
                vault_id=vault_id,
                parent_folder_id=parent_folder_id,
                recursive=recursive,
            )
            return json_result({"folders": folders, "count": len(folders)})
        except Exception as exc:
            return error_result(exc, adapter=adapter, keystore_module=effective_ks)

    @mcp.tool(structured_output=False, annotations=WRITE_ANNOTATIONS)
    def passwork_create_folder(
        vault_id: str,
        name: str,
        parent_folder_id: str | None = None,
    ) -> CallToolResult:
        """Create a folder inside a vault (blocks duplicate sibling folder names)."""
        clean_vault = (vault_id or "").strip()
        clean_name = (name or "").strip()
        clean_parent = (
            parent_folder_id.strip()
            if isinstance(parent_folder_id, str) and parent_folder_id.strip()
            else None
        )
        if not clean_vault or not clean_name:
            issues = []
            if not clean_vault:
                issues.append(
                    {"field": "vault_id", "code": "required", "message": "vault_id is required."}
                )
            if not clean_name:
                issues.append(
                    {"field": "name", "code": "required", "message": "Folder name is required."}
                )
            return json_result(
                {"error": "validation_failed", "issues": issues},
                is_error=True,
            )

        adapter: Any = None
        try:
            adapter = get_adapter()
            if hasattr(adapter, "list_folders"):
                siblings = adapter.list_folders(
                    vault_id=clean_vault,
                    parent_folder_id=clean_parent,
                    recursive=False,
                )
                dup_folder = find_duplicate_sibling_folder(
                    siblings,
                    vault_id=clean_vault,
                    name=clean_name,
                    parent_folder_id=clean_parent,
                )
                if dup_folder is not None:
                    return json_result(
                        {
                            "error": "duplicate_folder",
                            "existing_folder": dup_folder,
                            "message": (
                                f"Folder '{dup_folder.get('name', clean_name)}' already exists "
                                "in this location. Reuse existing_folder.id instead of creating a duplicate."
                            ),
                        },
                        is_error=True,
                    )

            created = adapter.create_folder(
                vault_id=clean_vault,
                name=clean_name,
                parent_folder_id=clean_parent,
            )
            return json_result(created)
        except Exception as exc:
            return error_result(exc, adapter=adapter, keystore_module=effective_ks)

    @mcp.tool(structured_output=False, annotations=WRITE_IDEMPOTENT_ANNOTATIONS)
    def passwork_rename_folder(folder_id: str, name: str) -> CallToolResult:
        """Rename a folder."""
        adapter: Any = None
        try:
            adapter = get_adapter()
            renamed = adapter.rename_folder(folder_id=folder_id, name=name)
            return json_result(renamed)
        except Exception as exc:
            return error_result(exc, adapter=adapter, keystore_module=effective_ks)

    @mcp.tool(structured_output=False, annotations=WRITE_IDEMPOTENT_ANNOTATIONS)
    def passwork_move_folder(
        folder_id: str,
        target_vault_id: str | None = None,
        target_parent_folder_id: str | None = None,
    ) -> CallToolResult:
        """Move a folder to another parent folder or vault."""
        adapter: Any = None
        try:
            adapter = get_adapter()
            moved = adapter.move_folder(
                folder_id=folder_id,
                target_vault_id=target_vault_id,
                target_parent_folder_id=target_parent_folder_id,
            )
            return json_result(moved)
        except Exception as exc:
            return error_result(exc, adapter=adapter, keystore_module=effective_ks)

    @mcp.tool(structured_output=False, annotations=WRITE_IDEMPOTENT_ANNOTATIONS)
    def passwork_move_item(
        item_id: str,
        vault_id: str | None = None,
        folder_id: str | None = None,
    ) -> CallToolResult:
        """Move an item to another folder or vault root."""
        adapter: Any = None
        try:
            adapter = get_adapter()
            moved = adapter.move_item(
                item_id=item_id,
                vault_id=vault_id,
                folder_id=folder_id,
            )
            return json_result(moved)
        except Exception as exc:
            return error_result(exc, adapter=adapter, keystore_module=effective_ks)

    @mcp.tool(structured_output=False, annotations=READ_ONLY_ANNOTATIONS)
    def passwork_search(
        query: str = "",
        vault_id: str | None = None,
        folder_id: str | None = None,
        tags: list[str] | None = None,
        limit: int = 20,
    ) -> CallToolResult:
        """Search items (compact summary metadata, no secrets)."""
        adapter: Any = None
        try:
            effective_limit = clamp_limit(limit, default=20, max_limit=100)
            adapter = get_adapter()
            items = adapter.search_metadata(
                query=query,
                vault_id=vault_id,
                folder_id=folder_id,
                tags=tags,
            )
            total = len(items)
            sliced = [compact_search_item(x) for x in items[:effective_limit]]
            return json_result(
                {
                    "items": sliced,
                    "count": len(sliced),
                    "total_count": total,
                    "truncated": len(sliced) < total,
                }
            )
        except Exception as exc:
            return error_result(exc, adapter=adapter, keystore_module=effective_ks)

    @mcp.tool(structured_output=False, annotations=READ_ONLY_ANNOTATIONS)
    def passwork_get_metadata(item_id: str) -> CallToolResult:
        """Get full sanitized metadata (description, url, tags, custom_fields) without exposing raw secrets."""
        clean_item_id = (item_id or "").strip()
        if not clean_item_id:
            return json_result(
                {
                    "error": "validation_failed",
                    "issues": [
                        {
                            "field": "item_id",
                            "code": "required",
                            "message": "item_id is required.",
                        }
                    ],
                },
                is_error=True,
            )
        adapter: Any = None
        try:
            adapter = get_adapter()
            return json_result(adapter.get_metadata(clean_item_id))
        except Exception as exc:
            return error_result(exc, adapter=adapter, keystore_module=effective_ks)

    @mcp.tool(structured_output=False, annotations=WRITE_ANNOTATIONS)
    async def passwork_save_item(
        vault_id: str,
        name: str,
        login: str,
        url: str,
        tags: list[str],
        description: str,
        password: str = "",
        folder_id: str | None = None,
        customs: list[dict[str, Any]] | None = None,
        ctx: Context[Any, Any] | None = None,
    ) -> CallToolResult:
        """Save a new credential (strict validation + target-vault duplicate confirmation)."""
        redactor = SecretRedactor()
        _register_payload_secrets(redactor, password=password, customs=customs)

        normalized, issues, suggested_login = validate_save_payload(
            vault_id=vault_id,
            folder_id=folder_id,
            name=name,
            login=login,
            password=password,
            url=url,
            tags=tags,
            description=description,
            customs=customs,
        )
        if issues:
            err_payload: dict[str, Any] = {
                "error": "validation_failed",
                "issues": [issue.to_dict() for issue in issues],
            }
            if suggested_login:
                err_payload["suggested_login"] = suggested_login
            return json_result(redactor.scrub_obj(err_payload), is_error=True)

        adapter: Any = None
        try:
            adapter = await anyio.to_thread.run_sync(get_adapter)
            register_bootstrap_secrets(
                redactor, adapter=adapter, keystore_module=effective_ks
            )
            candidates = await anyio.to_thread.run_sync(
                functools.partial(
                    _fetch_vault_candidates,
                    adapter,
                    normalized["vault_id"],
                    name=normalized["name"],
                    url=normalized["url"],
                    login=normalized["login"],
                )
            )
            duplicates = find_duplicates(
                candidates,
                vault_id=normalized["vault_id"],
                name=normalized["name"],
                login=normalized["login"],
                url=normalized["url"],
                tags=normalized["tags"],
            )

            if duplicates:
                dup_lines = "; ".join(
                    f"{d['name']} (id={d['id']}, url={d['url'] or '-'}, match={','.join(d['reasons'])})"
                    for d in duplicates[:3]
                )
                elicited = await _try_elicit_confirmation(
                    ctx,
                    f"Possible duplicate(s) in target vault for '{normalized['name']}': {dup_lines}. "
                    "Create a separate entry anyway?",
                )
                if elicited is False:
                    return json_result(
                        {
                            "status": "cancelled",
                            "reason": "possible_duplicate",
                            "duplicates": duplicates,
                            "message": "User declined duplicate creation; no item was created.",
                        },
                        is_error=False,
                    )
                if elicited is None:
                    token = confirm_store.stage("save_duplicate", normalized)
                    return json_result(
                        {
                            "status": "confirmation_required",
                            "reason": "possible_duplicate",
                            "confirm_token": token,
                            "expires_in_sec": confirm_store.ttl_seconds,
                            "duplicates": duplicates,
                            "next_action": (
                                "STOP and ask the user whether to update an existing item via "
                                "passwork_update_item or create a separate entry. Only after "
                                f"explicit user approval, call passwork_confirm_action(confirm_token='{token}')."
                            ),
                        },
                        is_error=False,
                    )

            created = await anyio.to_thread.run_sync(
                functools.partial(
                    adapter.create_item,
                    vault_id=normalized["vault_id"],
                    name=normalized["name"],
                    folder_id=normalized["folder_id"],
                    login=normalized["login"],
                    password=normalized["password"],
                    url=normalized["url"],
                    tags=normalized["tags"],
                    description=normalized["description"],
                    customs=normalized["customs"],
                )
            )
            return json_result(redactor.scrub_obj(created))
        except Exception as exc:
            return error_result(
                exc, redactor=redactor, adapter=adapter, keystore_module=effective_ks
            )

    @mcp.tool(structured_output=False, annotations=OVERWRITE_ANNOTATIONS)
    async def passwork_update_item(
        item_id: str,
        name: str | None = None,
        login: str | None = None,
        password: str | None = None,
        url: str | None = None,
        tags: list[str] | None = None,
        description: str | None = None,
        customs: list[dict[str, Any]] | None = None,
        ctx: Context[Any, Any] | None = None,
    ) -> CallToolResult:
        """Update an item (validates changed fields; requires confirmation to overwrite secrets)."""
        redactor = SecretRedactor()
        _register_payload_secrets(redactor, password=password, customs=customs)

        clean_item_id = (item_id or "").strip()
        if not clean_item_id:
            return json_result(
                {
                    "error": "validation_failed",
                    "issues": [
                        {
                            "field": "item_id",
                            "code": "required",
                            "message": "item_id is required.",
                        }
                    ],
                },
                is_error=True,
            )

        adapter: Any = None
        try:
            adapter = await anyio.to_thread.run_sync(get_adapter)
            register_bootstrap_secrets(
                redactor, adapter=adapter, keystore_module=effective_ks
            )
            existing = await anyio.to_thread.run_sync(
                _fetch_existing_item, adapter, clean_item_id
            )
            _register_payload_secrets(
                redactor,
                password=str(existing.get("password") or "") if "password" in existing else None,
                customs=existing.get("customs")
                if isinstance(existing.get("customs"), list)
                else None,
                existing_login=str(existing.get("login") or "") if "login" in existing else None,
            )

            updates, issues, suggested_login = validate_update_payload(
                existing,
                name=name,
                login=login,
                password=password,
                url=url,
                tags=tags,
                description=description,
                customs=customs,
            )
            if issues:
                err_payload: dict[str, Any] = {
                    "error": "validation_failed",
                    "issues": [issue.to_dict() for issue in issues],
                }
                if suggested_login:
                    err_payload["suggested_login"] = suggested_login
                return json_result(redactor.scrub_obj(err_payload), is_error=True)

            secret_changes = detect_secret_overwrite(
                existing,
                new_password=updates.get("password"),
                new_customs=updates.get("customs"),
            )

            if secret_changes:
                expected_fp = existing_secret_fingerprint(existing)
                target_summary = {
                    "id": clean_item_id,
                    "name": str(existing.get("name") or ""),
                    "url": str(existing.get("url") or ""),
                }
                elicited = await _try_elicit_confirmation(
                    ctx,
                    f"Overwrite existing secret(s) ({', '.join(secret_changes)}) on "
                    f"'{target_summary['name']}' (id={clean_item_id})?",
                )
                if elicited is False:
                    return json_result(
                        {
                            "status": "cancelled",
                            "reason": "secret_overwrite",
                            "target": target_summary,
                            "secret_changes": secret_changes,
                            "message": "User declined secret overwrite; item was not modified.",
                        },
                        is_error=False,
                    )
                if elicited is None:
                    token = confirm_store.stage(
                        "overwrite_secret",
                        {"item_id": clean_item_id, "updates": updates},
                        expected_fingerprint=expected_fp,
                    )
                    return json_result(
                        {
                            "status": "confirmation_required",
                            "reason": "secret_overwrite",
                            "confirm_token": token,
                            "expires_in_sec": confirm_store.ttl_seconds,
                            "target": target_summary,
                            "secret_changes": secret_changes,
                            "next_action": (
                                f"STOP and ask the user to confirm overwriting existing secret(s) "
                                f"({', '.join(secret_changes)}) on '{target_summary['name']}' "
                                f"(id={clean_item_id}). Only after explicit user approval, call "
                                f"passwork_confirm_action(confirm_token='{token}')."
                            ),
                        },
                        is_error=False,
                    )

                current_existing = await anyio.to_thread.run_sync(
                    _fetch_existing_item, adapter, clean_item_id
                )
                _register_payload_secrets(
                    redactor,
                    password=str(current_existing.get("password") or "")
                    if "password" in current_existing
                    else None,
                    customs=current_existing.get("customs")
                    if isinstance(current_existing.get("customs"), list)
                    else None,
                    existing_login=str(current_existing.get("login") or "")
                    if "login" in current_existing
                    else None,
                )
                if not secrets.compare_digest(
                    existing_secret_fingerprint(current_existing), expected_fp
                ):
                    return json_result(
                        {
                            "error": "stale_confirmation",
                            "detail": (
                                "Target item's secret state changed while awaiting confirmation. "
                                "Re-run passwork_update_item to inspect the latest state."
                            ),
                        },
                        is_error=True,
                    )

            updated = await anyio.to_thread.run_sync(
                functools.partial(
                    adapter.update_item,
                    item_id=clean_item_id,
                    name=updates.get("name"),
                    login=updates.get("login"),
                    password=updates.get("password"),
                    url=updates.get("url"),
                    tags=updates.get("tags"),
                    description=updates.get("description"),
                    customs=updates.get("customs"),
                )
            )
            return json_result(redactor.scrub_obj(updated))
        except Exception as exc:
            return error_result(
                exc, redactor=redactor, adapter=adapter, keystore_module=effective_ks
            )

    @mcp.tool(structured_output=False, annotations=OVERWRITE_ANNOTATIONS)
    async def passwork_confirm_action(confirm_token: str) -> CallToolResult:
        """Commit a previously staged duplicate save or secret overwrite (leave un-auto-approved in client)."""
        staged, token_err = confirm_store.consume_staged(confirm_token)
        if staged is None:
            return json_result(
                {"error": "invalid_confirm_token", "detail": token_err},
                is_error=True,
            )

        redactor = SecretRedactor()
        adapter: Any = None
        try:
            if staged.operation == "save_duplicate":
                p = staged.payload
                _register_payload_secrets(
                    redactor,
                    password=p.get("password"),
                    customs=p.get("customs"),
                )
                adapter = await anyio.to_thread.run_sync(get_adapter)
                register_bootstrap_secrets(
                    redactor, adapter=adapter, keystore_module=effective_ks
                )
                created = await anyio.to_thread.run_sync(
                    functools.partial(
                        adapter.create_item,
                        vault_id=p["vault_id"],
                        name=p["name"],
                        folder_id=p.get("folder_id"),
                        login=p["login"],
                        password=p["password"],
                        url=p["url"],
                        tags=p["tags"],
                        description=p["description"],
                        customs=p.get("customs"),
                    )
                )
                return json_result(redactor.scrub_obj(created))

            if staged.operation == "overwrite_secret":
                clean_item_id = str(staged.payload["item_id"])
                updates = dict(staged.payload["updates"])
                _register_payload_secrets(
                    redactor,
                    password=updates.get("password"),
                    customs=updates.get("customs"),
                )
                adapter = await anyio.to_thread.run_sync(get_adapter)
                register_bootstrap_secrets(
                    redactor, adapter=adapter, keystore_module=effective_ks
                )
                current_existing = await anyio.to_thread.run_sync(
                    _fetch_existing_item, adapter, clean_item_id
                )
                _register_payload_secrets(
                    redactor,
                    password=str(current_existing.get("password") or "")
                    if "password" in current_existing
                    else None,
                    customs=current_existing.get("customs")
                    if isinstance(current_existing.get("customs"), list)
                    else None,
                    existing_login=str(current_existing.get("login") or "")
                    if "login" in current_existing
                    else None,
                )

                current_fp = existing_secret_fingerprint(current_existing)
                if not staged.expected_fingerprint or not secrets.compare_digest(
                    current_fp, staged.expected_fingerprint
                ):
                    return json_result(
                        {
                            "error": "stale_confirmation",
                            "detail": (
                                "Target item's secret state changed since confirmation was requested. "
                                "Re-run passwork_update_item to inspect and stage a new confirmation."
                            ),
                        },
                        is_error=True,
                    )

                updated = await anyio.to_thread.run_sync(
                    functools.partial(
                        adapter.update_item,
                        item_id=clean_item_id,
                        name=updates.get("name"),
                        login=updates.get("login"),
                        password=updates.get("password"),
                        url=updates.get("url"),
                        tags=updates.get("tags"),
                        description=updates.get("description"),
                        customs=updates.get("customs"),
                    )
                )
                return json_result(redactor.scrub_obj(updated))

            return json_result(
                {
                    "error": "invalid_confirm_token",
                    "detail": f"Unsupported staged operation '{staged.operation}'.",
                },
                is_error=True,
            )
        except Exception as exc:
            return error_result(
                exc, redactor=redactor, adapter=adapter, keystore_module=effective_ks
            )

    @mcp.tool(structured_output=False, annotations=OPEN_WORLD_ANNOTATIONS)
    def passwork_configure_connection(
        host: str,
        access_token: str,
        refresh_token: str | None = None,
        master_key: str | None = None,
    ) -> CallToolResult:
        """Save Passwork bootstrap tokens into the OS keyring and verify access."""
        redactor = SecretRedactor()
        redactor.register(access_token)
        redactor.register(refresh_token)
        redactor.register(master_key)
        register_bootstrap_secrets(redactor, keystore_module=effective_ks)

        clean_host = (host or "").strip()
        host_valid = False
        if clean_host and not any(ch.isspace() for ch in clean_host):
            try:
                parsed = urllib.parse.urlsplit(clean_host)
                _ = parsed.port
                host_valid = (
                    parsed.scheme.lower() in ("http", "https")
                    and parsed.username is None
                    and parsed.password is None
                    and _is_valid_hostname(parsed.hostname or "")
                )
            except ValueError:
                host_valid = False

        if not host_valid:
            return json_result(
                {
                    "error": "validation_failed",
                    "issues": [
                        {
                            "field": "host",
                            "code": "invalid_host",
                            "message": "host must be a valid http:// or https:// URL without embedded credentials.",
                        }
                    ],
                },
                is_error=True,
            )
        if not (access_token or "").strip():
            return json_result(
                {
                    "error": "validation_failed",
                    "issues": [
                        {
                            "field": "access_token",
                            "code": "required",
                            "message": "access_token must not be empty.",
                        }
                    ],
                },
                is_error=True,
            )

        try:
            keystore_module.save_config(
                PassworkConfig(
                    host=clean_host,
                    access_token=access_token,
                    refresh_token=refresh_token,
                    master_key=master_key,
                )
            )
        except Exception as exc:
            return error_result(exc, redactor=redactor, keystore_module=effective_ks)

        adapter: Any = None
        try:
            adapter = get_adapter()
            register_bootstrap_secrets(
                redactor, adapter=adapter, keystore_module=effective_ks
            )
            conn = adapter.check_connection()
        except Exception as exc:
            register_bootstrap_secrets(
                redactor, adapter=adapter, keystore_module=effective_ks
            )
            conn = {"ok": False, "error": redactor.scrub(str(exc))}
        return json_result(redactor.scrub_obj({"saved": True, "connection": conn}))

    compact_registered_tool_schemas(mcp)
    return mcp
