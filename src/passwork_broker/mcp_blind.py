"""Blind MCP server profile for Antigravity (zero raw secret exposure)."""

from __future__ import annotations

import locale
import os
import subprocess
import sys
from typing import Any, Callable

import httpx
from mcp.server import MCPServer

from passwork_broker.generators import generate_secret
from passwork_broker.guardrails import apply_capture, validate_http_target
from passwork_broker.passwork_adapter import PassworkAdapter
from passwork_broker.redactor import SecretRedactor
from passwork_broker.tls import build_ssl_context, ensure_system_ca


def _decode_subprocess_output(data: str | bytes | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            fallback = "oem" if sys.platform == "win32" else (locale.getpreferredencoding(False) or "utf-8")
            return data.decode(fallback, errors="replace")
    return data


def create_blind_mcp(
    adapter_factory: Callable[[], Any] | None = None,
    http_transport: httpx.BaseTransport | None = None,
) -> MCPServer:
    """Create the blind MCP server exposing metadata, blind execution, and blind generation."""
    ensure_system_ca()
    get_adapter = adapter_factory or PassworkAdapter.from_keystore

    mcp = MCPServer(
        name="passwork-blind",
        instructions=(
            "Blind Passwork credential broker. Browse vault/folder metadata, search items without "
            "seeing secrets, execute HTTP requests or CLI commands using {{pw:<item_id>:<field>}} "
            "placeholders, and generate/capture secrets directly into Passwork.\n"
            "Rules:\n"
            "1. passwork_search returns summary metadata only (metadata_complete=false; "
            "has_password/description/custom_fields/placeholders may be null). Always call "
            "passwork_get_metadata(item_id) to inspect full details and available placeholders.\n"
            "2. Prefer http_request_with_secret for HTTP/HTTPS calls: it uses Windows system CAs "
            "(corporate certificates), enforces Domain Binding, and supports {{pw:<item_id>:basic_auth}} "
            "for Basic Auth (base64(login:password)). Use exec_with_secret only for local CLI/DB/SSH.\n"
            "3. To wire Passwork secrets into other MCP servers in mcp_config.json, use the built-in "
            "CLI wrappers 'passwork-broker run-mcp' (stdio) or 'passwork-broker proxy-mcp' "
            "(Streamable HTTP) instead of writing custom scripts.\n"
            "4. You can organize vaults/folders (create, rename, move folders and move items) "
            "without seeing secrets; deleting folders or items is strictly disallowed."
        ),
    )

    @mcp.tool()
    def passwork_list_vaults() -> dict[str, Any]:
        """List Passwork vaults accessible to the configured service account."""
        vaults = get_adapter().list_vaults()
        return {"vaults": vaults, "count": len(vaults)}

    @mcp.tool()
    def passwork_list_folders(
        vault_id: str,
        parent_folder_id: str | None = None,
        recursive: bool = True,
    ) -> dict[str, Any]:
        """List folders inside a given Passwork vault (recursively by default)."""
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
        """Search Passwork items and return summary metadata only (no secrets).

        Search results may omit password/description/custom_fields (metadata_complete=false).
        Call passwork_get_metadata(item_id) to inspect full metadata and placeholders.
        """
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
            "hint": (
                "passwork_search returns summary metadata only. "
                "Call passwork_get_metadata(item_id) to inspect full description, "
                "has_password, custom_fields, and placeholders."
            ),
        }

    @mcp.tool()
    def passwork_get_metadata(item_id: str) -> dict[str, Any]:
        """Get sanitized metadata and available {{pw:...}} placeholders for an item."""
        return get_adapter().get_metadata(item_id)

    @mcp.tool()
    def http_request_with_secret(
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        query_params: dict[str, str] | None = None,
        body: str | dict[str, Any] | list[Any] | None = None,
        timeout: float = 30.0,
        capture_to_passwork: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Send an HTTP request substituting {{pw:<item_id>:<field>}} in memory.

        Supports {{pw:<id>:basic_auth}} (Basic base64(login:password)), uses Windows
        system CA trust for corporate HTTPS certificates, enforces Domain Binding
        against each item's url / allow-host tags, optionally captures a newly issued
        token into Passwork, and scrubs all secret variants from the returned response.
        """
        redactor = SecretRedactor()
        try:
            adapter = get_adapter()
            resolved_bundle, referenced_items = adapter.resolve_placeholders(
                {
                    "url": url,
                    "headers": headers or {},
                    "query_params": query_params or {},
                    "body": body,
                },
                redactor,
            )
            resolved_url = resolved_bundle["url"]
            resolved_headers = resolved_bundle["headers"]
            resolved_params = resolved_bundle["query_params"]
            resolved_body = resolved_bundle["body"]

            validate_http_target(resolved_url, referenced_items)

            req_kwargs: dict[str, Any] = {
                "method": method.upper(),
                "url": resolved_url,
                "headers": resolved_headers or None,
                "params": resolved_params or None,
            }
            if isinstance(resolved_body, (dict, list)):
                req_kwargs["json"] = resolved_body
            elif resolved_body is not None:
                req_kwargs["content"] = str(resolved_body).encode("utf-8")

            client_kwargs: dict[str, Any] = {
                "timeout": timeout,
                "follow_redirects": False,
            }
            if http_transport is not None:
                client_kwargs["transport"] = http_transport
            else:
                client_kwargs["verify"] = build_ssl_context()

            with httpx.Client(**client_kwargs) as client:
                response = client.request(**req_kwargs)

            content_type = response.headers.get("content-type", "").lower()
            is_json = "json" in content_type
            parsed_body: Any
            if is_json:
                try:
                    parsed_body = response.json()
                except ValueError:
                    is_json = False
                    parsed_body = response.text
            else:
                parsed_body = response.text

            capture_result: dict[str, Any] | None = None
            if capture_to_passwork:
                capture_result = apply_capture(
                    parsed_body,
                    capture_to_passwork,
                    adapter,
                    redactor,
                    is_json=is_json,
                )

            return redactor.scrub_obj(
                {
                    "status_code": response.status_code,
                    "headers": dict(response.headers),
                    "body": parsed_body,
                    "capture": capture_result,
                }
            )
        except Exception as exc:
            return {"error": redactor.scrub(str(exc))}

    @mcp.tool()
    def exec_with_secret(
        command: str,
        args: list[str] | None = None,
        env_secrets: dict[str, str] | None = None,
        stdin_template: str | None = None,
        cwd: str | None = None,
        timeout: float = 60.0,
        capture_to_passwork: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Run a local process (shell=False) injecting secrets into env/args/stdin.

        Optionally captures a secret from stdout into Passwork and scrubs all
        secret variants from stdout, stderr, and error messages.
        """
        redactor = SecretRedactor()
        try:
            adapter = get_adapter()
            resolved_bundle, _ = adapter.resolve_placeholders(
                {
                    "args": args or [],
                    "env_secrets": env_secrets or {},
                    "stdin_template": stdin_template,
                },
                redactor,
            )
            resolved_args: list[str] = [str(a) for a in resolved_bundle["args"]]
            resolved_env: dict[str, str] = {
                str(k): str(v) for k, v in resolved_bundle["env_secrets"].items()
            }
            resolved_stdin: str | None = resolved_bundle["stdin_template"]

            env = {**os.environ, **resolved_env}
            env.setdefault("PYTHONUTF8", "1")
            env.setdefault("PYTHONIOENCODING", "utf-8")
            stdin_bytes = (
                resolved_stdin.encode("utf-8") if resolved_stdin is not None else None
            )
            proc = subprocess.run(
                [command, *resolved_args],
                shell=False,
                env=env,
                input=stdin_bytes,
                capture_output=True,
                text=False,
                timeout=timeout,
                cwd=cwd,
            )
            stdout_text = _decode_subprocess_output(proc.stdout)
            stderr_text = _decode_subprocess_output(proc.stderr)

            capture_result: dict[str, Any] | None = None
            if capture_to_passwork:
                capture_result = apply_capture(
                    stdout_text,
                    capture_to_passwork,
                    adapter,
                    redactor,
                    is_json=False,
                )

            return redactor.scrub_obj(
                {
                    "returncode": proc.returncode,
                    "stdout": stdout_text,
                    "stderr": stderr_text,
                    "capture": capture_result,
                }
            )
        except subprocess.TimeoutExpired as exc:
            return redactor.scrub_obj(
                {
                    "error": f"Command timed out after {timeout}s",
                    "stdout": _decode_subprocess_output(exc.stdout),
                    "stderr": _decode_subprocess_output(exc.stderr),
                }
            )
        except Exception as exc:
            return {"error": redactor.scrub(str(exc))}

    @mcp.tool()
    def passwork_create_generated(
        vault_id: str,
        name: str,
        folder_id: str | None = None,
        login: str = "",
        url: str = "",
        tags: list[str] | None = None,
        description: str = "",
        secret_type: str = "password",
        length: int = 24,
        include_symbols: bool = True,
    ) -> dict[str, Any]:
        """Generate a cryptographic secret inside MCP and store it directly in Passwork.

        Supported secret_type values: 'password', 'api_token', 'ssh_ed25519'.
        Never returns the generated secret (returns only metadata and SSH public_key).
        """
        secret_value, extras = generate_secret(
            secret_type=secret_type,
            length=length,
            include_symbols=include_symbols,
        )
        customs: list[dict[str, str]] | None = None
        if "public_key" in extras:
            customs = [
                {
                    "name": "public_key",
                    "value": extras["public_key"],
                    "type": "text",
                }
            ]

        created_meta = get_adapter().create_item(
            vault_id=vault_id,
            name=name,
            folder_id=folder_id,
            login=login,
            password=secret_value,
            url=url,
            tags=tags,
            description=description,
            customs=customs,
        )
        return {
            "item": created_meta,
            "secret_type": secret_type,
            **extras,
        }

    @mcp.tool()
    def passwork_update_metadata(
        item_id: str,
        name: str | None = None,
        url: str | None = None,
        tags: list[str] | None = None,
        description: str | None = None,
    ) -> dict[str, Any]:
        """Update only non-secret metadata fields (name, url, tags, description) on an item."""
        return get_adapter().update_metadata(
            item_id=item_id,
            name=name,
            url=url,
            tags=tags,
            description=description,
        )

    return mcp
