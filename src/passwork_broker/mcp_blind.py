"""Blind MCP server profile with zero raw secret exposure for any MCP host."""

from __future__ import annotations

import json
import locale
import os
import subprocess
import sys
from collections.abc import Callable
from typing import Any

import httpx
from mcp.server import MCPServer
from mcp.types import CallToolResult

from passwork_broker import keystore
from passwork_broker.generators import generate_secret
from passwork_broker.guardrails import apply_capture, validate_http_target
from passwork_broker.mcp_common import (
    OPEN_WORLD_ANNOTATIONS,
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
from passwork_broker.tls import build_ssl_context, ensure_system_ca

DEFAULT_MAX_OUTPUT_CHARS = 16000
MIN_MAX_OUTPUT_CHARS = 256
MAX_MAX_OUTPUT_CHARS = 200000

DEFAULT_MAX_HEADER_VALUE_CHARS = 512
DEFAULT_MAX_HEADERS_TOTAL_CHARS = 4096

_PRIORITY_HEADERS = frozenset(
    {
        "content-type",
        "location",
        "www-authenticate",
        "retry-after",
        "etag",
        "last-modified",
        "mcp-session-id",
        "x-request-id",
        "x-ratelimit-remaining",
        "x-ratelimit-reset",
        "date",
        "server",
    }
)


def _clamp_budget(max_chars: int) -> int:
    try:
        val = int(max_chars)
    except (TypeError, ValueError):
        return DEFAULT_MAX_OUTPUT_CHARS
    return max(MIN_MAX_OUTPUT_CHARS, min(val, MAX_MAX_OUTPUT_CHARS))


def _truncate_head_tail(text: str, max_chars: int) -> tuple[str, bool, int]:
    total = len(text)
    if total <= max_chars:
        return text, False, total
    marker = f"\n...[truncated {total - max_chars} chars]...\n"
    keep = max(64, max_chars - len(marker))
    head = (keep * 2) // 3
    tail = keep - head
    truncated = text[:head] + marker + (text[-tail:] if tail > 0 else "")
    return truncated, True, total


def _budget_http_body(body: Any, max_chars: int) -> tuple[Any, bool, int]:
    if isinstance(body, str):
        return _truncate_head_tail(body, max_chars)
    serialized = json.dumps(body, ensure_ascii=False, separators=(",", ":"))
    total = len(serialized)
    if total <= max_chars:
        return body, False, total
    truncated, _, _ = _truncate_head_tail(serialized, max_chars)
    return truncated, True, total


def _budget_http_headers(
    headers: dict[str, str],
    *,
    max_value_chars: int = DEFAULT_MAX_HEADER_VALUE_CHARS,
    max_total_chars: int = DEFAULT_MAX_HEADERS_TOTAL_CHARS,
) -> tuple[dict[str, str], bool, int]:
    """Cap oversized HTTP headers (must be called strictly AFTER redaction)."""
    capped: list[tuple[str, str]] = []
    any_truncated = False

    for k, raw_v in headers.items():
        val = str(raw_v)
        if len(val) > max_value_chars:
            val, _, _ = _truncate_head_tail(val, max_value_chars)
            any_truncated = True
        capped.append((str(k), val))

    total_chars = sum(len(k) + len(v) for k, v in capped)
    if total_chars <= max_total_chars:
        return dict(capped), any_truncated, 0

    priority = [(k, v) for k, v in capped if k.lower() in _PRIORITY_HEADERS]
    others = [(k, v) for k, v in capped if k.lower() not in _PRIORITY_HEADERS]

    kept: dict[str, str] = {}
    used = 0
    omitted = 0
    for k, v in (*priority, *others):
        cost = len(k) + len(v)
        if used + cost <= max_total_chars:
            kept[k] = v
            used += cost
        else:
            omitted += 1

    return kept, True, omitted


def _decode_subprocess_output(data: str | bytes | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            fallback = (
                "oem"
                if sys.platform == "win32"
                else (locale.getpreferredencoding(False) or "utf-8")
            )
            return data.decode(fallback, errors="replace")
    return data


def create_blind_mcp(
    adapter_factory: Callable[[], Any] | None = None,
    http_transport: httpx.BaseTransport | None = None,
    keystore_module: Any = None,
) -> MCPServer:
    """Create the blind MCP server exposing metadata, blind execution, and blind generation."""
    ensure_system_ca()
    get_adapter = adapter_factory or PassworkAdapter.from_keystore
    effective_ks = (
        keystore_module
        if keystore_module is not None
        else (keystore if adapter_factory is None else None)
    )

    mcp = MCPServer(
        name="passwork-blind",
        instructions=(
            "Blind Passwork credential broker (zero raw secret exposure; deleting is forbidden).\n"
            "Rules:\n"
            "1. passwork_search returns summary metadata (metadata_complete=false). Call "
            "passwork_get_metadata(item_id) for full description, custom_fields, and {{pw:<id>:<field>}} placeholders.\n"
            "2. Prefer http_request_with_secret for HTTP/HTTPS (OS system CAs, Domain Binding, "
            "{{pw:<id>:basic_auth}}). Use exec_with_secret only for local CLI/DB/SSH.\n"
            "3. Wire Passwork secrets into other MCP servers via 'passwork-broker run-mcp' (stdio) "
            "or 'passwork-broker proxy-mcp' (Streamable HTTP) instead of custom scripts.\n"
            "4. Organizing folders and moving items is allowed; deleting is strictly disallowed."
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
        """Create a folder inside a vault."""
        adapter: Any = None
        try:
            adapter = get_adapter()
            created = adapter.create_folder(
                vault_id=vault_id,
                name=name,
                parent_folder_id=parent_folder_id,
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
        """Search items (summary metadata only; call passwork_get_metadata for full details)."""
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
            payload: dict[str, Any] = {
                "items": sliced,
                "count": len(sliced),
                "total_count": total,
                "truncated": len(sliced) < total,
            }
            if sliced and any(not item.get("metadata_complete", True) for item in sliced):
                payload["hint"] = (
                    "Call passwork_get_metadata(item_id) for full metadata & placeholders."
                )
            return json_result(payload)
        except Exception as exc:
            return error_result(exc, adapter=adapter, keystore_module=effective_ks)

    @mcp.tool(structured_output=False, annotations=READ_ONLY_ANNOTATIONS)
    def passwork_get_metadata(item_id: str) -> CallToolResult:
        """Get full sanitized metadata and {{pw:...}} placeholders for an item."""
        adapter: Any = None
        try:
            adapter = get_adapter()
            return json_result(adapter.get_metadata(item_id))
        except Exception as exc:
            return error_result(exc, adapter=adapter, keystore_module=effective_ks)

    @mcp.tool(structured_output=False, annotations=OPEN_WORLD_ANNOTATIONS)
    def http_request_with_secret(
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        query_params: dict[str, str] | None = None,
        body: str | dict[str, Any] | list[Any] | None = None,
        timeout: float = 30.0,
        capture_to_passwork: dict[str, Any] | None = None,
        max_body_chars: int = DEFAULT_MAX_OUTPUT_CHARS,
    ) -> CallToolResult:
        """Send an HTTP/HTTPS request with {{pw:<id>:<field>}} substitution, Domain Binding, capture, and scrubbing."""
        redactor = SecretRedactor()
        budget = _clamp_budget(max_body_chars)
        adapter: Any = None
        try:
            adapter = get_adapter()
            register_bootstrap_secrets(
                redactor, adapter=adapter, keystore_module=effective_ks
            )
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

            raw_result: dict[str, Any] = {
                "status_code": response.status_code,
                "headers": dict(response.headers),
                "body": parsed_body,
            }
            if capture_result is not None:
                raw_result["capture"] = capture_result

            # Always scrub BEFORE budgeting headers or body
            scrubbed_payload = redactor.scrub_obj(raw_result)

            budgeted_headers, hdr_trunc, hdr_omitted = _budget_http_headers(
                scrubbed_payload["headers"]
            )
            scrubbed_payload["headers"] = budgeted_headers
            if hdr_trunc:
                scrubbed_payload["headers_truncated"] = True
            if hdr_omitted > 0:
                scrubbed_payload["headers_omitted"] = hdr_omitted

            budgeted_body, body_truncated, body_total = _budget_http_body(
                scrubbed_payload["body"], budget
            )
            scrubbed_payload["body"] = budgeted_body
            if body_truncated:
                scrubbed_payload["body_truncated"] = True
                scrubbed_payload["body_total_chars"] = body_total
            return json_result(scrubbed_payload)
        except Exception as exc:
            return error_result(
                exc, redactor=redactor, adapter=adapter, keystore_module=effective_ks
            )

    @mcp.tool(structured_output=False, annotations=OPEN_WORLD_ANNOTATIONS)
    def exec_with_secret(
        command: str,
        args: list[str] | None = None,
        env_secrets: dict[str, str] | None = None,
        stdin_template: str | None = None,
        cwd: str | None = None,
        timeout: float = 60.0,
        capture_to_passwork: dict[str, Any] | None = None,
        max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS,
    ) -> CallToolResult:
        """Run a local process (shell=False) injecting {{pw:...}} secrets with capture and scrubbing."""
        redactor = SecretRedactor()
        budget = _clamp_budget(max_output_chars)
        adapter: Any = None
        try:
            adapter = get_adapter()
            register_bootstrap_secrets(
                redactor, adapter=adapter, keystore_module=effective_ks
            )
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
                capture_payload: Any = stdout_text
                capture_is_json = False
                if capture_to_passwork.get("json_path"):
                    try:
                        capture_payload = json.loads(stdout_text)
                        capture_is_json = True
                    except ValueError:
                        capture_is_json = False
                capture_result = apply_capture(
                    capture_payload,
                    capture_to_passwork,
                    adapter,
                    redactor,
                    is_json=capture_is_json,
                )

            scrubbed_stdout = redactor.scrub(stdout_text)
            scrubbed_stderr = redactor.scrub(stderr_text)
            out_body, out_trunc, out_total = _truncate_head_tail(scrubbed_stdout, budget)
            err_body, err_trunc, err_total = _truncate_head_tail(scrubbed_stderr, budget)

            result: dict[str, Any] = {
                "returncode": proc.returncode,
                "stdout": out_body,
                "stderr": err_body,
            }
            if capture_result is not None:
                result["capture"] = redactor.scrub_obj(capture_result)
            if out_trunc:
                result["stdout_truncated"] = True
                result["stdout_total_chars"] = out_total
            if err_trunc:
                result["stderr_truncated"] = True
                result["stderr_total_chars"] = err_total
            return json_result(result)
        except subprocess.TimeoutExpired as exc:
            register_bootstrap_secrets(
                redactor, adapter=adapter, keystore_module=effective_ks
            )
            scrubbed_stdout = redactor.scrub(_decode_subprocess_output(exc.stdout))
            scrubbed_stderr = redactor.scrub(_decode_subprocess_output(exc.stderr))
            out_body, out_trunc, out_total = _truncate_head_tail(scrubbed_stdout, budget)
            err_body, err_trunc, err_total = _truncate_head_tail(scrubbed_stderr, budget)
            payload: dict[str, Any] = {
                "error": f"Command timed out after {timeout}s",
                "stdout": out_body,
                "stderr": err_body,
            }
            if out_trunc:
                payload["stdout_truncated"] = True
                payload["stdout_total_chars"] = out_total
            if err_trunc:
                payload["stderr_truncated"] = True
                payload["stderr_total_chars"] = err_total
            return json_result(payload, is_error=True)
        except Exception as exc:
            return error_result(
                exc, redactor=redactor, adapter=adapter, keystore_module=effective_ks
            )

    @mcp.tool(structured_output=False, annotations=WRITE_ANNOTATIONS)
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
    ) -> CallToolResult:
        """Generate a secret ('password'|'api_token'|'ssh_ed25519') directly into Passwork."""
        redactor = SecretRedactor()
        adapter: Any = None
        try:
            secret_value, extras = generate_secret(
                secret_type=secret_type,
                length=length,
                include_symbols=include_symbols,
            )
            redactor.register(secret_value)
            customs: list[dict[str, str]] | None = None
            if "public_key" in extras:
                customs = [
                    {
                        "name": "public_key",
                        "value": extras["public_key"],
                        "type": "text",
                    }
                ]

            adapter = get_adapter()
            register_bootstrap_secrets(
                redactor, adapter=adapter, keystore_module=effective_ks
            )
            created_meta = adapter.create_item(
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
            return json_result(
                redactor.scrub_obj(
                    {
                        "item": created_meta,
                        "secret_type": secret_type,
                        **extras,
                    }
                )
            )
        except Exception as exc:
            return error_result(
                exc, redactor=redactor, adapter=adapter, keystore_module=effective_ks
            )

    @mcp.tool(structured_output=False, annotations=WRITE_IDEMPOTENT_ANNOTATIONS)
    def passwork_update_metadata(
        item_id: str,
        name: str | None = None,
        url: str | None = None,
        tags: list[str] | None = None,
        description: str | None = None,
    ) -> CallToolResult:
        """Update non-secret metadata fields (name, url, tags, description)."""
        adapter: Any = None
        try:
            adapter = get_adapter()
            updated = adapter.update_metadata(
                item_id=item_id,
                name=name,
                url=url,
                tags=tags,
                description=description,
            )
            return json_result(updated)
        except Exception as exc:
            return error_result(exc, adapter=adapter, keystore_module=effective_ks)

    compact_registered_tool_schemas(mcp)
    return mcp
