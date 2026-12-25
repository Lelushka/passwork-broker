"""Shared compact MCP response, bootstrap scrubbing, and schema optimization helpers."""

from __future__ import annotations

import json
from typing import Any

from mcp.server import MCPServer
from mcp.types import CallToolResult, TextContent, ToolAnnotations

from passwork_broker.redactor import SecretRedactor

READ_ONLY_ANNOTATIONS = ToolAnnotations(readOnlyHint=True)
WRITE_ANNOTATIONS = ToolAnnotations(destructiveHint=False)
WRITE_IDEMPOTENT_ANNOTATIONS = ToolAnnotations(destructiveHint=False, idempotentHint=True)
OVERWRITE_ANNOTATIONS = ToolAnnotations(destructiveHint=True)
OPEN_WORLD_ANNOTATIONS = ToolAnnotations(openWorldHint=True)

_NULLABLE_SUMMARY_KEYS = frozenset(
    {"description", "has_password", "custom_fields", "placeholders"}
)


def json_result(data: Any, *, is_error: bool = False) -> CallToolResult:
    """Return a compact UTF-8 JSON CallToolResult without indentation or structuredContent bloat."""
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    return CallToolResult(
        content=[TextContent(type="text", text=text)],
        is_error=is_error,
    )


def compact_search_item(item: dict[str, Any]) -> dict[str, Any]:
    """Strip null unknown-summary keys from search items while preserving metadata_complete."""
    return {
        k: v
        for k, v in item.items()
        if not (k in _NULLABLE_SUMMARY_KEYS and v is None)
    }


def register_bootstrap_secrets(
    redactor: SecretRedactor,
    *,
    adapter: Any = None,
    keystore_module: Any = None,
) -> None:
    """Register Passwork bootstrap credentials (tokens, master key, decrypted user key) for scrubbing."""
    if adapter is not None:
        for attr in ("_last_access", "_last_refresh"):
            val = getattr(adapter, attr, None)
            if isinstance(val, str) and val:
                redactor.register(val)
        for obj, attrs in (
            (
                getattr(adapter, "_config", None),
                ("access_token", "refresh_token", "master_key"),
            ),
            (
                getattr(adapter, "_client", None),
                (
                    "access_token",
                    "refresh_token",
                    "master_key",
                    "master_key_hash",
                    "user_private_key",
                ),
            ),
        ):
            if obj is None:
                continue
            for attr in attrs:
                val = getattr(obj, attr, None)
                if isinstance(val, str) and val:
                    redactor.register(val)

    if keystore_module is not None and hasattr(keystore_module, "load_config"):
        try:
            cfg = keystore_module.load_config()
        except Exception:
            cfg = None
        if cfg is not None:
            for attr in ("access_token", "refresh_token", "master_key"):
                val = getattr(cfg, attr, None)
                if isinstance(val, str) and val:
                    redactor.register(val)


def error_result(
    exc: BaseException,
    *,
    redactor: SecretRedactor | None = None,
    adapter: Any = None,
    keystore_module: Any = None,
) -> CallToolResult:
    """Return a scrubbed compact JSON error CallToolResult, always redacting bootstrap tokens."""
    scrub = redactor if redactor is not None else SecretRedactor()
    register_bootstrap_secrets(scrub, adapter=adapter, keystore_module=keystore_module)
    return json_result({"error": scrub.scrub(str(exc))}, is_error=True)


def clamp_limit(limit: int, *, default: int = 20, max_limit: int = 100) -> int:
    """Clamp search page sizes to protect LLM context budgets."""
    try:
        val = int(limit)
    except (TypeError, ValueError):
        return default
    if val <= 0:
        return default
    return min(val, max_limit)


def _compact_schema_node(node: Any) -> Any:
    if isinstance(node, dict):
        compacted: dict[str, Any] = {}
        for k, v in node.items():
            if k == "title":
                continue
            if k == "default" and v is None:
                continue
            if k == "additionalProperties" and v is True:
                continue
            compacted[k] = _compact_schema_node(v)
        return compacted
    if isinstance(node, list):
        return [_compact_schema_node(item) for item in node]
    return node


def _harden_tool_arg_model(tool: Any) -> None:
    """Disable Pydantic input_value echoing on schema validation errors to prevent secret leaks."""
    fn_meta = getattr(tool, "fn_metadata", None)
    arg_model = getattr(fn_meta, "arg_model", None) if fn_meta is not None else None
    if (
        arg_model is None
        or not hasattr(arg_model, "model_config")
        or not hasattr(arg_model, "model_rebuild")
    ):
        return
    try:
        current_cfg = dict(arg_model.model_config)
        if not current_cfg.get("hide_input_in_errors"):
            current_cfg["hide_input_in_errors"] = True
            arg_model.model_config = current_cfg
            arg_model.model_rebuild(force=True)
    except Exception:
        pass


def compact_registered_tool_schemas(mcp: MCPServer) -> None:
    """Compact tool JSON schemas (saving tokens) and hide raw inputs in Pydantic validation errors."""
    tool_manager = getattr(mcp, "_tool_manager", None)
    if tool_manager is None or not hasattr(tool_manager, "list_tools"):
        return
    for tool in tool_manager.list_tools():
        params = getattr(tool, "parameters", None)
        if isinstance(params, dict):
            tool.parameters = _compact_schema_node(params)
        _harden_tool_arg_model(tool)
