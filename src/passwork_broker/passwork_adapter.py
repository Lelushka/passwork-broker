"""Passwork 7.8.2 API v1 adapter with metadata sanitization and placeholder resolution."""

from __future__ import annotations

import base64
from collections import deque
from typing import Any, Protocol

from passwork_client.exceptions import PassworkError, PassworkResponseError
from passwork_client.passwork_client import PassworkClient

from passwork_broker import keystore
from passwork_broker.guardrails import PLACEHOLDER_RE
from passwork_broker.keystore import PassworkConfig
from passwork_broker.redactor import SecretRedactor
from passwork_broker.tls import ensure_system_ca


class PassworkAdapterProtocol(Protocol):
    """Interface implemented by PassworkAdapter and test fakes."""

    def list_vaults(self) -> list[dict[str, Any]]: ...

    def list_folders(
        self,
        vault_id: str,
        parent_folder_id: str | None = None,
        recursive: bool = True,
    ) -> list[dict[str, Any]]: ...

    def create_folder(
        self,
        vault_id: str,
        name: str,
        parent_folder_id: str | None = None,
    ) -> dict[str, Any]: ...

    def rename_folder(self, folder_id: str, name: str) -> dict[str, Any]: ...

    def move_folder(
        self,
        folder_id: str,
        target_vault_id: str | None = None,
        target_parent_folder_id: str | None = None,
    ) -> dict[str, Any]: ...

    def move_item(
        self,
        item_id: str,
        vault_id: str | None = None,
        folder_id: str | None = None,
    ) -> dict[str, Any]: ...

    def search_metadata(
        self,
        query: str = "",
        vault_id: str | None = None,
        folder_id: str | None = None,
        tags: list[str] | None = None,
    ) -> list[dict[str, Any]]: ...

    def list_vault_dedup_candidates(
        self,
        vault_id: str,
        *,
        hints: list[str] | None = None,
    ) -> list[dict[str, Any]]: ...

    def get_raw_item(self, item_id: str) -> dict[str, Any]: ...

    def get_metadata(self, item_id: str) -> dict[str, Any]: ...

    def resolve_placeholders(
        self, obj: Any, redactor: SecretRedactor
    ) -> tuple[Any, list[dict[str, Any]]]: ...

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
    ) -> dict[str, Any]: ...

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
    ) -> dict[str, Any]: ...

    def update_metadata(
        self,
        item_id: str,
        name: str | None = None,
        url: str | None = None,
        tags: list[str] | None = None,
        description: str | None = None,
    ) -> dict[str, Any]: ...

    def check_connection(self) -> dict[str, Any]: ...


def _parse_custom_fields(raw: dict[str, Any]) -> list[dict[str, str]]:
    custom_fields: list[dict[str, str]] = []
    for custom in raw.get("customs") or []:
        if not isinstance(custom, dict):
            continue
        field_name = str(custom.get("name") or "").strip()
        if not field_name:
            continue
        custom_fields.append(
            {
                "name": field_name,
                "type": str(custom.get("type") or "text"),
            }
        )
    return custom_fields


def sanitize_item_metadata(
    raw: dict[str, Any], *, summary: bool = False
) -> dict[str, Any]:
    """Strip all secret values from a Passwork item dict, leaving metadata + placeholders."""
    item_id = str(raw.get("id") or "")
    url = str(raw.get("url") or "")
    has_login = bool(raw.get("login"))

    has_password_info = ("password" in raw) or ("passwordEncrypted" in raw)
    has_description_info = "description" in raw
    has_customs_info = "customs" in raw
    is_incomplete = summary and not (
        has_password_info and has_description_info and has_customs_info
    )

    if is_incomplete:
        has_password: bool | None = (
            bool(raw.get("password") or raw.get("passwordEncrypted"))
            if has_password_info
            else None
        )
        description: str | None = (
            str(raw.get("description") or "") if has_description_info else None
        )
        custom_fields: list[dict[str, str]] | None = (
            _parse_custom_fields(raw) if has_customs_info else None
        )
        placeholders: list[str] | None = None
    else:
        has_password = bool(raw.get("password") or raw.get("passwordEncrypted"))
        description = str(raw.get("description") or "")
        custom_fields = _parse_custom_fields(raw)
        placeholders = []
        if item_id:
            if has_login:
                placeholders.append(f"{{{{pw:{item_id}:login}}}}")
            if has_password:
                placeholders.append(f"{{{{pw:{item_id}:password}}}}")
            if has_login and has_password:
                placeholders.append(f"{{{{pw:{item_id}:basic_auth}}}}")
            if url:
                placeholders.append(f"{{{{pw:{item_id}:url}}}}")
            for cf in custom_fields:
                placeholders.append(f"{{{{pw:{item_id}:custom.{cf['name']}}}}}")

    return {
        "id": item_id,
        "name": str(raw.get("name") or ""),
        "vault_id": str(raw.get("vaultId") or raw.get("vault_id") or ""),
        "folder_id": raw.get("folderId") or raw.get("folder_id"),
        "url": url,
        "tags": list(raw.get("tags") or []),
        "description": description,
        "has_login": has_login,
        "has_password": has_password,
        "custom_fields": custom_fields,
        "placeholders": placeholders,
        "metadata_complete": not is_incomplete,
    }


def lookup_item_field(raw_item: dict[str, Any], field_spec: str) -> tuple[str, bool]:
    """Resolve a field from a decrypted Passwork item. Returns (value, is_secret)."""
    if field_spec == "password":
        val = raw_item.get("password")
        if val is None or val == "":
            raise ValueError(f"Item '{raw_item.get('id')}' has no password value.")
        return str(val), True

    if field_spec == "login":
        val = raw_item.get("login")
        if val is None or val == "":
            raise ValueError(f"Item '{raw_item.get('id')}' has no login value.")
        return str(val), True

    if field_spec == "basic_auth":
        login = raw_item.get("login")
        password = raw_item.get("password")
        if login is None or login == "" or password is None or password == "":
            raise ValueError(
                f"Item '{raw_item.get('id')}' requires both login and password for basic_auth."
            )
        token = base64.b64encode(f"{login}:{password}".encode()).decode("ascii")
        return f"Basic {token}", True

    if field_spec == "url":
        val = raw_item.get("url")
        if val is None or val == "":
            raise ValueError(f"Item '{raw_item.get('id')}' has no url value.")
        return str(val), False

    if field_spec.startswith("custom."):
        target_name = field_spec[len("custom.") :].strip().lower()
        for custom in raw_item.get("customs") or []:
            if not isinstance(custom, dict):
                continue
            if str(custom.get("name") or "").strip().lower() == target_name:
                val = custom.get("value")
                if val is None:
                    val = ""
                return str(val), True
        raise ValueError(
            f"Custom field '{target_name}' not found on item '{raw_item.get('id')}'."
        )

    raise ValueError(
        f"Unsupported placeholder field '{field_spec}'. "
        "Use 'password', 'login', 'basic_auth', 'url', or 'custom.<name>'."
    )


def _extract_collection(response: Any, *keys: str) -> list[dict[str, Any]]:
    if isinstance(response, list):
        return [x for x in response if isinstance(x, dict)]
    if isinstance(response, dict):
        for key in (*keys, "items", "data"):
            val = response.get(key)
            if isinstance(val, list):
                return [x for x in val if isinstance(x, dict)]
    return []


def _normalize_customs(customs: list[dict[str, str]] | None) -> list[dict[str, str]]:
    if not customs:
        return []
    normalized: list[dict[str, str]] = []
    for entry in customs:
        name = str(entry.get("name") or "").strip()
        if not name:
            continue
        normalized.append(
            {
                "name": name,
                "value": str(entry.get("value") or ""),
                "type": str(entry.get("type") or "text"),
            }
        )
    return normalized


def _normalize_folder(
    raw: dict[str, Any],
    default_vault_id: str = "",
    path: str | None = None,
) -> dict[str, Any]:
    parent_id = (
        raw.get("parentFolderId") if "parentFolderId" in raw else raw.get("parentId")
    )
    folder: dict[str, Any] = {
        "id": str(raw.get("id") or ""),
        "name": str(raw.get("name") or ""),
        "parent_id": parent_id,
        "vault_id": str(raw.get("vaultId") or raw.get("vault_id") or default_vault_id),
    }
    if path is not None:
        folder["path"] = path
    return folder


class PassworkAdapter:
    """Adapter around official passwork-python PassworkClient for Passwork 7.8.2."""

    def __init__(self, config: PassworkConfig) -> None:
        ensure_system_ca()
        self._config = config
        self._client = PassworkClient(config.host, verify_ssl=True, auto_refresh=bool(config.refresh_token))
        self._client.set_tokens(config.access_token, config.refresh_token)
        if config.master_key:
            self._client.set_master_key(config.master_key)
        self._last_access = self._client.access_token
        self._last_refresh = self._client.refresh_token

    @classmethod
    def from_keystore(cls) -> PassworkAdapter:
        """Create an adapter using credentials stored in the OS keyring."""
        cfg = keystore.load_config()
        if cfg is None:
            raise RuntimeError(
                "Passwork is not configured in the OS keyring. "
                "Call 'passwork_configure_connection' via mcp-ingest or run 'passwork-broker setup'."
            )
        return cls(cfg)

    def _sync_rotated_tokens(self) -> None:
        cur_access = getattr(self._client, "access_token", None)
        cur_refresh = getattr(self._client, "refresh_token", None)
        if cur_access != self._last_access or cur_refresh != self._last_refresh:
            if cur_access:
                keystore.update_tokens(cur_access, cur_refresh)
            self._last_access = cur_access
            self._last_refresh = cur_refresh

    def list_vaults(self) -> list[dict[str, Any]]:
        """List accessible Passwork vaults."""
        resp = self._client.call("GET", "/api/v1/vaults")
        self._sync_rotated_tokens()
        vaults = _extract_collection(resp, "vaults")
        result: list[dict[str, Any]] = []
        for v in vaults:
            vault_id = str(v.get("id") or "")
            access = v.get("access")
            if access is None and vault_id:
                try:
                    detail = self._client.call("GET", f"/api/v1/vaults/{vault_id}")
                    self._sync_rotated_tokens()
                    if isinstance(detail, dict):
                        dir_access = detail.get("directoryAccess")
                        if isinstance(dir_access, dict):
                            access = dir_access.get("access")
                except (PassworkError, PassworkResponseError):
                    pass
            result.append(
                {
                    "id": vault_id,
                    "name": str(v.get("name") or ""),
                    "access": access,
                }
            )
        return result

    def _fetch_folder_level(
        self, vault_id: str, parent_folder_id: str | None = None
    ) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"vaultId": vault_id}
        if parent_folder_id is not None:
            params["parentFolderId"] = parent_folder_id
        try:
            resp = self._client.call("GET", "/api/v1/folders", params)
        except PassworkResponseError:
            if parent_folder_id is not None:
                raise
            resp = self._client.call("GET", f"/api/v1/vaults/{vault_id}/folders")
        self._sync_rotated_tokens()
        folders = _extract_collection(resp, "folders")
        filtered: list[dict[str, Any]] = []
        for f in folders:
            f_vault = f.get("vaultId")
            if f_vault and str(f_vault) != str(vault_id):
                continue
            filtered.append(f)
        return filtered

    def list_folders(
        self,
        vault_id: str,
        parent_folder_id: str | None = None,
        recursive: bool = True,
    ) -> list[dict[str, Any]]:
        """List folders inside a vault (recursively by default with path)."""
        if not recursive:
            raw_folders = self._fetch_folder_level(vault_id, parent_folder_id)
            return [
                _normalize_folder(
                    f,
                    default_vault_id=vault_id,
                    path=str(f.get("name") or ""),
                )
                for f in raw_folders
            ]

        prefix = ""
        if parent_folder_id is not None:
            try:
                parent_detail = self._client.call(
                    "GET", f"/api/v1/folders/{parent_folder_id}"
                )
                self._sync_rotated_tokens()
                if isinstance(parent_detail, dict) and parent_detail.get("name"):
                    prefix = str(parent_detail["name"])
            except (PassworkError, PassworkResponseError):
                prefix = ""

        result: list[dict[str, Any]] = []
        visited: set[str] = set()
        queue: deque[tuple[str | None, str]] = deque([(parent_folder_id, prefix)])

        while queue:
            cur_parent, cur_prefix = queue.popleft()
            raw_folders = self._fetch_folder_level(vault_id, cur_parent)
            for f in raw_folders:
                fid = str(f.get("id") or "")
                if not fid or fid in visited:
                    continue
                visited.add(fid)
                fname = str(f.get("name") or "")
                fpath = f"{cur_prefix} / {fname}" if cur_prefix else fname
                result.append(
                    _normalize_folder(f, default_vault_id=vault_id, path=fpath)
                )
                queue.append((fid, fpath))

        return result

    def search_metadata(
        self,
        query: str = "",
        vault_id: str | None = None,
        folder_id: str | None = None,
        tags: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Search items and return sanitized metadata only (no secrets)."""
        items = self._client.search_items(
            query=query or None,
            tags=tags or None,
            vault_ids=[vault_id] if vault_id else None,
            folder_ids=[folder_id] if folder_id else None,
        )
        self._sync_rotated_tokens()
        return [sanitize_item_metadata(item, summary=True) for item in (items or [])]

    def list_vault_dedup_candidates(
        self,
        vault_id: str,
        *,
        hints: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Internal: list lightweight item summaries inside target vault for duplicate detection.

        Never decrypts passwords/customs and strictly scopes queries to ``vault_id``.
        """
        clean_vault = (vault_id or "").strip()
        if not clean_vault:
            return []

        by_id: dict[str, dict[str, Any]] = {}

        def _ingest(raw_list: list[dict[str, Any]] | None) -> int:
            count = 0
            for raw in raw_list or []:
                if not isinstance(raw, dict):
                    continue
                item_id = str(raw.get("id") or "")
                if not item_id:
                    continue
                item_vault = str(raw.get("vaultId") or raw.get("vault_id") or clean_vault)
                if item_vault != clean_vault:
                    continue
                count += 1
                if item_id not in by_id:
                    by_id[item_id] = {
                        "id": item_id,
                        "name": str(raw.get("name") or ""),
                        "vault_id": item_vault,
                        "folder_id": raw.get("folderId") or raw.get("folder_id"),
                        "url": str(raw.get("url") or ""),
                        "tags": list(raw.get("tags") or []),
                        "login": str(raw.get("login") or ""),
                    }
            return count

        initial_count = 0
        try:
            initial_items = self._client.search_items(vault_ids=[clean_vault])
            self._sync_rotated_tokens()
            initial_count = _ingest(initial_items)
        except (PassworkError, PassworkResponseError):
            initial_count = 0

        # Augment with targeted hints if empty-query search returned 0 or may be page-capped (20/25/50+)
        if (initial_count == 0 or initial_count >= 20) and hints:
            seen_hints: set[str] = set()
            for raw_hint in hints:
                hint = (raw_hint or "").strip()
                key = hint.lower()
                if len(hint) < 3 or key in seen_hints:
                    continue
                seen_hints.add(key)
                try:
                    extra = self._client.search_items(query=hint, vault_ids=[clean_vault])
                    self._sync_rotated_tokens()
                    _ingest(extra)
                except (PassworkError, PassworkResponseError):
                    pass
                if len(seen_hints) >= 2:
                    break

        return list(by_id.values())

    def get_raw_item(self, item_id: str) -> dict[str, Any]:
        """Internal: fetch and decrypt a Passwork item. Never expose directly to MCP."""
        item = self._client.get_item(item_id)
        self._sync_rotated_tokens()
        return item

    def get_metadata(self, item_id: str) -> dict[str, Any]:
        """Fetch sanitized metadata and available placeholders for a single item."""
        return sanitize_item_metadata(self.get_raw_item(item_id))

    def _lookup_field(self, raw_item: dict[str, Any], field_spec: str) -> tuple[str, bool]:
        """Resolve a field from a decrypted Passwork item. Returns (value, is_secret)."""
        return lookup_item_field(raw_item, field_spec)

    def resolve_placeholders(
        self, obj: Any, redactor: SecretRedactor
    ) -> tuple[Any, list[dict[str, Any]]]:
        """Recursively substitute {{pw:<item_id>:<field>}} and register secrets in redactor."""
        item_cache: dict[str, dict[str, Any]] = {}
        meta_cache: dict[str, dict[str, Any]] = {}

        def _get_cached(item_id: str) -> dict[str, Any]:
            if item_id not in item_cache:
                raw = self.get_raw_item(item_id)
                item_cache[item_id] = raw
                meta_cache[item_id] = sanitize_item_metadata(raw)
            return item_cache[item_id]

        def _resolve_str(text: str) -> str:
            def _replace(match: Any) -> str:
                item_id = match.group(1)
                field_spec = match.group(2)
                raw = _get_cached(item_id)
                val, is_secret = self._lookup_field(raw, field_spec)
                if is_secret:
                    redactor.register(val)
                    if field_spec in ("password", "login", "basic_auth"):
                        login_val = raw.get("login")
                        pw_val = raw.get("password")
                        if field_spec == "basic_auth":
                            redactor.register(str(login_val) if login_val is not None else None)
                            redactor.register(str(pw_val) if pw_val is not None else None)
                        redactor.register_basic_pair(
                            str(login_val) if login_val else None,
                            str(pw_val) if pw_val else None,
                        )
                return val

            return PLACEHOLDER_RE.sub(_replace, text)

        def _walk(node: Any) -> Any:
            if isinstance(node, str):
                return _resolve_str(node)
            if isinstance(node, dict):
                return {_walk(k): _walk(v) for k, v in node.items()}
            if isinstance(node, list):
                return [_walk(x) for x in node]
            if isinstance(node, tuple):
                return tuple(_walk(x) for x in node)
            return node

        resolved = _walk(obj)
        return resolved, list(meta_cache.values())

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
        """Create a new item in Passwork and return sanitized metadata."""
        payload: dict[str, Any] = {
            "vaultId": vault_id,
            "name": name,
        }
        if folder_id:
            payload["folderId"] = folder_id
        if login:
            payload["login"] = login
        if password:
            payload["password"] = password
        if url:
            payload["url"] = url
        if tags:
            payload["tags"] = list(tags)
        if description:
            payload["description"] = description
        normalized_customs = _normalize_customs(customs)
        if normalized_customs:
            payload["customs"] = normalized_customs

        item_id = self._client.create_item(payload)
        self._sync_rotated_tokens()
        return self.get_metadata(str(item_id))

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
        """Update an existing Passwork item and return sanitized metadata."""
        existing = self.get_raw_item(item_id)
        payload: dict[str, Any] = {"vaultId": existing["vaultId"]}
        if name is not None:
            payload["name"] = name
        if login is not None:
            payload["login"] = login
        if password is not None:
            payload["password"] = password
        if url is not None:
            payload["url"] = url
        if tags is not None:
            payload["tags"] = list(tags)
        if description is not None:
            payload["description"] = description
        if customs is not None:
            payload["customs"] = _normalize_customs(customs)

        self._client.update_item(item_id, payload)
        self._sync_rotated_tokens()
        return self.get_metadata(item_id)

    def update_metadata(
        self,
        item_id: str,
        name: str | None = None,
        url: str | None = None,
        tags: list[str] | None = None,
        description: str | None = None,
    ) -> dict[str, Any]:
        """Update only non-secret metadata fields of an item."""
        return self.update_item(
            item_id=item_id,
            name=name,
            url=url,
            tags=tags,
            description=description,
        )

    def create_folder(
        self,
        vault_id: str,
        name: str,
        parent_folder_id: str | None = None,
    ) -> dict[str, Any]:
        """Create a folder inside a Passwork vault (optionally under a parent folder)."""
        clean_vault_id = (vault_id or "").strip()
        clean_name = (name or "").strip()
        if not clean_vault_id:
            raise ValueError("vault_id must not be empty.")
        if not clean_name:
            raise ValueError("Folder name must not be empty.")

        payload: dict[str, Any] = {"vaultId": clean_vault_id, "name": clean_name}
        clean_parent = parent_folder_id.strip() if parent_folder_id else None
        if clean_parent:
            payload["parentFolderId"] = clean_parent

        resp = self._client.call("POST", "/api/v1/folders", payload)
        self._sync_rotated_tokens()

        folder_id = str(resp.get("id") or "") if isinstance(resp, dict) else ""
        if isinstance(resp, dict) and "name" in resp:
            return _normalize_folder(
                resp,
                default_vault_id=clean_vault_id,
                path=str(resp.get("name") or clean_name),
            )
        if folder_id:
            detail = self._client.call("GET", f"/api/v1/folders/{folder_id}")
            self._sync_rotated_tokens()
            if isinstance(detail, dict):
                return _normalize_folder(
                    detail,
                    default_vault_id=clean_vault_id,
                    path=str(detail.get("name") or clean_name),
                )
        return {
            "id": folder_id,
            "name": clean_name,
            "parent_id": clean_parent,
            "vault_id": clean_vault_id,
        }

    def rename_folder(self, folder_id: str, name: str) -> dict[str, Any]:
        """Rename an existing Passwork folder."""
        clean_folder_id = (folder_id or "").strip()
        clean_name = (name or "").strip()
        if not clean_folder_id:
            raise ValueError("folder_id must not be empty.")
        if not clean_name:
            raise ValueError("Folder name must not be empty.")

        self._client.call(
            "POST", f"/api/v1/folders/{clean_folder_id}", {"name": clean_name}
        )
        self._sync_rotated_tokens()
        detail = self._client.call("GET", f"/api/v1/folders/{clean_folder_id}")
        self._sync_rotated_tokens()
        if isinstance(detail, dict):
            return _normalize_folder(detail)
        return {"id": clean_folder_id, "name": clean_name, "parent_id": None, "vault_id": ""}

    def move_folder(
        self,
        folder_id: str,
        target_vault_id: str | None = None,
        target_parent_folder_id: str | None = None,
    ) -> dict[str, Any]:
        """Move a folder within a vault or across vaults (if encryption allows)."""
        clean_folder_id = (folder_id or "").strip()
        if not clean_folder_id:
            raise ValueError("folder_id must not be empty.")

        clean_parent = (
            target_parent_folder_id.strip() if target_parent_folder_id else None
        )
        if clean_parent and clean_parent == clean_folder_id:
            raise ValueError("Cannot move a folder into itself.")

        current = self._client.call("GET", f"/api/v1/folders/{clean_folder_id}")
        self._sync_rotated_tokens()
        current_vault_id = (
            str(current.get("vaultId") or "") if isinstance(current, dict) else ""
        )
        dest_vault_id = (target_vault_id or current_vault_id).strip()
        if not dest_vault_id:
            raise ValueError("target_vault_id could not be determined.")

        if getattr(self._client, "is_encrypt", False) and dest_vault_id != current_vault_id:
            raise ValueError(
                "Moving folders across different vaults is not supported when client-side encryption is enabled."
            )

        payload: dict[str, Any] = {
            "vaultId": dest_vault_id,
            "parentFolderId": clean_parent,
        }
        try:
            self._client.call("POST", f"/api/v1/folders/{clean_folder_id}/move", payload)
        except PassworkResponseError:
            if clean_parent is not None:
                raise
            self._client.call(
                "POST",
                f"/api/v1/folders/{clean_folder_id}/move",
                {"vaultId": dest_vault_id},
            )
        self._sync_rotated_tokens()

        detail = self._client.call("GET", f"/api/v1/folders/{clean_folder_id}")
        self._sync_rotated_tokens()
        if isinstance(detail, dict):
            return _normalize_folder(detail, default_vault_id=dest_vault_id)
        return {
            "id": clean_folder_id,
            "name": "",
            "parent_id": clean_parent,
            "vault_id": dest_vault_id,
        }

    def move_item(
        self,
        item_id: str,
        vault_id: str | None = None,
        folder_id: str | None = None,
    ) -> dict[str, Any]:
        """Move an item to another folder or vault and return sanitized metadata."""
        clean_item_id = (item_id or "").strip()
        if not clean_item_id:
            raise ValueError("item_id must not be empty.")

        existing = self.get_raw_item(clean_item_id)
        current_vault_id = str(existing.get("vaultId") or "")
        dest_vault_id = (vault_id or current_vault_id).strip()
        if not dest_vault_id:
            raise ValueError("vault_id could not be determined.")

        if getattr(self._client, "is_encrypt", False) and dest_vault_id != current_vault_id:
            raise ValueError(
                "Moving items across different vaults is not supported when client-side encryption is enabled."
            )

        clean_folder_id = folder_id.strip() if folder_id else None
        payload: dict[str, Any] = {"vaultId": dest_vault_id}
        if clean_folder_id is not None:
            payload["folderId"] = clean_folder_id

        self._client.call("POST", f"/api/v1/items/{clean_item_id}/move", payload)
        self._sync_rotated_tokens()
        return self.get_metadata(clean_item_id)

    def check_connection(self) -> dict[str, Any]:
        """Verify connection and credentials against Passwork API."""
        try:
            vaults = self.list_vaults()
            return {
                "ok": True,
                "host": self._config.host,
                "vault_count": len(vaults),
            }
        except (PassworkError, PassworkResponseError) as exc:
            redactor = SecretRedactor()
            for val in (
                self._config.access_token,
                self._config.refresh_token,
                self._config.master_key,
                self._last_access,
                self._last_refresh,
                getattr(self._client, "access_token", None),
                getattr(self._client, "refresh_token", None),
                getattr(self._client, "master_key", None),
                getattr(self._client, "master_key_hash", None),
                getattr(self._client, "user_private_key", None),
            ):
                if isinstance(val, str) and val:
                    redactor.register(val)
            return {
                "ok": False,
                "host": self._config.host,
                "error": redactor.scrub(str(exc)),
            }
