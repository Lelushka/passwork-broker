"""Windows Credential Manager (DPAPI) storage for Passwork connection credentials."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import keyring
from keyring.errors import PasswordDeleteError

SERVICE_NAME = "passwork-mcp-broker"

KEY_HOST = "passwork_host"
KEY_ACCESS_TOKEN = "passwork_access_token"
KEY_REFRESH_TOKEN = "passwork_refresh_token"
KEY_MASTER_KEY = "passwork_master_key"

ALL_KEYS = (KEY_HOST, KEY_ACCESS_TOKEN, KEY_REFRESH_TOKEN, KEY_MASTER_KEY)


@dataclass
class PassworkConfig:
    """Stored Passwork connection configuration."""

    host: str
    access_token: str
    refresh_token: str | None = None
    master_key: str | None = None


def _get(key: str) -> str | None:
    value = keyring.get_password(SERVICE_NAME, key)
    if value is None:
        return None
    stripped = value.strip()
    return stripped if stripped else None


def _set_or_delete(key: str, value: str | None) -> None:
    if value and value.strip():
        keyring.set_password(SERVICE_NAME, key, value.strip())
    else:
        try:
            keyring.delete_password(SERVICE_NAME, key)
        except PasswordDeleteError:
            pass


def load_config() -> PassworkConfig | None:
    """Load Passwork configuration from Windows Credential Manager."""
    host = _get(KEY_HOST)
    access_token = _get(KEY_ACCESS_TOKEN)
    if not host or not access_token:
        return None
    return PassworkConfig(
        host=host.rstrip("/"),
        access_token=access_token,
        refresh_token=_get(KEY_REFRESH_TOKEN),
        master_key=_get(KEY_MASTER_KEY),
    )


def save_config(cfg: PassworkConfig) -> None:
    """Persist Passwork configuration into Windows Credential Manager."""
    host = cfg.host.strip().rstrip("/")
    if not host:
        raise ValueError("Passwork host must not be empty")
    if not cfg.access_token or not cfg.access_token.strip():
        raise ValueError("Passwork access_token must not be empty")

    _set_or_delete(KEY_HOST, host)
    _set_or_delete(KEY_ACCESS_TOKEN, cfg.access_token)
    _set_or_delete(KEY_REFRESH_TOKEN, cfg.refresh_token)
    _set_or_delete(KEY_MASTER_KEY, cfg.master_key)


def update_tokens(access_token: str, refresh_token: str | None = None) -> None:
    """Update rotated access/refresh tokens in Windows Credential Manager."""
    if access_token and access_token.strip():
        _set_or_delete(KEY_ACCESS_TOKEN, access_token)
    if refresh_token is not None:
        _set_or_delete(KEY_REFRESH_TOKEN, refresh_token)


def clear_config() -> None:
    """Remove all Passwork broker credentials from Windows Credential Manager."""
    for key in ALL_KEYS:
        try:
            keyring.delete_password(SERVICE_NAME, key)
        except PasswordDeleteError:
            pass


def config_status() -> dict[str, Any]:
    """Return non-secret configuration status for diagnostics."""
    host = _get(KEY_HOST)
    has_access = _get(KEY_ACCESS_TOKEN) is not None
    has_refresh = _get(KEY_REFRESH_TOKEN) is not None
    has_master = _get(KEY_MASTER_KEY) is not None
    return {
        "configured": bool(host and has_access),
        "host": host,
        "has_access_token": has_access,
        "has_refresh_token": has_refresh,
        "has_master_key": has_master,
    }
