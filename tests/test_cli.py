"""Unit tests for passwork-broker CLI helpers and flags."""

from __future__ import annotations

import json
import sys
from unittest.mock import patch

import pytest

from passwork_broker import __version__, cli
from passwork_broker.keystore import PassworkConfig


def test_cli_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["--version"])
    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    assert f"passwork-broker {__version__}" in captured.out


@pytest.mark.parametrize(
    "host",
    [
        "https://passwork.example.com",
        "http://127.0.0.1:8080",
        "https://vault.internal.example:8443/api",
    ],
)
def test_is_valid_passwork_host_accepts_valid(host: str) -> None:
    assert cli._is_valid_passwork_host(host) is True


@pytest.mark.parametrize(
    "host",
    [
        "",
        "passwork.example.com",
        "ftp://passwork.example.com",
        "https://user:pass@passwork.example.com",
        "https://passwork.example.com with space",
        "https://passwork.example.com:99999",
    ],
)
def test_is_valid_passwork_host_rejects_invalid(host: str) -> None:
    assert cli._is_valid_passwork_host(host) is False


def test_cmd_doctor_unconfigured(capsys: pytest.CaptureFixture[str]) -> None:
    with patch.object(
        cli.keystore,
        "config_status",
        return_value={
            "configured": False,
            "host": None,
            "has_access_token": False,
            "has_refresh_token": False,
            "has_master_key": False,
        },
    ):
        rc = cli._cmd_doctor()

    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["keystore"]["configured"] is False
    assert data["connection"]["ok"] is False


def test_cmd_doctor_scrubs_bootstrap_tokens_on_error(
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg = PassworkConfig(
        host="https://passwork.example.com",
        access_token="pw_access_super_secret_token",
        refresh_token="pw_refresh_super_secret_token",
        master_key="pw_master_super_secret_key",
    )
    status = {
        "configured": True,
        "host": cfg.host,
        "has_access_token": True,
        "has_refresh_token": True,
        "has_master_key": True,
    }
    err_msg = (
        f"Auth failed with access={cfg.access_token} "
        f"refresh={cfg.refresh_token} master={cfg.master_key}"
    )

    with (
        patch.object(cli.keystore, "config_status", return_value=status),
        patch.object(cli.keystore, "load_config", return_value=cfg),
        patch.object(cli, "PassworkAdapter", side_effect=RuntimeError(err_msg)),
    ):
        rc = cli._cmd_doctor()

    assert rc == 1
    out = capsys.readouterr().out
    assert cfg.access_token not in out
    assert cfg.refresh_token not in out
    assert cfg.master_key not in out
    data = json.loads(out)
    assert data["connection"]["ok"] is False
    assert "[REDACTED]" in data["connection"]["error"]
    assert sys.version_info >= (3, 10)
