"""CLI entrypoint for passwork-broker (MCP servers, setup, doctor)."""

from __future__ import annotations

import argparse
import getpass
import json
import logging
import sys

from passwork_broker import keystore
from passwork_broker.keystore import PassworkConfig
from passwork_broker.mcp_blind import create_blind_mcp
from passwork_broker.mcp_ingest import create_ingest_mcp
from passwork_broker.mcp_wrappers import proxy_http_mcp, run_stdio_mcp
from passwork_broker.passwork_adapter import PassworkAdapter
from passwork_broker.tls import ensure_system_ca


def _configure_stderr_logging() -> None:
    """Ensure no library writes logs to stdout and breaks MCP stdio framing."""
    logging.basicConfig(
        level=logging.WARNING,
        stream=sys.stderr,
        format="%(levelname)s %(name)s: %(message)s",
        force=True,
    )


def _cmd_setup() -> int:
    print("Passwork Broker setup (tokens are stored in Windows Credential Manager)")
    host = input("Passwork URL (e.g. https://company.passwork.cloud): ").strip()
    access_token = getpass.getpass("Access Token (hidden): ").strip()
    refresh_token = getpass.getpass("Refresh Token (optional, Enter to skip): ").strip()
    master_key = getpass.getpass("Master Key (optional, Enter to skip): ").strip()

    keystore.save_config(
        PassworkConfig(
            host=host,
            access_token=access_token,
            refresh_token=refresh_token or None,
            master_key=master_key or None,
        )
    )
    print("Saved credentials to Windows Credential Manager.")
    return _cmd_doctor()


def _cmd_doctor() -> int:
    status = keystore.config_status()
    result: dict[str, object] = {"keystore": status}
    if not status["configured"]:
        result["connection"] = {
            "ok": False,
            "reason": "Not configured. Run 'passwork-broker setup' or configure via Kilo Code.",
        }
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0

    try:
        adapter = PassworkAdapter.from_keystore()
        conn = adapter.check_connection()
    except Exception as exc:
        conn = {"ok": False, "error": str(exc)}
    result["connection"] = conn
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if conn.get("ok") else 1


def main(argv: list[str] | None = None) -> int:
    ensure_system_ca()
    parser = argparse.ArgumentParser(
        prog="passwork-broker",
        description="Dual-MCP broker for Passwork 7.8.2",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("mcp-blind", help="Run blind MCP server over stdio (for Antigravity)")
    sub.add_parser("mcp-ingest", help="Run ingest MCP server over stdio (for Kilo Code)")

    run_p = sub.add_parser(
        "run-mcp",
        help="Launch a stdio MCP server with Passwork secrets injected into its environment",
    )
    run_p.add_argument(
        "--env-secret",
        action="append",
        default=[],
        help="Inject secret into env var: VAR=ITEM_ID:FIELD (or VAR={{pw:ITEM_ID:FIELD}})",
    )
    run_p.add_argument(
        "--env",
        action="append",
        default=[],
        help="Static env var: VAR=VALUE",
    )
    run_p.add_argument(
        "cmd",
        nargs=argparse.REMAINDER,
        help="Target MCP command and arguments (prefix with --)",
    )

    proxy_p = sub.add_parser(
        "proxy-mcp",
        help="Bridge stdio JSON-RPC to a remote Streamable HTTP MCP server with Passwork auth",
    )
    proxy_p.add_argument("--url", required=True, help="Remote Streamable HTTP MCP endpoint URL")
    proxy_p.add_argument("--item-id", required=True, help="Passwork item ID")
    proxy_p.add_argument(
        "--auth-mode",
        choices=["basic", "header", "bearer"],
        required=True,
        help="How to construct the auth header from Passwork item fields",
    )
    proxy_p.add_argument(
        "--field",
        default="password",
        help="Passwork field for 'header' or 'bearer' mode (default: password)",
    )
    proxy_p.add_argument(
        "--header-name",
        default="Authorization",
        help="HTTP header name for credentials (default: Authorization)",
    )
    proxy_p.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="HTTP request timeout in seconds (default: 60.0)",
    )

    sub.add_parser("setup", help="Interactively store Passwork tokens in Windows Credential Manager")
    sub.add_parser("doctor", help="Check Windows Credential Manager & Passwork connectivity")

    args = parser.parse_args(argv)

    if args.command == "mcp-blind":
        _configure_stderr_logging()
        create_blind_mcp().run(transport="stdio")
        return 0
    if args.command == "mcp-ingest":
        _configure_stderr_logging()
        create_ingest_mcp().run(transport="stdio")
        return 0
    if args.command == "run-mcp":
        _configure_stderr_logging()
        return run_stdio_mcp(args.cmd, env_vars=args.env, env_secrets=args.env_secret)
    if args.command == "proxy-mcp":
        _configure_stderr_logging()
        return proxy_http_mcp(
            url=args.url,
            item_id=args.item_id,
            auth_mode=args.auth_mode,
            field=args.field,
            header_name=args.header_name,
            timeout=args.timeout,
        )
    if args.command == "setup":
        return _cmd_setup()
    if args.command == "doctor":
        return _cmd_doctor()

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
