"""First-class CLI wrappers (run-mcp, proxy-mcp) backed by Passwork."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import threading
from collections.abc import Callable
from typing import Any, TextIO

import httpx

from passwork_broker import keystore
from passwork_broker.guardrails import PLACEHOLDER_RE, validate_http_target
from passwork_broker.mcp_blind import _decode_subprocess_output
from passwork_broker.mcp_common import register_bootstrap_secrets
from passwork_broker.passwork_adapter import PassworkAdapter
from passwork_broker.redactor import SecretRedactor
from passwork_broker.tls import build_ssl_context, ensure_system_ca


def _ensure_utf8_stream(stream: Any, *, errors: str | None = None) -> None:
    reconfigure = getattr(stream, "reconfigure", None)
    if callable(reconfigure):
        try:
            kwargs: dict[str, Any] = {"encoding": "utf-8"}
            if errors is not None:
                kwargs["errors"] = errors
            reconfigure(**kwargs)
        except Exception:
            pass


def _has_real_fileno(stream: Any) -> bool:
    if stream is None or not hasattr(stream, "fileno"):
        return False
    try:
        stream.fileno()
        return True
    except (OSError, io.UnsupportedOperation, ValueError):
        return False


def _build_env_secret_template(spec: str) -> tuple[str, str]:
    if "=" not in spec:
        raise ValueError(
            f"Invalid --env-secret entry (expected VAR=ITEM_ID:FIELD): {spec}"
        )
    var_name, raw_ref = spec.split("=", 1)
    var_name = var_name.strip()
    raw_ref = raw_ref.strip()
    if not var_name:
        raise ValueError(f"Empty variable name in --env-secret: {spec}")

    if raw_ref.startswith("{{pw:"):
        if not PLACEHOLDER_RE.fullmatch(raw_ref):
            raise ValueError(f"Invalid placeholder syntax in --env-secret: {spec}")
        return var_name, raw_ref

    if ":" not in raw_ref:
        raise ValueError(
            f"Invalid --env-secret entry (expected VAR=ITEM_ID:FIELD): {spec}"
        )
    item_id, field = raw_ref.split(":", 1)
    template = f"{{{{pw:{item_id}:{field}}}}}"
    if not PLACEHOLDER_RE.fullmatch(template):
        raise ValueError(f"Invalid ITEM_ID:FIELD in --env-secret: {spec}")
    return var_name, template


def _stream_scrubbed_pipe(
    pipe: Any,
    target: TextIO,
    redactor: SecretRedactor,
    *,
    raw_passthrough: bool = False,
) -> None:
    if pipe is None:
        return
    try:
        while True:
            chunk = pipe.readline()
            if not chunk:
                break
            text = _decode_subprocess_output(chunk)
            out = text if raw_passthrough else redactor.scrub(text)
            target.write(out)
            target.flush()
    finally:
        try:
            pipe.close()
        except Exception:
            pass


def run_stdio_mcp(
    cmd: list[str],
    env_vars: list[str] | None = None,
    env_secrets: list[str] | None = None,
    *,
    adapter_factory: Callable[[], Any] | None = None,
    stdin: Any = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Launch a stdio MCP server with secrets injected into env and scrubbed stderr."""
    ensure_system_ca()
    if stderr is None:
        _ensure_utf8_stream(sys.stderr, errors="replace")
    if stdout is None:
        _ensure_utf8_stream(sys.stdout)
    err_stream = stderr if stderr is not None else sys.stderr
    out_stream = stdout if stdout is not None else sys.stdout

    cleaned_cmd = list(cmd)
    if cleaned_cmd and cleaned_cmd[0] == "--":
        cleaned_cmd = cleaned_cmd[1:]
    if not cleaned_cmd:
        err_stream.write("No command specified after --\n")
        return 2

    env = os.environ.copy()
    env.setdefault("PYTHONUTF8", "1")
    env.setdefault("PYTHONIOENCODING", "utf-8")

    for pair in env_vars or []:
        if "=" not in pair:
            err_stream.write(f"Invalid --env entry (expected KEY=VALUE): {pair}\n")
            return 2
        key, value = pair.split("=", 1)
        env[key] = value

    redactor = SecretRedactor()
    effective_ks = keystore if adapter_factory is None else None
    adapter: Any = None
    if env_secrets:
        try:
            templates: dict[str, str] = {}
            for spec in env_secrets:
                var_name, template = _build_env_secret_template(spec)
                templates[var_name] = template

            get_adapter = adapter_factory or PassworkAdapter.from_keystore
            adapter = get_adapter()
            register_bootstrap_secrets(redactor, adapter=adapter, keystore_module=effective_ks)
            resolved, _ = adapter.resolve_placeholders(templates, redactor)
            register_bootstrap_secrets(redactor, adapter=adapter, keystore_module=effective_ks)
            for var_name, val in resolved.items():
                env[var_name] = str(val)
        except Exception as exc:
            register_bootstrap_secrets(redactor, adapter=adapter, keystore_module=effective_ks)
            err_stream.write(f"Failed to load secrets from Passwork: {redactor.scrub(str(exc))}\n")
            return 1

    use_direct_stdin = stdin if stdin is not None else (
        sys.stdin if _has_real_fileno(sys.stdin) else subprocess.DEVNULL
    )
    direct_stdout = stdout is None and _has_real_fileno(sys.stdout)
    popen_stdout = sys.stdout if direct_stdout else subprocess.PIPE

    try:
        proc = subprocess.Popen(
            cleaned_cmd,
            shell=False,
            env=env,
            stdin=use_direct_stdin,
            stdout=popen_stdout,
            stderr=subprocess.PIPE,
        )
    except Exception as exc:
        err_stream.write(f"Failed to start MCP command: {redactor.scrub(str(exc))}\n")
        return 1

    threads: list[threading.Thread] = []
    if not direct_stdout and proc.stdout is not None:
        t_out = threading.Thread(
            target=_stream_scrubbed_pipe,
            args=(proc.stdout, out_stream, redactor),
            kwargs={"raw_passthrough": True},
            daemon=True,
        )
        t_out.start()
        threads.append(t_out)

    t_err = threading.Thread(
        target=_stream_scrubbed_pipe,
        args=(proc.stderr, err_stream, redactor),
        daemon=True,
    )
    t_err.start()
    threads.append(t_err)

    returncode = proc.wait()
    for t in threads:
        t.join(timeout=2.0)
    return returncode


def _write_json_line(out_stream: TextIO, obj: Any, redactor: SecretRedactor) -> None:
    scrubbed = redactor.scrub_obj(obj)
    out_stream.write(json.dumps(scrubbed, ensure_ascii=False, separators=(",", ":")) + "\n")
    out_stream.flush()


def _parse_sse_events(body: str) -> list[Any]:
    events: list[Any] = []
    data_lines: list[str] = []

    def _flush() -> None:
        if not data_lines:
            return
        payload = "\n".join(data_lines).strip()
        data_lines.clear()
        if not payload:
            return
        try:
            events.append(json.loads(payload))
        except json.JSONDecodeError:
            pass

    for raw_line in body.splitlines():
        line = raw_line.rstrip("\r")
        if line.startswith("data:"):
            data_lines.append(line[5:].lstrip(" "))
        elif line == "":
            _flush()
    _flush()
    return events


def _maybe_update_protocol_version(
    req_msg: Any, resp_obj: Any, current: str | None
) -> str | None:
    if (
        isinstance(req_msg, dict)
        and req_msg.get("method") == "initialize"
        and isinstance(resp_obj, dict)
    ):
        result = resp_obj.get("result")
        if isinstance(result, dict):
            pv = result.get("protocolVersion")
            if isinstance(pv, str) and pv:
                return pv
    return current


def proxy_http_mcp(
    url: str,
    item_id: str,
    auth_mode: str,
    *,
    field: str = "password",
    header_name: str = "Authorization",
    timeout: float = 60.0,
    adapter_factory: Callable[[], Any] | None = None,
    http_transport: httpx.BaseTransport | None = None,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Bridge stdio JSON-RPC to a remote Streamable HTTP MCP server using Passwork auth."""
    ensure_system_ca()
    if stdin is None:
        _ensure_utf8_stream(sys.stdin, errors="replace")
    if stdout is None:
        _ensure_utf8_stream(sys.stdout)
    if stderr is None:
        _ensure_utf8_stream(sys.stderr, errors="replace")
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    err_stream = stderr if stderr is not None else sys.stderr

    clean_item_id = (item_id or "").strip()
    clean_field = (field or "").strip()
    if auth_mode == "basic":
        placeholder = f"{{{{pw:{clean_item_id}:basic_auth}}}}"
        template = placeholder
    elif auth_mode == "header":
        placeholder = f"{{{{pw:{clean_item_id}:{clean_field}}}}}"
        template = placeholder
    elif auth_mode == "bearer":
        placeholder = f"{{{{pw:{clean_item_id}:{clean_field}}}}}"
        template = f"Bearer {placeholder}"
    else:
        err_stream.write(f"Unsupported auth_mode: {auth_mode}\n")
        return 2

    if not PLACEHOLDER_RE.fullmatch(placeholder):
        err_stream.write(
            f"Invalid --item-id or --field for proxy-mcp: {clean_item_id!r}:{clean_field!r}\n"
        )
        return 2

    redactor = SecretRedactor()
    effective_ks = keystore if adapter_factory is None else None
    adapter: Any = None
    try:
        get_adapter = adapter_factory or PassworkAdapter.from_keystore
        adapter = get_adapter()
        register_bootstrap_secrets(redactor, adapter=adapter, keystore_module=effective_ks)
        resolved_header, referenced_items = adapter.resolve_placeholders(template, redactor)
        register_bootstrap_secrets(redactor, adapter=adapter, keystore_module=effective_ks)
        validate_http_target(url, referenced_items)
    except Exception as exc:
        register_bootstrap_secrets(redactor, adapter=adapter, keystore_module=effective_ks)
        err_stream.write(
            f"Failed to load credentials from Passwork: {redactor.scrub(str(exc))}\n"
        )
        return 1

    client_kwargs: dict[str, Any] = {
        "timeout": httpx.Timeout(timeout, connect=15.0),
        "follow_redirects": False,
    }
    if http_transport is not None:
        client_kwargs["transport"] = http_transport
    else:
        client_kwargs["verify"] = build_ssl_context()

    session_id: str | None = None
    protocol_version: str | None = None

    with httpx.Client(**client_kwargs) as client:
        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue

            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                err_stream.write(f"Invalid JSON on stdin: {redactor.scrub(str(exc))}\n")
                continue

            req_id = msg.get("id") if isinstance(msg, dict) else None
            headers = {
                header_name: str(resolved_header),
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            }
            if session_id:
                headers["Mcp-Session-Id"] = session_id
            if protocol_version:
                headers["MCP-Protocol-Version"] = protocol_version

            try:
                resp = client.post(url, content=line.encode("utf-8"), headers=headers)
            except Exception as exc:
                err_msg = redactor.scrub(str(exc))
                err_stream.write(f"HTTP error: {err_msg}\n")
                if req_id is not None:
                    _write_json_line(
                        out_stream,
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {"code": -32000, "message": f"MCP transport error: {err_msg}"},
                        },
                        redactor,
                    )
                continue

            new_sid = resp.headers.get("mcp-session-id")
            if new_sid:
                session_id = new_sid

            if resp.status_code in (202, 204) or not resp.content:
                continue

            if resp.status_code >= 400:
                detail = redactor.scrub(resp.text)[:500]
                err_stream.write(f"HTTP {resp.status_code}: {detail}\n")
                if req_id is not None:
                    _write_json_line(
                        out_stream,
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32000,
                                "message": f"Remote MCP returned HTTP {resp.status_code}: {detail}",
                            },
                        },
                        redactor,
                    )
                continue

            content_type = (resp.headers.get("content-type") or "").lower()
            if "text/event-stream" in content_type:
                events = _parse_sse_events(resp.text)
                if not events and req_id is not None:
                    detail = redactor.scrub(resp.text)[:300]
                    err_stream.write(f"Empty SSE response for request {req_id}\n")
                    _write_json_line(
                        out_stream,
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32000,
                                "message": f"Remote MCP returned empty SSE stream: {detail}",
                            },
                        },
                        redactor,
                    )
                    continue
                for event_obj in events:
                    protocol_version = _maybe_update_protocol_version(
                        msg, event_obj, protocol_version
                    )
                    _write_json_line(out_stream, event_obj, redactor)
            else:
                try:
                    resp_obj = resp.json()
                except Exception as exc:
                    err_msg = redactor.scrub(str(exc))
                    err_stream.write(f"Failed to parse JSON response: {err_msg}\n")
                    if req_id is not None:
                        _write_json_line(
                            out_stream,
                            {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "error": {
                                    "code": -32000,
                                    "message": f"Remote MCP returned non-JSON response: {err_msg}",
                                },
                            },
                            redactor,
                        )
                    continue
                protocol_version = _maybe_update_protocol_version(
                    msg, resp_obj, protocol_version
                )
                _write_json_line(out_stream, resp_obj, redactor)

        if session_id:
            close_headers = {
                header_name: str(resolved_header),
                "Mcp-Session-Id": session_id,
            }
            if protocol_version:
                close_headers["MCP-Protocol-Version"] = protocol_version
            try:
                client.delete(url, headers=close_headers, timeout=5.0)
            except Exception:
                pass

    return 0
