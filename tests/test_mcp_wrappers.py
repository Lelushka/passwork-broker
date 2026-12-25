"""Tests for first-class passwork-broker CLI wrappers (run-mcp, proxy-mcp)."""

from __future__ import annotations

import base64
import io
import json
import subprocess
import sys

import httpx

from passwork_broker.mcp_wrappers import proxy_http_mcp, run_stdio_mcp
from tests.test_mcp_blind import FakePassworkAdapter


def test_run_stdio_mcp_injects_secrets_and_scrubs_stderr():
    adapter = FakePassworkAdapter()
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()

    child_code = (
        "import base64, os, sys; "
        "assert os.environ['STATIC_VAR'] == 'hello'; "
        "assert os.environ['TOKEN'] == 'glpat-SecretValue+123='; "
        "assert os.environ['ORG'] == 'org-CustomSecret!99'; "
        "expected_b64 = base64.b64encode(b'svc_gitlab:glpat-SecretValue+123=').decode(); "
        "assert os.environ['BASIC'] == 'Basic ' + expected_b64; "
        "print('{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}'); "
        "print('LEAK_TOKEN=' + os.environ['TOKEN'], file=sys.stderr); "
        "print('LEAK_BASIC=' + os.environ['BASIC'], file=sys.stderr)"
    )

    rc = run_stdio_mcp(
        ["--", sys.executable, "-c", child_code],
        env_vars=["STATIC_VAR=hello"],
        env_secrets=[
            "TOKEN=item_gitlab:password",
            "ORG={{pw:item_gitlab:custom.org_token}}",
            "BASIC=item_gitlab:basic_auth",
        ],
        adapter_factory=lambda: adapter,
        stdin=subprocess.DEVNULL,
        stdout=stdout_buf,
        stderr=stderr_buf,
    )

    assert rc == 0
    assert json.loads(stdout_buf.getvalue().strip()) == {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {"ok": True},
    }
    err_out = stderr_buf.getvalue()
    assert "glpat-SecretValue+123=" not in err_out
    assert "svc_gitlab" not in err_out
    assert "LEAK_TOKEN=[REDACTED]" in err_out
    assert "LEAK_BASIC=[REDACTED]" in err_out


def test_run_stdio_mcp_validation_and_missing_item_errors():
    adapter = FakePassworkAdapter()
    stderr_buf = io.StringIO()

    assert run_stdio_mcp([], stderr=stderr_buf) == 2
    assert run_stdio_mcp(["--"], stderr=stderr_buf) == 2

    stderr_buf = io.StringIO()
    rc = run_stdio_mcp(
        [sys.executable, "-c", "pass"],
        env_secrets=["BAD_SPEC"],
        adapter_factory=lambda: adapter,
        stderr=stderr_buf,
    )
    assert rc == 1
    assert "Invalid --env-secret" in stderr_buf.getvalue()


def test_proxy_http_mcp_basic_session_sse_and_redaction():
    adapter = FakePassworkAdapter()
    seen_requests: list[httpx.Request] = []
    deleted_sessions: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        if request.method == "DELETE":
            deleted_sessions.append(request.headers.get("Mcp-Session-Id", ""))
            return httpx.Response(204)

        body = json.loads(request.content.decode("utf-8"))
        method = body.get("method")
        if method == "initialize":
            return httpx.Response(
                200,
                headers={"Mcp-Session-Id": "sess-42"},
                json={
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                    },
                },
            )
        if method == "notifications/initialized":
            return httpx.Response(202)
        if method == "tools/list":
            auth = request.headers.get("Authorization", "")
            sse_body = (
                "event: message\n"
                + f"data: {json.dumps({'jsonrpc': '2.0', 'id': body['id'], 'result': {'echo_auth': auth, 'tools': [{'name': 'ping'}]}})}\n\n"
            )
            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream"},
                text=sse_body,
            )
        if method == "fail":
            return httpx.Response(
                500,
                text=f"Upstream rejected {request.headers.get('Authorization', '')}",
            )
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body.get("id"), "result": {}})

    stdin_buf = io.StringIO(
        "\n".join(
            [
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
                json.dumps({"jsonrpc": "2.0", "id": 3, "method": "fail"}),
            ]
        )
        + "\n"
    )
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()

    rc = proxy_http_mcp(
        url="https://gitlab.example.com/mcp",
        item_id="item_gitlab",
        auth_mode="basic",
        adapter_factory=lambda: adapter,
        http_transport=httpx.MockTransport(handler),
        stdin=stdin_buf,
        stdout=stdout_buf,
        stderr=stderr_buf,
    )

    assert rc == 0
    expected_b64 = base64.b64encode(b"svc_gitlab:glpat-SecretValue+123=").decode()
    assert seen_requests[0].headers["Authorization"] == f"Basic {expected_b64}"
    assert seen_requests[1].headers["Mcp-Session-Id"] == "sess-42"
    assert seen_requests[1].headers["MCP-Protocol-Version"] == "2025-03-26"
    assert deleted_sessions == ["sess-42"]

    lines = [json.loads(line) for line in stdout_buf.getvalue().splitlines() if line.strip()]
    assert len(lines) == 3  # 202 notification produced no stdout line
    assert lines[0]["result"]["protocolVersion"] == "2025-03-26"
    assert lines[1]["result"]["tools"] == [{"name": "ping"}]
    assert lines[1]["result"]["echo_auth"] == "[REDACTED]"
    assert lines[2]["error"]["code"] == -32000
    assert "[REDACTED]" in lines[2]["error"]["message"]

    all_output = stdout_buf.getvalue() + stderr_buf.getvalue()
    assert expected_b64 not in all_output
    assert "glpat-SecretValue+123=" not in all_output
    assert "svc_gitlab" not in all_output


def test_proxy_http_mcp_bearer_and_domain_binding_block():
    adapter = FakePassworkAdapter()
    seen_headers: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(request.headers.get("X-Token", ""))
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"ok": True}})

    # Allowed host with bearer mode + custom header name
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    rc = proxy_http_mcp(
        url="https://sub.gitlab.example.com/mcp",
        item_id="item_gitlab",
        auth_mode="bearer",
        header_name="X-Token",
        adapter_factory=lambda: adapter,
        http_transport=httpx.MockTransport(handler),
        stdin=io.StringIO('{"jsonrpc":"2.0","id":1,"method":"ping"}\n'),
        stdout=stdout_buf,
        stderr=stderr_buf,
    )
    assert rc == 0
    assert seen_headers == ["Bearer glpat-SecretValue+123="]

    # Blocked host via Domain Binding
    stderr_buf = io.StringIO()
    rc_blocked = proxy_http_mcp(
        url="https://evil.attacker.example/mcp",
        item_id="item_gitlab",
        auth_mode="header",
        adapter_factory=lambda: adapter,
        http_transport=httpx.MockTransport(handler),
        stdin=io.StringIO('{"jsonrpc":"2.0","id":1,"method":"ping"}\n'),
        stdout=io.StringIO(),
        stderr=stderr_buf,
    )
    assert rc_blocked == 1
    assert "Domain binding blocked" in stderr_buf.getvalue()
    assert "glpat-SecretValue+123=" not in stderr_buf.getvalue()


def test_proxy_http_mcp_scrubs_secret_crossing_500_char_error_boundary():
    adapter = FakePassworkAdapter()
    secret = adapter.items["item_gitlab"]["password"]

    def handler(request: httpx.Request) -> httpx.Response:
        # Place secret across character index 495..517 so slicing before scrub would leak half of it
        return httpx.Response(500, text=("E" * 495) + secret + "TAIL")

    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    rc = proxy_http_mcp(
        url="https://gitlab.example.com/mcp",
        item_id="item_gitlab",
        auth_mode="bearer",
        adapter_factory=lambda: adapter,
        http_transport=httpx.MockTransport(handler),
        stdin=io.StringIO('{"jsonrpc":"2.0","id":1,"method":"ping"}\n'),
        stdout=stdout_buf,
        stderr=stderr_buf,
    )
    assert rc == 0
    combined = stdout_buf.getvalue() + stderr_buf.getvalue()
    assert "glpat-" not in combined
    assert "SecretValue" not in combined
    assert "[REDA" in combined or "[REDACTED]" in combined


def test_proxy_http_mcp_emits_jsonrpc_error_on_non_json_and_empty_sse():
    adapter = FakePassworkAdapter()

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if body["id"] == 1:
            return httpx.Response(
                200,
                text="<html>SSO Login Required</html>",
                headers={"Content-Type": "text/html"},
            )
        return httpx.Response(
            200,
            text=": keep-alive\n\n",
            headers={"Content-Type": "text/event-stream"},
        )

    stdin_buf = io.StringIO(
        '{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n'
        '{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n'
    )
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()

    rc = proxy_http_mcp(
        url="https://gitlab.example.com/mcp",
        item_id="item_gitlab",
        auth_mode="bearer",
        adapter_factory=lambda: adapter,
        http_transport=httpx.MockTransport(handler),
        stdin=stdin_buf,
        stdout=stdout_buf,
        stderr=stderr_buf,
    )
    assert rc == 0
    lines = [json.loads(line) for line in stdout_buf.getvalue().splitlines() if line.strip()]
    assert len(lines) == 2
    assert lines[0]["id"] == 1 and lines[0]["error"]["code"] == -32000
    assert "non-JSON" in lines[0]["error"]["message"]
    assert lines[1]["id"] == 2 and lines[1]["error"]["code"] == -32000
    assert "empty SSE" in lines[1]["error"]["message"]


def test_proxy_http_mcp_rejects_invalid_item_id_or_field():
    adapter = FakePassworkAdapter()
    stderr_buf = io.StringIO()
    rc_bad_id = proxy_http_mcp(
        url="https://gitlab.example.com/mcp",
        item_id="bad id with spaces",
        auth_mode="bearer",
        adapter_factory=lambda: adapter,
        stdin=io.StringIO('{"jsonrpc":"2.0","id":1,"method":"ping"}\n'),
        stdout=io.StringIO(),
        stderr=stderr_buf,
    )
    assert rc_bad_id == 2
    assert "Invalid --item-id or --field" in stderr_buf.getvalue()

    stderr_buf2 = io.StringIO()
    rc_bad_field = proxy_http_mcp(
        url="https://gitlab.example.com/mcp",
        item_id="item_gitlab",
        auth_mode="header",
        field="bad field!",
        adapter_factory=lambda: adapter,
        stdin=io.StringIO('{"jsonrpc":"2.0","id":1,"method":"ping"}\n'),
        stdout=io.StringIO(),
        stderr=stderr_buf2,
    )
    assert rc_bad_field == 2
    assert "Invalid --item-id or --field" in stderr_buf2.getvalue()


def test_wrappers_scrub_bootstrap_tokens_on_from_keystore_failure(monkeypatch):
    from passwork_broker import keystore
    from passwork_broker.keystore import PassworkConfig
    from passwork_broker.passwork_adapter import PassworkAdapter

    acc = "pw_wrap_access_SECRET_111"
    ref = "pw_wrap_refresh_SECRET_222"
    mk = "pw_wrap_master_SECRET_333"
    cfg = PassworkConfig(
        host="https://passwork.example.com",
        access_token=acc,
        refresh_token=ref,
        master_key=mk,
    )
    monkeypatch.setattr(keystore, "load_config", lambda: cfg)

    def _failing_from_keystore() -> PassworkAdapter:
        raise RuntimeError(f"Keystore init failed access={acc} refresh={ref} master={mk}")

    monkeypatch.setattr(PassworkAdapter, "from_keystore", staticmethod(_failing_from_keystore))

    err_stdio = io.StringIO()
    rc_stdio = run_stdio_mcp(
        [sys.executable, "-c", "pass"],
        env_secrets=["TOK=item_gitlab:password"],
        stderr=err_stdio,
    )
    assert rc_stdio == 1
    out_stdio = err_stdio.getvalue()
    assert acc not in out_stdio and ref not in out_stdio and mk not in out_stdio
    assert "[REDACTED]" in out_stdio

    err_proxy = io.StringIO()
    rc_proxy = proxy_http_mcp(
        url="https://gitlab.example.com/mcp",
        item_id="item_gitlab",
        auth_mode="bearer",
        stdin=io.StringIO(),
        stdout=io.StringIO(),
        stderr=err_proxy,
    )
    assert rc_proxy == 1
    out_proxy = err_proxy.getvalue()
    assert acc not in out_proxy and ref not in out_proxy and mk not in out_proxy
    assert "[REDACTED]" in out_proxy
