# Passwork Dual-MCP Broker

[English](README.md) | [Русский](README.ru.md)

[![CI](https://github.com/Lelushka/passwork-broker/actions/workflows/ci.yml/badge.svg)](https://github.com/Lelushka/passwork-broker/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Lelushka/passwork-broker)](https://github.com/Lelushka/passwork-broker/releases)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)
![MCP](https://img.shields.io/badge/MCP-Model%20Context%20Protocol-purple)
![Passwork 7.8.2](https://img.shields.io/badge/Passwork-7.8.2-brightgreen)
![Cross-Platform Keyring](https://img.shields.io/badge/keyring-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey)

A local, cross-platform credential broker for **Passwork 7.8.2** that splits secret management into two isolated **Model Context Protocol (MCP)** profiles backed by your **OS keyring** (`keyring`: Windows Credential Manager DPAPI, macOS Keychain, Linux Secret Service) and **OS CA trust store** (`truststore`):

1. **`passwork-broker mcp-ingest`** — for **any MCP-compatible agent harness** (recommended with local/trusted models when pasting raw credentials). Paste raw credentials (`.env` files, DB logins, API tokens, SSH keys, Passwork bootstrap tokens) into chat; the agent structures and saves them into Passwork (or bootstrap tokens into the OS keyring). All formatting rules, strict field validation (including blocking raw tokens in `login`), target-vault duplicate detection, sibling folder deduplication, and user confirmation gates live **inside the MCP server itself** — no separate agent rule files required.
2. **`passwork-broker mcp-blind`** — for **any MCP-compatible agent harness** (ideal for cloud models and everyday zero-secret execution). The model sees **metadata only** (`id`, name, URL, tags, description, custom field names, and `{{pw:<id>:<field>}}` placeholders), executes HTTP requests and local CLI commands blindly with automatic multi-encoding `[REDACTED]` scrubbing, and generates or captures new secrets directly into Passwork.
3. **`passwork-broker run-mcp` / `proxy-mcp`** — built-in zero-secret wrappers for launching third-party `stdio` and remote `Streamable HTTP` MCP servers from your harness's `mcpServers` config with in-memory secret injection, Domain Binding, and OS system CA trust (`truststore`).

> Both MCP profiles speak standard MCP over `stdio` and can be used independently or installed **side-by-side** in the same harness's `mcpServers` configuration. **Deletion is strictly forbidden in both MCP profiles** — no delete tools are exposed anywhere.

---

## Architecture & Project Layout

```text
passwork-broker/
├── LICENSE
├── SECURITY.md
├── CONTRIBUTING.md
├── CHANGELOG.md
├── pyproject.toml
├── README.md
├── README.ru.md
├── .github/workflows/
│   ├── ci.yml
│   └── release.yml
├── src/passwork_broker/
│   ├── cli.py                # CLI entrypoints: setup, doctor, mcp-blind, mcp-ingest, run-mcp, proxy-mcp
│   ├── keystore.py           # Cross-platform OS keyring storage (Windows DPAPI, macOS Keychain, Linux Secret Service)
│   ├── tls.py                # Cross-platform OS CA store integration via truststore
│   ├── passwork_adapter.py   # Passwork 7.8.2 API v1 adapter (sanitized metadata, placeholders, folders, moves; no delete)
│   ├── mcp_common.py         # Compact JSON responses, schema compaction, Pydantic input hiding, bootstrap error scrubbing
│   ├── mcp_blind.py          # Blind MCP server for any MCP host (zero raw secret exposure, header/body budgets)
│   ├── mcp_ingest.py         # Ingest MCP server for any MCP host (strict validation, dedup, elicitation + confirm_action)
│   ├── mcp_wrappers.py       # Zero-secret run-mcp (stdio) and proxy-mcp (Streamable HTTP) wrappers
│   ├── guardrails.py         # Placeholder parsing, Domain Binding, JSON/regex secret capture
│   ├── redactor.py           # Multi-encoding secret redactor (raw, Base64/URL-safe, URL/quote_plus, HTML, JSON, PEM)
│   ├── generators.py         # Cryptographic password, API token, and Ed25519 SSH key generators
│   ├── secret_detection.py   # Token/secret prefix & entropy heuristics, hostname checks, logical login suggestions
│   ├── ingest_validation.py  # Strict field & payload validation for passwork_save_item / passwork_update_item
│   ├── dedup.py              # Target-vault item duplicate detection and sibling-folder duplicate checks
│   ├── confirmation.py       # Secret overwrite detection, optimistic fingerprinting, AES-256-GCM staged confirmation store
│   └── ingest_policy.py      # Backwards-compatible public facade re-exporting ingest policy symbols
└── tests/
    ├── test_guardrails.py
    ├── test_ingest_policy.py
    ├── test_mcp_blind.py
    ├── test_mcp_ingest.py
    ├── test_mcp_wrappers.py
    ├── test_passwork_adapter.py
    └── test_redactor.py
```

---

## 1. Create a Service Account in Passwork 7.8.2

1. Open **User Management -> Service Accounts** and create a dedicated service account (e.g. `ai-broker`).
2. Generate its **Access Token** and **Refresh Token** (and save the **Master Key** if client-side encryption is enabled).
3. Configure least-privilege **Vault / Folder Permissions**:
   - Production or sensitive vaults the agent only reads from: **`Read only`**.
   - Dedicated inbox/agent vault where local ingest and blind capture write new entries (e.g. `AI-Inbox`): **`Read and edit`**.
   - All other vaults: **`Forbidden`** (or unassigned).

---

## 2. Installation

Python **3.10+** is required on Windows, macOS, or Linux.

### Linux / macOS

```bash
git clone https://github.com/Lelushka/passwork-broker.git
cd passwork-broker
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
passwork-broker doctor
```

### Windows (PowerShell)

```powershell
git clone https://github.com/Lelushka/passwork-broker.git
cd passwork-broker
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\passwork-broker.exe doctor
```

You can store your Passwork bootstrap tokens interactively via the CLI at any time (no LLM involved):

```bash
passwork-broker setup
```

---

## 3. Connect `mcp-ingest` to Any MCP Agent Harness

Add `passwork-ingest` to the `mcpServers` config of any MCP-compatible agent harness:

```json
{
  "mcpServers": {
    "passwork-ingest": {
      "command": "/path/to/passwork-broker/.venv/bin/passwork-broker",
      "args": ["mcp-ingest"],
      "env": {
        "PYTHONUTF8": "1"
      }
    }
  }
}
```

*(On Windows, set `"command"` to `"C:\\path\\to\\passwork-broker\\.venv\\Scripts\\passwork-broker.exe"`. `"PYTHONUTF8": "1"` ensures UTF-8 stdio framing on Windows.)*

Example config locations across harnesses: **Antigravity** (`~/.gemini/config/mcp_config.json`), **Claude Code** (`.mcp.json` or `claude mcp add`), **Cursor** (`~/.cursor/mcp.json`), **Claude Desktop** (`claude_desktop_config.json`), **Cline / Kilo Code / Roo Code** (`mcp_settings.json`), and any other `stdio`-capable host (Windsurf, Codex CLI, OpenCode, Continue, Zed, etc.).

### Recommended Auto-Approve Configuration (Important!)

In any MCP host that does **not** yet implement native MCP Elicitation:
- You may safely auto-approve routine tools (`passwork_list_vaults`, `passwork_list_folders`, `passwork_create_folder`, `passwork_rename_folder`, `passwork_move_folder`, `passwork_move_item`, `passwork_search`, `passwork_get_metadata`, `passwork_save_item`, `passwork_update_item`).
- **Leave `passwork_confirm_action` (marked `destructiveHint=True`) WITHOUT auto-approve** (and optionally `passwork_configure_connection`).

Why? `passwork_save_item` and `passwork_update_item` **never** accept a confirmation token directly. Whenever a suspected duplicate or a secret overwrite is detected on a non-elicitation client, the server stages the validated payload encrypted in memory (ephemeral AES-256-GCM key, single-use, 300s TTL, bounded to 128 entries) and requires calling `passwork_confirm_action(confirm_token)`. Because only `passwork_confirm_action` requires manual approval, a weak or over-eager model **cannot self-confirm**, and it does **not** waste tokens re-emitting the entire credential payload a second time.

### Built-In Server-Side Rules (`passwork-ingest`)

No separate prompt/rule files are needed — the MCP server enforces all policies directly:

- **All fields strictly required on `passwork_save_item`:**
  - `name` — service + role/purpose (minimum 2 words, flexible format, e.g. `GitLab — CI Deploy Token (prod)`).
  - `login` — real username/email, or a clean logical service identifier for token-only credentials (e.g. `gitlab-ci-token`). Blocks duplicating `password`/secret, known token prefixes (`glpat-`, `ghp_`, `sk-`, `xox*`, JWT, PEM, `Bearer ...`, cloud tokens), high-entropy/hex/Base64 strings, URLs, SSH keys, and generic stubs (`token`, `none`, `n/a`), returning a concrete `suggested_login`.
  - `password` **or** at least one custom field with `type="password"` (whitespace-only passwords and sensitive custom fields marked `type="text"` are rejected).
  - `url` — valid URL with scheme + host (`https://gitlab.example.com`, `postgres://db.internal.example:5432`) for Domain Binding; embedded `user:pass@host` and raw tokens are rejected.
  - `tags` — at least 2 unique `lowercase` tags without spaces (`service + type + env`, e.g. `["gitlab", "pat", "prod"]`; extra Domain Binding hosts via `allow-host:<host>`).
  - `description` — at least 10 meaningful characters describing purpose and auth format without repeating `name` or embedding raw secrets.
  - All validation issues are returned together in a single compact list so the model fixes everything in one retry.
- **Inspect before update (`passwork_get_metadata`):** returns full sanitized `description`, `url`, `tags`, `custom_fields`, and placeholders without exposing raw secrets or raw logins.
- **Target-vault duplicate detection:** before creating a new item, `passwork_save_item` checks for suspected duplicates strictly inside the target `vault_id` (matching name, URL/host, `host+login`, and context while distinguishing separate environments like `prod` vs `dev`/`staging`/`test` on different hosts).
- **Sibling-folder hygiene:** `passwork_create_folder` rejects duplicate sibling folder names (case- and whitespace-insensitive, Unicode-aware) within the same `(vault_id, parent_folder_id)` and returns `existing_folder` so the agent reuses it immediately.
- **Hybrid Confirmation (MCP Elicitation + `passwork_confirm_action`):**
  - Triggered on suspected duplicates (`passwork_save_item`) and overwriting/removing existing secrets (`password` or secret `customs` in `passwork_update_item`). Metadata-only updates commit immediately.
  - Primary: native **MCP Elicitation (form mode)** when advertised by the client.
  - Fallback: encrypted single-use staged token committed via **`passwork_confirm_action(confirm_token)`**, protected by an optimistic concurrency fingerprint (`existing_secret_fingerprint`) so externally rotated secrets are never silently clobbered.
- **Full error scrubbing:** Passwork bootstrap tokens (`access_token`, `refresh_token`, `master_key`) and payload/existing secrets are scrubbed from every tool error path.

---

## 4. Connect `mcp-blind` to Any MCP Agent Harness

Add `passwork-blind` to the `mcpServers` config of any MCP-compatible agent harness (you can also install both `passwork-blind` and `passwork-ingest` side-by-side in the same config):

```json
{
  "mcpServers": {
    "passwork-blind": {
      "command": "/path/to/passwork-broker/.venv/bin/passwork-broker",
      "args": ["mcp-blind"],
      "env": {
        "PYTHONUTF8": "1"
      }
    },
    "passwork-ingest": {
      "command": "/path/to/passwork-broker/.venv/bin/passwork-broker",
      "args": ["mcp-ingest"],
      "env": {
        "PYTHONUTF8": "1"
      }
    }
  }
}
```

> **Trust boundary when installed side-by-side:** use `passwork-blind` for everyday zero-exposure execution with any model. Only paste raw credentials for `passwork-ingest` when using a trusted/local model (note that `passwork-ingest` responses themselves never echo stored secrets or logins).

### Recommended System Rule for Blind Execution

```text
For passwords, API tokens, keys, and DB/SSH credentials, use only the passwork-blind MCP server:
- Search first with passwork_search (returns summary metadata with metadata_complete: false), then call passwork_get_metadata(item_id) for full description, custom_fields, and {{pw:<id>:<field>}} placeholders.
- Prefer http_request_with_secret for HTTP/HTTPS calls (supports OS system CAs, Domain Binding, and {{pw:<id>:basic_auth}}); use exec_with_secret only for local CLI/DB/SSH commands.
- Wire Passwork secrets into other MCP servers via `passwork-broker run-mcp` (stdio) or `passwork-broker proxy-mcp` (Streamable HTTP) instead of writing custom wrapper scripts.
- Use passwork_create_generated or capture_to_passwork to create/store new secrets blindly.
- Never ask the user to paste secrets into cloud chat and never attempt to extract Passwork tokens from the OS keyring.
```

---

## 5. Placeholders, Guardrails & Token Optimization (`mcp-blind`)

- **Placeholders:** `{{pw:<item_id>:password}}`, `{{pw:<item_id>:login}}`, `{{pw:<item_id>:basic_auth}}` (computed `Basic base64(login:password)`), `{{pw:<item_id>:url}}`, `{{pw:<item_id>:custom.<field_name>}}`.
- **Corporate / Internal TLS CAs:** `passwork-broker` automatically injects your OS certificate store via `truststore` (Windows, macOS, Linux) for Passwork API calls, `http_request_with_secret`, and `proxy-mcp`.
- **Domain Binding:** if an item has a `url` (e.g. `https://gitlab.example.com`), `http_request_with_secret` and `proxy-mcp` allow sending secrets only to that host or its subdomains (exact match for IPv4/IPv6; IDN punycode normalized; redirects disabled). Authorize extra hosts with `allow-host:api.example.com` tags.
- **Multi-Encoding Scrubbing:** raw secrets, auth-scheme payloads (`Basic`/`Bearer`/`Token`/`ApiKey`/`OAuth`/`Bot`/`Digest`), `login:password` pairs, Base64 / URL-safe Base64 (padded & unpadded), URL-encoded / `quote_plus`, HTML-escaped, JSON-escaped, PEM lines, and Passwork bootstrap tokens are replaced with `[REDACTED]` across HTTP headers, bodies, `stdout`, `stderr`, and all error paths — strictly **before** truncation.
- **Blind Secret Capture (`capture_to_passwork`):** captures newly issued secrets via `json_path` (works for both HTTP JSON and CLI JSON output) or `regex` directly into Passwork, replacing the secret in the response with `[SAVED -> pw:<new_item_id>]`.
- **Context & Token Efficiency:**
  - Compact UTF-8 JSON (`ensure_ascii=False`, `separators=(",", ":")`), no redundant `structuredContent`/`outputSchema`, stripped decorative schema keys (`title`, `"default": null`, `"additionalProperties": true`), and `hide_input_in_errors=True` on Pydantic models.
  - `passwork_search` defaults to 20 items (max 100), strips `null` unknown summary fields (keeping `metadata_complete: false`), and omits `"hint"` when `count == 0` or metadata is complete.
  - `http_request_with_secret` budgets oversized response headers (512 chars/header, 4096 chars total, preserving key headers like `content-type` and `x-request-id`) and response bodies (`max_body_chars`, default 16000) strictly **after** capture and scrubbing, and omits `"capture"` when capture was not requested.
  - `exec_with_secret` budgets `stdout`/`stderr` (`max_output_chars`, default 16000) strictly **after** capture and scrubbing, and omits `"capture"` when unused.

---

## 6. Zero-Secret Third-Party MCP Wrappers (`run-mcp` & `proxy-mcp`)

Run third-party MCP servers without storing any secrets on disk:

- **`run-mcp`** (local `stdio` MCP servers — injects secrets into process env and scrubs `stderr`):

```json
"gitlab": {
  "command": "/path/to/passwork-broker/.venv/bin/passwork-broker",
  "args": [
    "run-mcp",
    "--env-secret", "GITLAB_PERSONAL_ACCESS_TOKEN=<item_id>:password",
    "--env", "GITLAB_API_URL=https://gitlab.example.com/api/v4",
    "--env", "NODE_OPTIONS=--use-system-ca",
    "--",
    "node",
    "path/to/mcp-gitlab/build/index.js"
  ]
}
```

- **`proxy-mcp`** (remote `Streamable HTTP` MCP servers — supports `--auth-mode basic|header|bearer`, Domain Binding, `truststore`, SSE, and `Mcp-Session-Id`):

```json
"jenkins": {
  "command": "/path/to/passwork-broker/.venv/bin/passwork-broker",
  "args": [
    "proxy-mcp",
    "--url", "https://jenkins.example.com/mcp-server/mcp",
    "--item-id", "<item_id>",
    "--auth-mode", "basic"
  ]
}
```

---

## 7. Testing, Security & Contributing

```bash
pytest -v
ruff check src tests
```

- Security architecture & vulnerability reporting: [SECURITY.md](SECURITY.md)
- Development setup & PR guidelines: [CONTRIBUTING.md](CONTRIBUTING.md)
- Release history: [CHANGELOG.md](CHANGELOG.md)
- License: [MIT](LICENSE)
