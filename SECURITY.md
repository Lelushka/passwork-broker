# Security Policy

## Supported Versions

Security fixes are applied to the latest release on the `main` branch.

| Version | Supported |
| ------- | --------- |
| `0.1.x` (`main`) | Yes |

## Security Architecture & Threat Model

`passwork-broker` is built around **dual-profile privilege separation** across any MCP-compatible agent harness so that models can operate on credentials with zero raw exposure while trusted/local sessions can safely ingest and organize credentials under strict server-side guardrails.

### 1. Dual-Profile Isolation

| Profile | Intended Client | Secret Visibility | Write Capabilities | Delete |
| ------- | --------------- | ----------------- | ------------------ | ------ |
| `mcp-blind` | Any MCP host (ideal for cloud agents & everyday zero-secret execution) | **Zero raw exposure** — metadata + `{{pw:<id>:<field>}}` placeholders only | Blind secret generation (`passwork_create_generated`), blind capture (`capture_to_passwork`), folder/item organization, metadata updates | **Forbidden** (no delete tools) |
| `mcp-ingest` | Any MCP host (recommended with local/trusted models when pasting raw credentials) | Model sees only user-pasted credentials during ingest; MCP responses never echo stored secrets or logins | Validated item creation (`passwork_save_item`), item updates (`passwork_update_item`), confirmation gate (`passwork_confirm_action`), folder/item organization, keyring bootstrap (`passwork_configure_connection`) | **Forbidden** (no delete tools) |
| `run-mcp` / `proxy-mcp` | Any MCP host launching 3rd-party MCP servers | Injects secrets only into child process env or outbound HTTP headers in memory; scrubs `stderr` and HTTP/JSON-RPC responses | None | **Forbidden** |

### 2. Zero-Exposure Guarantees (`mcp-blind`)

- **Metadata sanitization:** `passwork_search`, `passwork_get_metadata`, `passwork_move_item`, and `passwork_update_metadata` strip all secret values (`password`, `login`, custom field values) and return only sanitized metadata and `{{pw:<item_id>:<field>}}` placeholders.
- **In-memory placeholder substitution:** Secrets are resolved in memory right before executing an HTTP request (`http_request_with_secret`), local command (`exec_with_secret`), or wrapper (`run-mcp`, `proxy-mcp`).
- **Pre-truncation multi-encoding redaction (`SecretRedactor`):** Every resolved secret, newly generated secret, captured secret (registered *before* calling Passwork `create_item`), `login:password` pair, and Passwork bootstrap credential (`access_token`, `refresh_token`, `master_key`) is scrubbed in raw, stripped auth-scheme payload (`Basic`/`Bearer`/`Token`/`ApiKey`/`OAuth`/`Bot`/`Digest`), Base64 / URL-safe Base64 (padded and unpadded), URL-encoded / `quote_plus` (upper and lower hex), HTML-escaped, JSON-escaped (ASCII & UTF-8), CRLF/LF, and PEM body-line forms — strictly **before** any output or header truncation.
- **Domain Binding:** `http_request_with_secret` and `proxy-mcp` enforce scheme checks (`http`/`https` only), IDN/punycode normalization, IPv4/IPv6 exact matching (blocking spoofed IP subdomains), and host/subdomain matching against the item's `url` and `allow-host:<host>` tags. HTTP redirects are disabled (`follow_redirects=False`) so secrets cannot be leaked across redirects.
- **Bootstrap token scrubbing on all error paths:** Every tool in both `mcp-blind` and `mcp-ingest` scrubs Passwork `access_token`, `refresh_token`, and `master_key` (including rotated tokens) from exception messages before returning errors.
- **No-shell execution:** `exec_with_secret` and `run-mcp` always invoke subprocesses with `shell=False`.
- **Pydantic input hiding:** Registered MCP tool argument models set `hide_input_in_errors=True` so schema validation failures never echo raw argument values.

### 3. Local Ingest Guardrails (`mcp-ingest`)

- **Strict field validation:** `passwork_save_item` requires all fields (`name`, non-token `login`, `password` or `type="password"` custom field, valid `url` without `user:pass@`, `>=2` lowercase tags, meaningful `description >= 10` chars) and blocks tokens/secrets leaked into `login`, `name`, `url`, `tags`, `description`, or `type="text"` custom fields.
- **Target-vault duplicate checks & sibling folder hygiene:** `passwork_save_item` checks for suspected duplicates inside the target `vault_id` without exposing existing logins or secrets. `passwork_create_folder` blocks duplicate sibling folder names in the same `(vault_id, parent_folder_id)`.
- **Anti-self-confirmation gate:**
  - When the MCP client supports **native MCP Elicitation (form mode)**, duplicate saves and secret overwrites prompt the user directly through the client's UI.
  - For MCP hosts without Elicitation, `passwork_save_item` and `passwork_update_item` do **not** accept confirmation tokens; instead they stage the payload in memory encrypted with an ephemeral per-process **AES-256-GCM** key (single-use, 300s TTL, bounded to 128 entries) and require calling the dedicated **`passwork_confirm_action(confirm_token)`** tool (`destructiveHint=True`). Users should keep `passwork_confirm_action` **off auto-approve** so a model cannot self-confirm sensitive writes.
- **Optimistic concurrency on secret overwrites:** Staged secret overwrites store a SHA-256 fingerprint of the item's existing secret state (`existing_secret_fingerprint`). If the secret changes externally before confirmation, `passwork_confirm_action` rejects the stale token (`stale_confirmation`) without modifying the item.

### 4. OS Keyring & System CA Trust

- Passwork bootstrap tokens (`host`, `access_token`, `refresh_token`, `master_key`) are stored via Python `keyring` in the host OS credential vault:
  - **Windows:** Windows Credential Manager (DPAPI)
  - **macOS:** macOS Keychain
  - **Linux:** Secret Service / KWallet (`freedesktop.org`)
- TLS verification uses the OS system trust store via `truststore` so corporate/internal root CAs work without disabling certificate validation (`verify_ssl=True`).

### 5. Explicit Trust Boundaries & Non-Goals

- **Passwork server-side RBAC is primary:** Always create a dedicated Passwork service account with least-privilege vault permissions (`Read only` for production vaults, `Read and edit` only for designated inbox/agent vaults, `Forbidden` elsewhere).
- **Local process environment (`exec_with_secret` / `run-mcp`):** Child commands receive resolved secrets in their memory/environment/arguments so they can authenticate to local CLIs, databases, or MCP tools. Do not pass untrusted commands or scripts to `exec_with_secret`.
- **Ingest context (`mcp-ingest`):** Both profiles can be installed side-by-side in any MCP host (`mcp-ingest` responses never echo stored secrets or logins). However, by design, whichever model handles an ingest turn receives the raw credentials you paste into its chat in order to parse and store them. Only paste raw credentials into `mcp-ingest` with local/trusted models, never with untrusted cloud LLM endpoints.
- **Process memory:** Staged confirmation payloads are encrypted in memory with an ephemeral AES-256-GCM key and evicted upon use or TTL expiry, but an attacker with full local OS user privileges who can dump process memory or access the user's OS keyring is outside the broker's threat model.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues or pull requests, and never paste real tokens, passwords, or master keys into any issue.**

1. Use **GitHub Security Advisories** (`Security` -> `Report a vulnerability`) on [Lelushka/passwork-broker](https://github.com/Lelushka/passwork-broker/security/advisories/new).
2. Include:
   - Affected profile/component (`mcp-blind`, `mcp-ingest`, `run-mcp`, `proxy-mcp`, `redactor`, `guardrails`, etc.)
   - Minimal reproduction steps using synthetic/dummy secrets and RFC 2606 domains (`example.com`)
   - Impact assessment and any suggested remediation
3. We aim to acknowledge reports within 72 hours and provide a fix or mitigation plan as quickly as possible.
